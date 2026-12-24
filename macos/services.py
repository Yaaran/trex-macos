"""Supervise local EMU, Scapy and BIRD services with the native engine."""

import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time


def stop(processes):
    active = [p for p in processes if p is not None and p.poll() is None]
    for proc in active:
        proc.terminate()
    deadline = time.monotonic() + 7
    for proc in active:
        try:
            proc.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def commands(argv):
    check = subprocess.run([*argv, '--check-config'], capture_output=True, text=True, timeout=15)
    ports = {key: (int(first), int(second)) for key, first, second in
             re.findall(r'^(Control|EMU): 127\.0\.0\.1:(\d+) and (\d+)$', check.stdout, re.M)}
    if check.returncode or 'Control' not in ports:
        sys.exit(check.stdout + check.stderr)
    channels = {p for pair in ports.values() for p in pair if p}
    used = channels.copy()

    def service_port(name, default):
        value = os.environ.get(name, default)
        if len(value) > 5 or not value.isdecimal() or not 0 < int(value) <= 65535 or int(value) in used:
            sys.exit(f'Invalid or conflicting {name}: {value}')
        used.add(int(value))
        return str(int(value))

    services = {}
    if '--emu' in argv:
        emu = Path(argv[0]).with_name('trex-emu')
        if not os.access(emu, os.X_OK):
            sys.exit('Build EMU first: python3 macos/build.py --emu')
        services['EMU'] = [emu, '-p', service_port('TREX_EMU_PORT', '4510'),
                           '-l', str(ports['EMU'][0]), '--emu-zmq-tcp']
    if '--scapy-server' in argv:
        services['Scapy'] = [sys.executable, '-m', 'trex.scapy_server.scapy_zmq_server',
                             '-p', service_port('TREX_SCAPY_PORT', '4507')]
    if '--bird-server' in argv:
        if os.geteuid() == 0:
            sys.exit('Run --bird-server as an unprivileged user')
        default = Path(__file__).resolve().parents[2] / 'bird-macos/build-macos/release/bird'
        bird = Path(os.environ.get('TREX_BIRD', default)).expanduser().resolve()
        if not bird.is_file() or not os.access(bird, os.X_OK):
            sys.exit(f'Cannot run BIRD at {bird}; set TREX_BIRD to the native executable')
        services['BIRD'] = [bird, '-lfd']
        services['PyBird'] = [sys.executable, Path(__file__).resolve().with_name('bird_server.py'),
                              service_port('TREX_BIRD_PORT', '4509')]
    return services, channels


def main(argv):
    services, channels = commands(argv)
    stopping = False

    def request_stop(signum, frame):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, request_stop)
    engine = None
    children = {}
    bird_dir = None
    try:
        engine = subprocess.Popen([arg for arg in argv if arg != '--bird-server'])
        # RPC comes up after the engine registers its signal handlers.
        # Starting a service sooner could interrupt port initialization on
        # a bind failure. Also verify ownership of the packet sockets.
        deadline = time.monotonic() + 30
        while engine.poll() is None and not stopping:
            listeners = subprocess.run(['lsof', '-nPa', '-p', str(engine.pid),
                                        '-iTCP', '-sTCP:LISTEN', '-Fn'], capture_output=True, text=True, timeout=5)
            if all(f'n127.0.0.1:{port}' in listeners.stdout.splitlines() for port in channels):
                break
            if time.monotonic() >= deadline:
                sys.exit('Timed out waiting for the local TRex listeners')
            time.sleep(0.1)
        for name, cmd in services.items():
            if stopping or engine.poll() is not None:
                break
            cwd = None
            if name == 'BIRD':
                # Relative control socket paths also work under long macOS TMPDIRs.
                bird_dir = tempfile.TemporaryDirectory(prefix='trex-bird-')
                cwd = Path(bird_dir.name)
                (cwd / 'bird.conf').write_text('router id 192.0.2.1;\nprotocol device {}\n')
            elif name == 'PyBird':
                cwd = Path(bird_dir.name)
                deadline = time.monotonic() + 10
                while not (cwd / 'bird.ctl').is_socket():
                    if children['BIRD'].poll() is not None or time.monotonic() >= deadline:
                        sys.exit('BIRD failed to open its private control socket')
                    if stopping or engine.poll() is not None:
                        break
                    time.sleep(.05)
                if stopping or engine.poll() is not None:
                    break
            # BIRD uses SIGTERM for an orderly shutdown. Let the supervisor
            # translate terminal Ctrl+C instead of sending SIGINT to it too.
            children[name] = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL,
                                               start_new_session=name in ('BIRD', 'PyBird'))
        while engine.poll() is None and not stopping:
            for name, child in children.items():
                if child.poll() is not None:
                    sys.exit(f'TRex {name} stopped unexpectedly')
            time.sleep(0.1)
    finally:
        stop([*children.values(), engine])
        if bird_dir is not None:
            bird_dir.cleanup()
    return engine.returncode


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
