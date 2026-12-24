"""TRex JSON-RPC management on loopback. Use an SSH tunnel for remote clients."""

import argparse
import fcntl
import math
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

import yaml

from trex_cfg import SCRIPTS, discover, private_loopback, validate

sys.path.insert(0, str(SCRIPTS / 'automation/trex_control_plane/server'))
import trex_server as upstream
from jsonrpclib.config import Config
from jsonrpclib.SimpleJSONRPCServer import SimpleJSONRPCServer, SimpleJSONRPCRequestHandler


class Session(upstream.AsynchronousTRexSession):
    """Own just the engine we launched, including during a short batch."""

    def run(self):
        try:
            with open(self.export_path, 'w') as log:
                self.session = subprocess.Popen(self.cmd, cwd=self.launch_path, stdin=subprocess.DEVNULL,
                                                stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
                while self.session.poll() is None:
                    if self.stoprequest.wait(.1):
                        self.session.terminate()
                        try:
                            self.session.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            # The dedicated session also owns any supervised
                            # EMU and Scapy processes.
                            try:
                                os.killpg(self.session.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                            self.session.wait()
                        break
            if self.session.returncode:
                raise RuntimeError(f'Engine exited with {self.session.returncode}: '
                                   + self.load_trex_output(self.export_path)[-2048:])
            self.trexObj.set_verbose_status('TRex finished.')
        except Exception as exc:
            self.trexObj.errcode = -11
            self.trexObj.set_verbose_status(str(exc))
        finally:
            self.trexObj.expect_trex.clear()
            self.trexObj.set_status(upstream.TRexStatus.Idle)

    def join(self, timeout=12, with_tb=False):
        super().join(timeout=timeout, with_tb=False)
        if self.is_alive():
            raise RuntimeError('TRex did not exit')


class Management(upstream.CTRexServer):
    methods = ('add', 'connectivity_check', 'get_devices_info', 'get_trex_version',
               'get_trex_config', 'get_trex_config_metadata', 'get_trex_log',
               'get_running_status', 'get_running_info', 'get_latest_dump', 'is_running',
               'reserve_trex', 'cancel_reservation', 'is_reserved', 'start_trex',
               'stop_trex', 'force_trex_kill', 'wait_until_kickoff_finish')

    def __init__(self, args, directory):
        super().__init__(str(SCRIPTS), str(directory), '127.0.0.1', args.daemon_port, trex_nice=0)
        self.closing = False
        self.trex.session_type = Session
        self.trex_log = str(directory / 'engine.log')
        self.trex_cfg = str(directory / 'ports.yaml')
        self.source = args.cfg or SCRIPTS / 'cfg/loopback.yaml'
        self.profiles = args.profiles
        # Changes to the operator's YAML only take effect on restart.
        snapshot = self.source.read_bytes()
        if args.cfg is None:
            private_loopback(snapshot)
        Path(self.trex_cfg).write_bytes(snapshot)
        validate(self.trex_cfg)
        cfg, = yaml.safe_load(snapshot)
        if not cfg.get('enable_zmq_pub', True):
            raise ValueError('The management daemon requires the TRex statistics publisher')
        self.trex_zmq_port = cfg.get('zmq_pub_port', 4500)
        if args.daemon_port in (self.trex_zmq_port, cfg.get('zmq_rpc_port', 4501)):
            raise ValueError('Management and TRex control ports must be distinct')

    def get_devices_info(self):
        return discover()

    def assert_zmq_ok(self, check_alive=True):
        # Both of the upstream blocking RPCs call this during each wait.
        if self.closing:
            raise RuntimeError('Daemon is stopping')
        super().assert_zmq_ok(check_alive)

    @staticmethod
    def check_timeout(timeout):
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('The startup timeout must be positive and finite')

    def wait_until_kickoff_finish(self, timeout=40):
        self.check_timeout(timeout)
        return super().wait_until_kickoff_finish(timeout)

    def start_trex(self, trex_cmd_options, user, block_to_success=True, timeout=40,
                   stateless=False, debug_image=False, trex_args=''):
        previous = self.trex.session
        result = None
        try:
            if block_to_success:
                self.check_timeout(timeout)
            result = super().start_trex(trex_cmd_options, user, block_to_success, timeout,
                                        stateless, debug_image, trex_args)
            return result
        except (KeyError, ValueError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
            return upstream.Fault(-33, str(exc))
        finally:
            # A failed blocking launch gives the client no sequence number
            # to stop its engine. Never interrupt a pre-existing session.
            if self.trex.session is not previous and (result is None or isinstance(result, upstream.Fault)):
                self.trex.session.join()

    def generate_run_cmd(self, stateless=False, debug_image=False, trex_args='', **kwargs):
        if debug_image or trex_args:
            raise ValueError('Use named TRex options with the macOS engine')
        if 'cfg' in kwargs and Path(kwargs.pop('cfg')).resolve() != self.source:
            raise ValueError('Configuration is fixed at daemon startup')
        argv = ['./t-rex-64', '--cfg', self.trex_cfg, '--no-key', '--iom', '0']
        if stateless:
            argv.append('-i')
        else:
            profile = Path(kwargs.pop('f')).resolve()
            allowed = ('.json', '.py') if kwargs.get('astf') else ('.yaml', '.yml')
            if (not any(profile.is_relative_to(p) for p in self.profiles)
                    or not profile.is_file() or profile.suffix not in allowed):
                raise ValueError('Choose an installed profile under a configured profile directory')
            argv.extend(['-f', str(profile)])
        values = {'c', 'm', 'd', 'l', 'k', 't', 'lm', 'l_pkt_mode', 'learn_mode', 'rx_check',
                  'astf_client_mask', 'limit_ports'}
        flags = {'astf', 'software', 'ipv6', 'nc', 'lo', 'learn', 'learn_verify',
                 'queue_drop', 'astf_server_only', 'emu', 'emu_zmq', 'scapy_server'}
        for key, value in kwargs.items():
            option = ('-' if len(key) == 1 else '--') + key.replace('_', '-')
            if key in flags and isinstance(value, bool):
                if value:
                    argv.append(option)
            elif key in values and type(value) in (int, float, str) and not str(value).startswith('-'):
                argv.extend([option, str(value)])
            else:
                raise ValueError(f'Unsupported option or value: {key}')
        result = subprocess.run([*argv, '--check-config'], capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise ValueError((result.stdout + result.stderr)[-1024:])
        if self.closing:
            raise RuntimeError('Daemon is stopping')
        return (argv, self.trex_log, kwargs.get('d', 0)), self.trex_zmq_port

    def close(self):
        if self.trex.session:
            self.trex.session.join()
        if self.trex.zmq_monitor:
            self.trex.zmq_monitor.join()


class Handler(SimpleJSONRPCRequestHandler):
    timeout = 5

    def do_POST(self):
        if self.headers.get('Origin') or not self.headers.get('Content-Length', '').isdigit():
            return self.send_error(403)
        if int(self.headers['Content-Length']) > 1024 * 1024:
            return self.send_error(413)
        super().do_POST()


def serve(args, folder, endpoint):
    stopping = False

    def request_stop(sig, frame):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, request_stop)
    with (folder / 'lock').open('w') as lock, socket.socket(socket.AF_UNIX) as control:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        endpoint.unlink(missing_ok=True)
        manager = Management(args, folder)
        try:
            with SimpleJSONRPCServer(('127.0.0.1', args.daemon_port), requestHandler=Handler,
                                     config=Config(use_jsonclass=False), logRequests=False) as rpc:
                for name in manager.methods:
                    rpc.register_function(getattr(manager, name), name)
                rpc.register_function(manager.connectivity_check, 'check_connectivity')
                control.bind(str(endpoint))
                control.listen()
                control.settimeout(.25)
                print(f'TRex management listening on 127.0.0.1:{args.daemon_port}', flush=True)
                # Keep RPC requests serialized while allowing the owner to
                # stop the daemon during a blocking startup or warm-up.
                worker = threading.Thread(target=rpc.serve_forever, args=(.1,))
                worker.start()
                try:
                    while not stopping and worker.is_alive():
                        try:
                            conn, _ = control.accept()
                            with conn:
                                conn.settimeout(2)
                                if conn.recv(16) == b'stop':
                                    stopping = True
                                conn.sendall(b'OK')
                        except (TimeoutError, ConnectionError):
                            continue
                finally:
                    manager.closing = True
                    rpc.shutdown()
                    worker.join()
        finally:
            try:
                manager.close()
            finally:
                endpoint.unlink(missing_ok=True)


def local_request(endpoint, action):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        try:
            sock.connect(str(endpoint))
        except (ConnectionRefusedError, FileNotFoundError):
            return False
        sock.sendall(action.encode())
        return sock.recv(16) == b'OK'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('start', 'start-live', 'show', 'stop', 'restart'))
    parser.add_argument('-p', '--daemon-port', type=int, default=8090)
    parser.add_argument('--cfg', type=Path, help='fixed engine configuration (default private loopback)')
    parser.add_argument('--profiles', type=Path, action='append', help='trusted profile root (repeatable)')
    args = parser.parse_args()
    if not 1 <= args.daemon_port <= 65535:
        parser.error('Invalid daemon port')
    os.umask(0o077)
    folder = Path(os.getenv('TREX_DAEMON_HOME', '~/.trex/daemon')).expanduser().resolve() / str(args.daemon_port)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    if folder.stat().st_uid != os.getuid() or folder.stat().st_mode & 0o077:
        parser.error('Daemon state must be private to this user')
    endpoint = folder / 'ctl'
    if args.action == 'show':
        active = local_request(endpoint, 'show')
        print('TRex daemon is ' + ('running' if active else 'stopped'))
        return 0 if active else 1
    if args.action in ('stop', 'restart'):
        if local_request(endpoint, 'stop'):
            deadline = time.monotonic() + 32
            while endpoint.exists():
                if time.monotonic() >= deadline:
                    parser.error('Timed out stopping TRex daemon')
                time.sleep(.1)
        if args.action == 'stop':
            return 0
    if args.cfg:
        args.cfg = args.cfg.resolve()
    args.profiles = [p.resolve() for p in (args.profiles or [SCRIPTS / 'cap2', SCRIPTS / 'astf'])]
    if args.action == 'start-live':
        serve(args, folder, endpoint)
        return 0
    if local_request(endpoint, 'show'):
        parser.error('Already running')
    cmd = [sys.executable, __file__, 'start-live', '-p', str(args.daemon_port)]
    if args.cfg:
        cmd.extend(['--cfg', str(args.cfg)])
    for root in args.profiles:
        cmd.extend(['--profiles', str(root)])
    log = folder / 'daemon.log'
    with log.open('a') as output:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                start_new_session=True)
    deadline = time.monotonic() + 20
    while proc.poll() is None and time.monotonic() < deadline:
        if local_request(endpoint, 'show'):
            print(f'TRex management listening on 127.0.0.1:{args.daemon_port}')
            return 0
        time.sleep(.1)
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=20)
    parser.error(f'Start failed, see {log}')


if __name__ == '__main__':
    sys.exit(main())
