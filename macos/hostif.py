#!/usr/bin/env python3
"""Bridge one private TRex STL loop to an assigned dpdk-hostif application queue."""
import argparse
from collections import deque
from contextlib import contextmanager, ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time

import zmq

from build_hostif import OUT, digest
from trex_cfg import SCRIPTS, discover, unicast

sys.path.insert(0, str(SCRIPTS / 'automation/trex_control_plane/interactive'))
from trex.stl.api import STLClient, TRexError


STATUS = Path('/var/run/dpdk-host/status.json')
WORKER = Path('/Applications/DPDKHost.app/Contents/MacOS/dpdk-hostif')
SECONDARY = OUT / 'hostif_secondary'
FRAME = 1514  # Ethernet header + 1500, without FCS


@dataclass(frozen=True)
class Assignment:
    device: str
    queue: int
    mac: str
    peer: str
    lcore: int
    pid: int

    def command(self):
        return [str(SECONDARY), self.device, str(self.queue), self.mac,
                self.peer, str(self.lcore), str(self.pid)]


def assignment(cards, device, mac, peer, lcore):
    if not re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{2}:[01][0-9a-f]\.[0-7]', device):
        raise ValueError('Specify the full PCI address from DPDK Host')
    matches = [row for row in cards if row['name'] == device]
    if len(matches) != 1:
        raise ValueError('Expected a single HostIf registration for ' + device)
    card = matches[0]
    if card['state'] == 'unplugged':
        raise ValueError(f'{device} is unplugged; confirm the current PCI address and queue assignment')
    if (card['state'] != 'running' or card['mode'] != 'share' or
            card['file_prefix'] != 'hostif-' + device or
            type(card['pid']) is not int or card['pid'] <= 1):
        raise ValueError('Expected a running shared HostIf worker for ' + device)
    cpus = os.cpu_count() or 0
    if type(card['lcore']) is not int or not 0 <= card['lcore'] < cpus:
        raise ValueError('Invalid primary lcore in HostIf status for ' + device)
    if type(lcore) is not int or not 0 <= lcore < cpus or lcore == card['lcore']:
        raise ValueError('Choose an available lcore distinct from the primary')
    if not card['app_macs']:
        raise ValueError(f'{device} has no application queues assigned; queue 0 belongs to macOS')
    mac, peer = unicast(mac), unicast(peer)
    macs = [unicast(m) for m in card['app_macs']]
    if len(set(macs)) != len(macs) or mac not in macs or peer in macs:
        raise ValueError('Expected a unique assigned application MAC and a separate peer')
    return Assignment(device, 1 + macs.index(mac), mac, peer, lcore, card['pid'])


def worker_status():
    with STATUS.open('rb') as f:
        st = os.fstat(f.fileno())
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError('Expected a root-owned DPDK Host status file')
        return json.load(f)['cards']


def check_card(device, mac):
    local_macs = set()
    devices = discover(local_macs=local_macs)
    if devices.get(device, {}).get('Driver') != 'PCIPass':
        raise ValueError('Expected a HostIf card managed by PCIPass')
    if mac in local_macs:
        raise ValueError('Application MAC belongs to a host interface')


def check_worker(device, mac, peer, lcore):
    """Read only: check the installed build and the supervisor's actual child."""
    cards = worker_status()
    target = assignment(cards, device, mac, peer, lcore)
    card, = [c for c in cards if c['name'] == device]
    info = json.loads((OUT / 'hostif-build.json').read_bytes())
    if digest(SECONDARY) != info['secondary'] or digest(WORKER) != info['worker']:
        raise ValueError('Rebuild the secondary from the installed worker build')
    args = [str(WORKER), '-l', str(card['lcore']), '--file-prefix=' + card['file_prefix'],
            '-a', device, '--', '--supervised']
    for addr in card['app_macs']:
        args.extend(['--app-mac', addr])
    process = subprocess.check_output(
        ['/bin/ps', '-ww', '-p', str(target.pid), '-o', 'uid=,lstart=,args='],
        text=True, env={'LC_ALL': 'C'}, timeout=3).split()
    if (process[:1] != ['0'] or process[6:] != args or
            WORKER.stat().st_ctime > time.mktime(time.strptime(
                ' '.join(process[1:6]), '%a %b %d %H:%M:%S %Y')) + 1):
        raise ValueError('Running worker identity or command line differs from installation')
    check_card(device, target.mac)

    def check():
        if [c for c in worker_status() if c['name'] == device] != [card]:
            raise RuntimeError('HostIf worker or queue registration changed')

    check()
    return target, check


def port_state(client, index):
    port = client.get_port(index)
    result = port.sync()
    if not result:
        raise RuntimeError(f'Cannot read TRex port {index}: {result}')
    return port.get_formatted_info(sync=False), port.status


def check_loop(client, index, target):
    info, status = port_state(client, index)
    loop = info.get('loop_device', '')
    if not loop.startswith('loop_') or info['driver'] != 'net_thunderbolt':
        raise ValueError('Expected a private loop reported by the Darwin engine')
    others = [p['index'] for p in client.get_server_system_info()['ports']
              if p.get('loop_device') == loop and p['index'] != index]
    if len(others) != 1:
        raise ValueError('Expected exactly one other endpoint on ' + loop)
    bridge = others[0]
    other, service = port_state(client, bridge)
    for data, state in ((info, status), (other, service)):
        if (data['driver'] != 'net_thunderbolt' or data['link'] != 'UP' or
                data['status'] != 'IDLE' or data['layer_mode'] != 'Ethernet' or
                state['owner'] or state['service'] or state['service_filtered'] or
                state['rx_info']['capture_port']['is_active']):
            raise ValueError('Both loop endpoints must be idle, unowned, static L2 ports')
    if ((info['src_mac'], info['dest']) != (target.mac, target.peer) or
            (other['src_mac'], other['dest']) != (target.peer, target.mac)):
        raise ValueError('Generator port MACs differ from the assigned application and peer')
    return bridge


@contextmanager
def capture(target, port, rpc, pub):
    """Leave the generator endpoint and every unrelated port to their users."""
    name = f'hostif-{os.getpid()}'
    client = STLClient(username=name, server='127.0.0.1', sync_port=rpc, async_port=pub,
                       sync_timeout=2, async_timeout=3, verbose_level='error')
    with ExitStack() as cleanup:
        directory = cleanup.enter_context(tempfile.TemporaryDirectory(prefix='trex-'))
        path = Path(directory) / 'frames'
        endpoint = 'ipc://' + str(path)
        ctx = cleanup.enter_context(zmq.Context())
        raw = cleanup.enter_context(ctx.socket(zmq.PAIR))
        raw.linger = 0
        raw.bind(endpoint)
        path.chmod(0o600)
        client.connect()
        cleanup.callback(client.disconnect, stop_traffic=False, release_ports=False)
        bridge = check_loop(client, port, target)
        rule = f'ether src {target.mac} and ether dst {target.peer}'
        service_requested = False

        def owned():
            if bridge not in client.get_acquired_ports():
                return None
            _, state = port_state(client, bridge)
            return state if state['owner'] == name else None

        def detach():
            state = owned()
            if not state:
                return
            try:
                if not service_requested:
                    return
                active = state['rx_info']['capture_port']
                if active['is_active']:
                    if active['endpoint'] != endpoint:
                        raise RuntimeError('Capture port changed owner; leaving it alone')
                    client.stop_capture_port(bridge)
                if state['service']:
                    client.set_service_mode(ports=[bridge], enabled=False)
            finally:
                client.release(ports=[bridge])

        cleanup.callback(detach)
        client.acquire(ports=[bridge], force=False)
        state = owned()
        if (not state or state['state'] != 'IDLE' or state['service'] or
                state['service_filtered'] or state['rx_info']['capture_port']['is_active']):
            raise RuntimeError('Loop endpoint changed during acquisition')
        service_requested = True
        client.set_service_mode(ports=[bridge])
        client.start_capture_port(bridge, endpoint, bpf_filter=rule)
        if not raw.poll(2000, zmq.POLLOUT):
            raise RuntimeError('TRex capture port did not connect')

        def check():
            state = owned()
            active = state['rx_info']['capture_port'] if state else {}
            if (not active.get('is_active') or not active['socket_open'] or not state['service'] or
                    active['endpoint'] != endpoint or active['bpf_filter'] != rule):
                raise RuntimeError('Lost the TRex capture port')
            outbound, inbound = active['to_endpoint_drops'], active['from_endpoint_drops']
            if outbound or inbound:
                raise RuntimeError(f'TRex capture port dropped frames: outbound {outbound}, inbound {inbound}')
            return active['to_endpoint_packets'], active['from_endpoint_packets']

        check()
        yield raw, check


@contextmanager
def secondary(command, **options):
    """Pass only a connected datagram socket. No DPDK addresses cross this channel."""
    control, data = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    with control:
        with data:
            for sock in (control, data):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
            child = subprocess.Popen(command, stdin=data, **options)
        try:
            control.settimeout(0.1)
            deadline = time.monotonic() + 6
            while child.poll() is None and time.monotonic() < deadline:
                try:
                    ready = control.recv(FRAME + 1)
                except TimeoutError:
                    continue
                if ready != b'+':
                    raise RuntimeError('Invalid HostIf handshake')
                break
            else:
                raise RuntimeError('HostIf secondary did not start')
            control.setblocking(False)
            yield child, control
        finally:
            if child.poll() is None:
                try:
                    control.send(b'.')
                except OSError:
                    pass  # Lost channel: child also has a heartbeat deadline.
                try:
                    child.wait(5)
                except subprocess.TimeoutExpired:
                    child.terminate()
                    try:
                        child.wait(2)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
        if child.returncode:
            raise RuntimeError(f'HostIf secondary exited with status {child.returncode}')


def forward(raw, child, channel, target, check, stopping, max_pps, max_frames):
    poller = zmq.Poller()
    poller.register(raw, zmq.POLLIN)
    poller.register(channel.fileno(), zmq.POLLIN)
    header = bytes.fromhex((target.peer + target.mac).replace(':', ''))
    recent = deque()
    tx = rx = 0
    heartbeat = 0
    while not stopping():
        if child.poll() is not None:
            raise RuntimeError('HostIf secondary exited prematurely')
        if time.monotonic() >= heartbeat:
            check()
            channel.send(b'?')
            heartbeat = time.monotonic() + 0.5
        events = dict(poller.poll(50))
        if stopping():
            break
        if any(flags & zmq.POLLERR for flags in events.values()):
            raise RuntimeError('Packet channel closed')
        if raw in events:
            frame = raw.recv(zmq.DONTWAIT)
            if not (14 <= len(frame) <= FRAME and frame.startswith(header)):
                raise ValueError('Unexpected Ethernet frame from TRex')
            now = time.monotonic()
            while recent and recent[0] <= now - 1:
                recent.popleft()
            if len(recent) >= max_pps or (max_frames is not None and tx >= max_frames):
                raise RuntimeError('HostIf transmit limit exceeded; stopping')
            channel.send(frame)
            recent.append(now)
            tx += 1
        if channel.fileno() in events:
            frame = channel.recv(FRAME + 1)
            if not (14 <= len(frame) <= FRAME and frame.startswith(header[6:] + header[:6])):
                raise ValueError('Unexpected Ethernet frame from HostIf')
            raw.send(frame, zmq.DONTWAIT)
            rx += 1
    return tx, rx


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--device', required=True, help='full PCI address in DPDK Host')
    parser.add_argument('--mac', required=True, type=unicast, help='assigned application MAC')
    parser.add_argument('--peer', required=True, type=unicast, help='unicast Ethernet peer')
    parser.add_argument('--lcore', required=True, type=int, help='unused HostIf lcore')
    parser.add_argument('--port', type=int, default=0, help='TRex generator port')
    parser.add_argument('--rpc', type=int, default=4501)
    parser.add_argument('--pub', type=int, default=4500)
    parser.add_argument('--max-pps', type=int, default=100, help='stop above this many TX frames per second')
    parser.add_argument('--max-frames', type=int, help='stop before exceeding this TX frame count')
    parser.add_argument('--check', action='store_true', help='verify worker and assignment only; no attach')
    args = parser.parse_args()
    if args.max_pps <= 0 or (args.max_frames is not None and args.max_frames <= 0):
        parser.error('Transmit limits must be positive')
    stop_requested = False

    def stop(*_):
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    target, check_worker_state = check_worker(args.device, args.mac, args.peer, args.lcore)
    print(f'{target.device}: matched worker PID {target.pid}, queue {target.queue}, '
          f'{target.mac} <-> {target.peer}', flush=True)
    if args.check or stop_requested:
        return
    if os.getuid() == 0:
        raise ValueError('Run the controller as the TRex user; only the secondary needs root')
    with capture(target, args.port, args.rpc, args.pub) as (raw, check_capture):
        def check():
            check_worker_state()
            check_capture()

        check()
        if stop_requested:
            return
        with secondary(['/usr/bin/sudo', '-n', '--', *target.command()]) as (child, channel):
            check()
            if stop_requested:
                return
            if raw.poll(0, zmq.POLLIN):
                raise RuntimeError('TRex sent traffic before the bridge was ready')
            print(f'Ready on TRex port {args.port}', flush=True)
            tx, rx = forward(raw, child, channel, target, check, lambda: stop_requested,
                             args.max_pps, args.max_frames)
            captured, injected = check_capture()
            if (captured, injected) != (tx, rx):
                raise RuntimeError(f'Frames still pending at shutdown: capture port {captured}/{injected}, '
                                   f'packet channel {tx}/{rx}')
    print(f'Packet channel: TX {tx}, RX {rx}')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError,
            TRexError, zmq.ZMQError) as error:
        sys.exit(f'HostIf: {error}')
