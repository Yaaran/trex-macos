"""HostIf integration tests: no sudo, no PCI and no physical interfaces."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
import fcntl
import os
from pathlib import Path
import plistlib
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import yaml
import zmq

import hostif
from smoke import (LOCAL, SCRIPTS, Ether, IP, Raw, UDP, STLClient, STLPktBuilder,
                   STLStream, STLTXSingleBurst, add_second_pair, make_config, wait_for_server)


MAC = '02:74:72:78:22:51'
PEER = '02:74:72:78:22:52'


def packet(size, src=MAC, dst=PEER):
    return bytes(Ether(src=src, dst=dst) / IP(src='192.0.2.1', dst='192.0.2.2', ttl=1) /
                 UDP(sport=32001, dport=32002) / Raw(bytes(i % 251 for i in range(size - 42))))


def reply(frame):
    return frame[6:12] + frame[:6] + frame[12:]


def finish(proc):
    if proc.poll() is None:
        proc.terminate()
    try:
        return proc.wait(6)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise


def run_controller():
    """Exercise the CLI with a local primary and no privileged command."""
    pid = int(sys.argv.pop(1))
    target = hostif.Assignment('net_ring0', 1, MAC, PEER, 1, pid)
    launch = hostif.secondary

    def simulated(command):
        if command != ['/usr/bin/sudo', '-n', '--', *target.command()]:
            raise ValueError('Unexpected secondary command')
        return launch(target.command())

    with patch.object(hostif, 'check_worker', return_value=(target, lambda: None)), \
            patch.object(hostif, 'secondary', simulated):
        hostif.main()


class HostIf(unittest.TestCase):
    @contextmanager
    def worker(self, mode='normal', count=0):
        with tempfile.TemporaryDirectory(dir=hostif.OUT) as directory:
            self.folder = Path(directory)
            # Older worker SDKs key shared memory by the literal runtime path.
            # Keep it short for Unix sockets and unique across concurrent runs.
            self.runtime = self.folder / self.folder.name
            self.runtime.mkdir()
            self.options = dict(cwd=directory, env=dict(os.environ, RUNTIME_DIRECTORY=self.runtime.name))
            with tempfile.TemporaryFile() as log:
                primary = subprocess.Popen([hostif.OUT / 'hostif_test_primary', mode],
                                           stdout=subprocess.PIPE, stderr=log, **self.options)
                try:
                    self.assertTrue(select.select([primary.stdout], [], [], 6)[0])
                    self.assertEqual(primary.stdout.readline(), b'Ready\n')
                    self.target = hostif.Assignment('net_ring0', 1, MAC, PEER, 1, primary.pid)
                    yield primary
                finally:
                    rc = finish(primary)
                    with primary.stdout as out:
                        result = out.read()
                    log.seek(0)
                    if count is None:
                        self.assertEqual(rc, -signal.SIGKILL)
                        # Reopen the same private prefix to unlink segments left by SIGKILL.
                        subprocess.run([hostif.OUT / 'hostif_test_primary', 'cleanup'],
                                       check=True, timeout=6, stderr=log, **self.options)
                    else:
                        self.assertEqual(rc, 0, (result, log.read()))
                        self.assertEqual(result, f'Received {count}, outstanding 0\n'.encode())

    @contextmanager
    def attach(self, target=None):
        with tempfile.TemporaryFile() as log:
            try:
                args = (target or self.target).command()
                self.assertEqual(args[1], 'net_ring0')
                with hostif.secondary(args, stderr=log, **self.options) as (child, sock):
                    sock.settimeout(2)
                    yield child, sock
            finally:
                log.seek(0)
                self.log = log.read().decode()

    def test_registration(self):
        device = '0001:07:00.1'
        card = dict(name=device, file_prefix='hostif-' + device, state='running', pid=100,
                    mode='share', lcore=0, app_macs=['02:12:34:56:78:01', MAC])
        self.assertEqual(hostif.assignment([card], device, MAC, PEER, 1).queue, 2)
        for delta in (dict(mode='macos'), dict(state='stopped'), dict(pid=0), dict(lcore=1),
                      dict(lcore=-1), dict(lcore=os.cpu_count()), dict(lcore=True),
                      dict(file_prefix='other'), dict(app_macs=[MAC, MAC]), dict(app_macs=[]),
                      dict(app_macs=[PEER, MAC])):
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                hostif.assignment([{**card, **delta}], device, MAC, PEER, 1)
        for addr in [MAC, 'ff:ff:ff:ff:ff:ff', '00:00:00:00:00:00', '01:00:5e:00:00:01']:
            with self.assertRaises(ValueError):
                hostif.assignment([card], device, MAC, addr, 1)

    def test_reenumeration(self):
        old, new = '0001:07:00.1', '0001:08:00.1'
        stale = dict(name=old, file_prefix='hostif-' + old, state='unplugged',
                     mode='share', lcore=1, pid=0, app_macs=[MAC])
        current = dict(name=new, file_prefix='hostif-' + new, state='running',
                       mode='share', lcore=0, pid=123, app_macs=[])
        cards = [stale, current]
        with patch.object(hostif, 'worker_status', return_value=cards), \
                patch.object(hostif, 'digest') as digest:
            for device, cpu, reason in ((old, 0, 'unplugged'), (new, 0, 'distinct'),
                                        (new, 1, 'no application queues')):
                with self.subTest(device=device, lcore=cpu), self.assertRaisesRegex(ValueError, reason):
                    hostif.check_worker(device, MAC, PEER, cpu)
            digest.assert_not_called()
        current['app_macs'] = ['02:12:34:56:78:01', MAC]
        self.assertEqual(hostif.assignment(cards, new, MAC, PEER, 1),
                         hostif.Assignment(new, 2, MAC, PEER, 1, 123))

    def test_local_addresses(self):
        slot = '0000:07:00.0'
        card = dict(IOObjectClass='IOPCIDevice', pcidebug='7:0:0',
                    IORegistryEntryChildren=[dict(IORegistryEntryName='PCIPass')])
        card.update({'vendor-id': b'\x86\x80', 'device-id': b'\x02\x55'})
        hidden = dict(IOMACAddress=bytes.fromhex('020102030405'))
        bsd = dict(IOMACAddress=bytes.fromhex('020102030406'),
                   IORegistryEntryChildren=[{'BSD Name': 'en2'}])
        tree = plistlib.dumps(dict(IORegistryEntryChildren=[card, hidden, bsd]))
        interfaces = 'bridge0: flags=0\n\tether 02:01:02:03:04:07\n'
        for last in ('05', '06', '07'):
            with patch('trex_cfg.subprocess.check_output', side_effect=[tree, interfaces]), \
                    self.assertRaisesRegex(ValueError, 'belongs to a host interface'):
                hostif.check_card(slot, '02:01:02:03:04:' + last)
        with patch('trex_cfg.subprocess.check_output', side_effect=[tree, interfaces]):
            hostif.check_card(slot, MAC)
        with patch('trex_cfg.subprocess.check_output', side_effect=[tree, interfaces]), \
                self.assertRaisesRegex(ValueError, 'PCIPass'):
            hostif.check_card('0000:07:00.1', MAC)

    def test_segmented_and_filter(self):
        with self.worker('segmented', 3), self.attach() as (_, sock):
            frame = packet(60)
            for bad in (frame[:13], b'\xff' * 6 + frame[6:], frame[:6] + bytes(6) + frame[12:],
                        packet(1515), packet(1800)):
                sock.send(bad)
            for size in (60, 128, 1514):
                frame = packet(size)
                sock.send(frame)
                self.assertEqual(sock.recv(1600), reply(frame))
        self.assertIn('tx=3 tx_bytes=1702 rx=3 rx_bytes=1702 rejected=5 unsent=0', self.log)
        with self.worker('foreign', 3), self.attach() as (_, sock):
            for size in (60, 128, 1514):
                sock.send(packet(size))
            self.assertEqual(sock.recv(1600), reply(packet(1514)))
        self.assertIn('rx_filtered=2 rx_dropped=0', self.log)

    def test_missing_ring(self):
        with self.worker('missing'), self.assertRaisesRegex(RuntimeError, 'did not start'):
            with self.attach():
                self.fail('Unexpected hardware RX fallback')
        self.assertIn('no hardware RX fallback', self.log)

    def test_queue_ownership(self):
        with self.worker(count=1):
            for queue in (0, 2):
                with self.assertRaisesRegex(RuntimeError, 'did not start'):
                    with self.attach(replace(self.target, queue=queue)):
                        self.fail('Unassigned queue')
            runtime = self.runtime / 'dpdk/hostif-net_ring0'
            with (runtime / 'trex-lcore-1.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaisesRegex(RuntimeError, 'did not start'):
                    with self.attach():
                        self.fail('Shared mempool cache')
                self.assertIn('Cannot reserve hostif_rx_1 and lcore-1', self.log)
            with self.attach() as (_, sock):
                with self.assertRaisesRegex(RuntimeError, 'did not start'):
                    with self.attach(replace(self.target, lcore=2)):
                        self.fail('Second ring consumer')
                self.assertIn('Cannot reserve hostif_rx_1', self.log)
                sock.send(packet(60))
                self.assertEqual(sock.recv(1600), reply(packet(60)))
            with self.attach() as (child, _):
                child.terminate()
                self.assertEqual(child.wait(3), 0)

    def test_multiple_queues(self):
        with self.worker('multi', 8):
            # Keep every application lcore different from its queue number.
            targets = [replace(self.target, queue=q, lcore=cpu,
                               mac=f'02:74:72:78:22:5{q}', peer=f'02:74:72:78:22:6{q}')
                       for q, cpu in ((1, 3), (2, 1), (3, 2))]
            frames = [packet(size, t.mac, t.peer) for size, t in zip((60, 128, 1514), targets)]
            with self.attach(targets[2]) as (_, third), self.attach(targets[0]) as (_, first):
                with self.assertRaisesRegex(RuntimeError, 'did not start'):
                    with self.attach(replace(targets[1], lcore=targets[0].lcore)):
                        self.fail('Two queues shared a mempool cache')
                self.assertIn('Cannot reserve hostif_rx_2 and lcore-3', self.log)
                with self.attach(targets[1]) as (_, second):
                    for _ in range(2):
                        for sock, frame in zip((first, second, third), frames):
                            sock.send(frame)
                        for sock, frame in zip((third, second, first), reversed(frames)):
                            self.assertEqual(sock.recv(1600), reply(frame))
                for sock, frame in ((first, frames[0]), (third, frames[2])):
                    sock.send(frame)
                    self.assertEqual(sock.recv(1600), reply(frame))

    def test_full_tx_ring(self):
        # The virtual TX ring can hold 1023 frames. Only the first 1023
        # transfer ownership to the primary; the secondary frees the last.
        with self.worker('blocked', 1023), self.assertRaisesRegex(RuntimeError, 'status 1'):
            with self.attach() as (child, sock):
                frame = packet(60)
                for _ in range(1024):
                    sock.send(frame)
                self.assertEqual(child.wait(3), 1)
        self.assertIn('tx=1023 ', self.log)
        self.assertIn('unsent=1 ', self.log)

    def test_worker_loss(self):
        with self.worker(count=None) as worker, self.assertRaisesRegex(RuntimeError, 'status 1'):
            with self.attach() as (child, _):
                worker.kill()
                worker.wait(2)
                self.assertEqual(child.wait(3), 1)
        self.assertIn('worker or controller lost', self.log)

    def test_parallel_primaries(self):
        other = HostIf()
        with self.worker(count=2), self.attach() as (_, first):
            with other.worker(count=1), other.attach() as (_, second):
                self.assertNotEqual(self.runtime.name, other.runtime.name)
                first.send(packet(60))
                second.send(packet(128))
                self.assertEqual(second.recv(1600), reply(packet(128)))
                self.assertEqual(first.recv(1600), reply(packet(60)))
            first.send(packet(1514))
            self.assertEqual(first.recv(1600), reply(packet(1514)))

    def test_heartbeat_loss(self):
        with self.worker(), self.assertRaisesRegex(RuntimeError, 'status 1'):
            with self.attach() as (child, _):
                self.assertEqual(child.wait(6), 1)
        self.assertIn('worker or controller lost', self.log)

    def test_limits(self):
        for rate, volume in ((1, None), (100, 1)):
            with self.subTest(rate=rate), self.worker(count=1), zmq.Context() as ctx, \
                    ctx.socket(zmq.PAIR) as raw, ctx.socket(zmq.PAIR) as sender:
                raw.bind('inproc://frames')
                sender.connect('inproc://frames')
                with self.attach() as (child, channel):
                    for _ in range(2):
                        sender.send(packet(60))
                    deadline = time.monotonic() + 2
                    with self.assertRaisesRegex(RuntimeError, 'transmit limit'):
                        hostif.forward(raw, child, channel, self.target, lambda: None,
                                       lambda: time.monotonic() >= deadline, rate, volume)
                    # The first frame has transferred to the primary. Let it
                    # drain before testing teardown with an idle ring.
                    self.assertEqual(channel.recv(1600), reply(packet(60)))
                self.assertIn('tx=1 tx_bytes=60 ', self.log)

    @contextmanager
    def engine(self, workers, extra):
        path = self.folder / 'ports.yaml'
        self.rpc, self.pub = make_config(path)
        cfg, = yaml.safe_load(path.read_bytes())
        cfg.update(c=workers, port_mtu=1500, port_info=[
            dict(src_mac=MAC, dest_mac=PEER), dict(src_mac=PEER, dest_mac=MAC)])
        if extra:
            add_second_pair(cfg)
        path.write_text(yaml.safe_dump([cfg]))
        cmd = [hostif.OUT / 't-rex-64', '-i', '--cfg', path, '--no-key',
               '--no-flow-control-change', '--iom', '0']
        text = subprocess.check_output([*cmd, '--check-config'], cwd=SCRIPTS, text=True)
        self.assertIn('Offline configuration: no devices opened', text)
        self.assertTrue(text.strip().endswith('--no-pci'))
        self.assertNotIn(' -a ', text)
        with tempfile.TemporaryFile() as log:
            server = subprocess.Popen(cmd, cwd=SCRIPTS, stdin=subprocess.DEVNULL, stdout=log,
                                      stderr=subprocess.STDOUT)
            try:
                wait_for_server(server, self.rpc, self.pub)
                client = STLClient(server=LOCAL, sync_port=self.rpc, async_port=self.pub)
                client.connect()
                try:
                    yield client
                finally:
                    client.disconnect()
            finally:
                rc = finish(server)
                log.seek(0)
                text = log.read().decode()
                self.assertEqual(rc, 0, text)
                self.assertIn('All cores stopped', text)

    def bridge(self, ready, done):
        with hostif.capture(self.target, 0, self.rpc, self.pub) as (raw, check):
            with self.attach() as (child, channel):
                channel.setblocking(False)
                ready.set()
                totals = hostif.forward(raw, child, channel, self.target, check, done.is_set, 100, 36)
                self.assertEqual(check(), totals)
                return totals

    def test_capture_cleanup(self):
        with self.worker(), self.engine(1, False) as client:
            with self.assertRaisesRegex(ValueError, 'MACs differ'):
                hostif.check_loop(client, 1, self.target)
            client.acquire(ports=[1], force=False)
            with self.assertRaisesRegex(ValueError, 'unowned'):
                with hostif.capture(self.target, 0, self.rpc, self.pub):
                    self.fail('Acquired a busy endpoint')
            self.assertEqual(client.get_acquired_ports(), [1])
            client.release(ports=[1])
            with self.assertRaisesRegex(RuntimeError, 'outbound 0, inbound 2'):
                with hostif.capture(self.target, 0, self.rpc, self.pub) as (raw, check):
                    raw.send(b'')
                    raw.send(bytes(9239))
                    raw.send(reply(packet(60)))
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline and not client.get_xstats(0)['rx_good_packets']:
                        time.sleep(.01)
                    self.assertEqual(client.get_xstats(0)['rx_good_packets'], 1)
                    check()
            self.check_detached(client)
            with self.assertRaisesRegex(RuntimeError, 'test cancellation'):
                with hostif.capture(self.target, 0, self.rpc, self.pub) as (_, check):
                    self.assertEqual(check(), (0, 0))
                    raise RuntimeError('test cancellation')
            self.check_detached(client)

    def test_capture_backpressure(self):
        # No consumer: fill the PAIR socket on the private loop. The RX
        # thread must keep servicing RPCs and count each rejected send.
        with self.worker(), self.engine(1, False) as client:
            with self.assertRaisesRegex(RuntimeError, 'outbound [1-9][0-9]*, inbound 0'):
                with hostif.capture(self.target, 0, self.rpc, self.pub) as (_, check):
                    client.acquire(ports=[0], force=False)
                    count = 4096
                    stream = STLStream(packet=STLPktBuilder(pkt=Ether(packet(1514))),
                                       mode=STLTXSingleBurst(pps=8000, total_pkts=count))
                    client.add_streams(stream, ports=[0])
                    client.start(ports=[0], force=False)
                    client.wait_on_traffic(ports=[0], timeout=4)
                    deadline = time.monotonic() + 2
                    while True:
                        _, state = hostif.port_state(client, 1)
                        active = state['rx_info']['capture_port']
                        total = active['to_endpoint_packets'] + active['to_endpoint_drops']
                        if total >= count or time.monotonic() >= deadline:
                            break
                        time.sleep(.01)
                    self.assertEqual(total, count)
                    self.assertGreater(active['to_endpoint_packets'], 0)
                    check()
            self.check_detached(client)
            self.assertEqual(client.get_acquired_ports(), [0])
            client.remove_all_streams(ports=[0])
            client.release(ports=[0])

    def test_mixed_config(self):
        # These PCI names are for the offline parser only. Neither EAL
        # process is allowed to probe them in this test.
        with tempfile.TemporaryDirectory(dir=hostif.OUT) as d:
            path = Path(d) / 'ports.yaml'
            make_config(path)
            cfg, = yaml.safe_load(path.read_bytes())
            cfg['port_info'] = [dict(src_mac=MAC, dest_mac=PEER), dict(src_mac=PEER, dest_mac=MAC)]
            pci = ['0001:07:00.0', '0001:07:00.1']
            addrs = ['02:89:45:15:00:01', '02:89:45:15:00:02']
            for offset in (None, 0, 2):
                ports = cfg['interfaces'].copy()
                info = cfg['port_info'].copy()
                if offset is not None:
                    ports[offset:offset] = [name + ',share_port=1' for name in pci]
                    info[offset:offset] = [dict(src_mac=a, dest_mac=b) for a, b in
                                           (addrs, addrs[::-1])]
                path.write_text(yaml.safe_dump([{**cfg, 'interfaces': ports, 'port_info': info}]))
                for workers in (1, 3):
                    with self.subTest(offset=offset, workers=workers):
                        cmd = [hostif.OUT / 't-rex-64', '-i', '-c', str(workers),
                               '--check-config', '--cfg', path]
                        text = subprocess.check_output(cmd, cwd=SCRIPTS, text=True, timeout=6)
                        self.assertIn('Offline configuration: no devices opened', text)
                        self.assertEqual(text.count(',dev=loop_trex,zero_copy=0'), 2)
                        self.assertEqual('--no-pci' in text, offset is None)
                        self.assertEqual(text.count(' -a '), 0 if offset is None else len(pci))
                        if offset is not None:
                            for i, name in enumerate(pci):
                                self.assertIn(f'Port {offset + i}: {name}\n', text)
                                self.assertIn(' -a ' + name + ',share_port=1,mprq_en=0', text)

    def check_detached(self, client):
        _, status = hostif.port_state(client, 1)
        self.assertEqual(status['owner'], '')
        self.assertFalse(status['service'])
        self.assertFalse(status['rx_info']['capture_port']['is_active'])

    def test_controller(self):
        with self.worker(count=1) as primary, self.engine(1, False) as client, tempfile.TemporaryFile() as log:
            cmd = [sys.executable, '-B', '-u', '-c', 'from check_hostif import run_controller; run_controller()',
                   str(primary.pid), '--device', 'net_ring0', '--mac', MAC, '--peer', PEER,
                   '--lcore', '1', '--rpc', str(self.rpc), '--pub', str(self.pub), '--max-frames', '1']
            env = dict(self.options['env'], PYTHONPATH=str(hostif.OUT.parent))
            proc = subprocess.Popen(cmd, cwd=self.folder, env=env, stdout=subprocess.PIPE,
                                    stderr=log, bufsize=0)
            with proc.stdout as out:
                try:
                    self.assertTrue(select.select([out], [], [], 8)[0])
                    self.assertIn(b'matched worker PID', out.readline())
                    self.assertTrue(select.select([out], [], [], 8)[0])
                    self.assertEqual(out.readline(), b'Ready on TRex port 0\n')
                    _, status = hostif.port_state(client, 1)
                    self.assertEqual(status['owner'], f'hostif-{proc.pid}')
                    self.assertTrue(status['rx_info']['capture_port']['is_active'])
                    client.acquire(ports=[0], force=False)
                    stream = STLStream(packet=STLPktBuilder(pkt=Ether(packet(60))),
                                       mode=STLTXSingleBurst(pps=1, total_pkts=1))
                    client.add_streams(stream, ports=[0])
                    client.start(ports=[0], force=False)
                    client.wait_on_traffic(ports=[0], timeout=4)
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline and not client.get_xstats(0)['rx_good_packets']:
                        time.sleep(.01)
                    self.assertEqual(client.get_xstats(0)['rx_good_packets'], 1)
                finally:
                    rc = finish(proc)
                    log.seek(0)
                    text = log.read().decode()
                    self.assertEqual(rc, 0, text)
                self.assertIn('tx=1 tx_bytes=60 rx=1 rx_bytes=60', text)
                self.assertEqual(out.read(), b'Packet channel: TX 1, RX 1\n')
            self.check_detached(client)
            self.assertEqual(client.get_acquired_ports(), [0])
            client.remove_all_streams(ports=[0])
            client.release(ports=[0])

    def test_end_to_end(self):
        for workers, extra in ((1, False), (3, True)):
            with self.subTest(workers=workers), self.worker('segmented', 36), \
                    self.engine(workers, extra) as client, ThreadPoolExecutor(1) as executor:
                ready, done = threading.Event(), threading.Event()
                future = executor.submit(self.bridge, ready, done)
                try:
                    if not ready.wait(8):
                        future.result(timeout=1)
                        self.fail('Bridge not ready')
                    ports = [0, 2, 3] if extra else [0]
                    client.acquire(ports=ports, force=False)
                    for size in (60, 128, 1514):
                        frame = packet(size)
                        stream = STLStream(packet=STLPktBuilder(pkt=Ether(frame)),
                                           mode=STLTXSingleBurst(pps=40, total_pkts=12))
                        client.add_streams(stream, ports=[0])
                        if extra:
                            # Exercise an unrelated loop concurrently, with a different MAC pair.
                            client.add_streams(STLStream(packet=STLPktBuilder(pkt=Ether()/IP()/UDP()),
                                                        mode=STLTXSingleBurst(pps=100, total_pkts=24)),
                                               ports=[2])
                        cid = client.start_capture(rx_ports=[0], limit=13)['id']
                        tx = [0, 2] if extra else [0]
                        client.start(ports=tx, force=False)
                        client.wait_on_traffic(ports=tx, timeout=4)
                        deadline = time.monotonic() + 2
                        while client.get_capture_status()[cid]['count'] < 12 and time.monotonic() < deadline:
                            time.sleep(.01)
                        frames = []
                        client.stop_capture(cid, output=frames)
                        self.assertEqual([f['binary'] for f in frames], [reply(frame)] * 12)
                        client.remove_all_streams(ports=tx)
                finally:
                    done.set()
                    totals = future.result(timeout=10)
                self.assertEqual(totals, (36, 36))
                self.assertIn('tx=36 tx_bytes=20424 rx=36 rx_bytes=20424 rejected=0 unsent=0', self.log)
                self.assertEqual(client.get_acquired_ports(), ports)
                self.check_detached(client)
                if extra:
                    self.assertEqual(client.get_xstats(3)['rx_good_packets'], 72)
                client.release(ports=ports)


if __name__ == '__main__':
    os.umask(0o077)
    unittest.main(verbosity=2)
