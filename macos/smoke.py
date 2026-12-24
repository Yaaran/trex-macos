"""Exercise the native engine and CLI on private loopback and PCAP file ports."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import plistlib
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import time

import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'
sys.path.insert(0, str(SCRIPTS / 'automation/trex_control_plane/interactive'))
from trex.stl.api import (
    Ether, IP, TCP, UDP, Raw, STLClient, STLFlowLatencyStats, STLFlowStats,
    STLPktBuilder, STLScVmRaw, STLStream, STLTXSingleBurst,
    STLVmFixIpv4, STLVmFlowVar, STLVmFlowVarRepeatableRandom, STLVmTrimPktSize, STLVmWrFlowVar,
)
from scapy.layers.inet import ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Dot1AD, Dot1Q
from scapy.utils import checksum, rdpcap
from trex.astf.api import (
    ASTFClient, ASTFIPGen, ASTFIPGenDist, ASTFProfile, ASTFProgram, ASTFTemplate,
    ASTFTCPClientTemplate, ASTFTCPServerTemplate,
)
from trex.common.trex_types import DEFAULT_PROFILE_ID

LOCAL = '127.0.0.1'


def worker_map(*pairs):
    return {'master_thread_id': 0, 'rx_thread_id': 1,
            'dual_if': [{'socket': 0, 'threads': ids} for ids in pairs]}


def add_second_pair(cfg):
    cfg['interfaces'] += [f'--vdev=net_thunderbolt{i},dev=loop_port,zero_copy=0' for i in (2, 3)]
    cfg['port_info'] += [{'dest_mac': '02:74:62:72:74:01'}, {'dest_mac': '02:74:62:72:74:00'}]


def check_cli(path):
    """Inspect fictitious devices offline. Only open the in-process loop."""
    cfg, = yaml.safe_load(path.read_text())
    test_path = path.with_name('offline ports.yaml')
    base = ['-i', '--cfg', str(test_path)]

    def invoke(args, error=None, **overrides):
        test_path.write_text(yaml.safe_dump([{**cfg, **overrides}]))
        r = subprocess.run(['./t-rex-64', *args], cwd=SCRIPTS, stdin=subprocess.DEVNULL,
                           text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5)
        if error:
            if r.returncode <= 0 or error not in r.stdout:
                raise RuntimeError(f'Expected refusal: {error}\n{r.stdout}')
        elif r.returncode or 'Offline configuration: no devices opened' not in r.stdout:
            raise RuntimeError(r.stdout)
        return r.stdout

    check = [*base, '--check-config']
    output = invoke(check)
    if 'Mode: STL' not in output or '--no-pci' not in output or ' -a ' in output:
        raise RuntimeError(output)
    output = invoke(check + ['--astf', '-c', '3'])
    if 'Mode: ASTF' not in output or '--no-pci' not in output or ' -a ' in output or 'steering: auto' not in output:
        raise RuntimeError(output)
    if 'steering: software' not in invoke(check + ['--astf', '--software', '-c', '3']):
        raise RuntimeError('Missing explicit software steering')
    invoke(check + ['--astf', '--stl'], 'mutual exclusive')
    invoke(['--astf', '--cfg', str(test_path), '--check-config'], 'macOS requires --cfg')
    batch = ['--astf', '--cfg', str(test_path), '-f', 'not-executed.py', '--check-config']
    output = invoke(batch + ['-d', '1.5', '-m', '2', '--ipv6', '-c', '3'])
    if 'Mode: ASTF batch' not in output or 'skipped (no code executed)' not in output:
        raise RuntimeError('Missing batch mode')
    for args in (['--flip'], ['-p'], ['-e'], ['--active-flows', '20'], ['--learn'],
                 ['--learn-verify'], ['--learn-mode', '2'], ['--rx-check', '1']):
        invoke(batch + args, 'requires classic STF')
        invoke(check + args, 'requires classic STF')
    invoke(batch + ['--client-cfg', 'missing.yaml'], 'Invalid ASTF client configuration')
    invoke(batch + ['--client-cfg', 'x', '--client_cfg', 'y'], 'only once')
    for flag in ('-d', '-m'):
        for value in ('nan', '0', 'inf', '1x'):
            invoke(batch + [flag, value], 'must be a positive number')
    for mask in ('0', '2', 'xxx', '100000000', '1zz'):
        invoke(batch + ['--astf-client-mask', mask], 'hex mask')
    invoke(batch + ['--astf-client-mask', '4'], 'absent or dummy')
    invoke(batch + ['--astf-client-mask', '1'], 'absent or dummy',
           interfaces=['dummy', '--vdev=net_thunderbolt0,dev=rdma_en9999,zero_copy=0'])
    invoke(batch + ['--astf-client-mask', '1', '--astf-server-only'], 'mutual exclusive')
    invoke(batch + ['-f', 'another.py'], 'Specify -f only once')
    stf = ['--cfg', str(test_path), '-f', 'cap2/dns.yaml', '--check-config']
    output = invoke(stf + ['-c', '3'])
    if ('Mode: STF batch' not in output or '--no-pci' not in output or '-l 0,1,2,3,4 ' not in output
            or 'loading cap file cap2/dns.pcap' not in output):
        raise RuntimeError(output)
    invoke(stf + ['--stl'], 'mutual exclusive')
    invoke(stf + ['--astf-server-only'], 'require --astf -f')
    invoke(stf + ['--ipv6', '--learn-verify'], '--learn mode is not supported')
    invoke(stf + ['--learn-mode', '3x'], '--learn-mode must be')
    invoke(stf + ['-l', '0'], 'positive packet rate')
    invoke(stf + ['--rx-check', '65536'], 'sampling interval')
    invoke(stf + ['--hops', '1'], 'requires --rx-check')
    invoke(stf + ['--rx-check', '1', '--hops', '256'], '--hops must be')
    for value in ('0', 'nan', 'inf', '1.5', '4294967296', '1x'):
        invoke(stf + ['--active-flows', value], '--active-flows must be')
    for option, limit in (('-w', 2**31), ('--arp-refresh-period', 65536),
                          ('--limit-arp-request', 65536), ('--x710-reset-threshold', 2**32)):
        invoke(check + [option, '0'])
        for value in ('1x', 'abc', str(limit)):
            invoke(check + [option, value], option + ' must be')
    print('PASS: mode and numeric argument checks before port setup')
    invoke(stf + ['-k', '1'], 'latency warm-up')
    invoke(stf + ['--lo'], 'require -f and -l')
    invoke(stf + ['--lo', '-l', '50', '--rx-check', '1'], 'needs template traffic')
    for mode in (stf, batch):
        invoke(mode + ['--lo', '-l', '50', '-k', '1', '--lm', '0x1'])
        for val in ('0', '4294967296', '1.5', '1x'):
            invoke(mode + ['-l', '20', '-k', val], 'positive integer')
        for val in ('0', '100000000', 'invalid'):
            invoke(mode + ['-l', '20', '--lm', val], 'hexadecimal port mask')
        invoke(mode + ['-l', '20', '--lm', '4'], 'at least one real port')
    tbt = '--vdev=net_thunderbolt2,dev=rdma_en9999,zero_copy=0'
    mixed = [tbt, 'AF:1F.7']
    output = invoke(check, interfaces=mixed)
    if ('Port 0: net_thunderbolt2\nPort 1: 0000:af:1f.7\n' not in output or
            f'{tbt} -a 0000:af:1f.7' not in output or '--no-pci' in output):
        raise RuntimeError(output)
    shared = {'interfaces': mixed, 'dpdk_devargs': ['share_port=1']}
    invoke(check, 'share_port requires a dedicated', **shared)
    src, dst = '02:aa:bb:cc:dd:01', '02:aa:bb:cc:dd:02'
    shared['port_info'] = [{'src_mac': src, 'dest_mac': dst}, {'src_mac': dst, 'dest_mac': src}]
    for ports in (mixed, mixed[::-1], ['af:1f.7', 'af:1f.6']):
        shared['interfaces'] = ports
        output = invoke(batch + ['-c', '3'], **shared)
        if output.count(',share_port=1,mprq_en=0') != sum('vdev' not in p for p in ports):
            raise RuntimeError(output)
    invoke(stf, **shared)
    invoke(['--cfg', str(test_path), '--check-config', '-f', 'cap2/dhcp_req_ack_plugin.yaml'],
           'share_port requires fixed MACs', **shared)
    invoke(check + ['--prom'], 'static L2', **shared)
    # On newer Macs getifaddrs() can mask every MAC with the same placeholder.
    # Check all distinct local addresses, including USB and Skywalk controllers
    # that may be absent from IOServiceGetMatchingServices.
    controllers = plistlib.loads(subprocess.check_output(
        ['/usr/sbin/ioreg', '-r', '-c', 'IONetworkController', '-d', '1', '-a']))
    checked = set()
    for controller in controllers:
        mac = controller.get('IOMACAddress')
        if (isinstance(mac, bytes) and len(mac) == 6 and mac[0] & 3 == 2
                and mac not in checked and mac.hex(':') not in (src, dst, '02:00:00:00:00:00')):
            invoke(check, 'Shared src_mac belongs to a macOS interface', **{**shared, 'port_info': [
                {'src_mac': mac.hex(':'), 'dest_mac': dst}, shared['port_info'][1]]})
            checked.add(mac)
    if checked:
        print(f'PASS: shared port rejects {len(checked)} macOS controller addresses before EAL')
    invoke(check, 'static L2', **{**shared, 'port_info': [
        {**shared['port_info'][0], 'ip': '192.0.2.1'}, shared['port_info'][1]]})
    for mac in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff', '01:00:5e:00:00:01'):
        invoke(check, 'share_port requires a dedicated', **{**shared, 'port_info': [
            {'src_mac': src, 'dest_mac': mac}, shared['port_info'][1]]})
    shared['port_info'][1] = shared['port_info'][0]
    invoke(check, 'Duplicate shared src_mac', **shared)
    for mac in ('00:11:22:33:44:55', '03:11:22:33:44:55', dst):
        shared['port_info'][0] = {'src_mac': mac, 'dest_mac': dst}
        invoke(check, 'share_port requires a dedicated', **shared)
    invoke(check, 'dpdk_devargs must be a YAML list', interfaces=mixed, dpdk_devargs='share_port=1')
    scoped = {'interfaces': ['af:1f.7', 'af:1f.6,share_port=1'],
              'port_info': [{'dest_mac': dst}, {'src_mac': dst, 'dest_mac': src}]}
    for mode in (check, stf, batch):
        output = invoke(mode, **scoped)
        assert ' -a 0000:af:1f.7 -a 0000:af:1f.6,share_port=1,mprq_en=0' in output, output
    invoke(check, 'share_port requires a dedicated', **{**scoped, 'port_info': scoped['port_info'][::-1]})
    invoke(check + ['--prom'], 'static L2', **scoped)
    invoke(check, 'Cannot combine per-interface', **scoped, dpdk_devargs=['share_port=1'])
    output = invoke(check + ['--limit-ports', '2'], interfaces=cfg['interfaces'] + scoped['interfaces'])
    assert '--no-pci' in output and ' -a ' not in output, output
    invoke(check, 'Unsupported extra macOS EAL', ext_dpdk_opt=[tbt])
    invoke(check, 'Use interfaces only', interfaces_vdevs=['net_thunderbolt0', 'dummy'])
    invoke(check, 'legacy stack', stack='linux_based')
    invoke(check, 'complete pairs', interfaces=[])
    invoke(check, 'Missing Thunderbolt loop peer', interfaces=[cfg['interfaces'][0], 'dummy'])
    invoke(check, 'complete pairs', port_limit=1)
    for value in (0, 257):
        invoke(check, 'Invalid worker count for YAML c', c=value)
    for value in ('0', '257', '2x'):
        invoke(check + ['-c', value], 'Invalid worker count for -c')
    invoke(check, 'core capacity', c=255)
    for workers in (2, 3):
        output = invoke(check, c=workers, interfaces=[tbt, 'dummy'])
        cores = ','.join(str(i) for i in range(workers + 2))
        if f'-l {cores} ' not in output or '--no-pci' not in output:
            raise RuntimeError(output)
    for ports in (mixed, mixed[::-1], [*cfg['interfaces'], tbt, 'dummy']):
        invoke(check + ['-c', '2'], interfaces=ports)
        invoke(check + ['--astf'], interfaces=ports, c=2)
    output = invoke(check + ['-c', '4'], interfaces=['AF:1F.7', 'dummy'], c=1)
    if '-l 0,1,2,3,4,5 ' not in output or ' -a 0000:af:1f.7' not in output:
        raise RuntimeError(output)
    invoke(check + ['-c', '1'], c=3, platform=worker_map([2, 3, 4]))
    invoke(check, c=4)
    invoke(base + ['-c', '4'], 'Requested 4 workers; device supports 3 RX and 3 TX queues')
    invoke(check, 'distinct, nonzero', zmq_rpc_port=cfg['zmq_pub_port'])
    for field in ('rx_desc', 'tx_desc', 'zmq_rpc_port', 'zmq_pub_port', 'ezqm_ch_port'):
        for value in (-1, 65536):
            invoke(check, f'{field} is out of range', **{field: value})
    for memory in (-1, 0, '512MB', 2**31):
        invoke(check, 'limit_memory must be a positive integer', limit_memory=memory)
    platform = worker_map([2])
    invoke(check, 'one thread ID per worker', c=2, platform=platform)
    invoke(check, 'Duplicate thread ID', c=3, platform=worker_map([2, 3, 2]))
    invoke(check, 'Duplicate thread ID', c=2, platform=worker_map([2, 1]))
    invoke(check, 'one entry per active port pair', platform={**platform, 'dual_if': []})
    invoke(check, 'Duplicate thread ID', platform={**platform, 'rx_thread_id': 0})
    invoke(check, 'out of range', platform={**platform, 'master_thread_id': 9999})
    for socket_id, thread, error in ((1, 2, 'socket 0'), (0, 257, 'out of range'), (0, 1, 'Duplicate')):
        worker = {'socket': socket_id, 'threads': [thread]}
        invoke(check, error, platform={**platform, 'dual_if': [worker]})
    for mtu in (67, 9001):
        invoke(check, 'Unsupported port_mtu', port_mtu=mtu)
    invoke(['-i', '--check-config'], 'macOS requires --cfg')
    invoke(check + ['--cfg', str(path)], 'Specify --cfg only once')
    invoke(check + ['--check-conf'], 'not recognized')
    invoke(check + ['--check-config=0'], 'invalid argument')
    invoke(check + ['--limit-ports', '4'], 'complete pairs')
    invoke(check + ['--iom', '3'], '--iom must be')
    invoke(check + ['-v', '8'], '-v must be')
    for value in ('0', 'inf', 'nan', '1x'):
        invoke(check + ['--mbuf-factor', value], '--mbuf-factor must be')
    invoke(check + ['--mbuf-factor', '1e30'], 'Memory pool size out of range')
    invoke(check + ['--astf-server-only'], 'require --astf -f')
    for option in ('--emu', '--emu-zmq'):
        for mode in (check, check + ['--astf']):
            if 'EMU: 127.0.0.1:14511 and 14512' not in invoke(mode + [option], ezqm_ch_port=14511):
                raise RuntimeError('Wrong EMU packet channel')
        for mode in (stf, batch):
            invoke(mode + [option], 'EMU requires interactive mode')
        for port in (0, 65535, cfg['zmq_rpc_port'], cfg['zmq_pub_port'] - 1):
            invoke(check + [option], 'two unused consecutive', ezqm_ch_port=port)
    invoke(check + ['--emu', '--emu-zmq'], 'mutual exclusive')
    invoke(check + ['--emu-zmq-tcp'], 'requires --emu')
    invoke(check + ['--scapy-server', '--emu'])
    invoke(check + ['--scapy-server', '--no-scapy-server'], 'mutual exclusive')
    invoke(stf + ['--scapy-server'], 'requires interactive mode')
    invoke(check + ['--bird-server', '--emu', '--scapy-server'])
    invoke(check + ['--astf', '--bird-server'])
    for mode in (stf, batch):
        invoke(mode + ['--bird-server'], 'requires interactive mode')
    invoke(check + ['--checksum-offload', '--checksum-offload-disable'], 'mutual exclusive')
    invoke(check + ['--prefix', '../other'], 'Invalid DPDK file prefix')
    assert 'Instance: test-cli (private memory)' in invoke(check + ['--prefix', 'test-cli'], prefix='yaml')
    invoke(check + ['--astf-emul-debug'], 'requires --astf')
    invoke(check + ['-s'], 'mutual exclusive')
    invoke(batch + ['-s', '-c', '2'], 'one data worker')
    invoke(batch + ['--send-debug-pkt', '1'], 'requires -i')
    invoke(check + ['--send-debug-pkt', '1', '--bird-server'], 'without auxiliary services')
    for value in ('0', '6', '60', '64', '100', '101', '102', '257', '2x'):
        invoke(check + ['--send-debug-pkt', value], '--send-debug-pkt')
    output = invoke(check + ['--rt', '--defer-start-queues', '--checksum-offload', '--mlx5-so',
                             '--unbind-unused-ports', '--send-debug-pkt', '61'])
    for msg in ('hardware required', 'deferred where supported', 'SCHED_FIFO', 'statically linked mlx5',
                'unused ports stay bound', 'Debug packet type: 61', '--no-pci'):
        assert msg in output, output
    invoke(base + ['--checksum-offload'], 'lacks IPv4/TCP/UDP TX offloads')
    from unittest.mock import patch
    for name in ('mlx4', 'mana', 'ntacc', 'bnxt'):
        variable = f'TREX_{name.upper()}_PMD'
        with patch.dict(os.environ, {variable: 'relative.dylib'}):
            invoke(check + [f'--{name}-so'], variable)
        # Offline inspection may stat a file but must never try to load it.
        with patch.dict(os.environ, {variable: str(test_path)}):
            assert f'-d {test_path} ' in invoke(check + [f'--{name}-so'])
    print('PASS: offline CLI, driver arguments, worker and queue limits and invalid YAML settings')


def received_frame(record):
    return bytes.fromhex(''.join(re.findall(r'^[0-9A-F]{8}: ([0-9A-F ]+)\|', record, re.M)))


def check_diagnostics(path):
    cfg, = yaml.safe_load(path.read_text())
    ports = path.with_name('diagnostic ports.yaml')
    ports.write_text(yaml.safe_dump([dict(cfg, c=3)]))
    base = ['./t-rex-64', '--cfg', str(ports), '-pubd', '--iom', '0']
    for kind in (1, 2, 3, 4, 5, 61, 62, 63):
        p = subprocess.run([*base, '-i', '--prefix', 'test-cli', '--send-debug-pkt', str(kind)], cwd=SCRIPTS,
                           stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=10)
        count = 50 if kind == 5 else 3
        assert not p.returncode and f'{count} sent, {count} received, 3 RX queues' in p.stdout, p.stdout
        frames = p.stdout.split('Received packet: ')[1:]
        assert len(frames) == count
        sources = set()
        for frame in frames:
            data = received_frame(frame)
            pkt = Ether(data)
            assert pkt.src == cfg['port_info'][int(frame.split()[1])]['dest_mac']
            if kind == 4:
                assert pkt.type == 0x806 and pkt.dst == 'ff:ff:ff:ff:ff:ff'
                continue
            ip = pkt[IPv6 if kind > 60 else IP]
            sources.add(ip.src)
            if kind < 60:
                assert checksum(data[14:34]) == 0
            if kind in (1, 61):
                assert ip.payload.type == (128 if kind == 61 else 8)
                field = 'cksum' if kind == 61 else 'chksum'
            else:
                assert ip.haslayer(TCP if kind in (3, 63) else UDP)
                field = 'chksum'
            setattr(ip.payload, field, None)
            assert bytes(pkt) == data, (kind, pkt.summary(), data.hex())
        if kind == 5:
            assert sources == {f'0.0.0.{i + 5}' for i in range(count)}
    print('PASS: three-queue packet diagnostics, ARP, RSS tuples and IPv4/IPv6 checksums')

    for mode in (['-f', 'cap2/dns.yaml'], ['--astf', '-f', 'astf/udp1.py', '--astf-emul-debug']):
        output = run_batch([*base, *mode, '-s', '--rt', '--defer-start-queues', '--mlx5-so',
                            '--checksum-offload-disable', '-d', '0.5', '-m', '20'], SCRIPTS)
        assert output.count('SCHED_FIFO priority') == 2 and 'TRex RX: SCHED_FIFO' in output, output
        assert output.count('starting with device') == 4 and 'statically linked mlx5' in output, output
        counts = re.findall(r'Total-[tr]x-pkt\s*:\s*(\d+)', output)
        assert len(counts) == 2 and counts[0] == counts[1] and int(counts[0]), output
        if '--astf' in mode:
            assert 'EMUL_LOG: CMD' in output and 'tcTX_PKT' in output and 'ON_RX_PKT' in output, output
    print('PASS: single-worker STF/ASTF, FIFO priority, deferred queue fallback and application trace')


def check_pcap(path):
    cfg, = yaml.safe_load(path.read_text())
    ports = path.with_name('pcap ports.yaml')
    base = [SCRIPTS / 't-rex-64', '--cfg', ports, '--defer-start-queues', '--iom', '0', '-pubd']
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    queues = [(i, q) for i in range(2) for q in range(3)]
    inputs, outputs, frames = {}, {}, {}
    for i, q in queues:
        src = f'02:11:00:00:0{i}:0{q}'
        frame = bytes(Ether(src=src, dst='02:44:44:33:22:11') / IP() / UDP(dport=1234) / Raw(bytes([q]) * 22))
        frames[i, q] = frame
        inputs[i, q] = path.with_name(f'in {i}-{q}.pcap')
        inputs[i, q].write_bytes(header + struct.pack('<4I', 123, 456, len(frame), len(frame)) + frame)
        outputs[i, q] = path.with_name(f'out {i}-{q}.pcap')

    def invoke(interfaces, *args, workers=1, error=None, **overrides):
        ports.write_text(yaml.safe_dump([dict(cfg, interfaces=interfaces, c=workers, **overrides)]))
        proc = subprocess.run([*base, '-i', *args], cwd=path.parent, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
        if error:
            assert proc.returncode > 0 and error in proc.stdout and 'set driver name' not in proc.stdout, proc.stdout
        else:
            assert not proc.returncode, proc.stdout
        return proc.stdout

    inp, out = inputs[0, 0], outputs[0, 0]
    alias = path.with_name('alias.pcap')
    alias.hardlink_to(inp)
    symlink = path.with_name('link.pcap')
    symlink.symlink_to(inp)
    orig = inp.read_bytes()
    path.with_name('empty.pcap').write_bytes(header)
    path.with_name('short.pcap').write_bytes(orig[:-1])
    path.with_name('raw.pcap').write_bytes(header[:-4] + struct.pack('<I', 101))
    first = f'--vdev=net_pcap8,tx_pcap={out}'
    for stream, error in [
            (f'tx_pcap={out}', 'Duplicate PCAP output'),
            (f'rx_pcap={inp},tx_pcap={alias}', 'aliases another stream'),
            (f'tx_pcap={symlink}', 'writable regular PCAP output'),
            (f'tx_pcap={path}', 'Invalid PCAP file'),
            ('rx_pcap=missing.pcap', 'regular PCAP input'),
            ('rx_pcap=empty.pcap,infinite_rx=1', 'empty PCAP file'),
            ('rx_pcap=short.pcap', 'Invalid first PCAP record'),
            ('rx_pcap=raw.pcap', 'must contain Ethernet frames'),
            (f'rx_pcap={inp},infinite_rx=1,eof=1', 'mutually exclusive'),
            (','.join([f'rx_pcap={inp.name}'] * 17), 'PMD limit 16'),
            ('iface=en9999,tx_iface=en9998', 'cannot be combined'),
            (f'rx_pcap={inp},rx_iface=en9999', 'cannot mix'),
            ('tx_iface=en9999,phy_mac=1', 'requires iface'),
            ('iface=en9999,snaplen=1513', 'snaplen must cover'),
            ('iface=en9999,snaplen=262145', 'snaplen must cover'),
            ('iface=en9999,phy_mac=0,phy_mac=1', 'Duplicate PCAP option'),
            ('rx_iface=en9999,unknown=0', 'Invalid PCAP arguments')]:
        invoke([first, '--vdev=net_pcap3,' + stream], '--check-config', error=error)
    invoke([first, 'dummy'], '--check-config', workers=2, error='one stream per worker')
    invoke([first, 'dummy'], '--checksum-offload', '--check-config', error='lacks IPv4/TCP/UDP')
    invoke(['--vdev=net_pcap8,tx_pcap=Café.pcap', '--vdev=net_pcap3,tx_pcap=./Cafe\u0301.pcap'],
           '--check-config', error='Duplicate PCAP output')
    invoke([f'--vdev=net_pcap8,tx_pcap={inp}', f'--vdev=net_pcap3,rx_pcap={alias}'],
           '--check-config', error='aliases another stream')
    invoke(['--vdev=net_pcap8,iface=en9999,phy_mac=1',
            '--vdev=net_pcap3,rx_iface_in=en9998,tx_iface=en9998'], '--check-config')
    assert ' -a 0000:af:1f.7' in invoke([first, 'af:1f.7'], '--check-config')
    # A capture referenced by the traffic profile is also an input to protect.
    profile = path.with_name('pcap STF.yaml')
    dns, = yaml.safe_load((SCRIPTS / 'cap2/dns.yaml').read_text())
    source = path.with_name('STF input.pcap')
    source.write_bytes((SCRIPTS / 'cap2/dns.pcap').read_bytes())
    dns['cap_info'][0]['name'] = str(source)
    profile.write_text(yaml.safe_dump([dns]))
    ports.write_text(yaml.safe_dump([dict(cfg, interfaces=[first, f'--vdev=net_pcap3,tx_pcap={source}'])]))
    run_batch([*base, '-f', profile, '--check-config'], SCRIPTS, 'would overwrite STF input')
    assert not out.exists() and inp.read_bytes() == orig
    print('PASS: PCAP stream options, queue counts and file alias checks without opening devices')

    names = ['--vdev=net_pcap8', '--vdev=net_pcap3']
    full = [name + ',snaplen=1514,eof=1' + ''.join(
        f',rx_pcap={inputs[i, q].name},tx_pcap={outputs[i, q].name}' for q in range(3))
        for i, name in enumerate(names)]
    text = invoke(full, '--check-config', workers=3)
    assert 'Port 0: net_pcap8\nPort 1: net_pcap3' in text and '--no-pci' in text, text
    assert 'TX files will be created or truncated at startup' in text, text
    assert not any(f.exists() for f in outputs.values())
    text = invoke(full, '--send-debug-pkt', '2', workers=3)
    assert text.count('3 deferred, 0 started with device, 0 state unavailable') == 4, text
    assert '3 sent, 6 received, 3 RX queues' in text, text
    for record in text.split('Received packet: ')[1:]:
        key = int(record.split()[1]), int(record.split()[3])
        assert received_frame(record) == frames.pop(key), key
    assert not frames
    for (i, q), file in outputs.items():
        assert file.stat().st_mode & 0o777 == 0o600 and struct.unpack_from('<I', file.read_bytes(), 16)[0] == 1514
        packets = rdpcap(str(file))
        assert len(packets) == (2 - i if q == 0 else 0)
        assert all(p.dst == cfg['port_info'][i]['dest_mac'] and UDP in p for p in packets)
    print('PASS: six first PCAP records intact, twelve deferred queue starts and private TX files')
    replay = f'--vdev=net_pcap1,rx_pcap={inp.name},infinite_rx=1'
    text = invoke([replay, 'dummy'], '--send-debug-pkt', '2')
    assert '2 sent, 64 received, 1 RX queues' in text and inp.read_bytes() == orig, text
    print('PASS: PCAP replay with a dummy peer and a single input record')

    # The outer tag adds four bytes on top of the MTU. An inner tag uses
    # four bytes of the payload budget. Compare the full diagnostic dumps.
    tagged = path.with_name('tagged.pcap')
    eth = Ether(src='02:11:00:00:00:01', dst='02:44:44:33:22:11')
    for mtu in (1500, 9000):
        packets = []
        for l2 in (eth, eth / Dot1Q(vlan=42), eth / Dot1AD(vlan=42) / Dot1Q(vlan=73)):
            pkt = l2 / IP() / UDP(dport=1234)
            size = mtu + (18 if Dot1Q in l2 else 14)
            payload = bytes(n & 255 for n in range(size - len(pkt)))
            packets.append(bytes(pkt / Raw(payload)))
        assert [len(p) for p in packets] == [mtu + 14, mtu + 18, mtu + 18]
        tagged.write_bytes(header + b''.join(struct.pack('<4I', 123, n, len(p), len(p)) + p
                                             for n, p in enumerate(packets)))
        port = f'{names[0]},rx_pcap={tagged.name},snaplen={mtu + 18}'
        text = invoke([port, 'dummy'], '--send-debug-pkt', '2', port_mtu=mtu)
        assert '2 sent, 3 received, 1 RX queues' in text, text
        assert [received_frame(r) for r in text.split('Received packet: ')[1:]] == packets, mtu
    print('PASS: full untagged, VLAN and QinQ PCAP input at MTUs 1500 and 9000')

    tx = [name + ',snaplen=65550' + ''.join(f',tx_pcap={outputs[i, q]}' for q in range(3))
          for i, name in enumerate(names)]
    check_pcap_tx(ports, dict(cfg, interfaces=tx, c=3), outputs)

    # Restrict only the engine child, leaving diagnostics on a pipe.
    limit = ('import os, resource, signal, sys\n'
             'signal.signal(signal.SIGXFSZ, signal.SIG_IGN)\n'
             'size = int(sys.argv[1])\n'
             'resource.setrlimit(resource.RLIMIT_FSIZE, (size, size))\n'
             'os.execv(sys.argv[2], sys.argv[2:])')
    limited = [sys.executable, '-c', limit]
    partial = path.with_name('short header.pcap')
    ports.write_text(yaml.safe_dump([dict(cfg, interfaces=[f'{names[0]},tx_pcap={partial}', 'dummy'])]))
    run_batch([*limited, '16', *base, '-i', '--send-debug-pkt', '2'], path.parent,
              'Failed to write capture header')
    assert partial.stat().st_size < len(header)
    print('PASS: PCAP header write error stops startup before traffic')

    # Each file can hold its header and at most one DNS packet. The counter
    # must exclude unsuccessful bursts.
    batch = [*base, '-f', 'cap2/dns.yaml', '-m', '20', '-d', '0.5']
    ports.write_text(yaml.safe_dump([dict(cfg, interfaces=[f'{name},tx_pcap={outputs[i, 0]}'
                                                          for i, name in enumerate(names)])]))
    text = run_batch([*limited, '128', *batch], SCRIPTS, 'PCAP file errors', setup_error=True)
    assert sorted(re.findall(r'Port (\d+): PCAP file errors: RX=0 TX=[1-9]\d*', text)) == ['0', '1'], text
    assert int(re.search(r'Total-tx-pkt\s*:\s*(\d+)', text)[1]) <= 2 and 'All cores stopped' in text, text
    assert all(outputs[i, 0].stat().st_size <= 128 for i in range(2))
    run_batch(batch, SCRIPTS)
    assert all(len(rdpcap(str(outputs[i, 0]))) > 1 for i in range(2))

    # Preflight checks the first record only. A later read failure must also
    # be reported by the diagnostic exit status, independently of the TX port.
    broken = path.with_name('late error.pcap')
    broken.write_bytes(orig + orig[len(header):-1])
    ports.write_text(yaml.safe_dump([dict(cfg, interfaces=[first, f'{names[1]},rx_pcap={broken}'])]))
    text = run_batch([*base, '-i', '--send-debug-pkt', '2'], path.parent,
                     'Port 1: PCAP file errors: RX=1 TX=0', setup_error=True)
    assert '3 sent, 1 received' in text and len(rdpcap(str(out))) == 2, text
    print('PASS: PCAP write failure, partial input, per-port diagnostics and successful retry')

    # Preloading the same file for replay fails during queue setup. Port 0
    # has started, port 1 is partially configured and the last pair is untouched.
    replay = [first, f'{names[1]},rx_pcap={broken},infinite_rx=1',
              '--vdev=net_pcap6,tx_pcap=other.pcap', 'dummy']
    ports.write_text(yaml.safe_dump([dict(cfg, interfaces=replay, port_info=cfg['port_info'] * 2)]))
    command = [*base, '-i', '--send-debug-pkt', '2']
    text = run_batch(command, path.parent, 'TRex setup failed: rte_eth_rx_queue_setup:', setup_error=True)
    assert 'Port 0 TX queues: 1 deferred' in text and 'port=1 queue=0' in text, text
    assert not any(s in text for s in ('Port 2 RX queues:', 'Debug packets:', 'device close failed',
                                       'device stop failed', 'EAL could not release')), text
    # libpcap may write either microsecond or nanosecond timestamps.
    empty = out.read_bytes()
    assert empty[:4] in (header[:4], struct.pack('<I', 0xa1b23c4d)) and empty[4:] == header[4:]
    broken.write_bytes(orig)
    text = invoke(replay, '--send-debug-pkt', '2', port_info=cfg['port_info'] * 2)
    assert '3 sent, 64 received, 1 RX queues' in text, text
    print('PASS: startup rollback after partial replay queue setup and a successful retry')

    # TX-only files cannot answer ARP. Force a simultaneous write failure
    # to prove teardown checked the running port before leaving the pre-test.
    gw = [dict(ip='192.0.2.1', default_gw='192.0.2.2'), cfg['port_info'][1]]
    ports.write_text(yaml.safe_dump([dict(cfg, interfaces=[first, 'dummy'], port_info=gw)]))
    resolve = [*batch, '--arp-refresh-period', '0', '--limit-arp-request']
    text = run_batch([*limited, str(len(header)), *resolve, '1'], SCRIPTS,
                     'TRex setup failed: Gateway resolution failed on port 0', setup_error=True)
    assert 'Port 0: PCAP file errors: RX=0 TX=1' in text and 'Total-tx-pkt' not in text, text
    assert out.stat().st_size == len(header)
    print('PASS: gateway failure reports pre-test PCAP errors during rollback')

    with subprocess.Popen([*resolve, '0', '-v', '3'], cwd=SCRIPTS, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as server:
        log = bytearray()
        try:
            signal_after(server, rb'TX ARP request on port 0', signal.SIGTERM, log, during_arp=True)
        except BaseException:
            server.kill()
            print(log.decode(errors='replace'), file=sys.stderr)
            raise
    assert len(rdpcap(str(out))) == 1, log
    print('PASS: SIGTERM interrupts unlimited ARP retries before traffic starts')


def check_pcap_scale(path, count, workers):
    """Exercise the engine's port and core maps with a private file per TX queue."""
    if not (2 <= count <= 32 and count % 2 == 0 and 1 <= workers <= 16):
        raise ValueError('Expected 2–32 ports in complete pairs and 1–16 queues per PCAP port')
    rpc, pub = make_config(path)
    outputs = {(i, q): path.with_name(f'port {i}-{q}.pcap') for i in range(count) for q in range(workers)}
    ports = [f'net_pcap{i},snaplen=65550' + ''.join(f',tx_pcap={outputs[i, q]}' for q in range(workers))
             for i in range(count)]
    text = subprocess.check_output([SCRIPTS / 'trex-cfg', '-c', *ports, '--workers', str(workers)],
                                   cwd=path.parent, text=True, timeout=15)
    cfg, = yaml.safe_load(text)
    if (cfg['interfaces'] != ['--vdev=' + port for port in ports] or
            cfg.get('ext_dpdk_opt') or cfg['c'] != workers):
        raise ValueError('Expected only private PCAP files in the generated device map')
    cfg.update(zmq_rpc_port=rpc, zmq_pub_port=pub)
    check_pcap_tx(path, cfg, outputs)


def check_pcap_tx(path, cfg, outputs):
    workers = cfg['c']
    count = len(cfg['interfaces'])
    run(path, cfg['zmq_rpc_port'], cfg['zmq_pub_port'], 'RPC', cfg, workers)
    for (i, q), file in outputs.items():
        packets = rdpcap(str(file))
        assert len(packets) == 20 and all(p[IPv6].dst == f'2001:db8::{2 + i:x}' for p in packets), (i, q)
    print(f'PASS: STL with {count} ports, workers per pair: {workers}, '
          f'IPv6 TX filter and {20 * len(outputs)} packets')

    base = [SCRIPTS / 't-rex-64', '--cfg', path, '--defer-start-queues', '--iom', '0', '-pubd']
    for mode in (['-f', 'cap2/dns.yaml'], ['--astf', '-f', 'astf/udp1.py', '--nc']):
        text = run_batch([*base, '-m', str(20 * len(outputs)), '-d', '0.5', *mode], SCRIPTS)
        assert text.count(f'{workers} deferred, 0 started with device, 0 state unavailable') == 2 * count, text
        total = 0
        for (i, q), file in outputs.items():
            assert struct.unpack_from('<I', file.read_bytes(), 16)[0] == 65550
            packets = rdpcap(str(file))
            assert bool(packets) == (i % 2 == 0 or '--astf' not in mode), (mode, i, q)
            # Both profiles advance the address pools by 1.0.0.0 per pair.
            prefix = (16 if i % 2 == 0 else 48) + i // 2
            for pkt in packets:
                assert pkt[IP].src.startswith(f'{prefix}.'), (i, q, pkt.summary())
                raw = bytes(pkt)
                del pkt[IP].chksum, pkt[UDP].chksum
                assert bytes(pkt) == raw, pkt.summary()
            total += len(packets)
        assert total == int(re.search(r'Total-tx-pkt\s*:\s*(\d+)', text)[1]), text
        assert re.search(r'Total-sw-err\s*:\s*0 pkts', text), text
    print('PASS: STF DNS and ASTF UDP per-pair addresses, deferred starts, checksums and matching TX totals')


def check_pcap_bursts(client, count, workers):
    ports = list(range(count))
    per_port = 20 * workers
    client.acquire()
    for i in ports:
        pkt = Ether() / IPv6(src='2001:db8::1', dst=f'2001:db8::{2 + i:x}') / UDP(sport=1234, dport=12)
        stream = STLStream(packet=STLPktBuilder(pkt=pkt / Raw(bytes([i]) * 70)),
                           mode=STLTXSingleBurst(total_pkts=per_port, pps=workers * 100))
        client.add_streams(stream, ports=[i])
    capture = client.start_capture(tx_ports=ports, limit=per_port * 2,
                                   bpf_filter=f'host 2001:db8::{count + 1:x} and udp dst port 12')
    client.start(ports=ports)
    client.wait_on_traffic(timeout=5)
    packets = []
    client.stop_capture(capture['id'], output=packets)
    assert len(packets) == per_port and all(p['port'] == ports[-1] and p['origin'] == 'TX' for p in packets)
    stats = client.get_stats()
    assert [stats[i]['opackets'] for i in ports] == [per_port] * count


def make_config(path):
    cfg, = yaml.safe_load((SCRIPTS / 'cfg/loopback.yaml').read_text())
    # Never run a hardware configuration, even if the example was edited.
    expected = [f'--vdev=net_thunderbolt{i},dev=loop_trex,zero_copy=0' for i in (0, 1)]
    if cfg['interfaces'] != expected or cfg.get('ext_dpdk_opt'):
        raise ValueError('Expected the unmodified loopback interfaces in cfg/loopback.yaml')
    with socket.socket() as rpc, socket.socket() as pub:
        rpc.bind((LOCAL, 0))
        pub.bind((LOCAL, 0))
        cfg['zmq_rpc_port'] = rpc.getsockname()[1]
        cfg['zmq_pub_port'] = pub.getsockname()[1]
        path.write_text(yaml.safe_dump([cfg]))
    return cfg['zmq_rpc_port'], cfg['zmq_pub_port']


def wait_for_server(server, rpc, pub):
    deadline = time.monotonic() + 15
    while server.poll() is None and time.monotonic() < deadline:
        try:
            with socket.create_connection((LOCAL, rpc), timeout=0.2):
                break
        except OSError:
            time.sleep(0.1)
    else:
        raise RuntimeError('TRex exited early or failed to start')
    # Ensure both listeners belong to our child before acquiring any ports.
    output = subprocess.check_output(
        ['lsof', '-nPa', '-p', str(server.pid), '-iTCP', '-sTCP:LISTEN', '-Fn'],
        text=True, timeout=5)
    listeners = {line[1:] for line in output.splitlines() if line.startswith('n')}
    if listeners != {f'{LOCAL}:{rpc}', f'{LOCAL}:{pub}'}:
        raise RuntimeError(f'Unexpected server listeners: {listeners}')


@contextmanager
def terminal():
    master, slave = os.openpty()
    try:
        yield master, slave
    finally:
        os.close(master)
        os.close(slave)


def check_history(command, home):
    for action in ('portattr', 'history'):
        with terminal() as (master, slave):
            console = subprocess.Popen(command, cwd=SCRIPTS, stdin=slave, stdout=slave, stderr=slave,
                                       env={**os.environ, 'HOME': home, 'TERM': 'xterm-256color'})
            try:
                data = b''
                sent = False
                deadline = time.monotonic() + 15
                while console.poll() is None and time.monotonic() < deadline:
                    if select.select([master], [], [], 0.2)[0]:
                        data += os.read(master, 65536)
                        if not sent and b'trex>' in data:
                            os.write(master, f'{action}\nquit\n'.encode())
                            sent = True
                if console.poll() != 0 or not sent or b'portattr' not in data or b'Traceback' in data:
                    raise RuntimeError(data.decode(errors='replace'))
            finally:
                if console.poll() is None:
                    console.kill()
                    console.wait()
    print('PASS: interactive console history across two terminals')


def check_console(rpc, pub, home, interactive):
    command = ['./trex-console', '-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)]
    if interactive:
        check_console_batch(command, home)
        readonly = subprocess.run(
            [*command, '-r'], cwd=SCRIPTS, env={**os.environ, 'HOME': home},
            input='help tui\ntui\nportattr -a\nstats -a\nquit\n', text=True, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=20)
        if (readonly.returncode or 'trex(read-only)>' not in readonly.stdout or
                'usage: tui' not in readonly.stdout or 'requires an interactive terminal' not in readonly.stdout or
                'software match' not in readonly.stdout or 'opackets' not in readonly.stdout or
                'Acquiring ports' in readonly.stdout or 'Traceback' in readonly.stdout):
            raise RuntimeError(readonly.stdout)
        print('PASS: read-only console displays port attributes and statistics without acquisition')
    result = subprocess.run(
        command, cwd=SCRIPTS, env={**os.environ, 'HOME': home},
        input='portattr\nstart -p 0 -f stl/udp_1pkt_simple_burst.py\nquit\n',
        text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
    if (result.returncode or 'net_thunderbolt' not in result.stdout or
            'software match' not in result.stdout or 'Starting traffic' not in result.stdout or
            '[FAILED]' in result.stdout or any(Path(home).rglob('*.hist')) or
            'Traceback' in result.stdout):
        raise RuntimeError(result.stdout)
    if interactive:
        check_tui(command, home)
        check_history(command, home)


def check_console_batch(command, home, astf=False):
    script = Path(home) / 'console commands.txt'
    stats = 'Traffic stats summary' if astf else 'opackets'
    start = 'start -f missing.py' if astf else 'start -p 0 -f missing.py'
    for line, success in [('portattr\t-a\nportattr -h', True), ('unknown-command', False),
                          ('plugins show\nplugins load hello\nplugins hello greet -h\n'
                           'plugins hello greet local\nplugins unload hello', True),
                          ('plugins load missing', False), ('plugins load hello\nplugins hello greet', False),
                          ('plugins unload missing', False), ('plugins load "hello', False),
                          ('stats --invalid', False), (start, False),
                          ('disconnect\nportattr -a', False)]:
        script.write_text('# Inspect the server\n\n' + line + '\nstats -a\n')
        p = subprocess.run([*command, '--batch', script], cwd=SCRIPTS, env={**os.environ, 'HOME': home},
                           stdin=subprocess.DEVNULL, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=15)
        if (p.returncode != (0 if success else 1) or ('[Done]' in p.stdout) != success or
                (stats in p.stdout) != success or 'Traceback' in p.stdout or
                (line.startswith('plugins show') and 'Hello, ' not in p.stdout) or
                (not success and f'{script}:{2 + len(line.splitlines())}:' not in p.stdout)):
            raise RuntimeError(p.stdout)
    print('PASS: console batch exit status, error location and stop on first failure')


def check_tui(command, home):
    with terminal() as (master, slave):
        termios.tcsetwinsize(slave, (60, 160))
        original = termios.tcgetattr(slave)
        proc = subprocess.Popen([*command, '--tui'], cwd=SCRIPTS, stdin=slave, stdout=slave, stderr=slave,
                                env={**os.environ, 'HOME': home, 'TERM': 'xterm-256color'})
        try:
            data = b''
            deadline = time.monotonic() + 12
            while proc.poll() is None and time.monotonic() < deadline:
                if select.select([master], [], [], .2)[0]:
                    data += os.read(master, 65536)
                    if b'dashboard:' in data:
                        os.write(master, b'q')
                        break
            if proc.wait(timeout=5) or b'opackets' not in data or b'Acquiring ports' in data:
                raise RuntimeError(data.decode(errors='replace'))
            restored = termios.tcgetattr(slave)
            restored[3] &= ~termios.PENDIN
            assert restored == original, (original, restored)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    print('PASS: read-only TUI dashboard, quit and terminal restoration')


def wait_for_packets(client, received):
    # Stream completion is a TX event. Let the peer drain its RX queue.
    deadline = time.monotonic() + 3
    ports = list(range(len(received)))
    while True:
        stats = client.get_stats(ports=ports)
        if all(stats[i]['ipackets'] >= n for i, n in enumerate(received)):
            return stats
        if time.monotonic() >= deadline:
            actual = [stats[i]['ipackets'] for i in ports]
            raise RuntimeError(f'RX counts {actual}, expected {received}')
        time.sleep(0.01)


def check_bursts(client, port_count):
    client.acquire()
    client.wait_on_traffic(timeout=5)
    stats = wait_for_packets(client, (0, 1))
    if stats[0]['opackets'] != 1 or stats[1]['ipackets'] != 1:
        raise RuntimeError('Expected one packet from the console profile')
    client.remove_all_streams()
    client.clear_stats()
    # Different sizes and counts on the second pair catch crossed port maps.
    sizes = (64, 1518, 96, 512)[:port_count]  # includes the Ethernet FCS
    counts = (1000, 1000, 500, 750)[:port_count]
    for port, size in enumerate(sizes):
        pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1025, dport=12)
        pkt /= Raw(b'x' * (size - 4 - len(pkt)))
        stream = STLStream(packet=STLPktBuilder(pkt=pkt),
                           mode=STLTXSingleBurst(total_pkts=counts[port], pps=2000))
        client.add_streams(stream, ports=[port])
    # Exercise simultaneous RX-only recorders on every worker. Counting
    # at the worker must neither enable service mode nor duplicate packets
    # later forwarded to the RX core.
    captures = [client.start_capture(rx_ports=[port], limit=0, bpf_filter='udp dst port 12')['id']
                for port in range(port_count)]
    excluded = client.start_capture(rx_ports=[1], limit=0, bpf_filter='udp dst port 13')['id']
    tx = client.start_capture(tx_ports=[0], limit=0, bpf_filter='udp dst port 12')['id']
    client.start(ports=list(range(port_count)))
    client.wait_on_traffic(timeout=5)
    stats = wait_for_packets(client, [counts[i ^ 1] for i in range(port_count)])
    status = client.get_capture_status()
    assert status[excluded]['matched'] == 0, status
    client.stop_capture(excluded)
    assert status[tx]['matched'] == counts[0], status
    client.stop_capture(tx)
    for port, capture_id in enumerate(captures):
        assert status[capture_id]['matched'] == counts[port ^ 1], status
        client.stop_capture(capture_id)
    assert not client.get_capture_status()
    print(f'PASS: RX and TX capture on {port_count} ports without service mode, exact BPF counts')
    for port, size in enumerate(sizes):
        peer = port ^ 1
        expected = dict(opackets=counts[port], ipackets=counts[peer], obytes=size * counts[port],
                        ibytes=sizes[peer] * counts[peer], ierrors=0, oerrors=0)
        actual = {k: stats[port][k] for k in expected}
        if actual != expected:
            raise RuntimeError(f'Port {port}: {actual}, expected {expected}')
    print(f'PASS: console profile, {port_count} ports, TX counts {counts}, frame sizes {sizes}, zero errors')
    client.remove_all_streams()


def check_multi_queue(client, workers, port_count, pressure=None):
    # A 32-packet TX burst can fill the 16-descriptor loop before the
    # next scheduled RX poll. Both ends share a worker for each queue.
    count = 50003
    # A second test disables packing and pushes the same small frames
    # through the retry and drop policies to force short returns.
    queue_drop = pressure == 'drop'
    size, pps = (64, 30_000_000) if pressure else (4088, 2_000_000)
    ports = list(range(port_count))
    for port in ports:
        pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(chksum=0)
        pkt /= Raw(b'x' * (size - 4 - len(pkt)))
        stream = STLStream(packet=STLPktBuilder(pkt=pkt),
                           mode=STLTXSingleBurst(total_pkts=count, pps=pps))
        client.add_streams(stream, ports=[port])
    client.clear_stats()
    client.start(ports=ports)
    client.wait_on_traffic(timeout=5)

    def counter(q, name):
        return f'trex_tx_q{q}_{name}'

    dropped = [[0] * workers for _ in ports]
    if queue_drop:
        for port in ports:
            x = client.get_xstats(port)
            dropped[port] = [x[counter(q, 'worker_drops')] for q in range(workers)]
    accepted = [count - sum(row) for row in dropped]
    stats = wait_for_packets(client, [accepted[p ^ 1] for p in ports])
    short_bursts = 0
    for port in ports:
        x = client.get_xstats(port)
        tx, rx = accepted[port], accepted[port ^ 1]
        if (stats[port]['opackets'] != tx or stats[port]['ipackets'] != rx or
                stats[port]['obytes'] != size * tx or stats[port]['ibytes'] != size * rx or
                stats[port]['ierrors'] or stats[port]['oerrors'] or x['rx_missed_errors']):
            raise RuntimeError(f'Port {port}: {stats[port]}, {x}')
        for q in range(workers):
            expected = count // workers + (q < count % workers)
            if (x[f'tx_q{q}_packets'] + dropped[port][q] != expected or
                    x[f'rx_q{q}_packets'] + dropped[port ^ 1][q] != expected):
                raise RuntimeError(f'Port {port} queue {q}: expected {expected} packets each way, got {x}')
            short = x[counter(q, 'short_bursts')]
            unsent = x[counter(q, 'unsent_attempts')]
            assert 0 <= x[counter(q, 'zero_bursts')] <= short <= unsent
            assert x[counter(q, 'retry_bursts')] == (0 if queue_drop else short)
            assert x[counter(q, 'worker_drops')] == (unsent if queue_drop else 0)
            short_bursts += short
    client.remove_all_streams()
    if pressure:
        assert short_bursts > 0 and min(accepted) > 0
        assert stats['global']['queue_full'] == (0 if queue_drop else short_bursts)
    if queue_drop:
        print(f'PASS: --queue-drop: {short_bursts} short TX bursts, {sum(map(sum, dropped))} '
              f'worker drops, {sum(accepted)} received, zero retries')
    else:
        print(f'PASS: {short_bursts} short TX bursts retried across {port_count * workers} queues, no loss')
        print(f'PASS: {port_count} ports, {workers} queues each, {count} packets each way, matched per-queue counts')
    client.clear_stats()
    for port in ports:
        assert all(v == 0 for k, v in client.get_xstats(port).items() if k.startswith('trex_tx_q'))


def check_flow_stats(client):
    count = 200
    pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(chksum=0) / Raw(b'x' * 380)
    for pgid, flow in ((1, STLFlowStats), (2, STLFlowLatencyStats)):
        stream = STLStream(packet=STLPktBuilder(pkt=pkt.copy()), flow_stats=flow(pg_id=pgid),
                           mode=STLTXSingleBurst(total_pkts=count, pps=1000))
        client.add_streams(stream, ports=[0])
        client.clear_stats()
        client.start(ports=[0])
        client.wait_on_traffic(ports=[0], timeout=5)
        stats = wait_for_packets(client, (0, count))
        counts = stats['flow_stats'][pgid]
        if counts['tx_pkts'][0] != count or counts['rx_pkts'][1] != count:
            raise RuntimeError(f'Unexpected flow statistics: {counts}')
        if flow is STLFlowLatencyStats and any(stats['latency'][pgid]['err_cntrs'].values()):
            raise RuntimeError(f"Latency sequence errors: {stats['latency'][pgid]}")
        client.remove_all_streams()
    print('PASS: per-flow counters and software latency sequences')


def check_capture(client):
    client.set_service_mode(ports=[1])
    capture = client.start_capture(rx_ports=[1], limit=3, bpf_filter='udp dst port 1234')
    pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1025, dport=1234) / Raw(b'trex-loopback')
    other = pkt.copy()
    other[UDP].dport = 1235
    client.push_packets(ports=[0], pkts=[other, pkt, pkt / Raw(b'2')])
    # push_packets runs on the RX core, outside the STL stream scheduler.
    deadline = time.monotonic() + 3
    while client.get_capture_status()[capture['id']]['count'] < 2 and time.monotonic() < deadline:
        time.sleep(0.01)
    packets = []
    client.stop_capture(capture['id'], output=packets)
    payloads = [bytes(Ether(p['binary'])[UDP].payload) for p in packets]
    if payloads != [b'trex-loopback', b'trex-loopback2']:
        raise RuntimeError(f'Invalid captured payloads: {payloads}')
    print('PASS: BPF capture and packet contents')


def check_random_vm(client):
    # Place all four field widths back to back to exercise unaligned VM seeds.
    pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(dport=1234, chksum=0)
    offset = len(pkt)
    commands = []
    for width in (1, 2, 4, 8):
        name = f'rng{width}'
        commands.append(STLVmFlowVarRepeatableRandom(name, size=width, limit=4, seed=5321))
        commands.append(STLVmWrFlowVar(fv_name=name, pkt_offset=offset + width - 1))
    stream = STLStream(packet=STLPktBuilder(pkt=pkt / Raw(b'x' * 64), vm=STLScVmRaw(commands)),
                       mode=STLTXSingleBurst(total_pkts=12, pps=1000))
    client.add_streams(stream, ports=[0])
    client.clear_stats()
    capture = client.start_capture(rx_ports=[1], limit=12, bpf_filter='udp dst port 1234')
    client.start(ports=[0])
    client.wait_on_traffic(ports=[0], timeout=5)
    wait_for_packets(client, (0, 12))
    packets = []
    client.stop_capture(capture['id'], output=packets)
    client.remove_all_streams(ports=[0])
    values = [p['binary'][offset:offset + 15].hex() for p in packets]
    # TRex v3.08 sequence for this seed, captured before changing the seed access.
    expected = ['06440644064d7544064d75408e4941', '754d75408e494118a17fc655755240',
                '8e408e18a17fc644ce4b08149c0149', '4149415575524004746f1223c9751e']
    if values != expected * 3:
        raise RuntimeError(f'Unexpected repeatable random sequence: {values}')
    print('PASS: repeatable 1/2/4/8-byte STL fields match the original sequence')


def check_vm(client, mtu):
    """A writable header with a shared tail, then indirect segments trimmed by STL."""
    size = mtu + 14  # capture excludes the Ethernet FCS
    pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(sport=1025, dport=1234, chksum=0)
    payload = bytes(i % 251 for i in range(size - len(pkt)))
    pkt /= Raw(payload)
    cached = STLScVmRaw([
        STLVmFlowVar(name='id', min_value=1, max_value=255, size=2, op='inc'),
        STLVmWrFlowVar(fv_name='id', pkt_offset='IP.id'),
        STLVmFixIpv4(offset='IP'),
    ], cache_size=4)
    trimmed = STLScVmRaw([
        STLVmFlowVar(name='length', min_value=size - 7, max_value=size, size=2, op='inc'),
        STLVmTrimPktSize('length'),
        STLVmWrFlowVar(fv_name='length', pkt_offset='IP.len', add_val=-14),
        STLVmWrFlowVar(fv_name='length', pkt_offset='UDP.len', add_val=-34),
        STLVmFixIpv4(offset='IP'),
    ])
    count = 32
    before = client.get_util_stats()['mbuf_stats']
    for vm in (cached, trimmed):
        stream = STLStream(packet=STLPktBuilder(pkt=pkt.copy(), vm=vm),
                           mode=STLTXSingleBurst(total_pkts=count, pps=1000))
        client.add_streams(stream, ports=[0])
        client.clear_stats()
        capture = client.start_capture(rx_ports=[1], limit=count, bpf_filter='udp dst port 1234')
        # Match a byte in the shared tail. Only untrimmed packets have it.
        tail = client.start_capture(tx_ports=[0], limit=count,
                                    bpf_filter=f'ether[{size - 1}] = {payload[-1]}')
        client.start(ports=[0])
        client.wait_on_traffic(ports=[0], timeout=5)
        stats = wait_for_packets(client, (0, count))
        packets = []
        client.stop_capture(capture['id'], output=packets)
        tx = []
        client.stop_capture(tail['id'], output=tx)
        assert [p['binary'] for p in tx] == [p['binary'] for p in packets if len(p['binary']) == size], len(tx)
        client.remove_all_streams(ports=[0])
        lengths = [size if vm is cached else size - 7 + i % 8 for i in range(count)]
        total = sum(lengths) + 4 * count
        if (stats[0]['obytes'] != total or stats[1]['ibytes'] != total or
                stats[0]['oerrors'] or stats[1]['ierrors'] or len(packets) != count):
            raise RuntimeError(f'VM counters or capture failed: {len(packets)} packets, '
                               f"{stats[0]['obytes']} TX and {stats[1]['ibytes']} RX, expected {total}")
        for i, (p, length) in enumerate(zip(packets, lengths)):
            frame = Ether(p['binary'])
            if (len(frame) != length or frame[IP].len != length - 14 or
                    frame[UDP].len != length - 34 or bytes(frame[UDP].payload) != payload[:length - 42] or
                    (vm is cached and frame[IP].id != 1 + i % 4)):
                raise RuntimeError(f'Bad VM packet {i}: {frame.summary()}, {len(frame)} bytes')
    after = client.get_util_stats()['mbuf_stats']
    if not before or before != after:
        raise RuntimeError(f'Mbuf pool counts changed: {before} -> {after}')
    print(f'PASS: cached and variable-length STL streams, MTU {mtu}, mbuf pools restored')


def astf_udp_burst():
    # Exceed the shallow loop's TX and RX depths in one application command
    # sequence. The client must receive the reply through the ASTF flow table.
    ip_gen = ASTFIPGen(ASTFIPGenDist(['192.0.2.1', '192.0.2.100']),
                       ASTFIPGenDist(['198.51.100.1', '198.51.100.100']))
    request = ASTFProgram(stream=False)
    response = ASTFProgram(stream=False)
    for _ in range(96):
        request.send_msg(b'loopback request')
    request.recv_msg(1)
    response.recv_msg(96)
    response.send_msg(b'loopback reply')
    template = ASTFTemplate(client_template=ASTFTCPClientTemplate(ip_gen=ip_gen, program=request),
                            server_template=ASTFTCPServerTemplate(program=response))
    return ASTFProfile(default_ip_gen=ip_gen, templates=template)


def check_astf_stats(client, workers, proto):
    ports = client.get_all_ports()
    stats = client.get_stats(ports=ports)
    traffic = stats['traffic']
    failed, errors = client.is_traffic_stats_error(traffic)
    if failed:
        raise RuntimeError(f'ASTF errors: {errors}')
    c, s = traffic['client'], traffic['server']
    flows = c[f'{proto}s_connects']
    if not flows or flows != s[f'{proto}s_accepts']:
        raise RuntimeError(f'Missing {proto} flows: {traffic}')
    if proto == 'tcp' and (flows != c['tcps_connattempt'] or flows != s['tcps_connects']):
        raise RuntimeError(f'Incomplete TCP establishment: {traffic}')
    for tx, rx in ((c, s), (s, c)):
        sent = tx[f'{proto}s_sndbyte']
        if (tx['m_active_flows'] or tx[f'{proto}s_closed'] != flows or
                not sent or sent != rx[f'{proto}s_rcvbyte'] or
                (proto == 'tcp' and tx['tcps_sndbyte_ok'] != sent) or
                (proto == 'udp' and tx['udps_sndpkt'] != rx['udps_rcvpkt'])):
            raise RuntimeError(f'Incomplete {proto} exchange: {traffic}')
    queues = {p: client.get_xstats(p) for p in ports}
    for p in ports:
        tx, rx = stats[p], stats[p ^ 1]
        if (not tx['opackets'] or tx['opackets'] != rx['ipackets'] or tx['obytes'] != rx['ibytes']
                or tx['ierrors'] or tx['oerrors'] or queues[p]['rx_missed_errors']):
            raise RuntimeError(f'ASTF ports {p}/{p ^ 1}: {tx}, {rx}')
        for q in range(workers):
            sent = queues[p][f'tx_q{q}_packets']
            if not sent or sent != queues[p ^ 1][f'rx_q{q}_packets']:
                raise RuntimeError(f'Unmatched ASTF queue {q} on port {p}: {queues}')
    print(f'PASS: ASTF {proto.upper()}, {flows} closed flows, {len(ports)} ports, '
          f'{workers} workers per pair, matched application bytes and queue counters')


def check_astf_capture(packets, ipv6, mtu, proto, mss):
    # Recompute checksums on the receive side after software completion,
    # including data that spanned several mbufs on the transmit side.
    l3, l4 = (IPv6 if ipv6 else IP), (TCP if proto == 'tcp' else UDP)
    if not packets:
        raise RuntimeError('No ASTF packets captured')
    syn_mss = set()
    max_length = 0
    for entry in packets:
        pkt = Ether(entry['binary'])
        if l3 not in pkt or l4 not in pkt or len(pkt[l3]) > mtu:
            raise RuntimeError(f'Unexpected ASTF packet: {pkt.summary()} ({len(pkt)} bytes)')
        max_length = max(max_length, len(pkt[l3]))
        if l4 is TCP and pkt[TCP].flags.S:
            syn_mss.add(dict(pkt[TCP].options).get('MSS'))
        if l3 is IP:
            del pkt[IP].chksum
        del pkt[l4].chksum
        if bytes(pkt) != entry['binary']:
            raise RuntimeError(f'Invalid ASTF checksum: {pkt.summary()}')
    if l4 is TCP:
        headers = 60 if ipv6 else 40
        if syn_mss != {mss} or max_length != mss + headers:
            raise RuntimeError(f'Expected TCP MSS {mss}, got {syn_mss}, largest IP packet {max_length}')


def check_astf(client, rpc, pub, workers, mtu):
    if workers == 1:
        with tempfile.TemporaryDirectory() as home:
            command = ['./trex-console', '-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)]
            check_console_batch(command, home, astf=True)
            check_tui(command, home)
            result = subprocess.run(
                command,
                cwd=SCRIPTS, env={**os.environ, 'HOME': home}, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, timeout=20,
                input='start -f astf/http_simple.py -m 10 -d 1\nprofiles\nstats -a\nquit\n')
        if (result.returncode or 'Advanced Stateful' not in result.stdout or
                'Starting traffic.' not in result.stdout or 'Profile States' not in result.stdout or
                'Traffic stats summary' not in result.stdout or '[FAILED]' in result.stdout or
                'Traceback' in result.stdout):
            raise RuntimeError(result.stdout)
        client.wait_for_profile_state(DEFAULT_PROFILE_ID, client.STATE_TX, timeout=5)
        client.wait_on_traffic(timeout=6, profile_id=DEFAULT_PROFILE_ID)
        check_astf_stats(client, workers, 'tcp')
        print('PASS: ASTF console detection, PCAP-based HTTP profile and stats -a')

    client.acquire()
    if workers == 1:
        client.clear_profile()
    # Check a smaller per-template MSS, IPv4 on a small link, and IPv6 on
    # a 1500-byte link. Both HTTP responses span many TCP segments.
    ipv6 = workers == 3
    http = 'http_manual_tunable2.py' if workers == 1 else 'http_simple.py'
    mss = 1100 if workers == 1 else mtu - (60 if ipv6 else 40)
    for proto, profile in [('tcp', str(SCRIPTS / 'astf' / http)), ('udp', astf_udp_burst())]:
        client.load_profile(profile)
        client.clear_stats()
        capture = client.start_capture(rx_ports=[0, 1], limit=128)
        client.start(mult=30, duration=0.5, t_duration=3, ipv6=ipv6)
        client.wait_on_traffic(timeout=6)
        packets = []
        client.stop_capture(capture['id'], output=packets)
        check_astf_stats(client, workers, proto)
        check_astf_capture(packets, ipv6, mtu, proto, mss)
        client.clear_profile()
    print(f'PASS: ASTF IPv{6 if ipv6 else 4} checksums, MTU {mtu}, MSS {mss} and profile reload')


def signal_after(server, ready, sig, log, during_arp=False):
    # Synchronize with the exec'd engine. Startup time varies with the PMD
    # and with whether Python modules are already cached.
    deadline = time.monotonic() + 15
    while not re.search(ready, log):
        timeout = deadline - time.monotonic()
        if timeout <= 0 or not select.select([server.stdout], [], [], timeout)[0]:
            raise RuntimeError(f'Engine did not reach {ready!r}')
        chunk = os.read(server.stdout.fileno(), 8192)
        if not chunk:
            raise RuntimeError(f'Engine exited before {sig.name}')
        log.extend(chunk)
    server.send_signal(sig)
    log.extend(server.communicate(timeout=10)[0])
    if during_arp:
        expected = f'TRex setup failed: ARP resolution interrupted: received signal {sig.name}'.encode()
        if server.returncode != 1 or expected not in log or b'Total-tx-pkt' in log:
            raise RuntimeError(f'Incomplete {sig.name} shutdown during ARP resolution')
        return
    if server.returncode or f'received signal {sig.name}'.encode() not in log or b'All cores stopped' not in log:
        raise RuntimeError(f'Incomplete {sig.name} shutdown')


def interrupt_startup(path):
    for mode, sig in (('stl', signal.SIGTERM), ('astf', signal.SIGINT)):
        command = [SCRIPTS / 't-rex-64', '-i', '--' + mode, '-c', '3', '--cfg', path, '--iom', '0', '--no-key']
        with subprocess.Popen(command, cwd=SCRIPTS, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as server:
            log = bytearray()
            try:
                # The link wait follows signal registration and precedes worker launch.
                signal_after(server, rb' wait \d+ sec ', sig, log)
            except BaseException:
                server.kill()
                print(log.decode(errors='replace'), file=sys.stderr)
                raise
        print(f'PASS: {sig.name} during interactive {mode.upper()} startup')


def interrupt_batch(command, cwd, mode, warmup=False):
    with subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as server:
        log = bytearray()
        try:
            ready = rb'Starting warm up phase' if warmup else rb'Open-flows\s*:\s*[1-9]'
            signal_after(server, ready, signal.SIGTERM, log)
            if warmup:
                if (b'Warm-up interrupted:' not in log or
                        not re.search(rb'Total-tx-pkt\s*:\s*0 pkts', log)):
                    raise RuntimeError('Warm-up was not cancelled cleanly')
                print(f'PASS: SIGTERM during {mode} warm-up before measured traffic')
                return
            if (log.count(f'{mode} pair 0 queue'.encode()) != 3 or
                    not re.search(rb'Total-rx-pkt\s*:\s*[1-9]', log)):
                raise RuntimeError('Incomplete batch SIGTERM shutdown')
            if mode == 'STF':
                final = log.split(b'All cores stopped')[-1]
                if (not re.search(rb'Total-pkt-drop\s*:\s*0\b', final) or
                        not re.search(rb'Total NAT opened\s*:\s*[1-9]', final) or
                        not re.search(rb'latency-any-error\s*:\s*OK', final) or
                        not re.search(rb'rx_check verification\s*:\s*OK', final)):
                    raise RuntimeError('STF did not drain active NAT, latency and RX-check traffic')
        except BaseException:
            server.kill()
            print(log.decode(errors='replace'), file=sys.stderr)
            raise
    print(f'PASS: SIGTERM during active three-worker {mode} batch traffic')


def run_batch(command, cwd, error=None, setup_error=False, env=None):
    out = subprocess.run(command, cwd=cwd, stdin=subprocess.DEVNULL, env=env,
                         text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20)
    if error:
        if (out.returncode <= 0 or error not in out.stdout or
                ('set driver name' in out.stdout) != setup_error):
            raise RuntimeError(f'Expected refusal: {error}\n{out.stdout}')
    elif (out.returncode or 'test has ended' not in out.stdout or 'All cores stopped' not in out.stdout
          or 'Total-sw-err' not in out.stdout):
        raise RuntimeError(out.stdout)
    return out.stdout


def check_batch(path):
    cfg, = yaml.safe_load(path.read_text())
    batch_cfg = path.with_name('batch ports.yaml')
    batch_cfg.write_text(yaml.safe_dump([cfg]))
    root = SCRIPTS.parent
    base = [str(SCRIPTS / 't-rex-64'), '--astf', '--cfg', str(batch_cfg), '-pubd', '-m', '48']
    udp = path.with_name('UDP burst.json')
    udp.write_text(astf_udp_burst().to_json_str())

    def invoke(profile, *args, error=None, setup_error=False):
        return run_batch([*base, '--iom', '0', '-d', '1', '-f', str(profile), *args],
                         root, error, setup_error)

    def check(output, protocol, workers, client_pair=0, server_pair=0):
        total = dict(re.findall(r'Total-([\w-]+)\s*:\s*(\d+)', output))
        traffic = {name: (int(c), int(s)) for name, c, s in
                   re.findall(r'(\w+)\s*\|\s*(\d+)\s*\|\s*(\d+)\s*\|', output)}
        queues = re.findall(r'ASTF pair (\d+) queue (\d+): client_rx=(\d+) server_rx=(\d+) '
                            r'redirect_tx=\d+ redirect_rx=\d+ redirect_drop=(\d+)', output)
        flows = traffic.get(protocol + 's_closed', (0, 0))[0]
        if (flows < 2 or traffic[protocol + 's_closed'] != (flows, flows)
                or traffic[protocol + 's_connects'][0] != flows or traffic[protocol + 's_accepts'][1] != flows
                or traffic[protocol + 's_sndbyte'] != traffic[protocol + 's_rcvbyte'][::-1]
                or total['tx-pkt'] == '0' or total['tx-pkt'] != total['rx-pkt']
                or total['tx-pkt'] != total['sw-tx-pkt'] or total['tx-bytes'] != total['rx-bytes']
                or total['pkt-drop'] != '0' or total['sw-err'] != '0'
                or len(queues) != workers * (len(cfg['interfaces']) // 2)
                or len({(p, q) for p, q, *_ in queues}) != len(queues)
                or sum(int(c) + int(s) for _, _, c, s, _ in queues) != int(total['rx-pkt'])):
            raise RuntimeError(output)
        for p, q, client, server, drops in queues:
            if (int(q) >= workers or int(p) >= len(cfg['interfaces']) // 2 or int(drops)
                    or (int(p) == client_pair) != bool(int(client))
                    or (int(p) == server_pair) != bool(int(server))):
                raise RuntimeError(output)
        print(f'PASS: batch {protocol.upper()}, {flows} closed flows, {workers} workers, {total["rx-pkt"]} packets')
        return traffic

    http = 'scripts/astf/http_simple.py'
    invoke(http, '-t', 'bad', error='bad syntax for tunables')
    invalid = path.with_name('malformed.json')
    invalid.write_text('{')
    invoke(invalid, error='Cannot load ASTF JSON')
    def inspect(profile, *args, error=None):
        p = subprocess.run([*base, '--check-config', '-f', str(profile), *args], cwd=root,
                           text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        if (p.returncode < 0 or bool(p.returncode) != bool(error) or 'set driver name' in p.stdout or
                (error or 'Offline configuration: no devices opened') not in p.stdout):
            raise RuntimeError(p.stdout)

    inspect(invalid, error='Cannot load ASTF JSON')
    marker = path.with_name('ran-python')
    python = path.with_name('offline.py')
    python.write_text(f'open({str(marker)!r}, "w").close()\n')
    inspect(python, '-t', 'x=2')
    assert not marker.exists()
    inspect(udp, '-t', 'x=2', error='requires a Python')
    inspect('bad.yaml', error='Expected a .py or .json')
    clients = path.with_name('client groups.yaml')
    group = dict(ip_start='192.0.2.1', ip_end='192.0.2.100', count=1,
                 initiator={'dst_mac': cfg['port_info'][0]['dest_mac']},
                 responder={'dst_mac': cfg['port_info'][1]['dest_mac']})
    for count in (0, 2**32):
        clients.write_text(yaml.safe_dump(dict(vlan=False, groups=[dict(group, count=count)])))
        inspect(udp, '--client-cfg', clients, error="valid range for field 'count'")
    clients.write_text(yaml.safe_dump(dict(vlan=False, groups=[dict(group, ip_start='192.0.2.2')])))
    for test in (inspect, invoke):
        test(udp, '--client-cfg', clients, error='No --client-cfg group for 192.0.2.1')
    next_hop = dict(next_hop='198.51.100.2', src_ip='198.51.100.1')
    for entry, error in (
            (dict(group, initiator=dict(next_hop=next_hop['next_hop'])), 'Specify src_ip'),
            (dict(group, initiator=next_hop), 'Client next-hop resolution failed'),
            (dict(group, initiator=next_hop, ip_end='192.0.2.101'), 'Invalid client configuration range')):
        clients.write_text(yaml.safe_dump(dict(vlan=False, groups=[entry])))
        text = invoke(udp, '--client-cfg', clients, '--arp-refresh-period', '0', '--limit-arp-request', '1',
                      error='TRex setup failed: ' + error, setup_error=True)
        assert not any(s in text for s in ('Total-tx-pkt', 'device stop failed', 'device close failed',
                                           'EAL could not release')), text
    print('PASS: ASTF client setup rollback on missing source, unanswered ARP and invalid range')
    clients.write_text(yaml.safe_dump(dict(vlan=False, groups=[group])))
    inspect(udp, '--client_cfg', clients)
    check(invoke(udp, '--client-cfg', clients, '--arp-refresh-period', '0'), 'udp', 1)
    print('PASS: ASTF JSON and client group checks offline, client MACs on loopback')
    # These are syntactically valid JSON. Reject broken references before EAL.
    profile = json.loads(udp.read_text())
    invalid.write_text(json.dumps({**profile, 'buf_list': []}))
    inspect(invalid, error='invalid buffer index')
    invoke(invalid, error='invalid buffer index')
    invalid.write_text(json.dumps({**profile, 'ip_gen_dist_list': profile['ip_gen_dist_list'][::-1]}))
    invoke(invalid, error='invalid client or server IP pool')
    template = profile['templates'][0]
    invalid.write_text(json.dumps({**profile, 'templates': [{**template, 'tg_id': 1}]}))
    invoke(invalid, error='invalid template group')
    # Exercise an exception in the upstream template builder after opening
    # the private loop. No worker should be left waiting at the barrier.
    invalid.write_text(json.dumps({**profile, 'tg_names': ['']}))
    invoke(invalid, '-c', '3', error='TRex setup failed: Empty TG name', setup_error=True)
    print('PASS: ASTF batch profile preflight and three-worker setup failure')
    invoke(udp, '-t', 'x=2', error='requires a Python')
    output = invoke('scripts/astf/http_manual_cli_tunable.py', '-t', 'size=4096')
    tcp = check(output, 'tcp', 1)
    if tcp['tcps_sndbyte'][1] < 4096 * tcp['tcps_closed'][0]:
        raise RuntimeError('Batch Python tunable not applied')
    output = invoke(udp, '--ipv6', '--software', '-c', '3')
    if output.count('software steering (--software)') != 2:
        raise RuntimeError(output)
    stats = check(output, 'udp', 3)
    if stats['udps_sndpkt'] != (96 * stats['udps_closed'][0], stats['udps_closed'][0]):
        raise RuntimeError(output)
    output = invoke(http, '--astf-server-only', '--nc', '-c', '2')
    if not re.search(r'Total-tx-pkt\s*:\s*0 pkts', output):
        raise RuntimeError(output)
    request_reply = 'scripts/astf/udp1.py'
    interrupt_batch([*base, '--iom', '1', '-d', '60', '-c', '3', '-f', request_reply], root, 'ASTF')
    add_second_pair(cfg)
    batch_cfg.write_text(yaml.safe_dump([cfg]))
    output = invoke(http, '--astf-client-mask', '0x4', '-c', '2')
    if output.count('software steering (no compatible RSS configuration)') != 4:
        raise RuntimeError(output)
    check(output, 'tcp', 2, client_pair=1, server_pair=1)
    # Model two hosts: only the client end of pair 0 and the server end of
    # pair 1 are connected. No dummy queue may receive traffic.
    cfg['interfaces'] = [cfg['interfaces'][0], 'dummy', 'dummy', cfg['interfaces'][1]]
    cfg['port_info'] = [cfg['port_info'][0], {}, {}, cfg['port_info'][1]]
    batch_cfg.write_text(yaml.safe_dump([cfg]))
    output = invoke(request_reply, '--astf-client-mask', '1', '-c', '2')
    check(output, 'udp', 2, server_pair=1)
    print('PASS: batch Python, JSON, tunables, IPv6, client mask, server only, dummy ports and automatic shutdown')


def check_stf_samples(output, queues, transport, ipv6=False, vlan=False, rx_check=False):
    """Check received bytes independently of the engine's checksum helpers."""
    samples = re.findall(r'STF RX sample port (\d+) queue (\d+):[^|]*\|0   \|([0-9a-f|]+)', output)
    if len(samples) != len(queues) or {(int(p), int(q)) for p, q, _ in samples} != queues:
        raise RuntimeError(f'Missing STF samples: expected {queues}\n{output}')
    payloads = {}
    for port, queue, text in samples:
        raw = bytes.fromhex(text.replace('|', ''))
        frame = Ether(raw)
        if (Dot1Q in frame) != vlan or (vlan and frame[Dot1Q].vlan != 150 + (int(port) ^ 1)):
            raise RuntimeError(f'Unexpected VLAN: {frame.summary()}')
        ip = raw[18 if vlan else 14:]
        if ip[0] >> 4 == 4:
            ihl = (ip[0] & 15) * 4
            proto = ip[9]
            data = ip[ihl:int.from_bytes(ip[2:4], 'big')]
            addresses = ip[12:20]
            if checksum(ip[:ihl]) or (rx_check and proto in (6, 17) and ip[20:22] != b'\x57\x18'):
                raise RuntimeError(f'Bad IPv4 header: {frame.summary()}')
        else:
            proto = ip[6]
            data = ip[40:40 + int.from_bytes(ip[4:6], 'big')]
            addresses = ip[8:40]
            if rx_check:
                if proto != 60 or data[1] != 2:
                    raise RuntimeError(f'Missing IPv6 RX check: {frame.summary()}')
                proto, data = data[0], data[24:]
        if proto == 1 and ICMP in frame and 1 in transport:
            if checksum(data):
                raise RuntimeError('Bad ICMP probe checksum')
            continue
        if (IPv6 in frame) != ipv6 or proto not in transport:
            raise RuntimeError(f'Unexpected STF sample on {port}/{queue}: {frame.summary()}')
        if proto == 17:
            length = int.from_bytes(data[4:6], 'big')
            if not 8 <= length <= len(data) or data[6:8] == b'\0\0':
                raise RuntimeError('Invalid UDP length or missing checksum')
            payloads[int(port), int(queue)] = data[8:length]
            data = data[:length]
        pseudo = struct.pack('!I3xB', len(data), proto) if ipv6 else struct.pack('!xBH', proto, len(data))
        if checksum(addresses + pseudo + data):
            raise RuntimeError(f'Invalid STF transport checksum: {frame.summary()}')
    return payloads


def check_stf_backpressure(base, ports, cfg):
    # With unpacked frames, a 32-packet burst can fill a 16-descriptor
    # queue. Compare accepted and dropped packets to complete HTTP flows.
    shallow = dict(cfg, rx_desc=16, tx_desc=16, interfaces=[v + ',pack=0' for v in cfg['interfaces']])
    ports.write_text(yaml.safe_dump([shallow]))
    profile = 'cap2/http_simple.yaml'
    http, = yaml.safe_load((SCRIPTS / profile).read_text())
    packets = len(rdpcap(str(SCRIPTS / http['cap_info'][0]['name'])))
    for args in ([], ['--queue-drop']):
        out = run_batch([*base, '-f', profile, '-c', '3', '--iom', '0', '-m', '30000', '-d', '0.2', *args],
                        SCRIPTS)
        total = {k: int(v) for k, v in re.findall(r'Total-([\w-]+)\s*:\s*(\d+)', out)}
        queues = {k: int(v) for k, v in re.findall(r'Total_queue_(full|drop)\s*:\s*(\d+)', out)}
        full, drops = queues.get('full', 0), queues.get('drop', 0)
        opened = int(re.findall(r'Open-flows\s*:\s*(\d+)', out)[-1])
        if (not (drops if args else full) or total['sw-err'] != full + drops or
                total['tx-pkt'] + drops != opened * packets or
                not total['tx-pkt'] == total['sw-tx-pkt'] == total['rx-pkt'] or
                not total['tx-bytes'] == total['tx-sw-bytes'] == total['rx-bytes']):
            raise RuntimeError(out)
        print(f'PASS: STF backpressure, {full} full queue events, {drops} unsent, {total["rx-pkt"]} delivered')


def check_latency(path):
    cfg, = yaml.safe_load(path.read_text())
    ports = path.with_name('latency ports.yaml')
    for i, port in enumerate(cfg['port_info']):
        port['vlan'] = 150 + i
    ports.write_text(yaml.safe_dump([cfg]))
    profile = path.with_name('subsecond.yaml')
    dns, = yaml.safe_load((SCRIPTS / 'cap2/dns.yaml').read_text())
    profile.write_text(yaml.safe_dump([dict(dns, duration=.5)]))
    base = ['./t-rex-64', '--cfg', str(ports), '--iom', '0', '-pubd', '-c', '3', '-l', '50']
    for mode, args in [('STF', ['-f', str(profile)]), ('ASTF', ['--astf', '-f', 'astf/udp1.py', '-d', '.5'])]:
        interrupt_batch([*base, *args, '-k', '60'], SCRIPTS, mode, warmup=True)
        for mask in ('1', '3'):
            cmd = [*base, *args, '--lo', '--lm', mask, '--l-pkt-mode', '1', '-v', '7']
            if mask == '1':
                cmd += ['-k', '1']
            out = run_batch(cmd, SCRIPTS)
            if mask == '1':
                warm = re.search(r'Warm-up complete: (\d+) probes sent', out)
                if not warm or int(warm[1]) != 50:
                    raise RuntimeError(out)
                out = out[warm.end():]
            expected = {(1, 0)} if mask == '1' else {(0, 0), (1, 0)}
            # ASTF learns the reverse path on the first request, so its
            # server cannot transmit until the second scheduling interval.
            received = {p: 25 - int(mode == 'ASTF' and p[0] == 0) for p in expected}
            check_stf_samples(out, expected, {1}, vlan=True)
            totals = {k: int(v) for k, v in re.findall(r'Total-([\w-]+)\s*:\s*(\d+)', out)}
            queues = re.findall(rf'{mode} pair 0 queue (\d+): client_rx=(\d+) server_rx=(\d+)', out)
            counts = {(i, int(q)): int(n) for q, c, s in queues for i, n in enumerate((c, s))}
            if (len(queues) != 3 or {p: n for p, n in counts.items() if n} != received or
                    not totals['tx-pkt'] == totals['rx-pkt'] == totals['sw-tx-pkt'] == sum(received.values()) or
                    not totals['tx-bytes'] == totals['tx-sw-bytes'] == totals['rx-bytes'] or
                    totals['sw-err'] or totals['pkt-drop'] or
                    not re.search(r'latency-any-error\s*:\s*OK', out)):
                raise RuntimeError(out)
            print(f'PASS: {mode} latency-only mask {mask}, {totals["tx-pkt"]} measured VLAN/ICMP probes')
    out = run_batch([*base, '--astf', '-f', 'astf/udp1.py', '-m', '50', '-k', '1', '-d', '.5'], SCRIPTS)
    total = dict(re.findall(r'Total-([\w-]+)\s*:\s*(\d+)', out))
    if (not re.search(r'Warm-up complete: [1-9]', out) or not re.search(r'udps_closed\s*\|\s*[1-9]', out)
            or not re.search(r'latency-any-error\s*:\s*OK', out) or
            not total['tx-pkt'] == total['rx-pkt'] == total['sw-tx-pkt'] or
            not total['tx-bytes'] == total['rx-bytes'] == total['tx-sw-bytes']):
        raise RuntimeError(out)
    print('PASS: ASTF warm-up followed by measured UDP and latency traffic')

    # A reflected probe can arrive on a port whose logical peer is a dummy.
    # Put the two loop ends in different pairs and send only from port 0.
    cfg['interfaces'] = [cfg['interfaces'][0], 'dummy', 'dummy', cfg['interfaces'][1]]
    cfg['port_info'] = [cfg['port_info'][0], {}, {}, cfg['port_info'][1]]
    ports.write_text(yaml.safe_dump([cfg]))
    out = run_batch([*base, '-f', str(profile), '--lo', '--lm', '1', '-k', '1',
                     '--l-pkt-mode', '1', '-d', '0.2'], SCRIPTS)
    if (not re.search(r'Warm-up complete: 50 probes sent', out) or
            not re.search(r'STF pair 1 queue 0: client_rx=0 server_rx=10\b', out) or
            not re.search(r'm_pkt_ok\s*:\s*10\b', out) or
            not re.search(r'^\s*cnt\s*:\s*[1-9]', out.split('m_pkt_ok')[-1], re.M) or
            re.search(r'precent\s*:\s*nan', out, re.I) or
            not re.search(r'latency-any-error\s*:\s*OK', out)):
        raise RuntimeError(out)
    print('PASS: latency sequence after warm-up with dummy peers and final histogram update')


def check_stf(path):
    cfg, = yaml.safe_load(path.read_text())
    ports = path.with_name('STF ports.yaml')
    base = ['./t-rex-64', '--cfg', str(ports), '-pubd']
    # Classic YAML is handled by the native engine, even with no Python launcher.
    env = {**os.environ, 'TREX_PYTHON': 'not-a-python-interpreter'}
    ports.write_text(yaml.safe_dump([cfg]))
    profile = path.with_name('STF profile.yaml')
    capture = path.with_name('STF packets.pcap')
    dns, = yaml.safe_load((SCRIPTS / 'cap2/dns.yaml').read_text())
    template, = dns['cap_info']

    def refuse(error, entry=None, *args, **changes):
        item = {**template, **(entry or {})}
        profile.write_text(yaml.safe_dump([{**dns, 'cap_info': [item], **changes}]))
        run_batch([*base, '-f', str(profile), *args], SCRIPTS, error=error, env=env)

    refuse('positive duration', duration=0)
    refuse('nonempty cap_info', cap_info=[])
    refuse('Generator definition missing', generator={'distribution': 'seq', 'clients_start': '16.0.0.1'})
    refuse('six words', src_ipv6=[1])
    refuse('positive cps', {'cps': 0})
    refuse('nonnegative ipg', {'ipg': -1})
    refuse('does not exist', {'name': str(capture)})
    refuse('Unknown STF plugin_id', {'plugin_id': 256})
    refuse('requires dyn_pyload', {'plugin_id': 3})
    refuse('without a separate plugin_id', {'dyn_pyload': []})
    run_batch([*base, '-f', 'cap2/http_simple.yaml', '--ipv6'], SCRIPTS, 'requires port_mtu of at least 1520')
    run_batch([*base, '-f', 'cap2/dyn_pyld1.yaml', '--ipv6'], SCRIPTS, 'plugins require IPv4')
    pcap = (SCRIPTS / 'cap2/dns.pcap').read_bytes()
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)

    def record(packet, seconds=1, micros=0, missing=0):
        raw = bytes(packet)
        return struct.pack('<4I', seconds, micros, len(raw), len(raw) + missing) + raw

    udp = Ether() / IP() / UDP() / Raw(b'abcdefgh')
    for bad, error in ((pcap[:24], 'is empty'), (pcap[:-1], 'Invalid PCAP record 2'),
                       (pcap + b'\0', 'Invalid PCAP record 3'), (pcap[:20] + b'\0'*4 + pcap[24:], 'Expected Ethernet'),
                       (header + record(udp, micros=1000000), 'Invalid PCAP record 1'),
                       (header + record(udp) + record(udp, seconds=0), 'Timestamp is negative'),
                       (header + record(udp, missing=1), 'Invalid Ethernet frame length'),
                       (header + record(bytes(udp)[:13]), 'Invalid Ethernet frame length'),
                       (header + record(Ether() / IP(ihl=4) / UDP()), 'packet 1 is not supported'),
                       (header + record(Ether() / IP(flags='MF') / UDP()), 'packet 1 is not supported'),
                       (header + record(Ether() / IP() / TCP(dataofs=4)), 'packet 1 is not supported'),
                       (header + record(Ether() / IP() / UDP(len=7)), 'Invalid UDP length'),
                       (header + record(Ether() / IP() / UDP(len=9)), 'Invalid UDP length')):
        capture.write_bytes(bad)
        refuse(error, {'name': str(capture)})
    capture.write_bytes(header + record(Ether() / IPv6(plen=4) / UDP()))
    refuse('packet 1 is not supported', {'name': str(capture)}, '--ipv6')
    capture.write_bytes(header + record(Ether() / IP() / TCP(flags='S')))
    refuse('TCP learning requires a reply', {'name': str(capture)}, '--learn-mode', '3')
    print('PASS: STF YAML, capture, UDP/TCP template and MTU validation before EAL')

    # Only the first byte of the IP payload after the UDP header belongs
    # to this datagram; the rest must never be used for a payload rule.
    dyn, = yaml.safe_load((SCRIPTS / 'cap2/dyn_pyld1.yaml').read_text())
    rule = dict(pkt_id=0, pyld_offset=0, type=1, len=1, mask=0)
    capture.write_bytes(header + record(Ether() / IP() / UDP(len=9) / Raw(b'abcdefgh')))
    refuse('outside packet payload', {'name': str(capture), 'dyn_pyload': [rule]}, generator=dyn['generator'])
    refuse('plugin_id and keep_src_port', {'dyn_pyload': [rule], 'keep_src_port': True})
    refuse('without a separate plugin_id', {'dyn_pyload': [rule], 'plugin_id': 1})
    # Both unaligned edits must survive, including a word ending on the
    # last byte of the UDP datagram.
    offsets = (1, 27)
    dyn['cap_info'][0]['dyn_pyload'] = [{**rule, 'pyld_offset': k} for k in offsets]
    profile.write_text(yaml.safe_dump([dyn]))
    out = run_batch([*base, '-f', str(profile), '-c', '3', '-m', '120', '-d', '0.3', '-v', '7', '--iom', '0'],
                    SCRIPTS, env=env)
    payloads = check_stf_samples(out, {(p, q) for p in range(2) for q in range(3)}, {17})
    if any(payloads[1, q][k:k+4] != b'\0' * 4 for q in range(3) for k in offsets):
        raise RuntimeError('Dynamic payload edit was skipped or overwritten')
    print('PASS: STF dynamic payload bounds and multiple unaligned edits on three workers')

    def invoke(name, *args, workers=3, rate=120, duration=0.4, sample=None, one_way=False,
               tagged_capture=False):
        ports.write_text(yaml.safe_dump([cfg]))
        source = str(profile) if tagged_capture else f'cap2/{name}.yaml'
        cmd = [*base, '-f', source, '-c', str(workers), '-m', str(rate), '--iom', '0', *args]
        if duration is not None:
            cmd += ['-d', str(duration)]
        if sample:
            cmd += ['-v', '7']
        out = run_batch(cmd, SCRIPTS, env=env)
        total = {key: int(val) for key, val in re.findall(r'Total-([\w-]+)\s*:\s*(\d+)', out)}
        counts = re.findall(r'STF pair (\d+) queue (\d+): client_rx=(\d+) server_rx=(\d+)', out)
        expected = {(p, q) for p, iface in enumerate(cfg['interfaces']) if iface != 'dummy'
                    and (not one_way or p % 2) for q in range(workers)}
        actual = {(2 * int(pair) + side, int(q)): int(count)
                  for pair, q, c, s in counts for side, count in enumerate((c, s))}
        if (len(counts) * 2 != workers * len(cfg['interfaces']) or
                {key for key, count in actual.items() if count} != expected or
                not total['tx-pkt'] == total['sw-tx-pkt'] == total['rx-pkt'] == sum(actual.values()) or
                not total['tx-bytes'] == total['tx-sw-bytes'] == total['rx-bytes'] or
                total['pkt-drop'] or total['sw-err'] or 'm_tx_drop ' in out):
            raise RuntimeError(out)
        if '--learn-verify' in args:
            for counter in ('NAT learn errors', 'NAT time out', 'Total NAT active', 'NAT aged flow id'):
                if not re.search(counter + r'\s*:\s*0\b', out):
                    raise RuntimeError(out)
            if not re.search(r'Total NAT opened\s*:\s*[1-9]', out):
                raise RuntimeError(out)
        if '-l' in args and not re.search(r'latency-any-error\s*:\s*OK', out):
            raise RuntimeError(out)
        if '--rx-check' in args:
            checks = dict(re.findall(r'rx_check (Tx|Rx)\s*:\s*(\d+)', out))
            if (not int(checks.get('Tx', 0)) or checks['Tx'] != checks['Rx'] or
                    not re.search(r'rx_check verification\s*:\s*OK', out)):
                raise RuntimeError(out)
        if sample:
            payloads = check_stf_samples(out, expected, sample, '--ipv6' in args,
                                         tagged_capture or 'vlan' in cfg['port_info'][0], '--rx-check' in args)
            if name == 'dhcp_req_ack_plugin':
                for q in range(workers):
                    request, reply = payloads[1, q], payloads[0, q]
                    if (request[16:20] != b'\0' * 4 or request[28:34] != reply[28:34] or
                            reply[16:20] != reply[30:34] or reply[16:20] == b'\0' * 4):
                        raise RuntimeError('DHCP client address and MAC disagree')
        print(f'PASS: STF {" ".join((name, *args))}, {len(expected)} RX queues, {total["rx-pkt"]} packets')
        return total['rx-pkt']

    # DNS has one request and one response per flow. Bound both the YAML
    # duration and a CLI override below the old 100 ms cutoff.
    if not 4 <= invoke('dns', workers=1, duration=0.05, sample={17}) <= 16:
        raise RuntimeError('STF subsecond override ignored')
    if not 20 <= invoke('http_simple', duration=None, sample={6}) <= 2000:
        raise RuntimeError('STF YAML duration ignored')
    invoke('dns', '--learn-verify', '--rx-check', '1', sample={17})
    invoke('http_simple', '--learn-mode', '1', '--learn-verify', sample={6})
    invoke('dyn_pyld1', sample={17})
    invoke('dhcp_req_ack_plugin', '--nc', sample={17})
    invoke('http_plugin', '--nc', sample={6})
    invoke('rtsp_short1', '--nc', sample={6})
    invoke('sip_short1', '--nc', rate=72, duration=0.5, sample={17})
    invoke('ipv6', '--ipv6', '--nc', rate=5, sample={17}, one_way=True)
    # Tags already in a capture shift both the EtherType to convert and
    # the IP header where RX-check options are inserted.
    packets = rdpcap(str(SCRIPTS / template['name']))
    capture.write_bytes(header + b''.join(
        record(Ether(src=p.src, dst=p.dst) / Dot1Q(vlan=150 + n) / p[IP], micros=n * 10000)
        for n, p in enumerate(packets)))
    profile.write_text(yaml.safe_dump([{**dns, 'cap_info': [{**template, 'name': str(capture)}]}]))
    invoke('tagged DNS', '--rx-check', '1', sample={17}, tagged_capture=True)
    invoke('tagged DNS', '--ipv6', '--rx-check', '1', sample={17}, tagged_capture=True)
    check_stf_backpressure(base, ports, cfg)
    cfg.update(port_mtu=4070, rx_desc=16, tx_desc=16)
    invoke('http_simple', '--ipv6', '--rx-check', '1', sample={6})
    invoke('nat_test', '--nc', rate=1)
    for i, entry in enumerate(cfg['port_info']):
        entry['vlan'] = 150 + i
    invoke('dns', '--ipv6', '--rx-check', '1', '-l', '40', '--l-pkt-mode', '1', sample={17, 1})
    invoke('dns', '--learn-verify', '--rx-check', '1', '-l', '50', '-k', '1')
    interrupt_batch([*base, '-f', 'cap2/dns.yaml', '-c', '3', '-m', '500', '-d', '60', '--iom', '1',
                     '--learn-verify', '-l', '50', '--rx-check', '1'], SCRIPTS, 'STF')
    cfg, = yaml.safe_load(path.read_text())
    add_second_pair(cfg)
    cfg['platform'] = worker_map([5, 2], [4, 3])
    invoke('dns', workers=2, sample={17})
    cfg['interfaces'] = [cfg['interfaces'][0], 'dummy', 'dummy', cfg['interfaces'][1]]
    cfg['port_info'] = [cfg['port_info'][0], {}, {}, cfg['port_info'][1]]
    invoke('dns', workers=2, sample={17})


def run(path, rpc, pub, shutdown, cfg, workers=1, astf=False, pressure=None):
    path.write_text(yaml.safe_dump([cfg]))
    mtu = cfg['port_mtu']
    port_count = len(cfg['interfaces'])
    pcap = cfg['interfaces'][0].startswith('--vdev=net_pcap')
    driver = 'net_pcap' if pcap else 'net_thunderbolt'
    keyboard = shutdown == 'Ctrl+C'
    no_key = shutdown == 'SIGINT'
    command = [str(SCRIPTS / 't-rex-64'), '-i', '--software', '-c', str(workers),
               '--cfg', path.name, '--iom', '0']
    if astf:
        command.append('--astf')
    if pressure == 'drop':
        command.append('--queue-drop')
    if no_key:
        command.append('--no-key')
    with tempfile.TemporaryFile(mode='w+') as log, terminal() as (master, slave):
        original = termios.tcgetattr(slave)
        server = subprocess.Popen(command, cwd=path.parent, stdout=log, stderr=subprocess.STDOUT,
                                  stdin=slave if keyboard or no_key else subprocess.DEVNULL)
        try:
            wait_for_server(server, rpc, pub)
            if no_key and termios.tcgetattr(slave) != original:
                raise RuntimeError('--no-key changed terminal settings')
            client_type = ASTFClient if astf else STLClient
            client = client_type(server=LOCAL, sync_port=rpc, async_port=pub)
            client.connect()
            try:
                info = client.get_port_info()
                if len(info) != port_count or any(port['driver'] != driver or port['link'] != 'UP' for port in info):
                    raise RuntimeError(f'Expected {port_count} connected {driver} ports')
                for port in info:
                    device = re.search(r',dev=(loop_[^,]+)', cfg['interfaces'][port['index']])
                    assert port.get('loop_device') == (device.group(1) if device else None)
                if pcap:
                    check_pcap_bursts(client, port_count, workers)
                elif pressure:
                    client.acquire(ports=list(range(port_count)), force=False)
                    check_multi_queue(client, workers, port_count, pressure)
                elif astf:
                    check_astf(client, rpc, pub, workers, mtu)
                    if shutdown == 'SIGTERM':
                        # Leave a running profile on shallow queues for shutdown.
                        client.load_profile(str(SCRIPTS / 'astf/http_simple.py'))
                        client.clear_stats()
                        client.start(mult=1000)
                        wait_for_packets(client, [1] * port_count)
                else:
                    with tempfile.TemporaryDirectory() as home:
                        check_console(rpc, pub, home, keyboard)
                    check_bursts(client, port_count)
                    if workers > 1:
                        check_multi_queue(client, workers, port_count)
                    if shutdown == 'RPC':
                        check_flow_stats(client)
                    check_capture(client)
                    # VM sequence checks require ordered delivery on a single queue.
                    if workers == 1:
                        if shutdown == 'RPC':
                            check_random_vm(client)
                        check_vm(client, mtu)
                client.release()
                if shutdown == 'RPC':
                    client.server_shutdown()
            finally:
                client.disconnect(stop_traffic=False, release_ports=False)
            if keyboard:
                os.write(master, b'\x03')
            elif shutdown != 'RPC':
                server.send_signal(getattr(signal, shutdown))
            if server.wait(timeout=10) != 0:
                raise RuntimeError(f'Server returned {server.returncode}')
            if keyboard or no_key:
                restored = termios.tcgetattr(slave)
                restored[3] &= ~termios.PENDIN  # Darwin sets this when re-entering canonical mode.
                if original != restored or fcntl.fcntl(log, fcntl.F_GETFL) & os.O_NONBLOCK:
                    raise RuntimeError('Engine left terminal or output flags changed')
            log.seek(0)
            output = log.read()
            if 'All cores stopped' not in output or 'Cannot convert to kevent' in output:
                raise RuntimeError('Incomplete engine or EAL shutdown')
            if mtu == 9000 and 'Adjusted queue depths to common limits: 512 RX, 512 TX' not in output:
                raise RuntimeError('Expected both loopback queues to be clamped to 512')
            print(f'PASS: clean {shutdown} shutdown')
        except BaseException:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pcap-scale', type=int, nargs=2, metavar=('PORTS', 'WORKERS'),
                        help='only test file-backed STL, STF and ASTF at the specified port and worker counts')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / 'loopback.yaml'
        if args.pcap_scale:
            check_pcap_scale(path, *args.pcap_scale)
            sys.exit(0)
        rpc, pub = make_config(path)
        interrupt_startup(path)
        check_cli(path)
        check_diagnostics(path)
        check_pcap(path)
        check_latency(path)
        check_stf(path)
        check_batch(path)
        baseline = path.read_text()
        for method in ('RPC', 'SIGINT', 'Ctrl+C', 'SIGTERM'):
            cfg, = yaml.safe_load(baseline)
            if method == 'SIGINT':
                add_second_pair(cfg)
                cfg['platform'] = worker_map([2], [3])
            elif method == 'Ctrl+C':
                cfg.update(rx_desc=500, tx_desc=500)  # legal non-power-of-two PMD depths
            elif method == 'SIGTERM':
                cfg.update(port_mtu=9000, rx_desc=1024, tx_desc=1024)
            run(path, rpc, pub, method, cfg)
        for workers in (2, 3):
            cfg, = yaml.safe_load(baseline)
            cfg.update(port_mtu=4070, rx_desc=16, tx_desc=16)
            if workers == 2:
                add_second_pair(cfg)
                cfg['platform'] = worker_map([5, 2], [4, 3])
            run(path, rpc, pub, 'RPC', cfg, workers)
        cfg, = yaml.safe_load(baseline)
        cfg.update(rx_desc=16, tx_desc=16, interfaces=[v + ',pack=0' for v in cfg['interfaces']])
        for policy in ('retry', 'drop'):
            run(path, rpc, pub, 'RPC', cfg, 3, pressure=policy)
        for workers in (1, 2, 3):
            cfg, = yaml.safe_load(baseline)
            depth = 500 if workers == 3 else 16
            cfg.update(rx_desc=depth, tx_desc=depth)
            if workers == 2:
                add_second_pair(cfg)
                cfg.update(port_mtu=1280, platform=worker_map([5, 2], [4, 3]))
            run(path, rpc, pub, 'SIGTERM' if workers == 2 else 'RPC', cfg, workers, astf=True)
