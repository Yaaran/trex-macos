"""Integration checks for the optional macOS tools, on private loopback only."""

import argparse
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import yaml

from smoke import LOCAL, SCRIPTS, make_config, rdpcap, wait_for_packets, wait_for_server, STLClient, TCP, UDP
from trex_cfg import advisory, configuration, registry_ports


def command(*cmd, env=None, fail=False, timeout=30):
    result = subprocess.run(cmd, cwd=SCRIPTS, capture_output=True, text=True,
                            env=env, stdin=subprocess.DEVNULL, timeout=timeout)
    if (result.returncode != 0) != fail or result.returncode < 0:
        raise RuntimeError(f'{cmd}: {result.returncode}\n{result.stdout}\n{result.stderr}')
    # EAL and the launcher may split failure diagnostics between both streams.
    return result.stdout + result.stderr if fail else result.stdout


def simulator(path):
    for debug in (True, False):
        opt = [] if debug else ['-r']
        pcap = path / f'stl {debug}.pcap'
        command('./stl-sim', '-f', 'stl/udp_1pkt.py', *opt, '-c', '3', '-l', '64', '-o', pcap)
        pkts = rdpcap(str(pcap))
        assert len(pkts) == 64 and all(UDP in p for p in pkts)
        assert list(p.time for p in pkts) == sorted(p.time for p in pkts)
        base = path / f'astf {debug}'
        command('./astf-sim', '-f', 'astf/http_simple.py', *opt, '--pcap', '-o', base)
        for side in ('c', 's'):
            pkts = rdpcap(f'{base}_{side}.pcap')
            assert len(pkts) > 5 and all(TCP in p for p in pkts)
        dns = path / f'dns {debug}.pcap'
        command('./bp-sim', *(['--debug'] if debug else []), '-f', 'cap2/dns.yaml',
                '--pcap', '-d', '0.5', '-o', dns)
        pkts = rdpcap(str(dns))
        assert pkts and all(UDP in p for p in pkts)
        print(f'PASS: {"debug" if debug else "release"} bp-sim, STL multicore merge and ASTF HTTP')
    full = path / 'full astf.pcap'
    command('./astf-sim', '-f', 'astf/http_simple.py', '-r', '--pcap', '--full', '-d', '1', '-o', full)
    assert any(TCP in p for p in rdpcap(str(full)))
    command('./stl-sim', '-f', 'stl/udp_1pkt.py', '-p', path, '-l', '1', fail=True)
    print('PASS: full ASTF batch simulation and missing simulator error propagation')


def sdk(path):
    """Use disposable headers, library names and a real Ninja dependency log."""
    import build
    from unittest import TestCase
    from unittest.mock import patch

    check = TestCase()
    path = path.resolve()
    package, source, split = (path / name for name in ('installed SDK', 'realmlx5', 'split'))
    devx, dr = 'librealmlx5devx.a', 'librealmlx5dr.a'
    layouts = {
        package: (package / 'include', [package / 'lib' / lib for lib in (devx, dr)]),
        source: (source / 'lib/devx/include', [source / 'build' / lib for lib in (devx, dr)]),
        split: (split / 'realmlx5-devx/include',
                [split / 'realmlx5-devx/build' / devx, split / 'realmlx5-dr/build' / dr]),
    }
    for root, (include, libs) in layouts.items():
        for item in [include / build.MLX5_HEADER, *libs]:
            item.parent.mkdir(parents=True, exist_ok=True)
            item.touch()
        with patch.dict(os.environ, MLX5_ROOT=str(root)):
            assert build.mlx5_sdk() == (include, libs)
            flags, search = build.mlx5_options(include, libs)
            assert flags == ['-I' + str(include)] and len(search) == (2 if root == split else 1)
    roots = tuple(path / p.name for p in build.MLX5_SOURCES)
    old = path / 'MCDMA'
    assert roots == (source, old)
    with patch.object(build, 'MLX5_SOURCES', roots), patch.object(build, 'MLX5_ROOTS', roots), \
            patch.dict(os.environ, PATH=''):
        os.environ.pop('MLX5_ROOT', None)
        old_flags = (['-I' + str(old / 'lib/devx/include')], ['-L' + str(old / 'build')])
        assert build.mlx5_options(*build.mlx5_paths(old)) == old_flags
        assert build.mlx5_sdk() == layouts[source]
        old.symlink_to(source, target_is_directory=True)
        assert build.mlx5_sdk() == layouts[source]
    if shutil.which('pkg-config'):
        with patch.dict(os.environ, PKG_CONFIG_PATH='', PKG_CONFIG_LIBDIR=str(path)), \
                patch.object(build, 'MLX5_ROOTS', (source, split)):
            os.environ.pop('MLX5_ROOT', None)
            for name in ('realmlx5-devx', 'realmlx5-dr'):
                pc = path / (name + '.pc')
                pc.write_text(f'prefix={package}\nName: {name}\nDescription: test\nVersion: 1.0\n')
            assert build.mlx5_sdk() == layouts[package]
            pc.write_text(pc.read_text().replace('Version: 1.0', 'Version: 2.0'))
            with check.assertRaisesRegex(SystemExit, 'Mismatched'):
                build.mlx5_sdk()
    with patch.object(build, 'MLX5_ROOTS', tuple(layouts)), patch.dict(os.environ, PATH=''):
        os.environ.pop('MLX5_ROOT', None)
        assert build.mlx5_sdk() == layouts[package]
        (package / 'lib' / dr).unlink()
        assert build.mlx5_sdk() == layouts[source]
        (source / 'build' / devx).unlink()
        assert build.mlx5_sdk() == layouts[split]
        os.environ['MLX5_ROOT'] = str(package)
        with check.assertRaisesRegex(SystemExit, dr):
            build.mlx5_sdk()
    print('PASS: installed, unified and split realmlx5 SDKs, explicit roots and incomplete libraries')

    (path / 'darwin').mkdir()
    (path / 'darwin/mlx5_glue.c').write_text('#include <realmlx5_devx_shim.h>\n')
    (path / 'build.ninja').write_text(
        "rule cc\n  command = clang -I'installed SDK/include' -MD -MF $out.d -c $in -o $out\n"
        "  depfile = $out.d\n  deps = gcc\nbuild glue.o: cc darwin/mlx5_glue.c\n")
    subprocess.run(['ninja'], cwd=path, check=True, capture_output=True)
    database = subprocess.check_output(['ninja', '-t', 'compdb'], cwd=path)
    (path / 'compile_commands.json').write_bytes(database)
    with patch.object(build, 'DPDK', path):
        build.check_mlx5_header(package / 'include')
        with check.assertRaisesRegex(SystemExit, 'DPDK used'):
            build.check_mlx5_header(layouts[split][0])
        newer = (path / 'glue.o').stat().st_mtime + 5
        os.utime(package / 'include' / build.MLX5_HEADER, (newer, newer))
        with check.assertRaisesRegex(SystemExit, 'Cannot verify'):
            build.check_mlx5_header(package / 'include')
        (path / '.ninja_deps').unlink()
        with check.assertRaisesRegex(SystemExit, 'Cannot verify'):
            build.check_mlx5_header(package / 'include')
    print('PASS: matching, mismatched, outdated and missing Ninja header dependencies')

    # Meson escapes spaces in its uninstalled pkg-config metadata. Check an
    # explicit checkout before even running Ninja on a cached DPDK build.
    pc = path / 'meson-uninstalled/libdpdk-uninstalled.pc'
    pc.parent.mkdir()
    pc.write_text('srcdir=' + str(package).replace(' ', '\\ ') + '\n')
    with patch.object(build, 'DPDK', path), patch.object(build, 'DPDK_SOURCE', source), \
            patch.dict(os.environ, DPDK_SOURCE=str(source), DPDK_BUILD=str(path)), \
            patch.object(build.subprocess, 'run') as run:
        with check.assertRaisesRegex(SystemExit, 'was configured from'):
            build.build_dpdk([], *layouts[source])
        run.assert_not_called()
        os.environ.pop('DPDK_SOURCE')
        assert build.dpdk_metadata()[0] == str(package)
        os.environ.pop('DPDK_BUILD')
        with check.assertRaisesRegex(SystemExit, 'was configured from'):
            build.dpdk_metadata()
        with patch.object(build, 'DPDK_SOURCE', package):
            assert build.dpdk_metadata()[0] == str(package)
    print('PASS: cached DPDK source selection, escaped paths and refusal before rebuild')


def config(path):
    pci = {'IOObjectClass': 'IOPCIDevice', 'pcidebug': '45:0:0',
           'vendor-id': b'\x86\x80', 'device-id': b'\x02\x55'}
    root = {'IORegistryEntryName': 'apciec0', 'IORegistryEntryChildren': [pci]}
    assert not registry_ports(root)
    pci['IORegistryEntryChildren'] = [{'IORegistryEntryName': 'PCIPass'}]
    devices = registry_ports(root)
    slot = '00c0:2d:00.0'
    intel = devices[slot]
    assert intel['PMD'] == 'igc' and intel['MAC'] is None and intel['Interface'] is None
    assert intel['PCIPassClientEntries'] == 0 and not advisory(intel)
    args = argparse.Namespace(create=[slot], loopback=False, exclusive=False, src_macs=[],
                              dest_macs=['02:01:02:03:04:05'], workers=4, mtu=1500,
                              rx_desc=509, tx_desc=511)
    text = configuration(args, devices)
    cfg, = yaml.safe_load(text)
    assert cfg['interfaces'] == [slot, 'dummy'] and 'dpdk_devargs' not in cfg
    assert cfg['port_info'][0] == {'dest_mac': args.dest_macs[0]}
    file = path / 'pcipass.yaml'
    file.write_text(text)
    check = command('./trex-cfg', '--cfg', file)
    assert check.count(' -a ') == 1 and ' -a ' + slot in check and '--vdev' not in check
    client = {'IORegistryEntryName': 'PCIPassUserClient', 'IOUserClass': 'PCIPassUserClient'}
    pci['IORegistryEntryChildren'][0]['IORegistryEntryChildren'] = [
        client, {'IOUserClass': 'PCIPassUserClient'}, {'IORegistryEntryName': 'OtherClient'}]
    pci['IORegistryEntryChildren'].append(client)  # outside the PCIPass service
    devices = registry_ports(root)
    assert devices[slot]['PCIPassClientEntries'] == 2
    assert 'verify ownership' in advisory(devices[slot])
    assert configuration(args, devices) == text
    print('PASS: PCIPass client diagnostics preserve offline configuration')

    # Both Apple drivers put a Skywalk controller between DriverKit and BSD.
    # The controller repeats the MAC and can hide which driver owns the port.
    mac = bytes.fromhex('020102030406')
    skywalk = {'IOObjectClass': 'IOSkywalkLegacyEthernet', 'IOMACAddress': mac,
               'IORegistryEntryChildren': [{'BSD Name': 'en99'}]}
    driver = {'IOObjectClass': 'IOUserNetworkEthernet', 'IOMACAddress': mac,
              'IORegistryEntryChildren': [skywalk]}
    nic = {'IOObjectClass': 'IOPCIDevice', 'pcidebug': '1:0:0',
           'IORegistryEntryChildren': [driver]}
    args.create = ['en99']
    for vendor, device, suffix, required in (
            (0x8086, 0x5502, 'E1000', 'PCIPass'), (0x15b3, 0x1019, 'MLX5', 'realmlx5')):
        nic['vendor-id'] = vendor.to_bytes(2, 'little')
        nic['device-id'] = device.to_bytes(2, 'little')
        bundle = 'com.apple.DriverKit-AppleEthernet' + suffix
        driver['CFBundleIdentifier'] = bundle
        ports = registry_ports(nic)
        assert ports['en99']['Driver'] == bundle and ports['en99']['PMD'] is None
        try:
            configuration(args, ports)
        except ValueError as exc:
            assert bundle in str(exc) and required in str(exc), exc
        else:
            raise RuntimeError(f'Accepted {bundle} for direct PCI access')
    nic['IORegistryEntryChildren'] = [{'IOObjectClass': 'OtherMLX5Driver', 'IOMACAddress': mac,
                                       'IORegistryEntryChildren': [{'BSD Name': 'en99'}]}]
    assert registry_ports(nic)['en99']['PMD'] is None
    native = {'IOObjectClass': 'RealMLX5CX5Native', 'IOMACAddress': mac,
              'IORegistryEntryChildren': [skywalk]}
    nic['IORegistryEntryChildren'] = [native]
    devices.update(registry_ports(nic))
    assert devices['en99']['PMD'] == 'mlx5' and devices['en99']['MAC'] == mac.hex(':')
    assert 'Quarantined' not in devices['en99']
    print('PASS: DriverKit, realmlx5 and PCIPass discovery and binding diagnostics')

    native['RealMLX5Quarantined'] = True
    ports = registry_ports(nic)
    assert ports['en99']['Quarantined'] is True and ports['en99']['PMD'] is None
    for name in ('en99', '0000:01:00.0'):
        args.create = [name]
        try:
            configuration(args, ports)
        except ValueError as exc:
            assert 'en99 is quarantined by RealMLX5CX5Native' in str(exc), exc
        else:
            raise RuntimeError(f'Accepted quarantined port {name}')
    native['RealMLX5Quarantined'] = False
    devices.update(registry_ports(nic))
    assert devices['en99']['Quarantined'] is False and devices['en99']['PMD'] == 'mlx5'
    print('PASS: realmlx5 quarantine, BSD and PCI diagnostics and recovery')

    args.create = [slot, 'en99']
    args.dest_macs.append('02:01:02:03:04:07')
    for index in (1, 0):
        text = configuration(args, devices)
        cfg, = yaml.safe_load(text)
        assert 'dpdk_devargs' not in cfg and 'src_mac' not in cfg['port_info'][1 - index]
        assert cfg['port_info'][index]['src_mac'].startswith('02:')
        assert cfg['interfaces'][index] == '0000:01:00.0,share_port=1'
        assert cfg['interfaces'][1 - index] == slot
        file.write_text(text)
        check = command('./trex-cfg', '--cfg', file)
        assert check.count(' -a ') == 2 and check.count('share_port=1') == 1, check
        assert ' -a 0000:01:00.0,share_port=1,mprq_en=0' in check and f' -a {slot},' not in check
        assert f'Port {index}: 0000:01:00.0\n' in check and f'Port {1 - index}: {slot}\n' in check
        args.create.reverse()
        args.dest_macs.reverse()
    args.exclusive = True
    cfg, = yaml.safe_load(configuration(args, devices))
    assert cfg['interfaces'] == [slot, '0000:01:00.0'] and 'dpdk_devargs' not in cfg
    pci['device-id'] = b'\xff\xff'
    assert not registry_ports(root)
    file = path / 'two ports.yaml'
    command('./trex-cfg', '--loopback', '--workers', '3', '-o', file)
    assert '--no-pci' in command('./trex-cfg', '--cfg', file)
    command('./trex-cfg', '--loopback', '-o', file, fail=True)
    assert yaml.safe_load(file.read_text())[0]['c'] == 3
    output = path / 'queue 1.pcap'
    streams = [f'net_pcap8,tx_pcap={output}', 'net_pcap3,rx_pcap=cap2/dns.pcap']
    cfg, = yaml.safe_load(command('./trex-cfg', '-c', *streams))
    assert cfg['interfaces'] == ['--vdev=' + s for s in streams]
    for port, info in enumerate(cfg['port_info']):
        assert info['src_mac'].startswith('02:') and info['dest_mac'] == cfg['port_info'][port ^ 1]['src_mac']
    command('./trex-cfg', '-c', *streams, '--workers', '2', fail=True)
    command('./trex-cfg', '-c', streams[0], f'net_pcap3,tx_pcap={output}', fail=True)
    assert not output.exists()
    print('PASS: PCAP YAML generation, paired MACs and offline stream validation')
    devices = json.loads(command('./trex-cfg', '-s', '--json'))
    for pmd in ('mlx5', 'thunderbolt', 'igc'):
        ports = [row for row in devices.values() if row['PMD'] == pmd]
        if not ports:
            continue
        port = ports[0]
        name = port.get('RDMA') or port['Slot']
        assert (port['Interface'] or name) in command('./t-rex-64', '--dump-interfaces', name)
        cfg, = yaml.safe_load(command('./trex-cfg', '-c', name, '--dest-macs', '02:01:02:03:04:05'))
        assert name in cfg['interfaces'][0] and cfg['interfaces'][1] == 'dummy'
        if pmd == 'mlx5':
            assert cfg['dpdk_devargs'] == ['share_port=1']
            assert cfg['port_info'][0]['src_mac'] != port['MAC']
        if pmd == 'igc':
            assert 'dpdk_devargs' not in cfg and 'src_mac' not in cfg['port_info'][0]
            command('./trex-cfg', '-c', name, fail=True)
    command('./trex-cfg', '-c', 'unavailable', fail=True)
    print(f'PASS: {len(devices)} local interfaces, offline maps and YAML creation')


@contextmanager
def server(cfg, env, *flags):
    with tempfile.TemporaryFile('w+') as log:
        proc = subprocess.Popen(['./t-rex-64', '-i', '--cfg', cfg, '--no-key', '--iom', '0', *flags],
                                cwd=SCRIPTS, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
            if proc.returncode:
                log.seek(0)
                raise RuntimeError(log.read())


def local_ports(count, exclude=()):
    for _ in range(50):
        sockets = [socket.socket() for _ in range(count)]
        try:
            # Darwin can assign adjacent ephemeral ports to another
            # process between this check and service startup.
            base = 16000 + secrets.randbelow(32000)
            if any(p in range(base, base + count) for p in exclude):
                continue
            for i, sock in enumerate(sockets):
                sock.bind((LOCAL, base + i))
            return base
        except OSError:
            continue
        finally:
            for sock in sockets:
                sock.close()
    raise RuntimeError('No free local ports')


def wait_for_services(proc, ports, child_count=2):
    # Verify socket ownership before connecting to any local service.
    expected = {f'n{LOCAL}:{port}' for port in ports}
    deadline = time.monotonic() + 15
    while proc.poll() is None and time.monotonic() < deadline:
        if child_count:
            children = subprocess.run(['pgrep', '-P', str(proc.pid)], capture_output=True, text=True)
            pids = children.stdout.split()
        else:
            pids = [str(proc.pid)]
        if not child_count or len(pids) == child_count:
            info = subprocess.run(['lsof', '-nPa', '-p', ','.join(pids), '-iTCP', '-sTCP:LISTEN', '-Fn'],
                                  capture_output=True, text=True, timeout=5)
            if {line for line in info.stdout.splitlines() if line.startswith('n')} == expected:
                return
        time.sleep(.1)
    raise RuntimeError(f'Expected local listeners did not become ready: {ports}')


def check_closed(ports):
    for p in ports:
        with socket.socket() as sock:
            assert sock.connect_ex((LOCAL, p)) != 0, f'Stale listener on {p}'


def check_stats_errors(client):
    from unittest.mock import patch
    from trex.common.trex_exceptions import TRexError
    from trex.common.trex_types import RC_ERR, RC_OK

    def expect_failure(read, error):
        try:
            read()
        except TRexError as exc:
            assert error in str(exc), exc
        else:
            raise RuntimeError('Displayed stale statistics after a failed refresh')

    rpc = client.conn.rpc
    names = list(client.get_xstats(0))
    assert names and client.get_util_stats()
    message = 'counter read failed'
    transmit = rpc.transmit

    def fail_stats(method_name, *args, **kwargs):
        # The subscriber uses the same RPC client for get_async_events.
        if method_name in ('get_port_xstats_values', 'get_utilization'):
            return RC_ERR(message)
        return transmit(method_name, *args, **kwargs)

    with patch.object(rpc, 'transmit', fail_stats):
        expect_failure(lambda: client.get_xstats(0), message)
        assert client.conn.barrier()
        expect_failure(client.get_util_stats, message)

    # A failed or incomplete batch must leave the first port's sample intact.
    stats = client.get_port(0).get_xstats()
    sample = stats.latest_stats
    for partial in (True, False):
        replies = RC_OK({'xstats_values': [123] * len(names)})
        if partial:
            replies.add(RC_ERR(message))
        with patch.object(rpc, 'transmit_batch', return_value=replies):
            expect_failure(lambda: client._show_port_xstats([0, 1], True),
                           message if partial else 'Expected 2 statistics replies')
        assert stats.latest_stats is sample
    assert list(client.get_xstats(0)) == names and client.get_util_stats()

    # The ordinary counters use separate RPCs for global and per-port data.
    # A failure on the last port must also preserve the earlier baselines.
    client.get_stats(ports=[0, 1])
    counters = [client.global_stats, client.get_port(0).get_stats()]
    prior = [(s.latest_stats, s.reference_stats) for s in counters]
    replies = RC_OK({})
    replies.add(RC_OK({}))
    replies.add(RC_ERR('Cannot read statistics for port 1'))
    with patch.object(rpc, 'transmit_batch', return_value=replies):
        expect_failure(lambda: client.get_stats(ports=[0, 1]), 'statistics for port 1')
        expect_failure(lambda: client.clear_stats(ports=[0, 1], clear_xstats=False),
                       'statistics for port 1')
    for s, (sample, baseline) in zip(counters, prior):
        assert s.latest_stats is sample and s.reference_stats is baseline
    assert 'total' in client.get_stats(ports=[0, 1])
    print('PASS: failed statistics reads, incomplete batches and successful refresh after recovery')


def console(path):
    file = path / 'console.yaml'
    env = dict(os.environ, HOME=str(path))
    for option, value in (('--timeout', '0'), ('--timeout', '2147484'), ('-p', '65536'),
                          ('--async_port', '0'), ('--emu-server-port', '-1')):
        command('./trex-console', option, value, fail=True, timeout=5)
    for period in (0, 1):
        rpc, pub = make_config(file)
        cfg, = yaml.safe_load(file.read_text())
        cfg['port_info'][0].update(ip='192.0.2.5', default_gw='192.0.2.6', dest_mac='02:bb:bb:11:22:33')
        file.write_text(yaml.safe_dump([cfg]))
        args = ['./trex-console', '-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)]
        with server(file, env, '--arp-refresh-period', str(period)) as proc:
            wait_for_server(proc, rpc, pub)
            client = STLClient(server=LOCAL, sync_port=rpc, async_port=pub, username='test-owner')
            client.connect()
            try:
                client.acquire()
                if not period:
                    check_stats_errors(client)
                    assert 'Failed to acquire' in command(*args, '-u', 'test-other', env=env, fail=True)
                    assert client.get_acquired_ports() == [0, 1]
                assert (client.get_port_info([0])[0]['grat_arp'] != 'off') == bool(period)
                client.set_service_mode(enabled=True)
                capture = client.start_capture(rx_ports=[1], bpf_filter='arp', limit=8)
                time.sleep(1.5)
                packets = []
                client.stop_capture(capture['id'], packets)
                assert (1 <= len(packets) <= 2 if period else not packets), packets
                for frame in packets:
                    ip = socket.inet_aton('192.0.2.5')
                    assert frame['binary'][28:32] == frame['binary'][38:42] == ip
            finally:
                client.disconnect()
        check_closed((rpc, pub))
        assert 'Failed to get server response' in command(*args, '--timeout', '1', env=env, fail=True, timeout=9)
    print('PASS: console acquisition conflict and disabled/periodic gratuitous ARP on loopback')
    console_capture(path, file, env)
    rpc, pub = make_config(file)
    with server(file, env, '--astf') as proc:
        wait_for_server(proc, rpc, pub)
        args = ['-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)]
        output = console_script(path, env, args, 'capture -h\ncapture record start --rx 1\ncapture\ncapture clear')
        assert 'usage: capture' in output and 'Active Recorders' in output, output
        commands = ['topo', 'topo load -f astf/udp_topo.py']
        for extension in ('yaml', 'json', 'py'):
            saved = path / f'topology example.1.{extension}'
            commands.extend([f'topo save -f "{saved}"', 'topo clear', f'topo load -f "{saved}"', 'topo show -p 0'])
        output = console_script(path, env, args, '\n'.join([*commands, 'topo resolve', 'topo clear', 'topo']))
        assert output.count('Topology is empty!') == 2 and output.count('Virtual interfaces') == 3, output
        assert output.count('12:12:12:12:12:12') == 3 and 'uploading to server' in output, output
        for name, contents in [('malformed.json', '{'), ('malformed.yaml', 'gws: ['), ('invalid.yaml', 'vifs: {}')]:
            bad = path / name
            bad.write_text(contents)
            console_script(path, env, args, f'topo load -f "{bad}"\ntopo resolve', error_line=1)
        unsupported = path / 'unsupported.format'
        console_script(path, env, args, f'topo save -f "{unsupported}"\ntopo clear', error_line=1)
        assert not unsupported.exists()
    check_closed((rpc, pub))
    print('PASS: ASTF console topology display, Python/JSON/YAML round trips, upload and input errors')


def console_script(path, env, args, commands, *, error_line=None, follow_up='', cwd=SCRIPTS):
    script = path / 'commands with spaces.txt'
    script.write_text(commands + '\n')
    result = subprocess.run([SCRIPTS / 'trex-console', *args, '--batch', script], input=follow_up, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=cwd, timeout=25)
    output = result.stdout
    assert result.returncode == (1 if error_line else 0) and 'Traceback' not in output, output
    assert ('[Done]' in output) == (error_line is None), output
    if error_line:
        assert f'{script}:{error_line}:' in output and f'Executing line {error_line + 1} ' not in output, output
    return output


def console_capture(path, file, env):
    from trex.console.trex_console import ConsoleLogger

    rpc, pub = make_config(file)
    args = ['-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)]
    start = 'start -p 0 -f stl/udp_1pkt_simple_burst.py'
    match = '--rx 1 -f "udp and dst port 12"'
    with server(file, env) as proc:
        wait_for_server(proc, rpc, pub)
        client = STLClient(server=LOCAL, sync_port=rpc, async_port=pub,
                           logger=ConsoleLogger(), verbose_level='error')
        client.connect()
        try:
            # A buffered recorder survives disconnect. Wait for RX before
            # stopping it in a second batch, using a relative output path.
            console_script(path, env, args, f'capture record start {match}\n{start}')
            wait_for_packets(client, (0, 1))
            capture_id, = client.get_capture_status()
            saved = path / 'one packet.pcap'
            output = console_script(path, env, args, f'capture show\ncapture record stop --id {capture_id} '
                                    f'-o "{saved.name}"', cwd=path)
            assert 'Active Recorders' in output and 'udp and dst port 12' in output, output
            packet, = rdpcap(str(saved))
            assert packet[UDP].dport == 12 and not client.get_capture_status()
            print('PASS: batch BPF recording across consoles, relative PCAP filename with spaces')

            console_script(path, env, args, f'capture record start {match} -s 45\n{start}')
            row = wait_for_capture(client, proc, 1)
            assert row['bytes'] == row['snaplen'] == 45, row
            target = path / 'short record.pcap'
            console_script(path, env, args, f'capture record stop --id {row["id"]} -o "{target}"')
            truncated, = rdpcap(str(target))
            assert bytes(truncated) == bytes(packet)[:45] and truncated.wirelen == len(packet)
            print('PASS: buffered snapshot and original wire length across console sessions')

            for fmt in ('pcap', 'pcapng'):
                target = path / f'live capture.{fmt}'
                script = path / 'monitor.txt'
                script.write_text(f'capture monitor start {match} --snaplen 45 -o "{target}"\n{start}\n')
                with subprocess.Popen(['./trex-console', *args, '--batch', script], env=env, cwd=SCRIPTS,
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                      text=True) as monitor:
                    try:
                        row = wait_for_capture(client, monitor, 1)
                        assert row['format'] == fmt and row['endpoint'].startswith(f'tcp://{LOCAL}:'), row
                        stream_port = int(row['endpoint'].rsplit(':', 1)[1])
                        wait_for_services(monitor, [stream_port], child_count=0)
                        stop = 'capture monitor stop\n' if fmt == 'pcap' else ''
                        output = monitor.communicate(f'capture show\n{stop}quit\n', timeout=8)[0]
                        assert monitor.returncode == 0 and 'Active Monitor' in output and '[FAILED]' not in output, output
                    finally:
                        if monitor.poll() is None:
                            monitor.kill()
                check_closed([stream_port])
                assert not client.get_capture_status()
                truncated, = rdpcap(str(target))
                assert bytes(truncated) == bytes(packet)[:45] and truncated.wirelen == len(packet)
                data = target.read_bytes()
                assert len(data) == row['stream_bytes']
                snap = 16 if fmt == 'pcap' else int.from_bytes(data[4:8], 'little') + 12
                assert int.from_bytes(data[snap:snap + 4], 'little') == 45
                if fmt == 'pcapng':
                    assert bytes(truncated) + b'\0\0\0' in data
            print('PASS: loopback PCAP and PCAPNG monitors, snap length, wire length, final block and socket cleanup')

            original = saved.read_bytes()
            for command in ('record start', f'record stop --id {capture_id}', 'monitor start --rx 1 -o "bad',
                            'record start --rx 1 --limit -1', 'monitor start --rx 1 -s 65536',
                            f'monitor start --rx 1 -o "{saved}" -f "udp and"',
                            f'monitor start --rx 1 -o "{path / "missing/out.pcap"}"'):
                console_script(path, env, args, f'capture {command}\nstats', error_line=1)
            console_script(path, env, args, 'capture monitor start --rx 1\nmissing\nstats', error_line=2)
            assert saved.read_bytes() == original and not client.get_capture_status()
            print('PASS: capture batch errors preserve existing files and remove live monitors')

            capture_files(client, proc, path, env, args, start, bytes(packet))
            console_script(path, env, args, f'capture record start {match} --limit 0\n{start}')
            counter = wait_for_capture(client, proc, 1)
            assert counter['count'] == counter['bytes'] == 0, counter
            client.stop_capture(counter['id'])
            capture_burst(client, proc, path)
        finally:
            client.disconnect()
    check_closed((rpc, pub))
    capture_pipe(bytes(packet))
    capture_rsync(path, saved)
    capture_shutdown(path, file, env, bytes(packet))


def wait_for_capture(client, proc, count):
    deadline = time.monotonic() + 10
    status = {}
    while proc.poll() is None and time.monotonic() < deadline:
        status = client.get_capture_status()
        if status:
            row, = status.values()
            if row['matched'] == count:
                return row
        time.sleep(.01)
    raise RuntimeError(f'Expected {count} capture matches, got {status}')


def capture_files(client, proc, path, env, args, start, packet):
    from unittest.mock import patch
    from trex.common.trex_exceptions import TRexError

    directory = path / 'engine captures'
    directory.mkdir()
    endpoint = f'file:///{directory}/?pcapng'
    console_script(path, env, args, f'capture record start --rx 1 -e "{endpoint}" -s 45\n{start}')
    row = wait_for_capture(client, proc, 1)
    source = Path(row['endpoint'].removeprefix('file:///'))
    assert source.parent == directory and not source.stat().st_mode & 0o077
    stop = f'capture record stop --id {row["id"]}'
    console_script(path, env, args, f'{stop} -o "{path / "missing/copy.pcapng"}"\nstats', error_line=1)
    assert client.get_capture_status()[row['id']]['state'] == 'STOPPED'
    expected = source.read_bytes()
    saved = path / 'local copy.pcapng'
    saved.write_bytes(b'previous')
    # A short copy must not replace a known-good destination or discard
    # the server's temporary original.
    with patch('shutil.copyfile', side_effect=lambda src, dst: Path(dst).write_bytes(expected[:-1])):
        try:
            client.stop_capture(row['id'], output=str(saved))
        except TRexError as exc:
            assert 'Incomplete capture file' in exc.brief(), exc
        else:
            raise AssertionError('Short endpoint copy succeeded')
    assert saved.read_bytes() == b'previous' and source.read_bytes() == expected
    assert not list(path.glob('.trex-*'))
    console_script(path, env, args, f'{stop} -o "{saved.name}"', cwd=path)
    assert saved.read_bytes() == expected and not saved.stat().st_mode & 0o077
    frame, = rdpcap(str(saved))
    assert bytes(frame) == packet[:45] and frame.wirelen == len(packet)
    # Removal runs off the RX core while the engine is still serving RPCs.
    deadline = time.monotonic() + 2
    while source.exists() and time.monotonic() < deadline:
        time.sleep(.01)
    assert not source.exists() and not client.get_capture_status()

    named = directory / 'named file.pcap'
    record = f'capture record start --rx 1 -e "file:///{named}?pcap"'
    console_script(path, env, args, f'{record}\n{start}')
    row = wait_for_capture(client, proc, 1)
    console_script(path, env, args, f'capture record stop --id {row["id"]}')
    console_script(path, env, args, f'{record}\nstats', error_line=1)
    frame, = rdpcap(str(named))
    assert bytes(frame) == packet and not named.stat().st_mode & 0o077
    assert not client.get_capture_status()
    print('PASS: private file endpoints, failed and short copy retries, named file preservation')


def capture_rsync(path, saved):
    """Use the native rsync on both ends with a private local transport."""
    from unittest.mock import patch
    from trex.common.trex_exceptions import TRexError

    shell = path / 'local-rsh'
    shell.write_text('''#!/bin/sh
test "$1" = "-l" && shift 2
test "${1#test@}" = "capture.invalid" || exit 2
shift
test "$1" = "rsync" || exit 2
exec "$@"
''')
    shell.chmod(0o700)
    client = STLClient(server='capture.invalid', username='test')
    src = path / "capture with a ' quote.pcap"
    src.write_bytes(saved.read_bytes())
    endpoint = 'file:///' + str(src)
    dest = path / 'local copy.pcap'
    dest.write_bytes(b'previous')
    size = src.stat().st_size
    with patch.dict(os.environ, RSYNC_RSH=str(shell)):
        for source, length in ((endpoint + '.missing', size), (endpoint, size + 1)):
            try:
                client.endpoint_cb_rsync(dest, length)(source)
            except TRexError:
                pass
            else:
                raise AssertionError('Incomplete remote save was accepted')
            assert dest.read_bytes() == b'previous' and not list(path.glob('.trex-*'))
        client.endpoint_cb_rsync(dest, size)(endpoint)
    assert dest.read_bytes() == src.read_bytes() == saved.read_bytes()
    assert dest.stat().st_mode & 0o777 == 0o600
    print('PASS: rsync file list with spaces and quotes, missing/short transfer preservation and retry')


def capture_shutdown(path, file, env, packet):
    from trex.stl.api import STLPktBuilder, STLStream, STLTXSingleBurst

    rpc, pub = make_config(file)
    directory = path / 'active at shutdown'
    directory.mkdir()
    named = [directory / f'keep.{fmt}' for fmt in ('pcap', 'pcapng')]
    with server(file, env, '-c', '3') as proc:
        wait_for_server(proc, rpc, pub)
        client = STLClient(server=LOCAL, sync_port=rpc, async_port=pub)
        client.connect()
        try:
            client.acquire()
            client.add_streams(STLStream(packet=STLPktBuilder(pkt_buffer=packet),
                                         mode=STLTXSingleBurst(total_pkts=1)), ports=[0])
            for target in named:
                client.start_capture(rx_ports=[1], endpoint=f'file:///{target}?{target.suffix[1:]}')
            for _ in range(5):
                client.start_capture(rx_ports=[1], endpoint=f'file:///{directory}/?pcapng')
            client.start(ports=[0])
            # The device counter can advance before the recorder sees a packet.
            deadline = time.monotonic() + 3
            while True:
                rows = client.get_capture_status()
                if all(r['count'] == 1 for r in rows.values()) or time.monotonic() >= deadline:
                    break
                time.sleep(.01)
            assert len(rows) == 7 and all(r['state'] == 'ACTIVE' and r['count'] == 1 for r in rows.values()), rows
            assert len(list(directory.glob('endpoint_*'))) == 5
        finally:
            # Leave all recorders active. The server context sends SIGTERM
            # before the usual idle flush of the last packet.
            client.disconnect()
    check_closed((rpc, pub))
    assert set(directory.iterdir()) == set(named), list(directory.iterdir())
    for target in named:
        frame, = rdpcap(str(target))
        assert bytes(frame) == packet
    print('PASS: SIGTERM flushes active PCAP and PCAPNG files and removes all five temporary recordings')


def capture_burst(client, proc, path):
    from threading import Lock
    from scapy.utils import RawPcapReader
    from trex.console.trex_capture import CaptureManager
    from trex.stl.api import (Ether, IP, Raw, STLPktBuilder, STLScVmRaw, STLStream,
                              STLTXSingleBurst, STLVmFlowVar, STLVmWrFlowVar)

    # Two full 1 MiB blocks and a partial one. Stop as soon as all packets
    # match, before the normal half-second flush of the final block.
    count = 2048
    payload = bytes(i % 251 for i in range(1436))
    pkt = Ether() / IP(src='192.0.2.1', dst='192.0.2.2') / UDP(dport=12, chksum=0) / Raw(payload)
    vm = STLScVmRaw([STLVmFlowVar(name='seq', min_value=0, max_value=count - 1, size=2, op='inc'),
                     STLVmWrFlowVar(fv_name='seq', pkt_offset=42)])
    client.acquire()
    client.remove_all_streams()
    client.add_streams(STLStream(packet=STLPktBuilder(pkt=pkt, vm=vm),
                                 mode=STLTXSingleBurst(total_pkts=count, pps=10000)), ports=[0])
    client.set_service_mode(ports=[0])
    manager = CaptureManager(client, Lock())
    try:
        for fmt, port in [('pcapng', '--rx 1'), ('pcap', '--tx 0')]:
            target = path / f'burst.{fmt}'
            manager.parse_line_internal(f'monitor start {port} -s 1477 -o "{target}"')
            client.start(ports=[0], force=True)
            row = wait_for_capture(client, proc, count)
            manager.parse_line_internal('monitor stop')
            assert not client.get_capture_status()
            client.wait_on_traffic(timeout=5)
            assert target.stat().st_size == row['stream_bytes']
            with RawPcapReader(str(target)) as reader:
                records = list(reader)
            assert len(records) == count, len(records)
            for seq, (data, meta) in enumerate(records):
                assert meta.wirelen == len(pkt) and data[42:] == seq.to_bytes(2, 'big') + payload[2:-1], seq
    finally:
        manager.stop()
    print('PASS: count-only recording and 2,048 ordered packets per TX PCAP and RX PCAPNG monitor')
    counter = client.start_capture(rx_ports=[1], mode='cyclic', limit=0)['id']
    cyclic = client.start_capture(rx_ports=[1], mode='cyclic', limit=5, snaplen=47)['id']
    for i in range(2):
        client.start(ports=[0], force=True)
        client.wait_on_traffic(timeout=5)
        rows = client.get_capture_status()
        assert rows[counter]['count'] == rows[counter]['bytes'] == 0, rows
        assert rows[counter]['matched'] == rows[cyclic]['matched'] == count * (i + 1), rows
        assert rows[cyclic]['bytes'] == 5 * 47, rows
        for limit, snaplen, begin in [(2, 44, count - 5), (3, 100, count - 3)]:
            records = []
            client.fetch_capture_packets(cyclic, records, pkt_count=limit, snaplen=snaplen)
            assert len(records) == limit
            for seq, record in enumerate(records, begin):
                assert record['wirelen'] == len(pkt) and len(record['binary']) == min(47, snaplen)
                assert record['binary'][42:44] == seq.to_bytes(2, 'big')
    client.stop_capture(cyclic)
    client.stop_capture(counter)
    print('PASS: cyclic zero limit, partial fetch and snapshot limits after buffer replacement')
    capture_pipe_monitor(client, proc, path, bytes(pkt), count)


def capture_pipe_monitor(client, proc, path, packet, count):
    from threading import Lock
    from unittest.mock import patch
    from trex.common.trex_exceptions import TRexError
    from trex.console.trex_capture import CaptureManager, CaptureMonitorWriterPipe

    bundle = path / 'Test Wireshark.app'
    app = bundle / 'Contents/MacOS/Wireshark'
    app.parent.mkdir(parents=True)
    app.with_name('dumpcap').symlink_to('/usr/bin/true')
    target = path / 'pipe capture.pcap'
    lock = Lock()
    manager = CaptureManager(client, lock)
    start = 'monitor start --rx 1 -s 45 --pipe'
    with patch.dict(os.environ, TREX_WIRESHARK=str(bundle), TEST_TRACE=str(target)):
        for program, message in [('#!/missing/wireshark\n', 'Could not start Wireshark pipe'),
                                 ('#!/bin/sh\nexit 17\n', 'status 17'),
                                 ('#!/bin/sh\nexec /bin/sleep 10\n', 'Timed out')]:
            app.write_text(program)
            app.chmod(0o700)
            with patch.object(CaptureMonitorWriterPipe, 'CONNECT_TIMEOUT', .3):
                try:
                    manager.parse_line_internal(start)
                except TRexError as exc:
                    assert message in exc.brief(), exc
                else:
                    raise AssertionError('Monitor started without a reader')
            assert not client.get_capture_status()
        app.write_text('#!/bin/sh\nexec /bin/cat "$3" > "$TEST_TRACE"\n')
        # Stop while polling is blocked by a console command. All 100 packets
        # in the cyclic buffer must still reach the reader before EOF.
        with lock:
            manager.parse_line_internal(start)
            writer = manager.monitor.writer
            try:
                client.start(ports=[0], force=True)
                wait_for_capture(client, proc, count)
                client.wait_on_traffic(timeout=5)
            finally:
                error = manager.stop()
            assert not error and writer.wireshark_pid.wait(timeout=3) == 0, error
        assert not client.get_capture_status() and not Path(writer.fifo_name).parent.exists()
        records = rdpcap(str(target))
        assert len(records) == 100
        for seq, frame in enumerate(records, count - 100):
            assert len(frame) == 45 and frame.wirelen == len(packet)
            assert bytes(frame)[42:44] == seq.to_bytes(2, 'big')
        # A live reader should see packets before the stop command too.
        with lock:
            manager.parse_line_internal(start)
            monitor = manager.monitor
            writer = monitor.writer
        try:
            with lock:
                client.start(ports=[0], force=True)
                wait_for_capture(client, proc, count)
                client.wait_on_traffic(timeout=5)
            deadline = time.monotonic() + 3
            while monitor.pkt_count < 100 and time.monotonic() < deadline:
                time.sleep(.02)
            assert monitor.pkt_count == 100 and monitor.byte_count == 4500, monitor.error
        finally:
            error = manager.stop()
        assert not error and writer.wireshark_pid.wait(timeout=3) == 0, error
        assert not client.get_capture_status() and len(rdpcap(str(target))) == 100
    print('PASS: Wireshark launch errors, reader timeout, 100 live and 100 pending FIFO packets')


def capture_pipe(packet):
    import base64
    from unittest.mock import patch
    from trex.common.trex_exceptions import TRexError
    from trex.console.trex_capture import CaptureMonitorWriterPipe
    from trex.console.trex_console import ConsoleLogger

    class LocalReader(CaptureMonitorWriterPipe):
        def locate_wireshark(self):
            self.reader = os.open(self.fifo_name, os.O_RDONLY | os.O_NONBLOCK)

    writer = LocalReader(ConsoleLogger(), 1)
    try:
        try:
            assert not os.stat(writer.fifo_name).st_mode & 0o077
            writer.handle_pkts([{'binary': base64.b64encode(packet[:45]), 'wirelen': len(packet), 'ts': 1.1}])
            data = os.read(writer.reader, 4096)
            assert data[:4] == b'\xd4\xc3\xb2\xa1' and data[40:] == packet[:45]
            assert int.from_bytes(data[36:40], 'little') == len(packet)
            with patch.object(writer.writer.f, 'WRITE_TIMEOUT', .1):
                try:
                    writer.writer.f.write(bytes(1 << 20))
                except TimeoutError:
                    pass
                else:
                    raise AssertionError('Stalled reader did not time out')
        finally:
            os.close(writer.reader)
        try:
            writer.periodic_check()
        except TRexError as exc:
            assert 'disconnected' in exc.brief()
        else:
            raise AssertionError('Disconnected FIFO reader went undetected')
    finally:
        writer.deinit()
    assert not Path(writer.fifo_name).parent.exists()
    print('PASS: private monitor FIFO, PCAP output to a local reader, disconnect and cleanup')


def emu(path):
    from trex.emu.api import EMUClient, EMUClientObj, EMUNamespaceKey, EMUNamespaceObj, EMUProfile, Mac, Ipv4
    from trex.common.trex_client import NO_TCP_UDP_MASK, DHCP_MASK, TRANSPORT_MASK, MDNS_MASK
    file = path / 'emu ports.yaml'
    occupied = make_config(file)
    cfg, = yaml.safe_load(file.read_text())
    port = local_ports(4, occupied)
    cfg['ezqm_ch_port'] = port + 1
    file.write_text(yaml.safe_dump([cfg]))
    env = dict(os.environ, TREX_EMU_PORT=str(port), TREX_SCAPY_PORT=str(port + 3))
    ports = [*occupied, port, port + 1, port + 2, port + 3]
    with server(file, env, '--emu', '--scapy-server', '-c', '3') as proc:
        wait_for_services(proc, ports, child_count=3)
        stl = STLClient(server=LOCAL, sync_port=occupied[0], async_port=occupied[1])
        stl.connect()
        client = EMUClient(server=LOCAL, sync_port=port, sync_timeout=8)
        try:
            stl.acquire()
            stl.set_service_mode(enabled=False, filtered=True,
                                 mask=NO_TCP_UDP_MASK | DHCP_MASK | TRANSPORT_MASK | MDNS_MASK)
            client.connect()
            macs = ['02:74:72:65:00:01', '02:74:72:65:00:02']
            ns = []
            for i in range(2):
                host = EMUClientObj(mac=Mac(macs[i]).V(), ipv4=Ipv4(f'192.0.2.{1+i}').V(),
                                    ipv4_dg=Ipv4(f'192.0.2.{2-i}').V(), plugs={'arp': {}})
                ns.append(EMUNamespaceObj(ns_key=EMUNamespaceKey(vport=i), clients=[host]))
            client.load_profile(EMUProfile(ns=ns))
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                rows = client.get_all_ns_and_clients()
                if len(rows) == 2 and all(n['clients'][0]['dgw']['rmac'] == macs[1-n['vport']] for n in rows):
                    break
                time.sleep(.1)
            else:
                raise RuntimeError(f'Unresolved EMU peers: {rows}')
            counters = client.get_counters()['veth']
            assert counters['RxPkts'] and counters['TxPkts']
            assert client.resource_monitor_get_counters(zero=True)['Resource monitor']['rss'] > 0
            client.remove_profile()
            assert not client.get_all_ns_and_clients()
        finally:
            client.disconnect()
            stl.disconnect()
        console = subprocess.run(
            ['./trex-console', '--emu', '-s', LOCAL, '-p', str(occupied[0]),
             '--async_port', str(occupied[1]), '--emu-server-port', str(port)],
            input='service --emu\nemu_load_profile -f emu/simple_emu.py -t --clients 2\n'
                  'emu_show_all\nemu_remove_profile\nquit\n',
            text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=20,
            env=dict(env, HOME=str(path)), cwd=SCRIPTS)
        assert (not console.returncode and '[FAILED]' not in console.stdout and
                'filtered service mode' in console.stdout and '00:00:00:70:00:02' in console.stdout), console.stdout
        print('PASS: console filtered EMU service, client listing and profile removal')
        args = ['-s', LOCAL, '-p', str(occupied[0]), '--async_port', str(occupied[1]), '--emu-server-port', str(port)]
        home_env = dict(env, HOME=str(path))
        console_script(path, home_env, [*args, '--emu'], 'emu_load_profile -f missing.py\nemu_show_all', error_line=1)
        output = console_script(path, home_env, args,
                                'plugins load emu\nemu_show_all\nplugins unload emu\nemu_show_all', error_line=4)
        assert "Unknown command 'emu_show_all'" in output, output
        print('PASS: EMU batch errors and command removal after plugin unload')
    check_closed(ports)
    print('PASS: EMU profile, two-way ARP, namespace cleanup and supervised EMU/Scapy shutdown')
    emu_astf(path, file, home_env, *occupied, port)
    check_closed(ports)
    base = ['./t-rex-64', '-i', '--cfg', file, '--no-key', '--iom', '0']
    for busy in (port + 1, port + 2, port, port + 3):
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((LOCAL, busy))
            sock.listen()
            if busy in (port, port + 3):
                flag = '--emu' if busy == port else '--scapy-server'
                output = command(*base, flag, env=env, fail=True, timeout=15)
                assert 'All cores stopped' in output, output
            else:
                # Fresh zero-filled memory can hide uninitialized pointers during unwind.
                scribble = dict(env, MallocPreScribble='1', MallocScribble='1')
                for mode in ('--stl', '--astf'):
                    output = command(*base, mode, '--emu-zmq', env=scribble, fail=True, timeout=15)
                    assert f'unable to bind ZMQ server at:tcp://{LOCAL}:{busy}' in output, output
                    assert 'TRex setup failed: Cannot open the local EMU packet channel' in output, output
                    check_closed(p for p in ports if p != busy)
        check_closed(ports)
    command(*base, '--emu', env=dict(env, TREX_EMU_PORT=str(occupied[0])), fail=True, timeout=5)
    command('./trex-emu', '-p', str(port), '-l', str(port), fail=True, timeout=5)
    print('PASS: EMU and Scapy port conflicts release engine listeners')

    with subprocess.Popen(['./trex-emu', '-d', '-p', str(port), '-l', str(port + 1)], cwd=SCRIPTS,
                          stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as proc:
        try:
            wait_for_services(proc, [port], child_count=0)
            output = console_script(path, dict(env, HOME=str(path)),
                                    ['--emu-only-server', LOCAL, '--emu-server-port', str(port)],
                                    'emu_load_profile -f emu/simple_emu.py -t --clients 2\nemu_show_all\nemu_remove_profile')
            assert '00:00:00:70:00:02' in output, output
            print('PASS: standalone EMU batch profile load, client list and removal')
            client = EMUClient(server=LOCAL, sync_port=port, sync_timeout=5)
            client.connect()
            client.load_profile(EMUProfile(ns=[EMUNamespaceObj(ns_key=EMUNamespaceKey(vport=0))]))
            assert client.get_all_ns_and_clients()[0]['vport'] == 0
            client.remove_profile()
            client.shutdown(0)
            assert proc.wait(timeout=5) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
    check_closed(ports)
    print('PASS: standalone dummy-veth EMU load, remove and RPC shutdown')


def emu_astf(path, file, env, rpc, pub, port):
    from smoke import ASTFClient, DEFAULT_PROFILE_ID, Dot1Q, Ether, IP, check_astf_stats

    args = ['--emu', '-s', LOCAL, '-p', str(rpc), '--async_port', str(pub), '--emu-server-port', str(port)]
    with server(file, env, '--astf', '--emu', '-c', '3') as proc:
        wait_for_services(proc, (rpc, pub, port, port + 1, port + 2))
        # Observe the actual frames received by the server side, including
        # the VLAN tag and both MACs selected by the ASTF client database.
        observer = ASTFClient(server=LOCAL, sync_port=rpc, async_port=pub)
        observer.connect()
        try:
            capture = observer.start_capture(rx_ports=[1], limit=128)
            output = console_script(path, env, args,
                                    'service --emu\nemu_load_profile -f emu/astf_loopback.py\n'
                                    'plugins load emu_astf\nplugins emu_astf sync_topo --timeout 6\n'
                                    'topo\nstart -f astf/udp_topo_traffic.py -d 1 -m 30')
            assert 'emu topo synced' in output and 'Gateways for traffic' in output, output
            observer.wait_for_profile_state(DEFAULT_PROFILE_ID, observer.STATE_TX, timeout=5)
            observer.wait_on_traffic(timeout=7, profile_id=DEFAULT_PROFILE_ID)
            packets = []
            observer.stop_capture(capture['id'], packets)
            check_astf_stats(observer, 3, 'udp')
            frames = [Ether(entry['binary']) for entry in packets]
            requests = [pkt for pkt in frames if UDP in pkt]
            assert len(requests) == observer.get_traffic_stats()['client']['udps_sndpkt']
            received = {(pkt[IP].src, pkt.src, pkt.dst, pkt[Dot1Q].vlan if Dot1Q in pkt else 0) for pkt in requests}
            expected = {(f'16.0.0.{i}', f'02:74:72:65:00:0{i}', f'02:74:72:65:00:{gateway}', vlan)
                        for i, gateway, vlan in [(1, 'fb', 0), (2, 'fb', 0), (3, 'fc', 17), (4, 'fc', 17)]}
            assert received == expected, received
            print('PASS: ASTF traffic uses all four EMU clients, both learned MACs and untagged/VLAN 17 frames')

            observer.topo_mngr.sync_with_server()
            original = observer.topo_mngr.get_merged_data()
            assert len(original['vifs']) == len(original['gws']) == 4
            for action, message in [('plugins unload emu', 'Load the emu plugin'),
                                    ('emu_remove_profile', 'no EMU clients'),
                                    ('emu_load_profile -f emu/simple_emu.py -t --clients 1', 'no resolved default gateway')]:
                output = console_script(path, env, args, 'plugins load emu_astf\n' + action +
                                        '\nplugins emu_astf sync_topo --timeout 0.2\ntopo clear', error_line=3)
                assert message in output, output
                observer.topo_mngr.sync_with_server()
                assert observer.topo_mngr.get_merged_data() == original
            console_script(path, env, args, 'emu_remove_profile\ntopo clear')
            observer.topo_mngr.sync_with_server()
            assert observer.topo_mngr.is_empty()
            print('PASS: ASTF topology preserved on missing EMU, empty profile or unresolved gateway, then cleared')
            emu_qinq(path, env, args, observer)
        finally:
            observer.disconnect()


def emu_qinq(path, env, args, observer):
    import struct
    from smoke import DEFAULT_PROFILE_ID, Ether, IP, IPv6, check_astf_stats
    from trex.common.trex_exceptions import TRexError
    from trex.console.plugins.plugin_emu_astf import EMU_ASTF_Plugin

    build = EMU_ASTF_Plugin._topology
    node = dict(mac='02:74:72:65:00:01', ipv4='16.0.0.1', ipv6='2001:db8::1000:1',
                dgw=dict(resolve=True, rmac='02:74:72:65:00:fb'),
                ipv6_router=dict(dgmac='02:74:72:65:00:fc'))
    ns = dict(vport=0, clients=[node])
    assert build([ns]).gws[0].dst == node['dgw']['rmac']
    assert build([ns], 'ipv6').gws[0].dst == node['ipv6_router']['dgmac']
    forced = dict(node, ipv6_force_dg=True, ipv6_force_mac='02:74:72:65:00:fd', dhcp_ipv6='2001:db8::31')
    topo = build([dict(ns, clients=[forced])], 'ipv6')
    assert topo.gws[0].src_start == '0.0.0.49' and topo.gws[0].dst == forced['ipv6_force_mac']
    duplicate = dict(node, ipv6='2001:db8:2::1000:1', mac='02:74:72:65:00:02')
    for invalid in (dict(ns, clients=[node, duplicate]), dict(ns, tci=[0, 2]), dict(ns, tci=[1, 4095]),
                    dict(ns, tci=[1, 2], tpid=[0x8100, 0x88a8]), dict(ns, tci=[1], tpid=[0x1234])):
        try:
            build([invalid], 'ipv6')
        except TRexError:
            pass
        else:
            raise AssertionError(invalid)
    print('PASS: EMU family selection, DHCPv6, gateway precedence, ambiguous keys and invalid VLANs')

    for proto, ipv6 in (('udp', False), ('udp', True), ('tcp', True)):
        capture = observer.start_capture(rx_ports=[0, 1], limit=2048)
        profile, rate = ('udp_topo_traffic', 30) if proto == 'udp' else ('http_simple_cc', 10)
        flags = '--qinq --ipv6' if ipv6 else '--qinq'
        family = '--family ipv6' if proto == 'tcp' else ''
        output = console_script(path, env, args,
                                f'service --emu\nemu_load_profile -f emu/astf_loopback.py -t {flags}\n'
                                f'plugins load emu_astf\nplugins emu_astf sync_topo {family} --timeout 6\n'
                                f'topo\nstart -f astf/{profile}.py -d 1 -m {rate}')
        assert '101/17' in output and '103/17' in output, output
        observer.wait_for_profile_state(DEFAULT_PROFILE_ID, observer.STATE_TX, timeout=5)
        observer.wait_on_traffic(timeout=10, profile_id=DEFAULT_PROFILE_ID)
        packets = []
        observer.stop_capture(capture['id'], packets)
        check_astf_stats(observer, 3, proto)
        seen = set()
        l3, l4 = (IPv6 if ipv6 else IP), (TCP if proto == 'tcp' else UDP)
        counts = [0, 0]
        for entry in packets:
            raw = entry['binary']
            pkt = Ether(raw)
            if l4 not in pkt:
                continue  # ARP or IPv6 neighbor discovery
            port = entry['port']
            counts[port] += 1
            addr = pkt[l3].src if port == 1 else pkt[l3].dst
            i = int(addr.split(':' if ipv6 else '.')[-1])
            tpid, outer, gw = (0x8100, 101, 'fb') if i <= 2 else (0x88a8, 103, 'fc')
            assert addr == (f'2001:db8:{gw}::1000:{i}' if ipv6 else f'16.0.0.{i}'), addr
            assert raw[12:20] == struct.pack('!4H', tpid, outer, 0x8100, 17), raw[:22].hex()
            if port == 1:
                assert pkt.src == f'02:74:72:65:00:0{i}' and pkt.dst == f'02:74:72:65:00:{gw}'
            if not ipv6:
                del pkt[IP].chksum
            del pkt[l4].chksum
            assert bytes(pkt) == raw, pkt.summary()
            seen.add((port, i))
        assert seen == {(port, i) for port in (0, 1) for i in range(1, 5)}, seen
        if proto == 'udp':
            stats = observer.get_traffic_stats()
            assert counts == [stats[side]['udps_sndpkt'] for side in ('server', 'client')], counts
        observer.topo_mngr.sync_with_server()
        saved = observer.topo_mngr.get_merged_data()
        assert sorted(v.get('outer_tpid', 0x8100) for v in saved['vifs']) == [0x8100] * 2 + [0x88a8] * 2
        if ipv6 and proto == 'udp':
            output = console_script(path, env, args, 'plugins load emu_astf\nplugins emu_astf sync_topo --family ipv4',
                                    error_line=2)
            assert 'no usable IPv4' in output, output
            observer.topo_mngr.sync_with_server()
            assert observer.topo_mngr.get_merged_data() == saved
            for ext in ('yaml', 'json', 'py'):
                file = path / f'ipv6.{ext}'
                manager = observer.topo_mngr
                file.write_text({'yaml': manager.to_yaml, 'json': lambda: manager.to_json(False),
                                 'py': manager.to_code}[ext]())
                assert getattr(manager, 'load_' + ext)(str(file)).get_data() == saved
        console_script(path, env, args, 'emu_remove_profile\ntopo clear')
        print(f'PASS: EMU IPv{6 if ipv6 else 4} {proto.upper()}, QinQ/802.1ad, both directions, '
              f'{sum(counts)} checksums, all four clients')


@contextmanager
def bird_instance(path, *flags):
    from trex.pybird.pybird_zmq_client import PyBirdClient

    path.mkdir()
    cfg = path / 'loopback.yaml'
    rpc, pub = make_config(cfg)
    port = local_ports(1, (rpc, pub))
    env = dict(os.environ, HOME=str(path), TMPDIR=str(path), TREX_BIRD_PORT=str(port))
    with server(cfg, env, '--bird-server', *flags) as proc:
        wait_for_services(proc, (rpc, pub, port), child_count=3)
        runtime, = path.glob('trex-bird-*')
        assert runtime.stat().st_mode & 0o077 == 0
        assert (runtime / 'bird.ctl').is_socket()
        client = PyBirdClient(LOCAL, port, sync_timeout=4)
        client.connect()
        try:
            yield client, env, rpc, pub
        finally:
            if client.handler is not None:
                client.release()
            client.disconnect()
    check_closed((rpc, pub, port))
    assert not runtime.exists()


def bird_steering(first, second, stl_ports, astf_ports, withdraw):
    from smoke import ASTFClient, Dot1Q, Ether, IP, IPv6, Raw, STLPktBuilder, STLStream, STLTXSingleBurst
    from trex.pybird.tx_routes import sync_routes
    from trex.common.trex_exceptions import TRexError

    peers = ['peer4=02:00:00:00:04:01', 'peer6=02:00:00:00:06:01']
    stl = STLClient(server=LOCAL, sync_port=stl_ports[0], async_port=stl_ports[1])
    astf = ASTFClient(server=LOCAL, sync_port=astf_ports[0], async_port=astf_ports[1])
    stl.connect()
    astf.connect()
    try:
        stl.acquire()
        astf.acquire()
        stl.remove_all_streams()
        assert not stl.get_tx_routes(0) and not astf.get_tx_routes(0)
        learned = sync_routes(first, stl, 0, peers)
        assert len(learned) == len(sync_routes(second, astf, 0, peers)) == 6
        assert not stl.get_tx_routes(1)
        for bad in (learned[0], dict(learned[0], mac='ff:ff:ff:ff:ff:ff', network='10.9.0.0', length=16),
                    dict(learned[0], network='192.0.2.1', length=24)):
            try:
                stl.set_tx_routes(0, learned + [bad])
            except TRexError:
                pass
            else:
                raise AssertionError('Invalid TX route was accepted')
            assert stl.get_tx_routes(0) == learned

        # A more specific next hop wins over the learned /16. Reuse the
        # exact same streams after withdrawal to catch cached MAC edits.
        stl.set_tx_routes(0, learned + [dict(network='10.2.1.0', length=24, mac='02:00:00:00:04:02')])
        default = '02:74:62:65:78:01'
        frames = [(Ether() / IP(dst='10.2.0.1'), '02:00:00:00:04:01'),
                  (Ether() / Dot1Q(vlan=17) / IP(dst='10.2.1.42'), '02:00:00:00:04:02'),
                  (Ether() / Dot1Q(vlan=21) / Dot1Q(vlan=22) / IPv6(dst='2001:db8:2::c'), '02:00:00:00:06:01'),
                  (Ether() / IP(dst='10.3.1.1'), default)]
        for i, (header, _) in enumerate(frames):
            pkt = header / UDP(dport=2000 + i) / Raw(b'route' * 18)
            stl.add_streams(STLStream(packet=STLPktBuilder(pkt=pkt),
                                      mode=STLTXSingleBurst(total_pkts=9, pps=1000)), ports=[0])

        def burst(active):
            cap = stl.start_capture(rx_ports=[1], limit=64)
            stl.start(ports=[0])
            stl.wait_on_traffic(timeout=5)
            packets = []
            stl.stop_capture(cap['id'], packets)
            received = [Ether(entry['binary']) for entry in packets]
            assert len(received) == len(frames) * 9, [p.summary() for p in received]
            for i, (_, mac) in enumerate(frames):
                actual = [p.dst for p in received if p[UDP].dport == 2000 + i]
                assert actual == [mac if active else default] * 9, (i, actual)

        burst(True)
        cap = astf.start_capture(rx_ports=[1], limit=128)
        astf.load_profile(str(SCRIPTS / 'astf/udp1.py'))
        astf.start(mult=20, duration=1, block=True)
        astf.wait_on_traffic(timeout=8)
        packets = []
        astf.stop_capture(cap['id'], packets)
        sent = [Ether(entry['binary']) for entry in packets]
        assert sent and all(p.dst == '02:00:00:00:04:01' and p[IP].dst.startswith('48.0.') for p in sent)
        withdraw()
        assert sync_routes(first, stl, 0, peers) == []
        burst(False)
        astf.release()
        assert not astf.get_tx_routes(0)
        stl.set_tx_routes(0, learned)
        stl.release()
        assert not stl.get_tx_routes(0)
        print('PASS: BGP steers STL and ASTF frames, longest prefix, VLAN/QinQ, atomic rejection, withdrawal and release')
    finally:
        astf.disconnect()
        stl.disconnect()


def bird_sessions(first, second, stl_ports, astf_ports):
    from trex.pybird.bird_cfg_creator import BirdCFGCreator

    # Follow bird-macos/test/darwin.py: strict loopback binds, distinct
    # ports and synthetic next hops resolved only in each BIRD table.
    with ExitStack() as sockets:
        ports = {}
        for i in (1, 2):
            for version, family, address in ((4, socket.AF_INET, LOCAL), (6, socket.AF_INET6, '::1')):
                sock = sockets.enter_context(socket.socket(family))
                sock.bind((address, 0))
                ports[i, version] = sock.getsockname()[1]

    def peer(i, export=True):
        other = 3 - i
        cfg = f'router id 192.0.2.{i};\nprotocol device {{}}\n'
        for v, addr, hop, prefix, gateway in (
                (4, LOCAL, f'198.51.100.{i}', '48.0.0.0/16' if i == 1 else '10.2.0.0/16', f'198.51.100.{other}/32'),
                (6, '::1', f'2001:db8::{i}', f'2001:db8:{i}::/48', f'2001:db8::{other}/128')):
            generated = BirdCFGCreator.stat_name if v == 4 else BirdCFGCreator.stat_name6
            policy = f'where net = {prefix} || proto = "{generated}"' if export else 'none'
            cfg += f"""
protocol static gateway{v} {{ ipv{v}; route {gateway} via "lo0"; }}
protocol static origin{v} {{ ipv{v}; route {prefix} blackhole; }}
protocol bgp peer{v} {{
    local {addr} port {ports[i, v]} as {65000 + i};
    neighbor {addr} port {ports[other, v]} as {65000 + other};
    strict bind on;
    multihop 2;
    passive {'on' if i == 2 else 'off'};
    connect delay time 1;
    connect retry time 1;
    error wait time 1, 2;
    hold time 9;
    graceful restart off;
    ipv{v} {{ next hop address {hop}; import all; export {policy}; }};
}}
"""
        builder = BirdCFGCreator(cfg)
        builder.add_many_routes(f'192.0.2.{i * 10}', 2, '"lo0"')
        builder.add_many_routes(f'2001:db8:{i}::a', 2, '"lo0"')
        return builder.build_config()

    def received(client, other, expected):
        prefixes = {'48.0.0.0/16' if other == 1 else '10.2.0.0/16', f'2001:db8:{other}::/48',
                    f'192.0.2.{other * 10}/32', f'192.0.2.{other * 10 + 1}/32',
                    f'2001:db8:{other}::a/128', f'2001:db8:{other}::b/128'} if expected else set()
        deadline = time.monotonic() + 10
        while True:
            routes = client.get_routes_info()
            learned = {line.split()[0] for line in routes.splitlines() if '[peer4 ' in line or '[peer6 ' in line}
            protocols = client.get_protocols_info()
            if learned == prefixes and protocols.count('Established') == 2:
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f'{protocols}\n{routes}')
            time.sleep(.1)

    second.set_config(peer(2))
    first.set_config(peer(1))
    for client, other in ((first, 2), (second, 1)):
        client.check_protocols_up(['peer4', 'peer6'], timeout=12, poll_rate=.1)
        received(client, other, True)
    def withdraw():
        second.set_config(peer(2, export=False))
        received(first, 2, False)
        received(second, 1, True)

    bird_steering(first, second, stl_ports, astf_ports, withdraw)
    print('PASS: IPv4 and IPv6 BGP, six prefixes each way including generated host routes, then withdrawal on lo0')


def bird_batch(path, client, env, rpc, pub):
    args = ['-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)]
    config = path / 'bird test.conf'
    config.write_text((SCRIPTS / 'cfg/bird-macos.conf').read_text())
    load = 'plugins load bird\n'
    output = console_script(path, env, args, load + f'plugins bird set_config -f "{config}"\n'
                            'plugins bird wait_protocols --protocols device1 test_net --timeout 2',
                            follow_up='plugins bird show_routes\nquit\n')
    assert 'BIRD protocols up: device1, test_net' in output and 'blackhole [test_net ' in output, output
    client.acquire()
    try:
        output = console_script(path, env, [*args, '-r'], load + 'plugins bird show_routes')
        assert '203.0.113.0/24' in output and 'Acquiring ports' not in output, output
        output = console_script(path, env, [*args, '-r'], load + 'plugins bird set_empty_config\nstats', error_line=2)
        assert 'unavailable in read-only mode' in output, output
        output = console_script(path, env, args, load + 'plugins bird show_status', error_line=1)
        assert 'already acquired' in output, output
    finally:
        client.release()
    invalid = path / 'invalid.conf'
    invalid.write_text('router id ;\n')
    for command, message in [('wait_protocols --protocols test --timeout 0', 'missing or down'),
                             ('wait_protocols --protocols test_net --timeout nan', 'nonnegative timeout'),
                             (f'set_config -f "{invalid}"', 'syntax error'),
                             ('set_config -f missing.conf', 'missing.conf'),
                             ('add_routes --first-ip 255.255.255.255 --total-routes 2 --next-hop "lo0"', 'IPv4 address range'),
                             ('add_routes --first-ip ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff '
                              '--total-routes 2 --next-hop "lo0"', 'IPv6 address range'),
                             ('add_routes --first-ip 198.51.100.1', 'Supply --first-ip')]:
        output = console_script(path, env, args, load + 'plugins bird ' + command + '\nplugins bird set_empty_config',
                                error_line=2)
        assert message in output and 'Unloading plugin: bird' in output, output
        assert client.get_config() == config.read_text()
    output = console_script(path, env, args, load +
                            f'plugins bird set_config -f "{config}" --first-ip 2001:db8:1::ff '
                            '--total-routes 2 --next-hop "lo0"\n'
                            'plugins bird add_routes --first-ip 198.51.100.1 --total-routes 2 --next-hop "lo0"\n'
                            'plugins bird add_routes --first-ip 2001:db8:2::1 --total-routes 1 --next-hop "lo0"\n'
                            'plugins bird wait_protocols --protocols bird_cfg_routes bird_cfg_routes6 --timeout 2\n'
                            'plugins bird show_routes')
    assert output.count('[bird_cfg_routes6 ') == 3 and output.count('[bird_cfg_routes ') == 2, output
    for prefix in ('203.0.113.0/24', '2001:db8:1::100/128', '2001:db8:2::1/128', '198.51.100.2/32'):
        assert prefix in output, output
    print('PASS: BIRD console appends IPv4 and IPv6 host routes and preserves the original static route')
    output = console_script(path, env, args, load +
                            'plugins bird sync_routes -p 0 --peers bird_cfg_routes=02:11:22:33:44:55 '
                            'bird_cfg_routes6=02:11:22:33:44:66 --follow 0.1 --interval 0.05\n'
                            'plugins bird show_tx_routes -p 0\nplugins bird clear_tx_routes -p 0\n'
                            'plugins bird show_tx_routes -p 0')
    assert '5 BIRD TX routes' in output and 'No TX routes' in output, output
    assert '198.51.100.2/32 via 02:11:22:33:44:55' in output and '2001:db8:2::1/128 via 02:11:22:33:44:66' in output
    print('PASS: console BIRD route sync, follow, inspect and clear')
    client.acquire()
    client.set_empty_config()
    client.release()
    print('PASS: BIRD batch writer cleanup, read-only access, exact protocol waits and interactive continuation')


def bird_builder():
    from trex.pybird.bird_cfg_creator import BirdCFGCreator

    cfg = ('router id 192.0.2.1;\nprotocol device {}\n'
           '# protocol static bird_cfg_routes { ignored }\n'
           'protocol static bird_cfg_routes { ipv4 { import all; }; /* } */ route 192.0.2.1/32 via "lo0"; }\n'
           'protocol static bird_cfg_routes6 { ipv6; description "a } brace"; }')
    builder = BirdCFGCreator(cfg)
    builder.add_many_routes('192.0.2.2', 3, '"lo0"', jump=2)
    builder.add_many_routes('::2', 2, '"lo0"', jump=-1)
    builder.add_extended_route('2001:db8::/48', 'via 2001:db8:1::1 { ospf_metric1 = 5; };')
    builder.add_protocol('bgp', 'test_peer', 'ipv4;')
    rendered = builder.build_config()
    assert rendered == builder.build_config() and builder.cfg == cfg
    assert rendered.count('route 192.0.2.4/32') == 1 and 'route ::1/128' in rendered
    builder.remove_route('192.0.2.4/32', '"lo0"')
    builder.remove_route('2001:db8::/48', 'via 2001:db8:1::1 { ospf_metric1 = 5; };')
    builder.remove_protocol('bgp', 'test_peer')
    edited = builder.build_config()
    assert '192.0.2.4/32' not in edited and 'ospf_metric1' not in edited and 'test_peer' not in edited
    assert edited.count('route ') == 5 and edited.index('route ::2/128') > edited.index('description')
    print('PASS: repeatable BIRD configuration generation, signed route increments and selective removal')


def bird(path):
    from trex.common.trex_exceptions import TRexError
    from trex.pybird.bird_cfg_creator import BirdCFGCreator
    from trex.pybird.pybird_zmq_client import PyBirdClient

    def rejected(action, text):
        try:
            action()
        except TRexError as exc:
            assert text in exc.brief(), exc.brief()
        else:
            raise AssertionError(f'Expected BIRD error: {text}')

    bird_builder()
    with bird_instance(path / 'stl', '-c', '3') as (client, env, rpc, pub):
        status = client.get_status()
        assert status['router_id'] == '192.0.2.1' and status['last_reboot'] and status['last_reconfiguration']
        original = client.get_config()
        assert not client.get_routes_info()
        client.check_protocols_up(['device1'], timeout=2, poll_rate=.1)
        try:
            client.check_protocols_up(['device'], timeout=0)
        except TimeoutError:
            pass
        else:
            raise AssertionError('Accepted a partial protocol name')
        reader = PyBirdClient(LOCAL, client.port, sync_timeout=4)
        reader.connect()
        try:
            rejected(reader.set_empty_config, 'Cannot make a change')
            client.acquire()
            rejected(reader.acquire, 'already acquired')
            builder = BirdCFGCreator(original)
            builder.add_many_routes('198.51.100.1', 128, '"lo0"')
            # Exercise the 1,000-character first fragment, a middle fragment
            # and the last fragment, as well as a multi-buffer control reply.
            config = builder.build_config() + '# route test\n' * 39000
            assert 'Configured successfully' in client.set_config(config)
            assert reader.get_config() == config
            routes = reader.get_routes_info()
            assert routes.count('[bird_cfg_routes ') == 128, routes[:500]
            assert 'Already configured' in client.set_config(config)
            rejected(lambda: client.set_config('router id ;'), 'syntax error')
            for directive in ('protocol kernel {}', 'protocol vpp {}', 'include "other.conf";'):
                rejected(lambda: client.set_config(original + directive), 'Unsupported')
            assert reader.get_config() == config and reader.get_routes_info() == routes
            client.release()
            reader.acquire()
            reader.set_empty_config()
            assert client.get_config() == original and not client.get_routes_info()
        finally:
            if reader.handler is not None:
                reader.release()
            reader.disconnect()
        print(f"PASS: BIRD {status['version']}, PyBird acquisition, fragmented upload, 128 routes, rejection and reset")

        # Each STL client measures from its own connect time. Establish the
        # read-only observer's baseline before the console sends its burst.
        stl = STLClient(server=LOCAL, sync_port=rpc, async_port=pub)
        stl.connect()
        try:
            result = subprocess.run(
                ['./trex-console', '-s', LOCAL, '-p', str(rpc), '--async_port', str(pub)],
                input='plugins load bird\nplugins bird show_status\nplugins bird set_config -f cfg/bird-macos.conf\n'
                      'plugins bird add_routes --first-ip 198.51.100.1 --total-routes 2 --next-hop "lo0"\n'
                      'plugins bird show_config\nplugins bird show_protocols\nplugins bird show_routes\n'
                      'start -p 0 -f stl/udp_1pkt_simple_burst.py\n'
                      'plugins bird show_nodes -p 0\nplugins bird set_empty_config\nplugins unload bird\nquit\n',
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, cwd=SCRIPTS, timeout=20)
            output = result.stdout
            assert not result.returncode and '[FAILED]' not in output and 'Traceback' not in output, output
            for text in ('router_id: 192.0.2.1', 'protocol static test_net', 'Static', 'blackhole [test_net ',
                         '198.51.100.2/32', 'Starting traffic', 'require Linux namespaces', 'Unloading plugin: bird'):
                assert text in output, output
            assert client.get_config() == original
            stats = wait_for_packets(stl, (0, 1))
            assert stats[0]['opackets'] == stats[1]['ipackets'] == 1, stats
        finally:
            stl.disconnect()
        print('PASS: BIRD console plugin, static route generation, independent STL burst and namespace diagnostic')
        bird_batch(path, client, env, rpc, pub)
        client.acquire()
        with bird_instance(path / 'astf', '--astf', '-c', '3') as (other, _, rpc2, pub2):
            other.acquire()
            bird_sessions(client, other, (rpc, pub), (rpc2, pub2))
        client.set_empty_config()

    base = ['./t-rex-64', '-i', '--cfg', path / 'stl/loopback.yaml', '--no-key', '--iom', '0', '--bird-server']
    command(*base, env=dict(env, TREX_BIRD_PORT=str(rpc)), fail=True, timeout=5)
    command(*base, env=dict(env, TREX_BIRD=str(path / 'missing')), fail=True, timeout=5)
    with socket.socket() as busy:
        busy.bind((LOCAL, 0))
        busy.listen()
        output = command(*base, env=dict(env, TREX_BIRD_PORT=str(busy.getsockname()[1])), fail=True, timeout=15)
        assert 'All cores stopped' in output, output
    check_closed((rpc, pub))
    assert not list(path.glob('*/trex-bird-*'))
    print('PASS: BIRD and PyBird shutdown, port conflicts, missing binary and private directory cleanup')


def window_check():
    """Run the real console entry point; inspect the Tk widgets before showing them."""
    import tkinter as tk
    from unittest.mock import patch
    from trex.console import trex_console
    from trex.console.trex_tui import TrexTUI

    show = TrexTUI.show_window

    def test_window(tui, top=False):
        def exercise(root):
            root.withdraw()
            text, = [child for child in root.winfo_children() if isinstance(child, tk.Text)]
            assert bool(root.attributes('-topmost')) == ('--top' in sys.argv)
            assert 'dashboard:' in text.get('1.0', 'end') and 'opackets' in text.get('1.0', 'end')
            assert not tui.client.get_acquired_ports() and not tui.pm.handle_key('c')
            assert tui.pm.handle_key('u')
            root.after(650, root.quit)
            root.tk.mainloop()
            assert 'ustats:' in text.get('1.0', 'end'), text.get('1.0', 'end')
            assert 'ESC' not in text.get('1.0', 'end')
            assert tui.pm.handle_key('d') and not tui.pm.handle_key('c')
            print('PASS: ' + root.title())

        with patch.object(tk.Tk, 'mainloop', exercise):
            show(tui, top)

    with patch.object(TrexTUI, 'show_window', test_window):
        return trex_console.main()


def gui(path):
    cfg = path / 'gui ports.yaml'
    rpc, pub = make_config(cfg)
    scapy = local_ports(1, (rpc, pub))
    app = SCRIPTS.parents[1] / 'trex-gui-macos/target/TRex.app/Contents/MacOS/TRex'
    for flags in ([], ['--scapy-server', '-c', '3']):
        with server(cfg, dict(os.environ, TREX_SCAPY_PORT=str(scapy)), *flags) as proc:
            if flags:
                wait_for_services(proc, [rpc, pub, scapy])
            else:
                wait_for_server(proc, rpc, pub)
            env = dict(os.environ, HOME=str(path), PYTHONPATH=str(SCRIPTS.parent / 'macos'))
            output = command(sys.executable, '-c', 'from check_tools import window_check; exit(window_check())',
                             '--top' if flags else '--xtui', '-s', LOCAL, '-p', str(rpc), '--async_port', str(pub),
                             env=env, timeout=10)
            assert 'PASS: TRex STL' in output, output
            launch = [app, f'--check-loopback={rpc}:{pub}:{scapy}']
            gui_env = dict(os.environ, TREX_GUI_HOME=str(path / 'GUI home'))
            if flags:
                output = gui_traffic([*launch, '--check-editor', '--check-traffic', '--check-controls'],
                                     gui_env, rpc, pub)
            else:
                output = command(*launch, timeout=40, env=gui_env)
            assert 'PASS: JavaFX' in output, output
            if flags:
                assert 'packet editor PCAP round trip' in output, output
            print(next(line for line in output.splitlines() if 'PASS: JavaFX' in line))
        check_closed((rpc, pub, scapy))
    print('PASS: --xtui and --top read-only dashboards, panel switching and refresh')


def gui_traffic(launch, env, rpc, pub):
    from trex.stl.api import Ether, IP, STLPktBuilder, STLStream, STLTXSingleBurst

    observer = STLClient(server=LOCAL, sync_port=rpc, async_port=pub, username='gui-observer')
    observer.connect()
    try:
        failed = command(*(arg for arg in launch if arg != '--check-traffic'), env=env, timeout=40, fail=True)
        assert '--check-controls requires --check-traffic' in failed, failed
        observer.acquire(ports=[1])
        failed = command(*launch, env=env, timeout=40, fail=True)
        assert 'Loopback port 1 is busy' in failed, failed
        assert observer._transmit('get_port_status', params={'port_id': 1}).data()['owner'] == 'gui-observer'
        observer.release(ports=[1])
        observer.acquire(ports=[0])
        stream = STLStream(packet=STLPktBuilder(pkt=Ether() / IP() / UDP()),
                           mode=STLTXSingleBurst(total_pkts=1, pps=1))
        observer.add_streams(stream, ports=[0])
        observer.release(ports=[0])
        saved = observer._transmit('get_all_streams', params={'port_id': 0}).data()['streams']
        assert len(saved) == 1
        failed = command(*launch, env=env, timeout=40, fail=True)
        assert 'Loopback port 0 is busy' in failed, failed
        assert observer._transmit('get_all_streams', params={'port_id': 0}).data()['streams'] == saved
        observer.acquire(ports=[0])
        observer.remove_all_streams(ports=[0])
        observer.release(ports=[0])
        capture = observer.start_capture(rx_ports=[1], limit=2049)['id']
        packets = []
        try:
            output = command(*launch, env=env, timeout=40)
        finally:
            observer.stop_capture(capture, output=packets)
        assert 'PASS: GUI YAML profile, validation, 1024/1024 UDP frames' in output, output
        counts = re.search(r'PASS: GUI partial upload cleanup, pause, update, resume, stop; packets=(\d+)\+(\d+)', output)
        assert counts, output
        first, second = map(int, counts.groups())
        assert 1 < first < second and first + second <= 1024, (first, second)
        assert len(packets) == first + second + 1024 and len({p['binary'] for p in packets}) == 1

        # Check the pause and both effective rates independently of the GUI's counters.
        def interval(group):
            times = [p['ts'] for p in group]
            return min(times), max(times)

        start, pause = interval(packets[:first])
        resume, stop = interval(packets[first:first + second])
        assert start < pause and resume - pause >= 1 and resume < stop, (start, pause, resume, stop)
        rates = ((first - 1) / (pause - start), (second - 1) / (stop - resume))
        for actual, expected in zip(rates, (128, 256)):
            assert abs(actual / expected - 1) < .2, (first, second, rates)
        packet = Ether(packets[0]['binary'])
        assert packet.src == '02:74:62:65:78:00' and packet.dst == '02:74:62:65:78:01', packet.summary()
        assert UDP in packet and len(packet) == 60 and packet[IP].len == 28 and packet[UDP].len == 8
        assert bytes(packet)[42:] == bytes(18)
        original = bytes(packet)
        del packet[IP].chksum, packet[UDP].chksum
        assert bytes(packet) == original, 'Invalid GUI packet checksum'
        for port in (0, 1):
            status = observer._transmit('get_port_status', params={'port_id': port}).data()
            assert status['owner'] == '' and status['state'] == 'IDLE', status
            assert observer._transmit('get_stream_list', params={'port_id': port}).data() == []
        print('PASS: GUI preserves owners and streams, cleans up a rejected profile and releases both ports')
        print(f'PASS: GUI RX capture: {first} frames at {rates[0]:.1f} pps, {resume - pause:.2f}s pause, '
              f'{second} at {rates[1]:.1f} pps and a 1,024-frame UDP burst')
        return output
    finally:
        observer.disconnect()


def daemon(path):
    sys.path.insert(0, str(SCRIPTS / 'automation/trex_control_plane/stf'))
    from trex_stf_lib.trex_client import CTRexClient, TRexStatus, TRexInUseError, TRexRequestDenied
    from jsonrpclib import AppError
    cfg = path / 'daemon ports.yaml'
    rpc, pub = make_config(cfg)
    port = local_ports(1, (rpc, pub))
    env = dict(os.environ, TREX_DAEMON_HOME=str(path))

    def control(action, *options, fail=False):
        return command('./trex_daemon_server', action, '-p', str(port), *options, env=env, fail=fail)

    def client():
        return CTRexClient(LOCAL, trex_daemon_port=port, timeout=15)

    def idle(c):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if c.get_running_status()['state'] == TRexStatus.Idle:
                return
            time.sleep(.1)
        raise RuntimeError('Managed engine did not finish')

    try:
        control('start', '--cfg', cfg)
        assert 'running' in control('show')
        control('start', '--cfg', cfg, fail=True)
        c = client()
        assert c.add(2, 3) == 5 and c.get_trex_version()['Version'] == 'v3.08'
        snapshot = cfg.read_text()
        cfg.write_text('invalid YAML: [')
        assert c.get_trex_config() == snapshot
        cfg.write_text(snapshot)
        assert isinstance(c.server.get_devices_info(), dict)
        for options, stateless in [({'cfg': 'different.yaml'}, True), ({'f': str(cfg)}, False),
                                   ({'export_path': 'different.log'}, True)]:
            try:
                c.server.start_trex(options, 'tester', False, None, stateless)
            except AppError as exc:
                assert exc.args[0][0] == -33, exc
            else:
                raise RuntimeError(f'Daemon accepted invalid parameters: {options}')
        try:
            c.server.start_trex(dict(f='cap2/dns.yaml', d=1, k=5, l=30), 'tester', True, .05, False)
        except AppError as exc:
            assert exc.args[0][0] == -12, exc
        else:
            raise RuntimeError('Blocking launch ignored its timeout')
        idle(c)
        check_closed((rpc, pub))
        print('PASS: fixed daemon configuration, profile directories and startup timeout cleanup')
        assert c.reserve_trex('tester') and c.is_reserved()
        try:
            c.start_stateless(user='other', block_to_success=False)
        except TRexRequestDenied:
            pass
        else:
            raise RuntimeError('Ignored reservation')
        assert c.start_stateless(user='tester', c=2, timeout=10)
        assert c.get_running_status()['state'] == TRexStatus.Running
        try:
            c.start_stateless(user='tester', block_to_success=False)
        except TRexInUseError:
            pass
        else:
            raise RuntimeError('Started a second engine during an active session')
        assert json.loads(c.server.get_latest_dump())
        assert c.stop_trex() and c.cancel_reservation('tester')
        idle(c)
        assert 'All cores stopped' in c.get_trex_log()
        print('PASS: management client, reservation, interactive startup, statistics and stop')
        for profile, opts in [('cap2/dns.yaml', dict(l=50)), ('astf/udp1.py', dict(astf=True))]:
            assert c.start_trex(profile, 2, c=2, m=65, block_to_success=False, **opts)
            idle(c)
            log = c.get_trex_log()
            if 'All cores stopped' not in log or 'Total-rx-pkt' not in log:
                raise RuntimeError(log[-2048:])
        print('PASS: daemon launched STF and ASTF profiles and reaped short batches')
        control('restart', '--cfg', cfg)
        c = client()
        assert c.start_stateless(timeout=10)
    finally:
        control('stop')
    assert 'stopped' in control('show', fail=True)
    check_closed((rpc, pub, port))
    print('PASS: restart and daemon shutdown with active engine')


if __name__ == '__main__':
    checks = {f.__name__: f for f in (sdk, config, console, simulator, emu, daemon, gui, bird)}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checks', nargs='*', help=', '.join(checks))
    selected = parser.parse_args().checks
    for name in selected or checks:
        if name not in checks:
            parser.error(f'unknown check: {name}')
        if (name == 'bird' and not selected and not os.environ.get('TREX_BIRD') and
                not (SCRIPTS.parents[1] / 'bird-macos/build-macos/release/bird').is_file()):
            print('SKIP: optional BIRD executable missing (set TREX_BIRD)')
            continue
        with tempfile.TemporaryDirectory() as tmp:
            checks[name](Path(tmp))
