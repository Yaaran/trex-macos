"""Inspect macOS ports and prepare TRex YAML without probing or binding NICs."""

import argparse
import json
from pathlib import Path
import plistlib
import re
import secrets
import subprocess
import sys
import tempfile

import yaml

SCRIPTS = Path(__file__).resolve().parents[1] / 'scripts'

# IOKit service matched by realmlx5-devx's Darwin backend.
MLX5_SERVICE = 'RealMLX5CX5Native'

# Intel PCI IDs from net/intel/e1000's pci_id_igc_map.
IGC_IDS = {0x0d9f, 0x125b, 0x125c, 0x125d, 0x125e, 0x125f, 0x15f2, 0x15f3,
           0x15f7, 0x15f8, 0x15fd, 0x3100, 0x3101, 0x3102, 0x5502, 0x5503}


def registry_ports(root, *, local_macs=None):
    """Follow the same PCI domain and decimal pcidebug mapping as Darwin EAL."""
    devices, rdma = {}, set()

    def walk(node, domain=0, pci=None, mac=None, controller=None, binding=None):
        name = node.get('IORegistryEntryName', '')
        kind = node.get('IOObjectClass', '')
        if kind == 'AppleThunderboltRDMAInterface':
            rdma.add(name)
        match = re.fullmatch(r'apcie(c?)(\d+)', name)
        if match:
            domain = int(match[2]) + (0xc0 if match[1] else 0)
        if kind == 'IOPCIDevice':
            pci = mac = controller = binding = None
            addr = re.fullmatch(r'(\d+):(\d+):(\d+)', node.get('pcidebug', ''))
            if addr:
                bus, slot, fn = map(int, addr.groups())
                vendor, device = (int.from_bytes(node.get(k, b''), 'little')
                                  for k in ('vendor-id', 'device-id'))
                pci = (f'{domain:04x}:{bus:02x}:{slot:02x}.{fn}', vendor, device)
                # PCIPass has no BSD interface. Reading the factory MAC or
                # carrier would require opening and resetting the device.
                if vendor == 0x8086 and device in IGC_IDS:
                    services = [c for c in node.get('IORegistryEntryChildren', ())
                                if c.get('IORegistryEntryName') == 'PCIPass']
                    if services:
                        # Entries can outlive a client or belong to a secondary.
                        # Report what the registry shows without claiming ownership.
                        clients = sum(c.get('IORegistryEntryName') == 'PCIPassUserClient'
                                      or c.get('IOUserClass') == 'PCIPassUserClient'
                                      for s in services for c in s.get('IORegistryEntryChildren', ()))
                        devices[pci[0]] = dict(Interface=None, MAC=None, Driver='PCIPass',
                                               Slot=pci[0], PMD='igc', Vendor=f'{vendor:04x}',
                                               Device=f'{device:04x}', PCIPassClientEntries=clients)
        # Skywalk can repeat IOMACAddress below the actual driver. Keep the
        # binding on this branch while reading the MAC nearest the BSD port.
        if kind in ('IOUserNetworkEthernet', MLX5_SERVICE):
            binding = node
        address = node.get('IOMACAddress')
        if isinstance(address, bytes) and len(address) == 6:
            mac = address.hex(':')
            controller = kind
            # Unpublished controllers may have no BSD child, or a child
            # reporting a different address. Keep both for conflict checks.
            if local_macs is not None:
                local_macs.add(mac)
        bsd = node.get('BSD Name', '')
        if re.fullmatch(r'en\d+', bsd) and mac:
            service = binding['IOObjectClass'] if binding else None
            driver = service or controller
            if service == 'IOUserNetworkEthernet':
                driver = binding.get('CFBundleIdentifier') or binding.get('IOUserClass') or driver
            row = dict(Interface=bsd, MAC=mac, Driver=driver, Slot=None, PMD=None)
            if pci:
                slot, vendor, device = pci
                row.update(Slot=slot, Vendor=f'{vendor:04x}', Device=f'{device:04x}')
                if vendor == 0x15b3 and service == MLX5_SERVICE:
                    # Carrier can stay up while the driver has stopped accepting commands.
                    if 'RealMLX5Quarantined' in binding:
                        row['Quarantined'] = binding['RealMLX5Quarantined']
                    if not row.get('Quarantined'):
                        row['PMD'] = 'mlx5'
            devices[bsd] = row
        for child in node.get('IORegistryEntryChildren', ()):
            walk(child, domain, pci, mac, controller, binding)

    walk(root)
    for name in rdma:
        row = devices.get(name.removeprefix('rdma_'))
        if row and row['Driver'] == 'AppleThunderboltIPPort':
            row.update(PMD='thunderbolt', RDMA=name)
    return devices


def discover(*, local_macs=None):
    root = plistlib.loads(subprocess.check_output(['/usr/sbin/ioreg', '-a', '-l', '-p', 'IOService']))
    devices = registry_ports(root, local_macs=local_macs)
    text = subprocess.check_output(['/sbin/ifconfig', '-a'], text=True)
    if local_macs is not None:
        # Configured and virtual interface addresses can differ from IOKit.
        local_macs.update(re.findall(r'\bether ((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\b', text.lower()))
    for block in re.split(r'\n(?=\S)', text):
        row = devices.get(block.partition(':')[0])
        if row:
            status = re.search(r'\bstatus: (\S+)', block)
            mtu = re.search(r'\bmtu (\d+)', block)
            row.update(Status=status[1] if status else 'unknown', MTU=int(mtu[1]) if mtu else None)

    def sort_key(name):
        return (0, int(name[2:])) if name.startswith('en') else (1, name)

    return {name: devices[name] for name in sorted(devices, key=sort_key)}


def lookup(devices, name):
    for row in devices.values():
        if name in (row['Interface'], row.get('RDMA'), row['Slot']):
            return row
    raise ValueError(f'No such network interface: {name}')


def unicast(value):
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', value):
        raise ValueError(f'Invalid MAC address: {value}')
    if int(value[:2], 16) & 1 or value == '00:00:00:00:00:00':
        raise ValueError(f'Expected a nonzero unicast MAC: {value}')
    return value.lower()


def private_loopback(text):
    cfg, = yaml.safe_load(text)
    expected = [f'--vdev=net_thunderbolt{i},dev=loop_trex,zero_copy=0' for i in range(2)]
    if cfg['interfaces'] != expected or cfg.get('ext_dpdk_opt'):
        raise ValueError('Expected the original private loopback example')
    return cfg


def configuration(args, devices):
    if args.loopback:
        if args.dest_macs or args.src_macs or args.exclusive:
            raise ValueError('--loopback uses its own MACs and no PCI device')
        cfg = private_loopback((SCRIPTS / 'cfg/loopback.yaml').read_text())
    else:
        ports = []
        for name in args.create:
            if name == 'dummy':
                ports.append(None)
            elif re.match(r'net_pcap[0-9]+,', name):
                # Keep the PMD's stream order. The engine validates the whole
                # set, including file aliases across different ports.
                ports.append(dict(PMD='pcap', MAC=None, vdev=name))
            else:
                ports.append(lookup(devices, name))
        if len(ports) % 2:
            ports.append(None)
        count = sum(p is not None for p in ports)
        has_igc = any(port and port['PMD'] == 'igc' for port in ports)
        for macs in (args.src_macs, args.dest_macs):
            if macs and len(macs) != count:
                raise ValueError('Supply one MAC per real port in interface order')
        src, dst = iter(args.src_macs), iter(args.dest_macs)
        cfg = dict(version=2, interfaces=[], port_info=[])
        local = []
        for i, port in enumerate(ports):
            entry = {}
            cfg['port_info'].append(entry)
            if port is None:
                cfg['interfaces'].append('dummy')
                entry['dest_mac'] = '02:00:00:00:00:fe'
                local.append(None)
                continue
            if port['PMD'] == 'thunderbolt':
                cfg['interfaces'].append(f"--vdev=net_thunderbolt{i},dev={port['RDMA']},pack=1,zero_copy=0")
            elif port['PMD'] == 'pcap':
                cfg['interfaces'].append('--vdev=' + port['vdev'])
                entry['src_mac'] = '02:' + secrets.token_bytes(5).hex(':')
            elif port['PMD'] in ('mlx5', 'igc'):
                interface = port['Slot']
                if port['PMD'] == 'mlx5' and not args.exclusive:
                    if has_igc:
                        interface += ',share_port=1'
                    else:
                        cfg['dpdk_devargs'] = ['share_port=1']
                    entry['src_mac'] = '02:' + secrets.token_bytes(5).hex(':')
                cfg['interfaces'].append(interface)
            else:
                if port.get('Quarantined'):
                    raise ValueError(f"{port['Interface']} is quarantined by {port['Driver']}; "
                                     "wait for driver recovery before creating a configuration")
                if port.get('Vendor') == '15b3' and 'mlx5' in port['Driver'].lower():
                    raise ValueError(f"{port['Interface']} uses {port['Driver']}; "
                                     f"the mlx5 PMD requires realmlx5 ({MLX5_SERVICE})")
                if port.get('Vendor') == '8086' and int(port['Device'], 16) in IGC_IDS:
                    raise ValueError(f"{port['Interface']} uses {port['Driver']}; "
                                     "the igc PMD requires PCIPass")
                raise ValueError(f"{port['Interface']}: no matching PMD in this build")
            if args.src_macs:
                entry['src_mac'] = unicast(next(src))
            if args.dest_macs:
                entry['dest_mac'] = unicast(next(dst))
            local.append(entry.get('src_mac', port['MAC']))
        for i, entry in enumerate(cfg['port_info']):
            if 'dest_mac' not in entry:
                if not local[i ^ 1]:
                    raise ValueError('A port with a dummy peer or unknown peer MAC needs --dest-macs')
                entry['dest_mac'] = local[i ^ 1]
    cfg.update(c=args.workers, port_mtu=args.mtu, rx_desc=args.rx_desc, tx_desc=args.tx_desc)
    return yaml.safe_dump([cfg], sort_keys=False)


def validate(path):
    result = subprocess.run([SCRIPTS / 't-rex-64', '-i', '--cfg', path, '--check-config'],
                            capture_output=True, text=True, timeout=15)
    if result.returncode or 'Offline configuration: no devices opened' not in result.stdout:
        raise ValueError((result.stdout + result.stderr).strip())
    return result.stdout


def advisory(row):
    if row.get('Quarantined'):
        return 'quarantined'
    if row.get('PCIPassClientEntries'):
        return f"PCIPass client entries: {row['PCIPassClientEntries']}; verify ownership before use"
    return ''


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('-s', '--status', '--list', action='store_true')
    mode.add_argument('--dump-interfaces', nargs='*')
    mode.add_argument('-c', '--create', nargs='+', metavar='PORT',
                      help='BSD name, RDMA port, PCI address, net_pcapN,options or dummy')
    mode.add_argument('--loopback', action='store_true')
    mode.add_argument('--cfg', type=Path, help='validate an existing configuration offline')
    parser.add_argument('--check-config', action='store_true')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--src-macs', nargs='+', default=[])
    parser.add_argument('--dest-macs', nargs='+', default=[])
    parser.add_argument('--exclusive', action='store_true', help='generate exclusive PCI configuration')
    parser.add_argument('--workers', type=int, default=1)
    parser.add_argument('--mtu', type=int, default=1500)
    parser.add_argument('--rx-desc', type=int, default=512)
    parser.add_argument('--tx-desc', type=int, default=512)
    parser.add_argument('-o', '--output', type=Path, help='write a new YAML file; default stdout')
    args = parser.parse_args()
    try:
        if args.create or args.loopback:
            needs_devices = any(n != 'dummy' and not n.startswith('net_pcap') for n in args.create or [])
            devices = discover() if needs_devices else {}
            text = configuration(args, devices)
            with tempfile.NamedTemporaryFile('w', suffix='.yaml') as f:
                f.write(text)
                f.flush()
                validate(f.name)
            for row in devices.values():
                if row.get('PCIPassClientEntries') and row['Slot'] in args.create:
                    print(f"warning: {row['Slot']}: {advisory(row)}", file=sys.stderr)
            if args.output:
                with args.output.open('x') as out:
                    out.write(text)
            else:
                sys.stdout.write(text)
        elif args.cfg:
            print(validate(args.cfg), end='')
        elif args.output or args.check_config:
            parser.error('specify --create, --loopback or --cfg')
        else:
            devices = discover()
            if args.dump_interfaces:
                rows = [lookup(devices, n) for n in args.dump_interfaces]
                devices = {row['Interface'] or row['Slot']: row for row in rows}
            if args.json:
                print(json.dumps(devices, indent=2))
                return
            print('BSD    Device           MAC                Link      MTU    PMD / controller')
            for row in devices.values():
                note = advisory(row)
                warning = f' ({note})' if note else ''
                print(f"{row['Interface'] or '-':6} {row.get('RDMA') or row['Slot'] or '-':16} "
                      f"{row['MAC'] or '-':17}  "
                      f"{row.get('Status', '-'):9} {row.get('MTU') or '-':<6} "
                      f"{row['PMD'] or '-'} / {row['Driver']}{warning}")
    except (ValueError, OSError, subprocess.SubprocessError, yaml.YAMLError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
