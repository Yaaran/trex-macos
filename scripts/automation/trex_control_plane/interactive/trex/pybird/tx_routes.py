"""Import selected BIRD paths into one acquired TRex transmit port."""
import ipaddress
import re

from trex.common.trex_exceptions import TRexError


def parse_peers(peers):
    mapping = {}
    for item in peers:
        peer, _, mac = item.partition('=')
        if not peer or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', mac):
            raise TRexError('Expected PROTOCOL=unicast-MAC, got ' + item)
        if int(mac[:2], 16) & 1 or mac == '00:00:00:00:00:00':
            raise TRexError('Expected a unicast next-hop MAC, got ' + mac)
        if peer in mapping:
            raise TRexError('Duplicate protocol: ' + peer)
        mapping[peer] = mac.lower()
    return mapping


def selected_routes(text, mapping):
    """Only import the selected (*) unicast path in each BIRD master table."""
    table = None
    routes = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('Table ') and line.endswith(':'):
            table = line[6:-1]
            continue
        if table is None:
            raise TRexError('Unexpected BIRD route response: ' + line)
        if table not in ('master4', 'master6') or line.startswith(('via ', 'dev ')):
            continue
        # BIRD omits the prefix on alternate paths. Never promote one if
        # the preferred path is via a different, unmapped protocol.
        match = re.fullmatch(r'(?:(\S+/\d+)\s+)?(\S+)\s+\[([^\s\]]+)\s+[^]]+\]\s*(.*)', line)
        if not match:
            raise TRexError('Unexpected BIRD route: ' + line)
        net, kind, peer, flags = match.groups()
        if peer not in mapping or kind != 'unicast' or not flags.startswith('*'):
            continue
        try:
            prefix = ipaddress.ip_network(net)
        except ValueError:
            raise TRexError('Invalid selected BIRD prefix: ' + str(net))
        if table != 'master%d' % prefix.version or prefix in routes:
            raise TRexError('Ambiguous BIRD prefix: ' + net)
        routes[prefix] = dict(network=str(prefix.network_address), length=prefix.prefixlen,
                              mac=mapping[peer], protocol=peer)
    return sorted(routes.values(), key=lambda r: (r['network'], r['length']))


def sync_routes(bird, client, port, peers):
    """Replace this port's snapshot, including withdrawal of missing routes."""
    mapping = parse_peers(peers)
    protocols = {line.split()[0] for line in bird.get_protocols_info().splitlines() if line.split()}
    missing = mapping.keys() - protocols
    if missing:
        raise TRexError('Unknown BIRD protocols: ' + ', '.join(sorted(missing)))
    routes = selected_routes(bird.get_routes_info(), mapping)
    if routes != client.get_tx_routes(port):
        client.set_tx_routes(port, routes)
    return routes
