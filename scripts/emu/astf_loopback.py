"""Resolve the four clients of astf/udp_topo_traffic.py on a private port pair."""

import argparse

from trex.emu.api import EMUClientObj, EMUNamespaceKey, EMUNamespaceObj, EMUProfile, Ipv4, Ipv6, Mac


def host(index, gateway, ipv6):
    mac = Mac('02:74:72:65:00:%02x' % index).V()
    if ipv6:
        # The low 32 bits match the ASTF client generator (16.0.0.1–4).
        prefix = '2001:db8:%x::1000:' % max(index, gateway)
        return EMUClientObj(mac=mac, ipv6=Ipv6(prefix + format(index, 'x')).V(),
                            dg_ipv6=Ipv6(prefix + format(gateway, 'x')).V(), plugs={'ipv6': {}})
    return EMUClientObj(mac=mac, ipv4=Ipv4('16.0.0.%d' % index).V(),
                        ipv4_dg=Ipv4('16.0.0.%d' % gateway).V(),
                        plugs={'arp': {}})


class Loopback:
    def get_profile(self, tunables):
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument('--ipv6', action='store_true', help='Use IPv6-only clients and neighbor discovery')
        parser.add_argument('--qinq', action='store_true', help='Use stacked 802.1Q and 802.1ad namespaces')
        args = parser.parse_args(tunables)
        namespaces = []
        for vlan, first, gateway in ((None, 1, 251), (17, 3, 252)):
            tpid = None
            if args.qinq:
                vlan = [100 + first, 17]
                tpid = [0x8100 if first == 1 else 0x88a8, 0x8100]
            for port, hosts in ((0, [(first, gateway), (first + 1, gateway)]), (1, [(gateway, first)])):
                key = EMUNamespaceKey(vport=port, tci=vlan, tpid=tpid)
                namespaces.append(EMUNamespaceObj(ns_key=key,
                                                  clients=[host(i, gw, args.ipv6) for i, gw in hosts]))
        return EMUProfile(ns=namespaces)


def register():
    return Loopback()
