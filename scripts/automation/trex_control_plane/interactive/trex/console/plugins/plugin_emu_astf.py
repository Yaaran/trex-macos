#!/usr/bin/python

import ipaddress
import math
import time

from trex.console.plugins import ConsolePlugin
from trex.common.trex_exceptions import TRexError
from trex.astf.topo import ASTFTopology
from trex.utils.text_opts import format_text


class _UnresolvedGateway(TRexError):
    pass


class EMU_ASTF_Plugin(ConsolePlugin):
    def plugin_description(self):
        return 'Build an ASTF topology from resolved EMU clients'

    def __init__(self):
        super(EMU_ASTF_Plugin, self).__init__()
        self.console = None

    def set_plugin_console(self, console):
        self.console = console

    def plugin_load(self):
        if self.console is None:
            raise TRexError('Trex console must be provided in order to load emu plugin')
        
        c = self.console.client
        c_mode = c.get_mode()
        if c_mode != "ASTF":
            raise TRexError('TRex client mode must be ASTF, current client mode: %s' % c_mode)
        
        if not hasattr(self.console, 'emu_client'):
            raise TRexError('Cannot find trex emu client in console, load emu plugin first')

        self.add_argument('--timeout', type=float, default=0,
                          help='Seconds to wait for EMU gateway resolution (default: check once)')
        self.add_argument('--family', choices=['auto', 'ipv4', 'ipv6'], default='auto',
                          help='Select client addresses and gateways (auto prefers IPv4 on dual-stack clients)')

    def do_sync_topo(self, timeout=0, family='auto'):
        """Use EMU clients and their resolved gateway MACs for ASTF traffic."""
        # The emu plugin may have been unloaded or reconnected since load.
        emu_c = getattr(self.console, 'emu_client', None)
        if emu_c is None:
            raise TRexError('Load the emu plugin before synchronizing topology')
        astf_c = self.console.client
        if not astf_c.handler:
            raise TRexError('Acquire ASTF ports before synchronizing topology')
        if not math.isfinite(timeout) or timeout < 0:
            raise TRexError('Expected a finite nonnegative timeout')
        deadline = time.monotonic() + timeout
        while True:
            try:
                emu_topo = self._topology(emu_c.get_all_ns_and_clients(), family)
                break
            except _UnresolvedGateway:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise
                time.sleep(min(.2, remaining))

        astf_c.topo_mngr.set_topology(emu_topo, upload=True)
        astf_c.logger.info(format_text("emu topo synced\n", 'green', 'bold'))

    @staticmethod
    def _topology(emu_ns_and_c, family='auto'):
        emu_topo = ASTFTopology()
        next_vif = {}
        owners = {}
        if family not in ('auto', 'ipv4', 'ipv6'):
            raise TRexError('Expected family auto, ipv4 or ipv6')

        for ns in emu_ns_and_c:
            # take only clients ns
            if ns['vport'] % 2:
                continue

            port = ns['vport']
            tags = ns.get('tci', [])
            tpids = ns.get('tpid', []) or [0] * len(tags)
            if len(tags) > 2 or len(tags) != len(tpids) or (len(tags) == 2 and tags[1] and not tags[0]):
                raise TRexError('Expected up to two ordered VLAN tags and matching TPIDs')
            vlans = [tag for tag in tags if tag]
            vlan = vlans if len(vlans) == 2 else (vlans[0] if vlans else 0)
            if len(vlans) == 2 and tpids[1] not in (0, 0x8100):
                raise TRexError('Inner VLAN TPID must be 0x8100')
            outer_tpid = (tpids[0] if vlans else 0) or 0x8100

            for c in ns.get('clients', []):
                # Different EMU namespaces on a port share one ASTF VIF space.
                next_vif[port] = next_vif.get(port, 0) + 1
                port_id = '%s.%s' % (port, next_vif[port])
                src_mac  = c['mac']  # mac is mandatory for client
                src_ipv4 = c.get('ipv4') or ''
                if src_ipv4 == '0.0.0.0':
                    src_ipv4 = ''
                try:
                    # Match EMU's GetSourceIPv6 order; link-local addresses
                    # alone do not identify a routable client pool.
                    addresses = (ipaddress.IPv6Address(c[key]) for key in ('dhcp_ipv6', 'ipv6', 'ipv6_slaac')
                                 if c.get(key))
                    addr6 = next((a for a in addresses if not a.is_unspecified), None)
                except ValueError as exc:
                    raise TRexError('Invalid IPv6 client address: %s' % exc)
                use6 = family == 'ipv6' or (family == 'auto' and not src_ipv4)
                if (use6 and not addr6) or (not use6 and not src_ipv4):
                    raise TRexError('Cannot sync: node %s has no usable %s address' %
                                    (src_mac, 'IPv6' if use6 else 'IPv4'))
                if use6:
                    src_ipv4 = ''
                    key = str(ipaddress.IPv4Address(int(addr6) & 0xffffffff))
                else:
                    key = src_ipv4
                if key in owners:
                    raise TRexError('ASTF client key %s is shared by %s and %s' % (key, owners[key], src_mac))
                owners[key] = src_mac

                version = 'ipv6' if use6 else 'ipv4'
                gw = c.get('ipv6_dgw' if use6 else 'dgw') or {}
                if c.get(version + '_force_dg'):
                    dst = c.get(version + '_force_mac')
                elif gw.get('resolve'):
                    dst = gw.get('rmac')
                else:
                    dst = (c.get('ipv6_router') or {}).get('dgmac') if use6 else None
                if not dst or dst == '00:00:00:00:00:00':
                    raise _UnresolvedGateway('Cannot sync: node with mac: "%s" has no resolved default gateway mac address' % src_mac)
                emu_topo.add_vif(port_id=port_id, src_mac=src_mac, src_ipv4=src_ipv4,
                                 src_ipv6=str(addr6) if addr6 else '', vlan=vlan, outer_tpid=outer_tpid)
                emu_topo.add_gw(port_id=port_id, src_start=key, src_end=key, dst=dst)

        if emu_topo.is_empty():
            raise TRexError('Cannot sync: no EMU clients on ASTF client ports')
        return emu_topo
