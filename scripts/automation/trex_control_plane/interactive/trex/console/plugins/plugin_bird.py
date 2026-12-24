#!/usr/bin/python

import os
import math
import time

from trex.console.plugins import *
from trex.stl.api import *
from trex.pybird.bird_cfg_creator import *
from trex.pybird.pybird_zmq_client import *
from trex.pybird.tx_routes import sync_routes

'''
Bird plugin
'''

class Bird_Plugin(ConsolePlugin):

    def __init__(self):
        super(Bird_Plugin, self).__init__()
        self.console = None

    def plugin_description(self):
        return 'Bird plugin for simple communication with PyBirdserver'

    def set_plugin_console(self, trex_console):
        self.console = trex_console

    @staticmethod
    def _path_arg(value):
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            return value[1:-1]
        return value

    def plugin_load(self):
        self.add_argument("-p", "--port", type = int,
                dest     = 'port',
                required = True,
                help     = 'port to use')
        self.add_argument("-m", "--mac", type = str,
                dest     = 'mac', 
                required = True,
                help     = 'mac address to use')
        # ipv4 args
        self.add_argument("--ipv4", type = str,
                dest     = 'ipv4', 
                help     = 'src ip to use')
        self.add_argument("--ipv4-subnet", type = int,
                dest     = 'ipv4_subnet', 
                help     = 'ipv4 subnet to use')
        # ipv6 args
        self.add_argument("--ipv6-enable", action = "store_true",
                dest     = 'ipv6_enabled', 
                default  = False,
                help     = 'ipv6 enable, default False')
        self.add_argument("--ipv6", type = str,
                dest     = 'ipv6',
                help     = 'ipv6 enable, default False')
        self.add_argument("--ipv6-subnet", type = int,
                dest     = 'ipv6_subnet', 
                help     = 'ipv6 subnet ip to use')
        # vlan args        
        self.add_argument("--vlans", type = int, nargs="*",
                dest     = 'vlans', 
                help     = 'vlans for bird node')
        self.add_argument("--tpids", type = int, nargs="*",
                dest     = 'tpids', 
                help     = 'tpids for bird node')
        self.add_argument("--mtu", type = int,
                dest     = 'mtu',
                help     = 'mtu of the bird node')

        # set_config params
        self.add_argument("-f", "--file", type=self._path_arg,
                required = True,
                dest     = 'file_path',
                help     = 'file path where the config file is located')

        self.add_argument("-r", "--routes", type=self._path_arg,
                dest     = 'routes_file',
                help     = 'file path where the routes are located')

        # add_route params
        self.add_argument("--first-ip", type = str,
                help     = 'First IPv4 or IPv6 address for generated /32 or /128 routes')
        self.add_argument("--total-routes", type = int,
                help     = 'total routes to be added to bird config')
        self.add_argument("--next-hop", type = str,
                help     = 'next hop for each route, best practice with current bird interface ip')
        self.add_argument('--protocols', nargs='+', required=True,
                          help='Exact BIRD protocol names to wait for')
        self.add_argument('--timeout', type=float, default=60,
                          help='Seconds to wait for protocols (0 checks once)')
        self.add_argument('--peers', nargs='+', required=True, metavar='PROTOCOL=MAC',
                          help='BIRD protocol names and TRex next-hop MACs')
        self.add_argument('--follow', type=float, default=0,
                          help='Follow BIRD changes in the foreground for this many seconds')
        self.add_argument('--interval', type=float, default=1,
                          help='Refresh period for --follow, in seconds')

        if self.console is None:
            raise TRexError("Trex console must be provided in order to load Bird plugin")

        port = int(os.environ.get('TREX_BIRD_PORT', '4509'))
        if not 1 <= port <= 65535:
            raise TRexError('Invalid TREX_BIRD_PORT')
        self.pybird = PyBirdClient(ip=self.console.server, port=port)
        self.pybird.connect()
        if self.console.readonly:
            return
        try:
            self.pybird.acquire()
        except Exception:
            self.pybird.disconnect()
            raise

    def plugin_unload(self):
        if self.console is None:
            raise TRexError("Trex console must be provided in order to unload Bird plugin")

        if self.pybird.handler is not None:
            self.pybird.release()
        self.pybird.disconnect()

    def _require_writer(self):
        if self.pybird.handler is None:
            raise TRexError('BIRD configuration changes are unavailable in read-only mode')

    # Bird commands
    def do_add_node(self, port, mac, ipv4, ipv4_subnet, ipv6_enabled, ipv6, ipv6_subnet, vlans, tpids, mtu):
        ''' Simple adding bird node with arguments. '''
        self._require_writer()
        self._require_namespaces(port)
        self.trex_client.set_bird_node(node_port   = port,
                                mac           = mac,
                                ipv4          = ipv4,
                                ipv4_subnet   = ipv4_subnet,
                                ipv6_enabled  = ipv6_enabled,
                                ipv6          = ipv6,
                                ipv6_subnet   = ipv6_subnet,
                                vlans         = vlans,
                                tpids         = tpids,
                                mtu           = mtu)

    def do_set_empty_config(self):
        ''' Set empty bird config with no routing protocols. '''
        self._require_writer()
        print(self.pybird.set_empty_config())

    def do_show_config(self):
        ''' Return the current bird configuration as it for now. '''
        print(self.pybird.get_config())

    def do_show_protocols(self):
        ''' Show the bird protocols in a user friendly way. '''
        print(self.pybird.get_protocols_info())

    def do_wait_protocols(self, protocols, timeout):
        '''Wait until every named BIRD protocol reports the up state.'''
        self.pybird.check_protocols_up(protocols, timeout=timeout, poll_rate=.2)
        print('BIRD protocols up: ' + ', '.join(protocols))

    def do_show_status(self):
        ''' Show the running BIRD version, router ID and timestamps. '''
        for key, value in self.pybird.get_status().items():
            print('%s: %s' % (key, value))

    def do_show_routes(self):
        ''' Show the route tables inside BIRD. '''
        print(self.pybird.get_routes_info() or 'No routes')

    def do_sync_routes(self, port, peers, follow, interval):
        '''Steer generated traffic using selected BIRD IPv4 and IPv6 routes.'''
        if self.console.readonly:
            raise TRexError('Cannot change TX routes in read-only mode')
        if not math.isfinite(follow) or follow < 0 or not math.isfinite(interval) or interval <= 0:
            raise TRexError('Expected nonnegative --follow and positive --interval')
        deadline = time.monotonic() + follow
        last = None
        while True:
            routes = sync_routes(self.pybird, self.trex_client, port, peers)
            if routes != last:
                print('Port %d: %d BIRD TX routes' % (port, len(routes)))
                last = routes
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(interval, remaining))

    def do_show_tx_routes(self, port):
        '''Show routes installed on this TRex port.'''
        routes = self.trex_client.get_tx_routes(port)
        for row in routes:
            print('{network}/{length} via {mac}'.format(**row), row.get('protocol', ''))
        if not routes:
            print('No TX routes')

    def do_clear_tx_routes(self, port):
        '''Restore normal destination MAC selection on an acquired port.'''
        if self.console.readonly:
            raise TRexError('Cannot change TX routes in read-only mode')
        self.trex_client.set_tx_routes(port, [])

    def _require_namespaces(self, port):
        if self.trex_client.get_port_info([port])[0].get('stack') == 'legacy':
            raise TRexError('BIRD nodes require Linux namespaces; use sync_routes for TX steering on macOS')

    def do_show_nodes(self, port):
        ''' Show all bird nodes on port '''
        self._require_namespaces(port)
        res = self.trex_client.set_namespace(port, method='get_nodes', only_bird = True)
        list_of_macs = res['result']['nodes']
        res = self.trex_client.set_namespace(port, method='get_nodes_info', macs_list = list_of_macs)
        if len(res['result']['nodes']):
            self._print_nodes_info_as_table(res)
        else:
            print("No bird nodes on port %s" % port)

    def do_add_routes(self, first_ip, total_routes, next_hop):
        ''' Adding static routes to bird config. '''
        self._require_writer()
        config = self._add_routes(self.pybird.get_config(), first_ip, total_routes, next_hop)
        res = self.pybird.set_config(config)
        print("Bird configuration result: %s" % res)

    # Adding routing protocols
    def do_set_config(self, file_path, routes_file, first_ip, total_routes, next_hop):
        ''' Add wanted config to bird configuration. '''
        self._require_writer()
        generate = any(value is not None for value in (first_ip, total_routes, next_hop))
        if routes_file is not None and generate:
            raise TRexError('Choose either --routes or generated routes')

        with open(file_path, 'r') as f:
            new_config = f.read()

        if routes_file is not None:
            with open(routes_file, 'r') as f:
                new_config += '\n' + f.read()
        elif generate:
            new_config = self._add_routes(new_config, first_ip, total_routes, next_hop)

        res = self.pybird.set_config(new_config)
        print("Bird configuration result: %s" % res)

    # helper functions
    @staticmethod
    def _add_routes(config, first_ip, total_routes, next_hop):
        if not first_ip or total_routes is None or not next_hop:
            raise TRexError('Supply --first-ip, --total-routes and --next-hop together')
        creator = BirdCFGCreator(config)
        creator.add_many_routes(first_ip, total_routes, next_hop)
        return creator.build_config()

    def _print_nodes_info_as_table(self, res):
        headers = ["Node MAC", "ipv4 address", "ipv4 subnet", "ipv6 enabled", "ipv6 address", "ipv6 subnet", "vlans", "tpids"]
        table = text_tables.TRexTextTable('Bird nodes information')
        table.header(headers)

        table.set_cols_align(["c"] * len(headers))
        table.set_cols_width([17] * len(headers))
        table.set_cols_dtype(['t'] * len(headers))


        for node in res['result']['nodes']:
            table.add_row([node['ether']['src'],
            node['ipv4'].get('src', '-'),
            node['ipv4']['subnet'] if node['ipv4']['subnet'] != 0 else '-',
            "True" if node['ipv6']['enabled'] else "False",
            node['ipv6'].get('src', '-'),
            node['ipv6']['subnet'] if node['ipv6']['subnet'] != 0 else '-',
            node['vlan']['tags'] if node['vlan']['tags'] else '-',
            node['vlan']['tpids'] if node['vlan']['tpids'] else '-'
             ])

        text_tables.print_table_with_header(table, table.title, buffer = sys.stdout)
