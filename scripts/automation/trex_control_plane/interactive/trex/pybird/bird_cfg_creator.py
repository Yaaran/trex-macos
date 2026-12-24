from ipaddress import ip_address, ip_network
from itertools import chain
import re

# cfg must include a dummy router id in case bird running with no interfaces
# also must include device protocol for scanning new connections
DEFAULT_CFG = """
router id 100.100.100.100;
protocol device {
    scan time 1;
}
"""  

class BirdCFGCreator:
    '''
        This class is used to create bird.conf file. Able to read a given config or using a default one, add/remove routes/routes protocols.
        And finally create the wanted config file. 
    '''
    # Each BIRD static protocol has a single address family. Keep the
    # original IPv4 name for existing configurations and export filters.
    stat_name = "bird_cfg_routes"
    stat_name6 = "bird_cfg_routes6"

    def __init__(self, cfg_string = DEFAULT_CFG):
        '''
            Construct BirdCFGCreator object with a given cfg_string.
            
            :Parameters:
                cfg_string: string
                    The given bird.conf with all the protocols as string. In case cfg_string was not supply default cfg will be filled instead
        '''
        self.cfg = cfg_string
        self.routes = []              # i.e: route 0.0.0.0/0 via 198.51.100.130; 
        self.extended_routes = []     # i.e:  route 192.168.10.0/24 via 198.51.100.100 {
                                      #            ospf_metric1 = 20;      # Set extended attribute
                                      #          }

        self.protocols = {}           # map every protocol to it's names and data
                                      # i.e: {protocol: {name1: {from_conf: True, data: "some data"}}}
        self._static_ends = {}
        self._init_protocols_dict()

    def add_protocol(self, protocol, name, data, from_conf = False):
        '''
            Add protocol to our future cfg. 
            
            :Parameters:
                protocol: string
                    The protocol we are about to add 
                        i.e: bgp, rip..
                name: string
                    The name of out protocol in bird 
                        i.e: bgp1, my_rip
                        Must be unique in the cfg.
                data: string
                    The data inside the protocol as a string 
                        i.e:
                        "ipv4 {
                        import all;
                        export all;}"
                from_conf: bool
                    Internal usage, True/False if that protocol was given by the self.cfg. False by deafult
            :raises:
                + :exc:`Exception` - in case trying to add an existing protocol or static one with BirdCFGCreator name.
        '''
        if protocol == 'static' and self._is_api_static_protocol(name) and not from_conf:
            raise Exception('Protocol %s named: "%s" is saved for BirdCFGCreator!' % (protocol, name))
        if protocol in self.protocols.keys():
            if name in self.protocols[protocol]:
                raise Exception('Protocol %s named: "%s" is already in the config file' % (protocol, name))
            else:
                self.protocols[protocol][name] = {'from_conf': from_conf, 'data': data}
        else:
            self.protocols[protocol] = {name: {'from_conf': from_conf, 'data': data}}

    def remove_protocol(self, protocol, name):
        '''
            Remove the protocol from our future cfg.
            
            :Parameters:
                protocol: string
                    The protocol to be removed 
                        i.e: bgp, rip. Not to be confused with the name as it in bird i.e bgp1, my_rip..
                name: string 
                    Protocol name (as it in bird) to be removed 
                        i.e: bgp1, my_rip. Not to be confused with the protocol itself like bgp, rip..
            
            :raises:
                + :exc:`Exception` - in case protocol was not added before or it is part of the original bird.cfg.
        '''
        if protocol in self.protocols.keys() and name in self.protocols[protocol]:
            if self.protocols[protocol][name]['from_conf']:
                raise Exception('cannot delete %s protocol named "%s", it is from conf file' % (protocol, name))
            del self.protocols[protocol][name]
            if self.protocols[protocol] == {}:
                del self.protocols[protocol]
        else:
            raise Exception('There is no %s protocol named "%s"' % (protocol, name))

    def add_route(self, dst_cidr, next_hop):
        """
            Adding simple route to our future cfg. Simple route is any route where after "via" there are no brackets and there is only 1 term
                i.e: route 1.1.1.0/24 via "eth0"
            
            :Parameters:
                dst_cidr: string
                    Destination ip and subnetmask in cidr notation
                        i.e: 1.1.1.0/24
                next_hop: string
                    Next hop to get the dst_cidr. 
        """
        self.routes.append(Route(dst_cidr, next_hop))
    
    def add_extended_route(self, dst_cidr, next_hop):
        """
            Adding more complex route to our future cfg. Extended route is any route where after "via" there are more than 1 term 
                i.e: route 10.1.1.0/24 via 198.51.100.3 { rip_metric = 3; };
            
            :Parameters:
                dst_cidr: string
                    Destination ip and subnetmask in cidr notation i.e: 1.1.1.0/24
                next_hop: string
                    Next hop to get the dst_cidr. In extended route next_hop is more informative
                        i.e: 198.51.100.3 { rip_metric = 3; };
        """
        self.extended_routes.append(ExtRoute(dst_cidr, next_hop))

    def add_many_routes(self, start_ip, total_routes, next_hop, jump = 1):
        """
            Add IPv4 /32 or IPv6 /128 host routes, starting at start_ip.
            
            :Parameters:
                start_ip: string
                    First ip to start to start counting from i.e: 1.1.1.2
                
                total_routes: int
                    Total number of routes to add
                
                next_hop: string
                    The next hop that will be in each route

                jump: int
                    The amount of ip addresses to jump from each route
        """
        for dst, from_str in self._generate_ips(start_ip, total_routes, next_hop, jump):
            self.add_route(dst, from_str)

    def remove_route(self, dst_cidr, next_hop = None):
        '''
            Remove route from our future cfg by his dst_cidr and next_hop. If next_hop was not provided it will remove every route with dst_cidr.
            
            :Parameters:
                dst_cidr: string
                    Destination ip and subnetmask in cidr notation
                        i.e: 1.1.1.0/24
                next_hop: string
                    Next hop to get the dst_cidr. This is an optional argument, in case it was not provided it will remove every route with dst_cidr.
        '''
        removed = False
        for routes, route_type in ((self.routes, Route), (self.extended_routes, ExtRoute)):
            wanted = route_type(dst_cidr, next_hop or '')
            count = len(routes)
            routes[:] = [r for r in routes if r.dst_cidr != wanted.dst_cidr or
                         (next_hop is not None and r.next_hop != wanted.next_hop)]
            removed |= len(routes) != count
        if not removed:
            print("Did not find route: %s" % dst_cidr)

    def build_config(self):
        '''
            Create our final bird.conf content. Merge the given bird.cfg from constructor with the routes & protocols the user added.
        '''
        additions = []
        for protocol, pro_data in self.protocols.items():
            for pro_name, pro_name_data in pro_data.items():
                if pro_name_data['from_conf']:
                    continue
                body = self._fix_protocol_data(pro_name_data['data'])
                additions.append('\nprotocol %s %s %s\n' % (protocol, pro_name, body))

        by_family = {4: [], 6: []}
        for route in chain(self.routes, self.extended_routes):
            by_family[route.version].append(str(route))

        inserts = []
        for version, name in ((4, self.stat_name), (6, self.stat_name6)):
            if not by_family[version]:
                continue
            body = '\n'.join(by_family[version]) + '\n'
            if name in self._static_ends:
                inserts.append((self._static_ends[name], body))
            else:
                additions.append('\nprotocol static %s {\nipv%d {\nexport all;\nimport all;\n};\n%s}\n'
                                 % (name, version, body))

        # Insert from the end so offsets stay valid. Never mutate the base
        # config: callers can render, edit and render again before uploading.
        cfg = self.cfg
        for pos, body in sorted(inserts, reverse=True):
            cfg = cfg[:pos] + '\n' + body + cfg[pos:]
        return cfg + ''.join(additions)

    def _generate_ips(self, start, total_routes, next_hop, jump):
        address = ip_address(start)
        if not isinstance(jump, int) or not jump:
            raise ValueError('Expected a nonzero integer route increment')
        # Validate the whole range before adding any of it to the builder.
        if (not isinstance(total_routes, int) or total_routes <= 0 or
                not 0 <= int(address) + (total_routes - 1) * jump < 1 << address.max_prefixlen):
            raise ValueError('Expected a positive route count within the IPv%d address range' % address.version)
        for i in range(total_routes):
            yield '%s/%d' % (address + i * jump, address.max_prefixlen), next_hop

    def _fix_protocol_data(self, data):
        """ fix opening & closing brackets for a data protocol string """
        data = data.strip()
        if not data.startswith('{'):
            data = '{\n' + data
        if not data.endswith('}'):
            data = data + '\n}\n'
        return data

    def _init_protocols_dict(self):
        # Locate the closing brace of each protocol, skipping nested channel
        # and filter blocks, comments, and quoted interface names.
        tokens = re.compile(r'''#[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'[^']*'|'''
                            r'\bprotocol\s+(\w+)(?:\s+(\w+))?(?:\s+from\s+\w+)?\s*\{|[{}]', re.S | re.I)
        depth = 0
        for token in tokens.finditer(self.cfg):
            if token.group(1):
                protocol, name = token.groups()
                protocol = protocol.lower()
                start = token.end()
                depth = 1
            elif depth and token.group() == '{':
                depth += 1
            elif depth and token.group() == '}':
                depth -= 1
                if not depth:
                    if name and protocol == 'static' and self._is_api_static_protocol(name):
                        self._static_ends[name] = token.start()
                    if name or protocol not in self.protocols:
                        self.add_protocol(protocol, name or protocol, self.cfg[start:token.start()], from_conf=True)

    def _is_api_static_protocol(self, pro_name):
        return pro_name in (self.stat_name, self.stat_name6)

    def __repr__(self):
        return "Routes: {}\nExtended: {}\nProtocols: {}".format(self.routes, self.extended_routes, self.protocols)

    # example methods
    def add_simple_rip(self):
        """ Add simple rip config """
        rip_data = """
                ipv4 {
                    import all;
                    export all;
                };
                interface "*";
        """
        self.add_protocol("rip", "rip1", rip_data)

    def add_simple_bgp(self):
        """ Add simple bgp config """
        bgp_data1 = """
            local 1.1.1.3 as 65000;
            neighbor 1.1.1.1 as 65000;
            ipv4 {
                    import all;
                    export all;
            };
        """
        bgp_data2 = """
            local 1.1.2.3 as 65000;
            neighbor 1.1.2.1 as 65000;
            ipv4 {
                    import all;
                    export all;
            };
        """
        self.add_protocol("bgp", "my_bgp1", bgp_data1)
        self.add_protocol("bgp", "my_bgp2", bgp_data2)

    def add_simple_ospf(self):
        """ Add simple ospf config """
        ospf_data = """
                    ipv4 {
                            import all;
                            export all;
                    };
                    area 0 {
                        interface "*" {
                            type pointopoint;
                        };
                    }; 
        """
        self.add_protocol("ospf", "ospf1", ospf_data)


class Route:

    def __init__(self, dst_cidr, next_hop):
        self.version = self._cidr_version(dst_cidr)
        if not self.version:
            raise ValueError("Expected an IPv4 or IPv6 prefix, got: %s" % dst_cidr)
        self.dst_cidr = dst_cidr
        self.next_hop = next_hop

    @staticmethod
    def _cidr_version(prefix):
        if isinstance(prefix, str) and '/' in prefix:
            try:
                return ip_network(prefix).version
            except ValueError:
                pass
        return None

    @staticmethod
    def is_ipv4_cidr(ip):
        return Route._cidr_version(ip) == 4

    @staticmethod
    def is_ipv6_cidr(ip):
        return Route._cidr_version(ip) == 6

    def __repr__(self):
        semi_colon = '' if self.next_hop.endswith(';') else ';'
        return "route {} via {}{}".format(self.dst_cidr, self.next_hop, semi_colon)

class ExtRoute(Route):

    def __init__(self, dst_cidr, next_hop):
        ''' Construct Extended Route object specifing how to get dst_cidr, next_hop is a string'''
        next_hop = next_hop.lstrip()
        if next_hop.startswith('via'):
            next_hop = next_hop[4:]  # remove the via, it's added in repr() method
        Route.__init__(self, dst_cidr, next_hop)

    def __repr__(self):
        return "route {} via {}".format(self.dst_cidr, self.next_hop)
