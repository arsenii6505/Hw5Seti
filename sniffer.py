import argparse
import ipaddress
import select
import socket
import struct
import sys
import time

def mac_str(b):
    return ':'.join('%02x' % x for x in b)


def ipv4_str(b):
    return socket.inet_ntop(socket.AF_INET, b)


def ipv6_str(b):
    return socket.inet_ntop(socket.AF_INET6, b)


def format_tcp_flags(flags):
    parts = []
    if flags & 0x001: parts.append('F')   # FIN
    if flags & 0x002: parts.append('S')   # SYN
    if flags & 0x004: parts.append('R')   # RST
    if flags & 0x008: parts.append('P')   # PSH
    if flags & 0x010: parts.append('.')   # ACK
    if flags & 0x020: parts.append('U')   # URG
    if flags & 0x040: parts.append('E')   # ECE
    if flags & 0x080: parts.append('C')   # CWR
    if flags & 0x100: parts.append('N')   # NS
    return '[' + ''.join(parts) + ']'


def format_time(ts):
    lt = time.localtime(ts)
    usec = int(round((ts - int(ts)) * 1_000_000))
    if usec >= 1_000_000:
        usec -= 1_000_000
    return time.strftime('%H:%M:%S', lt) + f'.{usec:06d}'


def hex_dump(data):
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = ' '.join(f'{b:02x}' for b in chunk).ljust(47)
        ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        lines.append(f'{i:04x}  {hex_part}  {ascii_part}')
    return lines


def parse_ethernet(data):
    if len(data) < 14:
        return None
    return {
        'dst': mac_str(data[0:6]),
        'src': mac_str(data[6:12]),
        'type': struct.unpack('!H', data[12:14])[0],
        'payload': data[14:],
    }


def parse_ipv4(data):
    if len(data) < 20:
        return None
    vihl = data[0]
    ver = vihl >> 4
    ihl = (vihl & 0x0f) * 4
    if ver != 4 or ihl < 20 or len(data) < ihl:
        return None
    total_len = struct.unpack('!H', data[2:4])[0]
    ident = struct.unpack('!H', data[4:6])[0]
    flags_frag = struct.unpack('!H', data[6:8])[0]
    flags = flags_frag >> 13
    frag = flags_frag & 0x1fff
    ttl = data[8]
    proto = data[9]
    cksum = struct.unpack('!H', data[10:12])[0]
    src = data[12:16]
    dst = data[16:20]
    fp = []
    if flags & 0x2: fp.append('DF')
    if flags & 0x1: fp.append('MF')
    flags_str = ''.join(fp) if fp else '0'
    end = min(total_len, len(data)) if total_len >= ihl else len(data)
    return {
        'src': ipv4_str(src), 'dst': ipv4_str(dst),
        'ttl': ttl, 'proto': proto,
        'total_len': total_len, 'id': ident,
        'flags': flags_str, 'frag': frag, 'cksum': cksum,
        'payload': data[ihl:end],
    }


def parse_ipv6(data):
    if len(data) < 40:
        return None
    ver_tc_fl = struct.unpack('!I', data[0:4])[0]
    ver = (ver_tc_fl >> 28) & 0xf
    if ver != 6:
        return None
    tc = (ver_tc_fl >> 20) & 0xff
    flow_label = ver_tc_fl & 0xfffff
    payload_len = struct.unpack('!H', data[4:6])[0]
    nh = data[6]
    hop_limit = data[7]
    src = data[8:24]
    dst = data[24:40]
    end = min(40 + payload_len, len(data))
    return {
        'src': ipv6_str(src), 'dst': ipv6_str(dst),
        'hop_limit': hop_limit, 'nh': nh,
        'payload_len': payload_len, 'flow_label': flow_label,
        'traffic_class': tc,
        'payload': data[40:end],
    }


def parse_tcp(data):
    if len(data) < 20:
        return None
    sport, dport, seq, ack, off_flags, win, cksum, urg = \
        struct.unpack('!HHIIHHHH', data[:20])
    doff = (off_flags >> 12) * 4
    flags = off_flags & 0x1ff
    if doff < 20 or len(data) < doff:
        return None
    return {
        'sport': sport, 'dport': dport,
        'seq': seq, 'ack': ack,
        'flags': flags, 'flags_str': format_tcp_flags(flags),
        'win': win, 'cksum': cksum, 'urg': urg,
        'payload': data[doff:],
    }


def parse_udp(data):
    if len(data) < 8:
        return None
    sport, dport, length, cksum = struct.unpack('!HHHH', data[:8])
    return {
        'sport': sport, 'dport': dport,
        'length': length, 'cksum': cksum,
        'payload': data[8:],
    }


def parse_packet(data):
    res = {
        'levels': [],
        'final_proto': 'TRUNCATED',
        'src_display': '?',
        'dst_display': '?',
        'info': '',
        'is_ip': False,
        'is_ipv4': False,
        'is_ipv6': False,
        'ip_src': None,
        'ip_dst': None,
        'ip_proto': None,
        'sport': None,
        'dport': None,
    }

    eth = parse_ethernet(data)
    if eth is None:
        return res

    res['levels'].append((
        'Ethernet',
        f"src={eth['src']} dst={eth['dst']} type=0x{eth['type']:04x}"
    ))

    etype = eth['type']
    payload = eth['payload']
    is_v6 = False

    if etype == 0x0800:
        ip = parse_ipv4(payload)
        if ip is None:
            res['final_proto'] = 'IPv4(truncated)'
            res['src_display'] = eth['src']
            res['dst_display'] = eth['dst']
            return res
        res['is_ipv4'] = True
        res['is_ip'] = True
        res['levels'].append((
            'IPv4',
            f"src={ip['src']} dst={ip['dst']} ttl={ip['ttl']} "
            f"proto={ip['proto']} len={ip['total_len']} "
            f"id=0x{ip['id']:04x} flags={ip['flags']} frag={ip['frag']} "
            f"cksum=0x{ip['cksum']:04x}"
        ))
        ip_payload, ip_proto = ip['payload'], ip['proto']
        ip_src, ip_dst = ip['src'], ip['dst']

    elif etype == 0x86dd:
        ip = parse_ipv6(payload)
        if ip is None:
            res['final_proto'] = 'IPv6(truncated)'
            res['src_display'] = eth['src']
            res['dst_display'] = eth['dst']
            return res
        res['is_ipv6'] = True
        res['is_ip'] = True
        is_v6 = True
        res['levels'].append((
            'IPv6',
            f"src={ip['src']} dst={ip['dst']} "
            f"hop_limit={ip['hop_limit']} nh={ip['nh']} "
            f"payload_len={ip['payload_len']} "
            f"flow_label=0x{ip['flow_label']:05x}"
        ))
        ip_payload, ip_proto = ip['payload'], ip['nh']
        ip_src, ip_dst = ip['src'], ip['dst']

    else:
        res['final_proto'] = f'ETH(type=0x{etype:04x})'
        res['src_display'] = eth['src']
        res['dst_display'] = eth['dst']
        return res

    res['ip_src'] = ip_src
    res['ip_dst'] = ip_dst
    res['ip_proto'] = ip_proto

    src_p = f'[{ip_src}]' if is_v6 else ip_src
    dst_p = f'[{ip_dst}]' if is_v6 else ip_dst

    if ip_proto == 6:
        tcp = parse_tcp(ip_payload)
        if tcp is None:
            res['final_proto'] = ('IPv6(nh=6)' if is_v6 else 'IPv4(proto=6)')
            res['src_display'] = ip_src
            res['dst_display'] = ip_dst
            return res
        res['final_proto'] = 'TCP'
        res['src_display'] = f"{src_p}:{tcp['sport']}"
        res['dst_display'] = f"{dst_p}:{tcp['dport']}"
        res['info'] = tcp['flags_str']
        res['sport'], res['dport'] = tcp['sport'], tcp['dport']
        res['levels'].append((
            'TCP',
            f"sport={tcp['sport']} dport={tcp['dport']} "
            f"seq={tcp['seq']} ack={tcp['ack']} "
            f"flags={tcp['flags_str']} win={tcp['win']} "
            f"cksum=0x{tcp['cksum']:04x}"
        ))

    elif ip_proto == 17:
        udp = parse_udp(ip_payload)
        if udp is None:
            res['final_proto'] = ('IPv6(nh=17)' if is_v6 else 'IPv4(proto=17)')
            res['src_display'] = ip_src
            res['dst_display'] = ip_dst
            return res
        res['final_proto'] = 'UDP'
        res['src_display'] = f"{src_p}:{udp['sport']}"
        res['dst_display'] = f"{dst_p}:{udp['dport']}"
        res['sport'], res['dport'] = udp['sport'], udp['dport']
        res['levels'].append((
            'UDP',
            f"sport={udp['sport']} dport={udp['dport']} "
            f"len={udp['length']} cksum=0x{udp['cksum']:04x}"
        ))

    else:
        res['final_proto'] = (f'IPv6(nh={ip_proto})' if is_v6
                              else f'IPv4(proto={ip_proto})')
        res['src_display'] = ip_src
        res['dst_display'] = ip_dst

    return res


class FilterNode:
    def match(self, pkt):
        raise NotImplementedError


class AndNode(FilterNode):
    def __init__(self, l, r): self.l, self.r = l, r
    def match(self, pkt): return self.l.match(pkt) and self.r.match(pkt)


class OrNode(FilterNode):
    def __init__(self, l, r): self.l, self.r = l, r
    def match(self, pkt): return self.l.match(pkt) or self.r.match(pkt)


class NotNode(FilterNode):
    def __init__(self, c): self.c = c
    def match(self, pkt): return not self.c.match(pkt)


class ProtoNode(FilterNode):
    def __init__(self, proto): self.proto = proto
    def match(self, pkt):
        if not pkt['is_ip']:
            return False
        return {
            'tcp': pkt['ip_proto'] == 6,
            'udp': pkt['ip_proto'] == 17,
            'ip': pkt['is_ipv4'],
            'ip6': pkt['is_ipv6'],
        }.get(self.proto, False)


class HostNode(FilterNode):
    def __init__(self, addr, direction):
        try:
            self.addr = str(ipaddress.ip_address(addr))
        except ValueError:
            self.addr = addr
        self.direction = direction
    def match(self, pkt):
        if not pkt['is_ip']:
            return False
        s, d = pkt['ip_src'], pkt['ip_dst']
        if self.direction == 'src': return s == self.addr
        if self.direction == 'dst': return d == self.addr
        return s == self.addr or d == self.addr


class NetNode(FilterNode):
    def __init__(self, spec, direction):
        if '/' in spec:
            addr, plen = spec.split('/')
            plen = int(plen)
        else:
            addr = spec
            plen = 128 if ':' in addr else 32
        self.is_v6 = ':' in addr
        try:
            if self.is_v6:
                self.net = ipaddress.IPv6Network(f'{addr}/{plen}', strict=False)
            else:
                self.net = ipaddress.IPv4Network(f'{addr}/{plen}', strict=False)
        except ValueError as e:
            raise ValueError(f'Invalid network {spec!r}: {e}')
        self.direction = direction

    def _in(self, a):
        try:
            if self.is_v6:
                return ipaddress.IPv6Address(a) in self.net
            return ipaddress.IPv4Address(a) in self.net
        except ValueError:
            return False

    def match(self, pkt):
        if not pkt['is_ip']:
            return False
        if self.is_v6 != pkt['is_ipv6']:
            return False
        if self.direction == 'src': return self._in(pkt['ip_src'])
        if self.direction == 'dst': return self._in(pkt['ip_dst'])
        return self._in(pkt['ip_src']) or self._in(pkt['ip_dst'])


class PortNode(FilterNode):
    def __init__(self, port, direction):
        try:
            self.port = int(port)
        except ValueError:
            try:
                self.port = socket.getservbyname(port)
            except OSError:
                raise ValueError(f'Invalid port {port!r}')
        self.direction = direction

    def match(self, pkt):
        s, d = pkt['sport'], pkt['dport']
        if s is None or d is None:
            return False
        if self.direction == 'src': return s == self.port
        if self.direction == 'dst': return d == self.port
        return s == self.port or d == self.port


KEYWORDS = {'tcp', 'udp', 'ip', 'ip6', 'and', 'or',
            'not', 'src', 'dst', 'host', 'net', 'port'}


def tokenize(expr):
    tokens = []
    i, n = 0, len(expr)
    while i < n:
        c = expr[i]
        if c.isspace():
            i += 1
            continue
        if c in '()':
            tokens.append(c)
            i += 1
            continue
        j = i
        while j < n and not expr[j].isspace() and expr[j] not in '()':
            j += 1
        word = expr[i:j]
        i = j
        if word.lower() in KEYWORDS:
            tokens.append(word.lower())
        else:
            tokens.append(('V', word))
    return tokens


class Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self):
        t = self.peek()
        self.pos += 1
        return t

    def expect_value(self):
        t = self.consume()
        if isinstance(t, tuple) and t[0] == 'V':
            return t[1]
        raise ValueError(f'Expected value, got {t!r}')

    def parse(self):
        node = self.parse_or()
        if self.pos != len(self.tokens):
            raise ValueError(f'Unexpected token: {self.peek()!r}')
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek() == 'or':
            self.consume()
            node = OrNode(node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek() == 'and':
            self.consume()
            node = AndNode(node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek() == 'not':
            self.consume()
            return NotNode(self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        t = self.peek()
        if t == '(':
            self.consume()
            node = self.parse_or()
            if self.consume() != ')':
                raise ValueError("Expected ')'")
            return node
        if t in ('tcp', 'udp', 'ip', 'ip6'):
            self.consume()
            return ProtoNode(t)

        direction = None
        if t in ('src', 'dst'):
            direction = self.consume()
            t = self.peek()

        if t == 'host':
            self.consume()
            return HostNode(self.expect_value(), direction)
        if t == 'net':
            self.consume()
            return NetNode(self.expect_value(), direction)
        if t == 'port':
            self.consume()
            return PortNode(self.expect_value(), direction)
        raise ValueError(f'Unexpected token: {t!r}')


def build_simple_filter(args):
    nodes = []
    if args.proto:
        nodes.append(ProtoNode(args.proto))
    if args.host:
        nodes.append(HostNode(args.host, None))
    if args.port:
        nodes.append(PortNode(str(args.port), None))
    if not nodes:
        return None
    f = nodes[0]
    for n in nodes[1:]:
        f = AndNode(f, n)
    return f


class PcapWriter:
    def __init__(self, filename):
        self.f = open(filename, 'wb')
        # magic, major, minor, thiszone, sigfigs, snaplen, linktype
        self.f.write(struct.pack('<IHHiIII',
                                 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        self.f.flush()

    def write(self, ts, data):
        ts_sec = int(ts)
        ts_usec = int(round((ts - ts_sec) * 1_000_000))
        if ts_usec >= 1_000_000:
            ts_sec += 1
            ts_usec -= 1_000_000
        elif ts_usec < 0:
            ts_sec -= 1
            ts_usec += 1_000_000
        self.f.write(struct.pack('<IIII', ts_sec, ts_usec,
                                 len(data), len(data)))
        self.f.write(data)
        self.f.flush()

    def close(self):
        self.f.close()


def capture_loop(interfaces, args, filter_node, pcap_writer):
    sockets = {}
    for iface in interfaces:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                              socket.ntohs(0x0003))
            s.bind((iface, 0))
            s.setblocking(False)
            sockets[s] = iface
        except PermissionError:
            print(f'Error: permission denied for {iface} (need root / CAP_NET_RAW)',
                  file=sys.stderr)
            sys.exit(1)
        except OSError as e:
            print(f'Error: cannot open {iface}: {e}', file=sys.stderr)
            sys.exit(1)

    if not sockets:
        print('Error: no interfaces', file=sys.stderr)
        sys.exit(1)

    count = 0
    try:
        while True:
            if args.count is not None and count >= args.count:
                break
            try:
                readable, _, _ = select.select(list(sockets.keys()), [], [], 0.5)
            except InterruptedError:
                continue
            for s in readable:
                iface = sockets[s]
                try:
                    data = s.recv(65535)
                except (BlockingIOError, OSError):
                    continue
                if not data:
                    continue
                ts = time.time()
                parsed = parse_packet(data)
                if filter_node is not None and not filter_node.match(parsed):
                    continue

                # ---- output ----
                line = (f"{format_time(ts)} {iface} {parsed['final_proto']} "
                        f"{parsed['src_display']} > {parsed['dst_display']} "
                        f"{len(data)}")
                if parsed['info']:
                    line += f" {parsed['info']}"
                print(line, flush=True)

                if args.verbose:
                    for name, fields in parsed['levels']:
                        print(f'    {name}: {fields}', flush=True)

                if args.hex:
                    for hl in hex_dump(data):
                        print(hl, flush=True)

                if pcap_writer:
                    pcap_writer.write(ts, data)

                count += 1
                if args.count is not None and count >= args.count:
                    break
    except KeyboardInterrupt:
        pass
    finally:
        for s in sockets:
            s.close()


def main():
    p = argparse.ArgumentParser(description='Packet sniffer')
    p.add_argument('-i', dest='iface', action='append', required=True,
                   metavar='IFACE', help='interface to sniff')
    p.add_argument('-w', dest='write', metavar='FILE',
                   help='write packets to pcap file')
    p.add_argument('-c', dest='count', type=int, metavar='N',
                   help='stop after N packets')
    p.add_argument('-v', dest='verbose', action='store_true',
                   help='verbose header fields')
    p.add_argument('-x', dest='hex', action='store_true',
                   help='hex dump each packet')
    p.add_argument('--proto', dest='proto', choices=['tcp', 'udp'])
    p.add_argument('--host', dest='host')
    p.add_argument('--port', dest='port', type=int)
    p.add_argument('expression', nargs='?',
                   help='tcpdump-style filter expression')

    args = p.parse_args()

    filter_node = build_simple_filter(args)

    if args.expression:
        try:
            tokens = tokenize(args.expression)
            expr_node = Parser(tokens).parse()
            filter_node = (AndNode(filter_node, expr_node)
                           if filter_node else expr_node)
        except ValueError as e:
            print(f'Error parsing filter: {e}', file=sys.stderr)
            sys.exit(1)

    pcap_writer = None
    if args.write:
        try:
            pcap_writer = PcapWriter(args.write)
        except OSError as e:
            print(f'Error opening pcap file: {e}', file=sys.stderr)
            sys.exit(1)

    try:
        capture_loop(args.iface, args, filter_node, pcap_writer)
    finally:
        if pcap_writer:
            pcap_writer.close()


if __name__ == '__main__':
    main()