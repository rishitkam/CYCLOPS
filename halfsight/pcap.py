"""
Real PCAP I/O — turn CYCLOPS from an in-memory simulation into a tool that
ingests actual capture files (the artifact a passive tap / data diode produces).

`read_pcap(path)` parses genuine link-layer bytes — Ethernet / raw-IP / Linux
cooked, IPv4/IPv6 (with fragments), TCP/UDP, the TCP timestamp option, DNS questions and partial-HTTP
requests — into `halfsight.types.Packet`. Pure standard library, so it runs
anywhere. Classic pcap and pcapng (the Wireshark default) are both read; if
`dpkt` is installed it supplies the framing for classic pcap.

`write_pcap(path, packets)` emits a real, Wireshark-openable classic pcap from
`Packet` objects, so labeled lab traffic can be round-tripped through the exact
ingestion path a production deployment would use.
"""
from __future__ import annotations

import hashlib
import socket
import struct
from typing import Iterator, List, Optional

from .tls import HelloCollector
from .types import (Packet, FLAG_FIN, FLAG_SYN, FLAG_RST, FLAG_PSH, FLAG_ACK)

# ---- link-layer / protocol constants --------------------------------------
DLT_EN10MB = 1      # Ethernet
DLT_RAW = 101       # raw IPv4/IPv6
DLT_LINUX_SLL = 113 # Linux cooked
DLT_RAW_BSD = 12    # raw IP as some BSD tools number it
DLT_LINUX_SLL2 = 276 # Linux cooked v2 (tcpdump -i any)
ETYPES_IP = (0x0800, 0x86DD)
PCAP_MAGIC_US = 0xA1B2C3D4
PCAP_MAGIC_NS = 0xA1B23C4D
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"   # Section Header Block, same in both byte orders

QTYPE_NUM = {"A": 1, "NS": 2, "CNAME": 5, "NULL": 10, "MX": 15, "TXT": 16, "AAAA": 28}
QTYPE_STR = {v: k for k, v in QTYPE_NUM.items()}
HTTP_METHODS = (b"GET ", b"POST", b"HEAD", b"PUT ", b"OPTI", b"DELE")


# =============================================================================
# DNS helpers (question section only — no compression pointers in questions)
# =============================================================================
def _encode_dns_query(qname: str, qtype: str) -> bytes:
    hdr = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)  # RD set, 1 question
    q = b"".join(bytes([len(l)]) + l.encode() for l in qname.strip(".").split(".") if l)
    q += b"\x00"
    q += struct.pack("!HH", QTYPE_NUM.get(qtype.upper(), 1), 1)   # qtype, IN
    return hdr + q


def _parse_dns_question(payload: bytes):
    if len(payload) < 12:
        return None, None
    qd = struct.unpack("!H", payload[4:6])[0]
    if qd < 1:
        return None, None
    i = 12
    labels = []
    while i < len(payload):
        ln = payload[i]
        if ln == 0:
            i += 1
            break
        if ln & 0xC0:          # a pointer should not appear in a question
            return None, None
        labels.append(payload[i + 1:i + 1 + ln].decode("latin-1", "replace"))
        i += 1 + ln
    if i + 4 > len(payload):
        return ".".join(labels) or None, "A"
    qtype = struct.unpack("!H", payload[i:i + 2])[0]
    return ".".join(labels) or None, QTYPE_STR.get(qtype, str(qtype))


# =============================================================================
# Writer — real classic pcap from Packet objects
# =============================================================================
def _ip_checksum(hdr: bytes) -> int:
    s = 0
    for i in range(0, len(hdr), 2):
        s += (hdr[i] << 8) + hdr[i + 1]
    s = (s >> 16) + (s & 0xFFFF)
    s += (s >> 16)
    return (~s) & 0xFFFF


def _ip_to_bytes(ip: str) -> bytes:
    return bytes(int(o) for o in ip.split("."))


def _build_l4_payload(p: Packet) -> bytes:
    if p.proto == "UDP" and (p.dst_port == 53 or p.src_port == 53) and p.dns_qname:
        return _encode_dns_query(p.dns_qname, p.dns_qtype or "A")
    if p.http_partial:                       # a real, incomplete HTTP request
        return b"GET / HTTP/1.1\r\nHost: x\r\nX-a: " + b"a" * max(0, p.length - 26)
    n = max(0, p.length)
    return b"\x00" * min(n, 1400)


def _build_tcp(p: Packet, payload: bytes) -> bytes:
    opts = b""
    if p.tcp_tsval is not None:
        opts = b"\x01\x01" + struct.pack("!BBII", 8, 10, p.tcp_tsval & 0xFFFFFFFF,
                                         (p.tcp_tsecr or 0) & 0xFFFFFFFF)
    while len(opts) % 4:
        opts += b"\x00"
    offset = (20 + len(opts)) // 4
    seq = (p.tcp_seq or 0) & 0xFFFFFFFF
    ack = (p.tcp_ack or 0) & 0xFFFFFFFF
    hdr = struct.pack("!HHIIBBHHH", p.src_port, p.dst_port, seq, ack,
                      (offset << 4), p.tcp_flags & 0xFF, 65535, 0, 0)
    return hdr + opts + payload


def _build_udp(p: Packet, payload: bytes) -> bytes:
    return struct.pack("!HHHH", p.src_port, p.dst_port, 8 + len(payload), 0) + payload


def _build_frame(p: Packet) -> bytes:
    payload = _build_l4_payload(p)
    if p.proto == "TCP":
        l4 = _build_tcp(p, payload); proto = 6
    elif p.proto == "UDP":
        l4 = _build_udp(p, payload); proto = 17
    else:
        l4 = payload; proto = 0
    total = 20 + len(l4)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, proto, 0,
                     _ip_to_bytes(p.src_ip), _ip_to_bytes(p.dst_ip))
    ip = ip[:10] + struct.pack("!H", _ip_checksum(ip)) + ip[12:]
    eth = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return eth + ip + l4


def write_pcap(path: str, packets: List[Packet]) -> int:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", PCAP_MAGIC_US, 2, 4, 0, 0, 65535, DLT_EN10MB))
        for p in packets:
            frame = _build_frame(p)
            ts = max(0.0, p.ts)
            f.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1_000_000),
                                len(frame), len(frame)))
            f.write(frame)
    return len(packets)


# =============================================================================
# Reader — pure python, with optional dpkt backend for classic pcap
# =============================================================================
MAX_FRAGMENTS = 4096            # datagrams remembered while awaiting later fragments
_PROTO_NAME = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMP"}
MAX_RECORD = 64 * 1024 * 1024   # a larger record length means a corrupt file


def _remember_fragment(frags: Optional[dict], key, ports) -> None:
    if frags is None:
        return
    frags.pop(key, None)                    # re-insert so a reused IP id counts as new
    if len(frags) >= MAX_FRAGMENTS:         # bounded: spoofed fragments cannot eat memory
        frags.pop(next(iter(frags)))
    frags[key] = ports


def _parse_l4(l4: bytes, wire: int, proto: int, src: str, dst: str,
              ts: float) -> Optional[Packet]:
    """TCP/UDP parsing shared by IPv4 and IPv6. `wire` is the on-wire L4 size
    from the IP header; it exceeds len(l4) when snaplen truncated the capture."""
    if proto == 6 and len(l4) >= 20:           # TCP
        sport, dport = struct.unpack("!HH", l4[0:4])
        seq, ack = struct.unpack("!II", l4[4:12])
        off = max(20, (l4[12] >> 4) * 4)
        flags = l4[13]
        tsval = tsecr = None
        opts = l4[20:off]
        i = 0
        while i < len(opts):
            k = opts[i]
            if k == 0:
                break
            if k == 1:
                i += 1; continue
            if i + 1 >= len(opts):
                break
            ln = opts[i + 1]
            if k == 8 and ln == 10 and i + 10 <= len(opts):
                tsval, tsecr = struct.unpack("!II", opts[i + 2:i + 10])
            i += max(2, ln)
        payload = l4[off:]
        # A snaplen cut also hides the blank line, so only judge a request
        # incomplete when every byte of it was captured.
        http_partial = (dport in (80, 8080) and payload[:4] in HTTP_METHODS
                        and wire <= len(l4) and b"\r\n\r\n" not in payload)
        return Packet(ts, src, dst, sport, dport, "TCP", max(0, wire - off), tcp_flags=flags,
                      tcp_tsval=tsval, tcp_tsecr=tsecr, tcp_seq=seq, tcp_ack=ack,
                      http_partial=http_partial, payload=payload or None)
    if proto == 17 and len(l4) >= 8:           # UDP
        sport, dport = struct.unpack("!HH", l4[0:4])
        qn = qt = None
        if dport == 53 or sport == 53:
            qn, qt = _parse_dns_question(l4[8:])
        return Packet(ts, src, dst, sport, dport, "UDP", max(0, wire - 8),
                      dns_qname=qn, dns_qtype=qt)
    if proto in (1, 58) and len(l4) >= 8:      # ICMP: no ports, but floods and scans use it
        return Packet(ts, src, dst, 0, 0, "ICMP", max(0, wire - 8))
    return None


def _finish(data: bytes, l4: bytes, wire: int, proto: int, src: str, dst: str, ts: float,
            frag_off: int, more: bool, ident: int, frags: Optional[dict]) -> Optional[Packet]:
    """Resolve fragmentation, parse L4 and stamp the evidence digest."""
    key = (src, dst, ident, proto)
    if frag_off:
        # Later fragments carry no L4 header: credit their bytes to the flow of
        # the first fragment, or skip them rather than invent ports.
        ports = frags.get(key) if frags is not None else None
        if ports is None:
            return None
        pkt = Packet(ts, src, dst, ports[0], ports[1], _PROTO_NAME.get(proto, "UDP"), wire)
    else:
        pkt = _parse_l4(l4, wire, proto, src, dst, ts)
        if pkt is None:
            return None
        if more:
            _remember_fragment(frags, key, (pkt.src_port, pkt.dst_port))
    pkt.digest = hashlib.sha256(data).hexdigest()
    return pkt


def _parse_ipv4(data: bytes, ts: float, frags: Optional[dict] = None) -> Optional[Packet]:
    if len(data) < 20 or (data[0] >> 4) != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total, ident, frag = struct.unpack("!HHH", data[2:8])
    total = total or len(data)                 # 0 = TSO: the NIC had not filled it in yet
    if ihl < 20 or total < ihl:
        return None
    data = data[:total]                        # drop Ethernet padding
    src = ".".join(str(b) for b in data[12:16])
    dst = ".".join(str(b) for b in data[16:20])
    return _finish(data, data[ihl:], total - ihl, data[9], src, dst, ts,
                   frag & 0x1FFF, bool(frag & 0x2000), ident, frags)


def _parse_ipv6(data: bytes, ts: float, frags: Optional[dict] = None) -> Optional[Packet]:
    if len(data) < 40 or (data[0] >> 4) != 6:
        return None
    plen = struct.unpack("!H", data[4:6])[0]
    total = 40 + plen if plen else len(data)   # 0 = TSO / jumbogram
    data = data[:total]
    src = socket.inet_ntop(socket.AF_INET6, data[8:24])
    dst = socket.inet_ntop(socket.AF_INET6, data[24:40])
    nxt, off = data[6], 40
    frag_off = ident = 0
    more = False
    while nxt in (0, 43, 44, 60):              # hop-by-hop, routing, fragment, dest-options
        if len(data) < off + 8:
            return None
        if nxt == 44:
            field, ident = struct.unpack("!HI", data[off + 2:off + 8])
            frag_off, more = field >> 3, bool(field & 1)
            step = 8
        else:
            step = (data[off + 1] + 1) * 8
        nxt = data[off]
        off += step
        if frag_off:                           # what follows is mid-datagram, not a header
            break
    if total < off:
        return None
    return _finish(data, data[off:], total - off, nxt, src, dst, ts,
                   frag_off, more, ident, frags)


def _parse_ip(data: bytes, ts: float, frags: Optional[dict] = None) -> Optional[Packet]:
    if data and data[0] >> 4 == 6:
        return _parse_ipv6(data, ts, frags)
    return _parse_ipv4(data, ts, frags)


def _link_to_ip(linktype: int, frame: bytes):
    """Strip the link-layer header; None if the frame does not carry IP."""
    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return None
        etype = struct.unpack("!H", frame[12:14])[0]
        off = 14
        while etype in (0x8100, 0x88A8) and len(frame) >= off + 4:      # VLAN tag(s)
            etype = struct.unpack("!H", frame[off + 2:off + 4])[0]
            off += 4
        return frame[off:] if etype in ETYPES_IP else None
    if linktype in (DLT_RAW, DLT_RAW_BSD):
        return frame
    if linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return None
        return frame[16:] if struct.unpack("!H", frame[14:16])[0] in ETYPES_IP else None
    if linktype == DLT_LINUX_SLL2:
        if len(frame) < 20:
            return None
        return frame[20:] if struct.unpack("!H", frame[0:2])[0] in ETYPES_IP else None
    return None


_link_to_ipv4 = _link_to_ip     # former name


def _frames_classic(f) -> Iterator[tuple]:
    """Yield (ts, linktype, frame) from a classic pcap."""
    gh = f.read(24)
    if len(gh) < 24:
        return
    magic = struct.unpack("<I", gh[0:4])[0]
    if magic in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian = "<"; nano = magic == PCAP_MAGIC_NS
    elif struct.unpack(">I", gh[0:4])[0] in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian = ">"; nano = struct.unpack(">I", gh[0:4])[0] == PCAP_MAGIC_NS
    else:
        raise ValueError("not a pcap or pcapng file")
    linktype = struct.unpack(endian + "I", gh[20:24])[0]
    rh = struct.Struct(endian + "IIII")
    while True:
        h = f.read(16)
        if len(h) < 16:
            break
        ts_sec, ts_frac, incl, _orig = rh.unpack(h)
        if incl > MAX_RECORD:
            break
        frame = f.read(incl)
        if len(frame) < incl:
            break
        yield ts_sec + (ts_frac / 1e9 if nano else ts_frac / 1e6), linktype, frame


def _parse_idb(body: bytes, endian: str) -> tuple:
    """Interface Description Block -> (linktype, snaplen, ticks per second)."""
    linktype, _res, snaplen = struct.unpack(endian + "HHI", body[:8])
    ticks = 1_000_000
    i = 8
    while i + 4 <= len(body):
        code, ln = struct.unpack(endian + "HH", body[i:i + 4])
        if code == 0:
            break
        if code == 9 and ln >= 1 and i + 4 < len(body):       # if_tsresol
            r = body[i + 4]
            ticks = 2 ** (r & 0x7F) if r & 0x80 else 10 ** r
        i += 4 + ln + (-ln % 4)
    return linktype, snaplen, ticks


def _frames_pcapng(f) -> Iterator[tuple]:
    """Yield (ts, linktype, frame) from a pcapng. Stops at the first block whose
    length cannot be trusted, because nothing after it can be located."""
    endian = "<"
    ifaces: list = []
    last_ts = 0.0
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        prefix = b""
        if head[:4] == PCAPNG_SHB:            # new section: own endianness and interfaces
            prefix = f.read(4)
            if prefix == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif prefix == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                return
            ifaces = []
        btype, blen = struct.unpack(endian + "II", head)
        need = blen - 8 - len(prefix)
        if need < 4 or blen % 4 or blen > MAX_RECORD:
            return
        rest = f.read(need)
        if len(rest) < need:
            return
        body = rest[:-4]                      # minus the trailing copy of the length
        if prefix:
            continue
        if btype == 1 and len(body) >= 8:     # Interface Description
            ifaces.append(_parse_idb(body, endian))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet
            iface, hi, lo, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            if iface >= len(ifaces) or cap > len(body) - 20:
                continue
            linktype, _snap, ticks = ifaces[iface]
            last_ts = ((hi << 32) | lo) / ticks
            yield last_ts, linktype, body[20:20 + cap]
        elif btype == 3 and len(body) >= 4 and ifaces:        # Simple Packet
            orig = struct.unpack(endian + "I", body[:4])[0]
            linktype, snap, _ticks = ifaces[0]
            cap = min(orig, snap or orig, len(body) - 4)
            yield last_ts, linktype, body[4:4 + cap]          # SPB has no time of its own


def _is_pcapng(path: str) -> bool:
    with open(path, "rb") as f:
        return f.read(4) == PCAPNG_SHB


class PacketDecoder:
    """Frames in, packets out. Holds the little state that spans packets: IP fragments
    and TLS hellos split over several segments. Used for files and live capture alike."""

    def __init__(self) -> None:
        self._frags: dict = {}
        self._hellos = HelloCollector()

    def decode(self, ts: float, linktype: int, frame: bytes) -> Optional[Packet]:
        ipd = _link_to_ip(linktype, frame)
        pkt = _parse_ip(ipd, ts, self._frags) if ipd else None
        if pkt is not None and pkt.payload:
            pkt.hello = self._hellos.feed((pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port),
                                          pkt.tcp_seq or 0, pkt.payload)
            if pkt.hello is not None:
                pkt.sni = pkt.hello.sni
            pkt.payload = None              # content is never kept past this point
        return pkt


def _to_packets(frames) -> Iterator[Packet]:
    decoder = PacketDecoder()
    for ts, linktype, frame in frames:
        pkt = decoder.decode(ts, linktype, frame)
        if pkt:
            yield pkt


def _read_pcap_pure(path: str) -> Iterator[Packet]:
    ng = _is_pcapng(path)                     # trust the magic, not the extension
    with open(path, "rb") as f:
        yield from _to_packets(_frames_pcapng(f) if ng else _frames_classic(f))


def _read_pcap_dpkt(path: str) -> Iterator[Packet]:
    import dpkt
    if _is_pcapng(path):      # dpkt reports one link type per file; pcapng has one per interface
        yield from _read_pcap_pure(path)
        return
    with open(path, "rb") as f:
        reader = dpkt.pcap.Reader(f)
        linktype = reader.datalink()
        yield from _to_packets((float(ts), linktype, bytes(buf)) for ts, buf in reader)


def read_pcap(path: str, backend: str = "auto") -> Iterator[Packet]:
    """Yield Packet objects from a real capture. backend: 'auto'|'pure'|'dpkt'."""
    if backend in ("auto", "dpkt"):
        try:
            import dpkt  # noqa: F401
            yield from _read_pcap_dpkt(path)
            return
        except ImportError:
            if backend == "dpkt":
                raise
    yield from _read_pcap_pure(path)
