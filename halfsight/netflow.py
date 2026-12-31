"""NetFlow v5/v9, IPFIX and sFlow v5: what routers and switches already export.

One datagram in, flows (or sampled packets) out. The format is recognised from the
version field, so one UDP port can serve every exporter.

A flow record is a summary, so be clear about what it can and cannot support:
  * counts, sizes, ports, start and end times: yes
  * "nobody answered": yes, the SYN flag without the ACK flag survives in the record
  * reply size from ACK numbers, DNS names, TLS hellos: no, those need packets
sFlow carries real packet headers for 1 in N packets. ACK numbers are cumulative, so
the reply size can still be measured from a sample even though the packets are not all
there; counts are scaled up by N and are therefore estimates.

Everything here arrives from the network unauthenticated. Lengths are checked, memory is
bounded, and a malformed datagram is counted and dropped, never raised.
"""
from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .pcap import DLT_EN10MB, DLT_RAW, PacketDecoder
from .types import FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN, Packet, UniFlow

PORTS = {"netflow": 2055, "ipfix": 4739, "sflow": 6343}
MAX_TEMPLATES = 4096
_NTP_EPOCH = 2208988800
_PROTO = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMP"}
_HEADERS = {"TCP": 40, "UDP": 28, "ICMP": 28}       # IPv4 + minimal L4, per packet

# Information elements we use (NetFlow v9 and IPFIX share these numbers)
_IE = {1: "bytes", 2: "pkts", 4: "proto", 6: "flags", 7: "sport", 8: "src4", 11: "dport",
       12: "dst4", 21: "up_last", 22: "up_first", 27: "src6", 28: "dst6", 85: "bytes", 86: "pkts",
       150: "s_first", 151: "s_last", 152: "ms_first", 153: "ms_last", 154: "ntp_first",
       155: "ntp_last", 156: "ntp_first", 157: "ntp_last", 158: "us_ago_first",
       159: "us_ago_last", 160: "boot_ms"}


@dataclass
class Decoded:
    flows: List[UniFlow] = field(default_factory=list)
    packets: List[Packet] = field(default_factory=list)


def make_flow(src: str, dst: str, sport: int, dport: int, proto: int, pkts: int, octets: int,
              first: float, last: float, flags: int) -> UniFlow:
    """A half-flow from an exported summary. Exporters count IP headers; we count payload."""
    name = _PROTO.get(proto, "UDP")
    payload = max(0, octets - pkts * (_HEADERS[name] + 20 * (":" in src)))
    f = UniFlow(src, dst, sport, dport, name, start_ts=first, last_ts=max(first, last),
                packets=pkts, bytes=payload, data_packets=pkts if payload else 0,
                arrival_ts=[first], payload_sizes=[-(-payload // pkts) if pkts else 0])
    f.from_record = True
    if name == "TCP":
        f.syn, f.fin, f.rst, f.psh = (int(flags & b > 0) for b in (FLAG_SYN, FLAG_FIN, FLAG_RST, FLAG_PSH))
        f.ack = max(1, pkts - f.syn) if flags & FLAG_ACK else 0
    return f


class FlowDecoder:
    """Decodes datagrams from any number of exporters; remembers their templates."""

    def __init__(self) -> None:
        self._templates: Dict[Tuple, Optional[List[Tuple[Optional[str], int]]]] = {}
        self._packets = PacketDecoder()
        self.stats = {"datagrams": 0, "malformed": 0, "waiting_for_template": 0, "records": 0}

    def feed(self, data: bytes, exporter: str, now: Optional[float] = None) -> Decoded:
        now = time.time() if now is None else now
        out = Decoded()
        self.stats["datagrams"] += 1
        try:
            version = struct.unpack("!H", data[:2])[0]
            if version == 5:
                self._v5(data, out)
            elif version == 9:
                self._v9(data, exporter, out)
            elif version == 10:
                self._ipfix(data, exporter, out)
            elif version == 0 and struct.unpack("!I", data[:4])[0] == 5:
                self._sflow(data, now, out)
            else:
                raise ValueError("unknown version")
        except (ValueError, struct.error, IndexError, OverflowError):
            self.stats["malformed"] += 1
        self.stats["records"] += len(out.flows) + len(out.packets)
        return out

    # ---- NetFlow v5: fixed layout ---------------------------------------------
    def _v5(self, d: bytes, out: Decoded) -> None:
        _, count, uptime, secs, nsecs = struct.unpack("!HHIII", d[:16])
        if count > 30 or len(d) < 24 + 48 * count:
            raise ValueError("bad count")
        boot = secs + nsecs / 1e9 - uptime / 1000
        for i in range(count):
            r = struct.unpack("!4s4s4sHHIIIIHHBBBBHHBBH", d[24 + 48 * i:72 + 48 * i])
            out.flows.append(make_flow(
                socket.inet_ntoa(r[0]), socket.inet_ntoa(r[1]), r[9], r[10], r[13], r[5], r[6],
                boot + r[7] / 1000, boot + r[8] / 1000, r[12]))

    # ---- NetFlow v9 and IPFIX: templates, then data -----------------------------
    def _v9(self, d: bytes, exporter: str, out: Decoded) -> None:
        _, _, uptime, secs, _, source = struct.unpack("!HHIIII", d[:20])
        self._sets(d[20:], (exporter, 9, source), out, secs - uptime / 1000, secs, 0, 1)

    def _ipfix(self, d: bytes, exporter: str, out: Decoded) -> None:
        _, length, secs, _, domain = struct.unpack("!HHIII", d[:16])
        if not 16 <= length <= len(d):
            raise ValueError("bad length")
        self._sets(d[16:length], (exporter, 10, domain), out, None, secs, 2, 3)

    def _sets(self, d: bytes, who: Tuple, out: Decoded, boot: Optional[float], sent: float,
              template_set: int, options_set: int) -> None:
        pos = 0
        while pos + 4 <= len(d):
            sid, length = struct.unpack("!HH", d[pos:pos + 4])
            if length < 4 or pos + length > len(d):
                raise ValueError("bad set length")
            body = d[pos + 4:pos + length]
            pos += length
            if sid == template_set:
                self._learn(body, who)
            elif sid == options_set:
                self._learn_options(body, who)
            elif sid >= 256:
                key = who + (sid,)
                if key not in self._templates:
                    self.stats["waiting_for_template"] += 1
                elif self._templates[key]:
                    self._records(body, self._templates[key], out, boot, sent)

    def _remember(self, key: Tuple, fields) -> None:
        self._templates.pop(key, None)
        if len(self._templates) >= MAX_TEMPLATES:
            self._templates.pop(next(iter(self._templates)))
        self._templates[key] = fields

    def _learn(self, b: bytes, who: Tuple) -> None:
        pos = 0
        while pos + 4 <= len(b):
            tid, count = struct.unpack("!HH", b[pos:pos + 4])
            if tid < 256:                                   # padding
                return
            pos += 4
            fields = []
            for _ in range(count):
                ie, size = struct.unpack("!HH", b[pos:pos + 4])
                pos += 4
                name = _IE.get(ie)
                if who[1] == 10 and ie & 0x8000:            # vendor field: skip its value
                    pos += 4
                    name = None
                fields.append((name, size))
            self._remember(who + (tid,), fields)

    def _learn_options(self, b: bytes, who: Tuple) -> None:
        """Options describe the exporter, not traffic. Remember the id so data is skipped."""
        if len(b) >= 2 and struct.unpack("!H", b[:2])[0] >= 256:
            self._remember(who + (struct.unpack("!H", b[:2])[0],), None)

    def _records(self, b: bytes, fields, out: Decoded, boot: Optional[float], sent: float) -> None:
        least = sum(1 if size == 0xFFFF else size for _, size in fields)
        if not least:
            return
        pos = 0
        while pos + least <= len(b):
            r: Dict[str, bytes] = {}
            for name, size in fields:
                if size == 0xFFFF:                          # variable length (IPFIX)
                    size = b[pos]
                    pos += 1
                    if size == 255:
                        size = struct.unpack("!H", b[pos:pos + 2])[0]
                        pos += 2
                if pos + size > len(b):
                    raise ValueError("record overruns set")
                if name:
                    r[name] = b[pos:pos + size]
                pos += size
            flow = self._to_flow(r, boot, sent)
            if flow:
                out.flows.append(flow)

    @staticmethod
    def _to_flow(r: Dict[str, bytes], boot: Optional[float], sent: float) -> Optional[UniFlow]:
        def num(k: str) -> int:
            return int.from_bytes(r.get(k, b""), "big")

        if len(r.get("src4", b"")) == 4 and len(r.get("dst4", b"")) == 4 and any(r["src4"]):
            src, dst = socket.inet_ntoa(r["src4"]), socket.inet_ntoa(r["dst4"])
        elif len(r.get("src6", b"")) == 16 and len(r.get("dst6", b"")) == 16:
            src, dst = (socket.inet_ntop(socket.AF_INET6, r[k]) for k in ("src6", "dst6"))
        else:
            return None                                     # MPLS, layer 2, ...
        if not num("pkts"):
            return None
        if "boot_ms" in r:
            boot = num("boot_ms") / 1000

        def when(end: str) -> float:
            if f"ms_{end}" in r:
                return num(f"ms_{end}") / 1000
            if f"s_{end}" in r:
                return float(num(f"s_{end}"))
            if f"ntp_{end}" in r:
                return (num(f"ntp_{end}") >> 32) - _NTP_EPOCH + (num(f"ntp_{end}") & 0xFFFFFFFF) / 2 ** 32
            if f"us_ago_{end}" in r:
                return sent - num(f"us_ago_{end}") / 1e6
            if f"up_{end}" in r and boot is not None:
                return boot + num(f"up_{end}") / 1000
            return float(sent)

        return make_flow(src, dst, num("sport"), num("dport"), num("proto"), num("pkts"),
                         num("bytes"), when("first"), when("last"), num("flags") & 0xFF)

    # ---- sFlow v5: sampled packet headers ---------------------------------------
    def _sflow(self, d: bytes, now: float, out: Decoded) -> None:
        kind = struct.unpack("!I", d[4:8])[0]
        if kind not in (1, 2):
            raise ValueError("bad agent address")
        pos = 8 + (4 if kind == 1 else 16) + 12
        samples = struct.unpack("!I", d[pos:pos + 4])[0]
        pos += 4
        for _ in range(min(samples, 512)):
            fmt, length = struct.unpack("!II", d[pos:pos + 8])
            body = d[pos + 8:pos + 8 + length]
            if len(body) < length:
                raise ValueError("sample overruns datagram")
            pos += 8 + length
            if fmt in (1, 3):                               # flow sample, plain or expanded
                self._sample(body, 8 if fmt == 1 else 12, 32 if fmt == 1 else 44, now, out)

    def _sample(self, b: bytes, rate_at: int, records_at: int, now: float, out: Decoded) -> None:
        rate = max(1, struct.unpack("!I", b[rate_at:rate_at + 4])[0])
        count = struct.unpack("!I", b[records_at - 4:records_at])[0]
        pos = records_at
        for _ in range(min(count, 64)):
            fmt, length = struct.unpack("!II", b[pos:pos + 8])
            rec = b[pos + 8:pos + 8 + length]
            pos += 8 + length
            if fmt != 1 or len(rec) < 16:
                continue
            proto, _frame, _stripped, size = struct.unpack("!IIII", rec[:16])
            link = {1: DLT_EN10MB, 11: DLT_RAW, 12: DLT_RAW}.get(proto)
            if link is None or len(rec) < 16 + size:
                continue
            p = self._packets.decode(now, link, rec[16:16 + size])
            if p is not None:
                p.sampled = rate
                out.packets.append(p)


def export_v5(flows: List[UniFlow], sent: float) -> List[bytes]:
    """Pack flows as NetFlow v5 datagrams: lets one CYCLOPS play the router for another."""
    code = {v: k for k, v in _PROTO.items() if k != 58}
    flows = [f for f in flows if ":" not in f.src_ip and f.proto in code]
    boot = min((f.start_ts for f in flows), default=sent) - 1
    out = []
    for i in range(0, len(flows), 30):
        part = flows[i:i + 30]
        head = struct.pack("!HHIIIIBBH", 5, len(part), int((sent - boot) * 1000) & 0xFFFFFFFF,
                           int(sent), int(sent % 1 * 1e9), i, 0, 0, 0)
        out.append(head + b"".join(struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH", socket.inet_aton(f.src_ip), socket.inet_aton(f.dst_ip),
            b"\0" * 4, 0, 0, f.packets, f.bytes + f.packets * _HEADERS[f.proto],
            int((f.start_ts - boot) * 1000), int((f.last_ts - boot) * 1000), f.src_port, f.dst_port, 0,
            (f.syn > 0) * FLAG_SYN | (f.ack > 0) * FLAG_ACK | (f.fin > 0) * FLAG_FIN
            | (f.rst > 0) * FLAG_RST | (f.psh > 0) * FLAG_PSH,
            code[f.proto], 0, 0, 0, 0, 0, 0) for f in part))
    return out
