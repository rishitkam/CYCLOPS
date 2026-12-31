"""Flow exporters: every format decoded, hostile datagrams survived."""
import random
import socket
import struct

import pytest

from eval import labeled as L
from halfsight import FlowTable, Pipeline
from halfsight.analyzer import Analyzer
from halfsight.netflow import MAX_TEMPLATES, FlowDecoder, export_v5, make_flow
from halfsight.pcap import _build_frame
from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet

T = 1_700_000_000
A, B = socket.inet_aton("10.0.0.5"), socket.inet_aton("198.51.100.9")


def ipfix(sets, domain=1):
    body = b"".join(struct.pack("!HH", sid, 4 + len(d)) + d for sid, d in sets)
    return struct.pack("!HHIII", 10, 16 + len(body), T, 0, domain) + body


def v9(sets, uptime=100_000):
    body = b"".join(struct.pack("!HH", sid, 4 + len(d)) + d for sid, d in sets)
    return struct.pack("!HHIIII", 9, len(sets), uptime, T, 0, 1) + body


def template(tid, fields):
    return struct.pack("!HH", tid, len(fields)) + b"".join(
        struct.pack("!HH", *f[:2]) + (struct.pack("!I", f[2]) if len(f) > 2 else b"") for f in fields)


def one(decoded):
    assert len(decoded.flows) == 1
    return decoded.flows[0]


def test_v5_round_trip():
    ft = FlowTable()
    for p in L.syn_flood(0.0, "203.0.113.10", 2)[0]:
        ft.ingest(p)
    flows, d = ft.snapshot(), FlowDecoder()
    back = [f for g in export_v5(flows, 60.0) for f in d.feed(g, "r1").flows]
    assert len(back) == len(flows) and d.stats["malformed"] == 0
    a, b = flows[0], next(f for f in back if f.key == flows[0].key)
    assert (a.packets, a.syn, a.ack) == (b.packets, b.syn, b.ack)
    assert abs(a.start_ts - b.start_ts) < 0.002
    assert "syn_flood" in {x.threat for x in Pipeline().run_window(back, now=60.0)}


def test_v9_template_then_data():
    d = FlowDecoder()
    t = template(300, [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (6, 1), (2, 4), (1, 4), (22, 4), (21, 4)])
    rec = A + B + struct.pack("!HHBBIIII", 4444, 443, 6, 0x12, 10, 1400, 90_000, 95_000)
    assert d.feed(v9([(300, rec)]), "r1").flows == []                   # template not seen yet
    assert d.stats["waiting_for_template"] == 1
    f = one(d.feed(v9([(0, t), (300, rec + b"\0\0")]), "r1"))
    assert f.key == "10.0.0.5:4444->198.51.100.9:443/TCP"
    assert (f.packets, f.bytes, f.start_ts, f.last_ts) == (10, 1000, T - 10, T - 5)
    assert d.feed(v9([(300, rec)]), "r2").flows == []                   # another router's ids are its own


def test_ipfix_variable_length_vendor_and_ipv6():
    d = FlowDecoder()
    t = template(256, [(27, 16), (28, 16), (0x8000 | 5, 0xFFFF, 9999), (4, 1), (2, 8), (1, 8),
                       (152, 8), (153, 8)])
    v6a, v6b = (socket.inet_pton(socket.AF_INET6, x) for x in ("2001:db8::1", "2001:db8::2"))
    rec = (v6a + v6b + b"\x05hello" + b"\x11"
           + struct.pack("!QQQQ", 2, 296, T * 1000 - 500, T * 1000))
    f = one(d.feed(ipfix([(2, t), (256, rec)]), "r1"))
    assert f.src_ip == "2001:db8::1" and f.proto == "UDP" and f.bytes == 200
    assert f.start_ts == T - 0.5


def test_options_records_are_not_mistaken_for_traffic():
    d = FlowDecoder()
    d.feed(ipfix([(3, struct.pack("!HHH", 400, 1, 1) + struct.pack("!HH", 34, 4))]), "r1")
    assert d.feed(ipfix([(400, b"\0" * 8)]), "r1").flows == []
    assert d.stats["malformed"] == 0


def sflow(packets, rate=1000):
    samples = b""
    for p in packets:
        frame = _build_frame(p)[:128]
        frame += b"\0" * (-len(frame) % 4)
        rec = struct.pack("!IIII", 1, 1500, 4, len(frame)) + frame
        s = struct.pack("!IIIIIIII", 1, 1, rate, 0, 0, 1, 2, 1) + struct.pack("!II", 1, len(rec)) + rec
        samples += struct.pack("!II", 1, len(s)) + s
    return struct.pack("!II4sIIII", 5, 1, A, 0, 1, 1, len(packets)) + samples


def test_sflow_measures_replies_from_a_sample():
    """1 packet in 1000 is enough: ACK numbers are running totals, so gaps do not matter."""
    d, ft = FlowDecoder(), FlowTable()
    pkts = [Packet(T, "10.0.0.5", "198.51.100.9", 4444, 443, "TCP", 0, tcp_flags=FLAG_ACK,
                   tcp_seq=5, tcp_ack=1000 + k * 2_000_000) for k in range(4)]
    for p in d.feed(sflow(pkts), "sw1", now=T).packets:
        ft.ingest(p)
    (f,) = ft.snapshot()
    assert f.packets == 4000 and f.sampling == 1000 and f.ack_progress == 6_000_000


def test_hostile_datagrams_never_raise():
    rng, d = random.Random(3), FlowDecoder()
    t = template(300, [(8, 4), (12, 4), (4, 1), (2, 4), (1, 4)])
    syn = Packet(T, "10.0.0.5", "198.51.100.9", 1, 2, "TCP", 9, tcp_flags=FLAG_SYN | FLAG_PSH)
    ft = FlowTable()
    ft.ingest(syn)
    good = [v9([(0, t), (300, A + B + b"\x06" + b"\0\0\0\1" * 2)]), ipfix([(2, t)]), sflow([syn] * 3),
            *export_v5(ft.snapshot(), T)]
    for _ in range(6000):
        b = bytearray(rng.choice(good))
        for _ in range(rng.randrange(1, 9)):
            b[rng.randrange(len(b))] = rng.randrange(256)
        d.feed(bytes(b[:rng.randrange(len(b) + 1)]), "evil", now=T)
    assert d.stats["malformed"] > 0


def test_template_memory_is_bounded():
    d = FlowDecoder()
    for i in range(MAX_TEMPLATES + 500):
        d.feed(ipfix([(2, template(256, [(8, 4)]))], domain=i), "evil")
    assert len(d._templates) == MAX_TEMPLATES


def _through_a_router(records, window_s):
    """Records from one machine, with a neighbour browsing so the clock keeps moving."""
    alerts, rng = [], random.Random(3)
    an = Analyzer(window_s=window_s, on_alerts=lambda found, now: alerts.extend(found))
    other = 1e6
    for f, sent in records:
        while other < sent:
            an.add_flow(make_flow("10.0.0.20", f"93.184.{rng.randint(1, 250)}.7", rng.randint(2000, 60000), 443,
                                  6, 9, rng.randint(2000, 9000), other, other + 1, 0x1B), other + 1)
            other += rng.expovariate(1 / 40)
        an.add_flow(f, sent)
    an.finish()
    return [a for a in alerts if a.flow_key.startswith("10.0.0.5->")]


@pytest.mark.parametrize("cut", [60, 300, 1800])
@pytest.mark.parametrize("proto", [6, 17])
def test_a_long_connection_cut_up_by_the_router_is_not_a_beacon(cut, proto):
    rows, t = [], 1e6
    for i in range(40):
        flags = (0x02 if i == 0 else 0) | 0x18 if proto == 6 else 0
        rows.append((make_flow("10.0.0.5", "185.220.7.9", 50123, 443, proto, 40, 40 * 92, t, t + cut - 1, flags), t + cut))
        t += cut + 0.2
    assert _through_a_router(rows, 60) == [] and _through_a_router(rows, 300) == []


@pytest.mark.parametrize("proto", [6, 17])
def test_new_calls_on_a_clock_still_count_in_flow_records(proto):
    flags = 0x1B if proto == 6 else 0
    rows = [(make_flow("10.0.0.5", "185.220.7.9", 40000 + i, 443, proto, 6, 900, 1e6 + 60 * i, 1e6 + 60 * i + 0.4, flags),
             1e6 + 60 * i + 1) for i in range(100)]
    assert [a.threat for a in _through_a_router(rows, 300)] == ["c2_beaconing"]
