"""FLOODLIGHT + HOURGLASS — SYN/UDP flood, reflection (UDP amp + TCP SYN-ACK),
Slowloris; and benign traffic staying clean."""
from halfsight import FlowTable
from halfsight.types import Packet, FLAG_SYN, FLAG_ACK
from halfsight.detectors.floods import FloodSlowlorisDetector
from eval import labeled as L

det = FloodSlowlorisDetector()


def _threats(pkts):
    ft = FlowTable()
    for p in pkts:
        ft.ingest(p)
    return {r.threat for r in det.analyze_window(ft.snapshot())}


def test_syn_flood():
    assert "syn_flood" in _threats(L.syn_flood(0.0, "203.0.113.10", 1)[0])


def test_udp_flood():
    assert "udp_flood" in _threats(L.udp_flood(0.0, "203.0.114.10", 2)[0])


def test_reflection_amplification():
    assert "reflection_amplification" in _threats(L.reflection(0.0, "203.0.115.10", 3)[0])


def test_tcp_synack_reflection():
    # many reflectors sending SYN-ACK to a spoofed victim (TCP reflection)
    pk = []
    for i in range(80):
        src = f"192.0.2.{i % 250 + 1}"
        for _ in range(30):
            pk.append(Packet(0.001 * i, src, "203.0.113.5", 443, 44000 + i, "TCP", 60,
                             tcp_flags=FLAG_SYN | FLAG_ACK))
    assert "reflection_amplification" in _threats(pk)


def test_slowloris():
    assert "slowloris" in _threats(L.slowloris(0.0, "203.0.116.10", 4)[0])


def test_benign_no_flood():
    assert _threats(L.benign_background(0.0, 5)[0]) == set()
    assert _threats(L.flash_crowd(0.0, "203.0.120.5", 6)[0]) == set()


def _held_open(steps, n=30):
    """n connections, each asking for a page and then sending `steps` small packets, one every 45 s."""
    out = []
    for i in range(n):
        port, seq, t = 50000 + i, 1000 * i + 7, i * 0.2
        def say(at, size, seq, flags=FLAG_ACK):
            out.append(Packet(at, "10.0.0.7", "203.0.113.80", port, 80, "TCP", size, flags, tcp_seq=seq, tcp_ack=1))
        say(t, 0, seq, FLAG_SYN)
        say(t + 0.1, 700, seq + 1)
        sent = seq + 701
        for k in range(8):
            say(t + 45 * (k + 1), *steps(sent, k))
    return sorted(out, key=lambda p: p.ts)


def test_an_idle_browser_is_not_slowloris():
    """Windows asks "still there?" by repeating the last byte. 30 idle tabs are not an attack,
    also when the page itself was asked for in an earlier window."""
    idle = _held_open(lambda sent, k: (1, sent - 1))
    assert "slowloris" not in _threats(idle) and "slowloris" not in _threats([p for p in idle if p.ts > 30])
    dribble = _held_open(lambda sent, k: (11, sent + 11 * k))
    assert "slowloris" in _threats([p for p in dribble if p.ts > 30])


def test_keep_alives_survive_the_sequence_number_wrapping():
    ft = FlowTable()
    for t, size, seq in ((0, 100, 0xFFFFFFFF - 49), (45, 1, 49), (90, 1, 49), (135, 20, 50), (180, 1, 69)):
        ft.ingest(Packet(float(t), "10.0.0.7", "203.0.113.80", 50000, 80, "TCP", size, FLAG_ACK, tcp_seq=seq, tcp_ack=1))
    f = ft.snapshot()[0]
    assert f.keep_alives == 3 and f.payload_sizes == [100, 0, 0, 20, 0]
