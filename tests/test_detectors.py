"""SPECTER (beaconing), BABEL (DGA + DNS tunnel) detector unit tests."""
import random

from halfsight.detectors.beaconing import SpectralBeaconDetector
from halfsight.detectors.dga import DGAClassifier
from halfsight.detectors.dns_tunnel import DNSTunnelDetector


# ---- SPECTER --------------------------------------------------------------
def test_specter_detects_periodic():
    det = SpectralBeaconDetector()
    events = [i * 60.0 for i in range(15)]           # perfect 60s beacon
    r = det.analyze(events, [512] * 15)
    assert r.is_beacon and abs(r.period_s - 60.0) < 1.0


def test_specter_rejects_aperiodic():
    """Look-elsewhere correction: Poisson traffic must NOT read as a beacon."""
    det = SpectralBeaconDetector()
    rng = random.Random(0)
    fp = 0
    for _ in range(50):
        ev, t = [], 0.0
        for _ in range(15):
            t += rng.expovariate(1 / 60.0); ev.append(t)
        if det.analyze(ev, [512] * 15).is_beacon:
            fp += 1
    assert fp / 50 <= 0.05                            # <=5% false-beacon rate


def test_specter_too_few_events():
    assert not SpectralBeaconDetector().analyze([0, 60, 120], [512] * 3).is_beacon


# ---- BABEL / DGA ----------------------------------------------------------
def test_dga_model_loads_and_flags():
    clf = DGAClassifier()
    assert clf.model is not None                      # committed dga_model.npz loads
    rng = random.Random(1)
    dga = ["".join(rng.choice("abcdefghijklmnop0123456789") for _ in range(16)) + ".info"
           for _ in range(30)]
    assert sum(clf.score(d).is_dga for d in dga) / len(dga) > 0.5


def test_dga_benign_clean():
    clf = DGAClassifier()
    for d in ["google.com", "github.com", "wikipedia.org", "cloudflare.com", "windowsupdate.com"]:
        assert not clf.score(d).is_dga


def test_dga_heuristic_fallback():
    clf = DGAClassifier(use_model=False)              # force the hand-tuned path
    assert clf.model is None
    assert clf.score("xk4mz9qp2vw7bnrt.info").is_dga
    assert not clf.score("google.com").is_dga


# ---- BABEL / DNS tunnel ---------------------------------------------------
def test_dns_tunnel_detects():
    det = DNSTunnelDetector()
    rng = random.Random(2)
    dom = "tunnel-c2.net"
    qn = ["".join(rng.choice("abcdefghijklmnop234567") for _ in range(30)) + "." + dom
          for _ in range(40)]
    r = det.analyze(dom, qn, ["TXT"] * len(qn), window_s=30.0)
    assert r.is_tunnel


def test_dns_tunnel_benign_cdn_clean():
    det = DNSTunnelDetector()
    rng = random.Random(3)
    names = [f"{p}-{rng.randint(0, 40)}" for p in ("img", "static", "cache", "edge")]
    qn = [rng.choice(names) + ".akamai-cdn.net" for _ in range(45)]
    assert not det.analyze("akamai-cdn.net", qn, ["A"] * len(qn), window_s=30.0).is_tunnel


def test_dns_tunnel_too_few_queries():
    det = DNSTunnelDetector()
    assert not det.analyze("x.net", ["abc.x.net"] * 5, ["A"] * 5, window_s=30.0).is_tunnel


# ---- found on real traffic ---------------------------------------------------
def _alerts(pkts):
    from halfsight import FlowTable, Pipeline
    ft = FlowTable()
    for p in pkts:
        ft.ingest(p)
    return Pipeline().run_window(ft.snapshot(), now=100.0)


def _lookup(t, name, sport):
    from halfsight.types import Packet
    return Packet(t, "10.0.0.5", "10.0.0.53", sport, 53, "UDP", 60, dns_qname=name, dns_qtype="A")


def test_chrome_startup_probes_are_not_a_dga():
    names = ["jbqpsxvqbjzy", "nggpuexjccjleoh", "iytxhjxlfc"]
    assert _alerts([_lookup(1.0, f"{n}{s}", 50000 + i) for s in (".localdomain", "", ".corp")
                    for i, n in enumerate(names)]) == []


def test_many_dga_lookups_make_one_alert_about_the_host():
    names = ["xk4mz9qp2vw7bnrt", "qzv8jw3kx9tmbr2p", "w7xqk2zjv9pd4mhr", "j3zxq8vkw5tn9bpl"]
    found = _alerts([_lookup(float(i), f"{n}.info", 50000 + i) for i, n in enumerate(names)])
    assert [a.threat for a in found] == ["dga_domain"]
    assert found[0].evidence["domains_flagged"] == 4 and found[0].flow_key == "10.0.0.5->DNS"
    alone = _alerts([_lookup(1.0, f"{names[0]}.info", 50000)])
    assert alone[0].confidence < found[0].confidence


def test_retrying_a_dead_server_is_not_slowloris():
    from halfsight.types import FLAG_ACK, Packet
    pkts = [Packet(i * 0.5 + k * 2.6, "10.0.0.5", "192.0.2.9", 40000 + i, 80, "TCP", 0,
                   tcp_flags=FLAG_ACK) for i in range(70) for k in range(5)]
    assert "slowloris" not in {a.threat for a in _alerts(pkts)}


def _tls_calls(n, gap, size=638, reply=317, sni=None, dst="103.207.42.11"):
    from halfsight.tls import Hello
    from halfsight.types import FLAG_ACK, FLAG_PSH, Packet
    h = Hello("client", 0x0303, [0xC02C, 0x009F], [10, 11], groups=[29], point_formats=[0], sni=sni)
    out, t = [], 0.0
    for i in range(n):
        t += gap(i)
        for k, ack in enumerate((1, 1 + reply)):
            out.append(Packet(t + k * 0.1, "10.0.0.5", dst, 41000 + i, 443, "TCP",
                              (size(i) if callable(size) else size) if k == 0 else 0, tcp_flags=FLAG_ACK | FLAG_PSH,
                              tcp_ack=1000 + ack, tcp_seq=10 + k, hello=h if k == 0 else None, sni=sni))
    return out


def test_veil_finds_a_polling_implant_and_measures_replies_it_cannot_see():
    a = [x for x in _alerts(_tls_calls(12, lambda i: 60)) if x.threat == "encrypted_c2"]
    assert len(a) == 1 and a[0].evidence["typical_reply_bytes"] == 317
    assert "no server name" in a[0].evidence["who"] and "clockwork timing" in a[0].evidence["how"]


def test_veil_needs_both_kinds_of_evidence():
    polling_app = _tls_calls(12, lambda i: 60, sni="telemetry.example.com")
    nameless_but_human = _tls_calls(12, lambda i: 7 + (i * 37 % 90), size=lambda i: 300 + i * 97,
                                    reply=5000)
    for pkts in (polling_app, nameless_but_human):
        assert "encrypted_c2" not in {x.threat for x in _alerts(pkts)}


def test_ping_flood_from_a_single_host():
    from halfsight.types import Packet
    pings = lambda pps, s: [Packet(i / pps, "10.0.0.5", "203.0.113.10", 0, 0, "ICMP", 1400) for i in range(pps * s)]
    assert {a.threat for a in _alerts(pings(400, 20))} == {"icmp_flood"}
    assert "icmp_flood" not in {a.threat for a in _alerts(pings(10, 120))}


def test_a_udp_server_answering_many_clients_is_not_a_scanner():
    from halfsight.types import Packet
    replies = [Packet(i * 0.1, "192.0.2.2", "192.0.2.3", 9955, 2684 + i, "UDP", 32) for i in range(500)]
    scan = [Packet(i * 0.1, "192.0.2.2", "192.0.2.3", 9955, 20 + i, "UDP", 32) for i in range(500)]
    assert _alerts(replies) == []
    assert "port_scan" in {a.threat for a in _alerts(scan)}
