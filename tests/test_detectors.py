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


# ---- false alarms seen on the CTU campus traffic --------------------------------
def _calls(times, dst="198.51.100.9", dport=80, size=600, src="10.0.0.5", first_port=40000):
    from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet
    out = []
    for i, t in enumerate(times):
        out.append(Packet(t, src, dst, first_port + i, dport, "TCP", 0, tcp_flags=FLAG_SYN, tcp_seq=1))
        out.append(Packet(t + 0.05, src, dst, first_port + i, dport, "TCP", size,
                          tcp_flags=FLAG_ACK | FLAG_PSH, tcp_seq=2, tcp_ack=1))
    return out


def test_a_few_page_loads_with_many_sockets_are_not_a_beacon():
    import random
    r = random.Random(4)
    loads = [3, 41, 58, 97, 160, 171, 240, 289]
    found = _alerts(_calls(sorted(t + r.uniform(0, 0.8) for t in loads for _ in range(12))))
    assert found == []


def test_a_clock_alone_is_a_hint_and_a_clock_nobody_answers_is_more():
    from halfsight.types import FLAG_SYN, Packet
    polled = _alerts(_calls([60.0 * i for i in range(20)]))
    dead = _alerts([Packet(60.0 * i, "10.0.0.5", "198.51.100.9", 40000 + i, 4444, "TCP", 0,
                           tcp_flags=FLAG_SYN) for i in range(20)])
    assert [a.severity for a in polled] == ["low"]
    assert dead[0].severity == "medium" and "nobody ever answers" in dead[0].contributions


def test_a_machine_with_many_clocks_is_one_finding():
    pkts = [p for k in range(30) for p in _calls([k + 60.0 * i for i in range(20)], dst=f"198.51.100.{k + 1}",
                                                 dport=6881, first_port=20000 + 50 * k)]
    found = _alerts(sorted(pkts, key=lambda p: p.ts))
    assert sum(a.threat == "many_clocks" for a in found) >= 1
    assert sum(a.threat == "c2_beaconing" for a in found) <= 4


def test_home_network_setting_decides_who_can_call_home():
    from halfsight import FlowTable, Pipeline
    from halfsight.home import HomeNet
    ft = FlowTable()
    for p in _calls([60.0 * i for i in range(20)], src="147.32.84.5", dst="147.32.80.9"):
        ft.ingest(p)
    assert Pipeline(home=HomeNet([])).run_window(ft.snapshot(), 9999.0)
    assert Pipeline(home=HomeNet(["147.32.0.0/16"])).run_window(ft.snapshot(), 9999.0) == []


def test_one_browser_opening_a_page_is_not_a_syn_flood():
    from halfsight import FlowTable, Pipeline
    ft = FlowTable()
    for p in _calls([i * 0.015 for i in range(60)]):
        ft.ingest(p)
    assert Pipeline().run_window(ft.snapshot(), 2.0, urgent=True) == []


def test_a_beacon_with_huge_jitter_still_never_rests():
    import random
    from halfsight.detectors.beaconing import SpectralBeaconDetector
    d = SpectralBeaconDetector()
    for jitter in (0.5, 0.7, 0.9):
        rng, t, ts = random.Random(3), 0.0, []
        for _ in range(100):
            ts.append(t)
            t += 300 * (1 + rng.uniform(-jitter, jitter))
        r = d.analyze(ts)
        assert r.is_beacon and r.evidence["found_by"] == "never rests", jitter
        assert abs(r.period_s - 300) < 60


def test_random_and_human_timing_does_rest():
    import random
    from halfsight.detectors.beaconing import SpectralBeaconDetector
    d, wrong = SpectralBeaconDetector(), 0
    for seed in range(200):
        rng, t, ts = random.Random(seed), 0.0, []
        for _ in range(100):
            ts.append(t)
            t += rng.expovariate(1 / 300) if seed % 2 else rng.lognormvariate(4, 1.5)
        wrong += d.analyze(ts).evidence.get("found_by") == "never rests"
    assert wrong == 0


def test_syns_stuffed_with_data_are_still_a_flood():
    """Seen in real STLRat traffic: 6,348 SYNs, each carrying 896 bytes."""
    from halfsight.detectors.floods import FloodSlowlorisDetector
    from halfsight.pipeline import FlowTable
    from halfsight.types import FLAG_SYN, Packet
    ft = FlowTable()
    for i in range(3000):
        ft.ingest(Packet(i / 4000, "10.0.0.41", "198.51.100.2", 1025 + i, 80, "TCP", 896, tcp_flags=FLAG_SYN))
    assert [r.threat for r in FloodSlowlorisDetector().analyze_window(ft.snapshot())] == ["syn_flood"]


def test_a_big_upload_over_the_dns_port_is_not_dns():
    """Seen in real Bunitu traffic: a proxy pushing 4 MB out over TCP port 53."""
    from halfsight.detectors.recon import ReconExfilDetector
    from halfsight.types import UniFlow
    def flow(port, size):
        return UniFlow("10.0.0.5", "198.51.100.53", 4000, port, "TCP", packets=200, bytes=size, ack=200)
    found = ReconExfilDetector().analyze_window
    assert [r.threat for r in found([flow(53, 4_000_000)])] == ["dns_tunnelling"]
    assert found([flow(53, 3_000)]) == [] and found([flow(80, 4_000_000)]) == []
