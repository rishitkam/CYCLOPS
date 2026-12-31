"""Port-scan and GHOSTFLOW exfiltration detection, and the benign / other-attack
traffic that must stay silent."""
import inspect
import json

import pytest

from halfsight import FlowTable
from halfsight.types import Packet, FLAG_SYN, FLAG_ACK, FLAG_PSH, FLAG_FIN
from halfsight.detectors.recon import ReconExfilDetector
from eval import labeled as L

SCANNER, HOST, EXT = "10.0.0.5", "10.0.1.9", "93.184.216.34"


def _run(pkts):
    ft = FlowTable()
    for p in sorted(pkts, key=lambda p: p.ts):
        ft.ingest(p)
    res = ReconExfilDetector().analyze_window(ft.snapshot())
    for r in res:
        json.dumps(r.evidence, allow_nan=False)
        assert 0 <= r.score <= 1 and 0 <= r.confidence <= 1
    return res


def _tcp(t, s, d, sp, dp, flags, n=40, ack=None):
    return Packet(t, s, d, sp, dp, "TCP", n, tcp_flags=flags, tcp_ack=ack)


@pytest.mark.parametrize("flags,gap", [(FLAG_SYN, .01), (FLAG_SYN, 5.0), (FLAG_FIN, .01), (0, .01)])
def test_vertical_scan(flags, gap):       # fast, slow, FIN, NULL
    r, = _run([_tcp(i * gap, SCANNER, HOST, 40000, i + 1, flags) for i in range(50)])
    assert (r.threat, r.dst_ip, r.evidence["scan_type"]) == ("port_scan", HOST, "vertical")
    assert r.evidence["distinct_ports"] == 50


def test_horizontal_scan():
    r, = _run([_tcp(i * .1, SCANNER, f"10.0.2.{i+1}", 40000, 445, FLAG_SYN) for i in range(60)])
    assert (r.dst_ip, r.evidence["scan_type"], r.evidence["distinct_hosts"]) == ("*", "horizontal", 60)


def test_block_scan_is_one_alert():
    r, = _run([_tcp(h + p * .01, SCANNER, f"10.0.2.{h+1}", 40000, p + 1, FLAG_SYN)
               for h in range(25) for p in range(20)])
    assert r.evidence["scan_type"] == "block"


def test_udp_scan():
    r, = _run([Packet(i * .1, SCANNER, HOST, 40000, i + 1, "UDP", 28) for i in range(50)])
    assert r.evidence["proto"] == "UDP"


def _upload(step, src=SCANNER, dst=EXT, n=6000, proto="TCP"):
    return [Packet(i * .01, src, dst, 50000, 443, proto, 1400, tcp_flags=FLAG_ACK,
                   tcp_ack=1000 + i * step if proto == "TCP" else None) for i in range(n)]


@pytest.mark.parametrize("step,method", [(5, "ack-derivative"), (0, "ack-frozen")])
def test_exfil(step, method):
    r, = _run(_upload(step))
    assert r.threat == "data_exfiltration" and r.confidence < 0.85
    assert r.evidence["recon_method"] == method
    assert r.evidence["reconstructed_return_bytes"] == step * 5999


def test_photos_are_a_note_and_a_disk_image_is_an_alarm():
    def conf(mb):
        big = [Packet(i * .01, SCANNER, EXT, 50000, 443, "TCP", 60000, tcp_flags=FLAG_ACK, tcp_ack=1000) for i in range(int(mb * 1e6 / 60000))]
        return _run(big)[0].confidence
    assert 0.5 <= conf(30) < 0.7 <= conf(400)


@pytest.mark.parametrize("pkts", [
    _upload(1400), _upload(0, dst="10.9.9.9"), _upload(0, src="203.0.113.7"),
    _upload(0, proto="UDP"), _upload(0, n=1000)],
    ids=["balanced", "internal-dst", "external-src", "udp-no-acks", "small"])
def test_not_exfil(pkts):
    assert _run(pkts) == []


NEG = {
    "browser": [_tcp(i * .01 + k * .001, SCANNER, EXT, 40000 + i, 443, FLAG_SYN if k == 0 else FLAG_ACK)
                for i in range(80) for k in range(3)],
    "dns": [Packet(i, SCANNER, f"8.8.{i % 50}.8", 40000 + i, 53, "UDP", 60) for i in range(200)],
    "ntp": [Packet(i, SCANNER, f"8.8.{i}.8", 123, 123, "UDP", 76) for i in range(60)],
    "synack": [_tcp(i * .01, EXT, HOST, 443, 40000 + i, FLAG_SYN | FLAG_ACK) for i in range(100)],
    "udp-replies": [Packet(i * .01, EXT, HOST, 53, 40000 + i, "UDP", 90) for i in range(100)],
    "server-half": [_tcp(i * .01, EXT, HOST, 443, 40000 + i, f) for i in range(100)
                    for f in (FLAG_ACK | FLAG_PSH, FLAG_ACK | FLAG_FIN)],
    "traceroute": [Packet(i, SCANNER, EXT, 40000, 33434 + i, "UDP", 60) for i in range(90)],
}


@pytest.mark.parametrize("name", NEG)
def test_negatives(name):
    assert _run(NEG[name]) == []


ARGS = {"victim": "203.0.113.10", "domain": "evil.com", "infected": "10.0.0.66",
        "c2_ip": "45.77.1.2", "c2": "45.77.1.2", "resolver": "1.1.1.1",
        "true_reverse_bytes": 500_000}
GENS = [n for n, f in inspect.getmembers(L, inspect.isfunction)
        if f.__module__ == L.__name__ and not n.startswith("_")
        and "seed" in inspect.signature(f).parameters
        and not ({"port_scan", "scan", "exfil"} & {n, n.split("_")[-1], n.split("_")[0]})]


@pytest.mark.parametrize("name", GENS)
def test_every_other_generator_is_silent(name):
    fn = getattr(L, name)
    for seed in range(8):
        kw = {p.name: ARGS[p.name] for p in inspect.signature(fn).parameters.values()
              if p.default is p.empty and p.name not in ("t0", "seed")}
        assert _run(fn(0.0, seed=seed, **kw)[0]) == []
