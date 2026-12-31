"""Timing edge cases: bursts hidden in long captures, long-span beacons, harmonics."""
import random

import pytest

from halfsight import FlowTable
from halfsight.types import Packet, UniFlow, FLAG_SYN, FLAG_ACK
from halfsight.detectors.beaconing import SpectralBeaconDetector
from halfsight.detectors.floods import FloodSlowlorisDetector
from eval import labeled as L

V = "203.0.113.77"


def _hits(pkts):
    ft = FlowTable()
    for p in sorted(pkts, key=lambda p: p.ts):
        ft.ingest(p)
    return {r.threat: r for r in FloodSlowlorisDetector().analyze_window(ft.snapshot())}


def _hour_of_web():
    pk = []
    for i in range(720):                              # one healthy session every 5 s
        src = f"10.1.{i % 200}.{i % 250 + 1}"
        for k in range(6):
            t = i * 5.0 + k * 0.03
            pk.append(Packet(t, src, V, 20000 + i, 443, "TCP", 400,
                             tcp_flags=FLAG_SYN if k == 0 else FLAG_ACK,
                             tcp_ack=0 if k == 0 else 1000 * k, tcp_tsval=int(t * 1000)))
    return pk


def test_hour_of_web_is_clean():
    assert _hits(_hour_of_web()) == {}


def test_syn_burst_in_hour_long_capture():
    r = _hits(_hour_of_web() + L.syn_flood(1800.0, V, 1)[0])["syn_flood"]
    assert r.evidence["syn_rate_hz"] >= 40 and r.evidence["half_open_ratio"] > 0.9


def test_synack_reflection_burst_in_long_capture():
    burst = [Packet(1800 + i * 0.01, f"192.0.2.{i % 100 + 1}", V, 443, 30000 + i, "TCP", 60,
                    tcp_flags=FLAG_SYN | FLAG_ACK) for i in range(800)]
    assert "reflection_amplification" in _hits(_hour_of_web() + burst)


def test_udp_bursts_in_long_capture():
    assert "reflection_amplification" in _hits(_hour_of_web() + L.reflection(1800.0, V, 3)[0])
    assert "udp_flood" in _hits(_hour_of_web() + L.udp_flood(1800.0, V, 2)[0])


def test_single_download_burst_is_not_a_flood():
    pk = [Packet(1800 + i * 0.001, "198.51.100.9", V, 443, 50000, "UDP", 1200) for i in range(8000)]
    pk += [Packet(1800 + i * 0.1, f"198.51.100.{20 + i % 15}", V, 443, 50001, "UDP", 200)
           for i in range(60)]                        # plus light background QUIC
    assert _hits(_hour_of_web() + pk) == {}


@pytest.mark.parametrize("period", [10, 60, 300, 1800])
@pytest.mark.parametrize("n", [15, 40, 200, 1440])
def test_perfect_beacon_period(period, n):
    r = SpectralBeaconDetector().analyze([i * float(period) for i in range(n)], [512] * n)
    assert r.is_beacon and abs(r.period_s - period) <= 0.01 * period


@pytest.mark.parametrize("n", [15, 40, 200])
def test_poisson_is_not_a_beacon(n):
    det, fp = SpectralBeaconDetector(), 0
    for seed in range(300):
        rng, t, ev = random.Random(seed), 0.0, []
        for _ in range(n):
            t += rng.expovariate(1 / 60.0); ev.append(t)
        fp += det.analyze(ev, [512] * n).is_beacon
    # max_fap is 1%, so ~3 hits are expected by design; 6 leaves room for sampling noise
    assert fp <= 6, f"{fp}/300 false beacons"


@pytest.mark.parametrize("n", [10, 12, 15])
def test_short_perfect_beacon_is_not_lost_to_the_refined_correction(n):
    """The real Cobalt Strike capture has a 120 s channel with only ~10 check-ins."""
    r = SpectralBeaconDetector().analyze([i * 120.0 for i in range(n)], [512] * n)
    assert r.is_beacon and abs(r.period_s - 120.0) < 1.2
