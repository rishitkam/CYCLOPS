"""What does it cost an attacker to stay quiet?

    python3 -m eval.evasion

"Can it be evaded?" Yes. Everything can. The useful question is the price. So every
attack here gets a job to finish and one knob to turn, and we turn it until the
sensor stops noticing. The attacker may slow down, add bytes or add randomness, but
the job still has to get done: that is what makes the price real.

Runs the production analyzer with its default five-minute windows.
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Callable, Dict, List, Sequence

from halfsight.analyzer import Analyzer
from halfsight.pipeline import Pipeline
from halfsight.types import FLAG_ACK, FLAG_PSH, FLAG_SYN, Packet

ROOT = Path(__file__).resolve().parents[1]
ME, OUT = "10.0.0.5", "198.51.100.7"
TRIALS = 10


def noticed(packets: List[Packet], threats: Sequence[str]) -> bool:
    found: list = []
    an = Analyzer(Pipeline(), on_alerts=lambda alerts, now: found.extend(alerts))
    for p in sorted(packets, key=lambda p: p.ts):
        an.add_packet(p)
    an.finish()
    return any(a.threat in threats for a in found)


def session(t: float, port: int, sent: int, back: int, dst: str = OUT, dport: int = 443) -> List[Packet]:
    """One TCP connection, our half only: SYN, request, ACKs that climb by the reply."""
    pk = [Packet(t, ME, dst, port, dport, "TCP", 0, FLAG_SYN, tcp_seq=1),
          Packet(t + 0.03, ME, dst, port, dport, "TCP", 0, FLAG_ACK, tcp_seq=2, tcp_ack=1)]
    pk.append(Packet(t + 0.04, ME, dst, port, dport, "TCP", sent, FLAG_ACK | FLAG_PSH, tcp_seq=2, tcp_ack=1))
    pk.append(Packet(t + 0.10, ME, dst, port, dport, "TCP", 0, FLAG_ACK, tcp_seq=2 + sent, tcp_ack=1 + back))
    return pk


# ---- the jobs --------------------------------------------------------------------
def scan(per_minute: float, rng: random.Random) -> List[Packet]:
    n = max(3, int(per_minute * 20))
    return [Packet(i * 60 / per_minute + rng.random(), ME, "10.0.0.9", 40000 + i % 20000, 1 + i, "TCP", 0, FLAG_SYN)
            for i in range(min(n, 1500))]


def sweep(per_minute: float, rng: random.Random) -> List[Packet]:
    n = max(3, int(per_minute * 20))
    return [Packet(i * 60 / per_minute + rng.random(), ME, f"10.1.{i // 250}.{i % 250 + 1}", 40000 + i % 20000, 445, "TCP", 0, FLAG_SYN)
            for i in range(min(n, 1500))]


def upload(mb_per_window: float, rng: random.Random) -> List[Packet]:
    """The bytes are what matters, so one big segment stands in for many."""
    pk, seq = [], 2
    for w in range(2):
        for i in range(100):
            size = int(mb_per_window * 1e4)
            pk.append(Packet(w * 300 + i * 2.9 + rng.random(), ME, OUT, 50000, 443, "TCP", size, FLAG_ACK | FLAG_PSH, tcp_seq=seq, tcp_ack=1 + i))
            seq += size
    return [Packet(0.0, ME, OUT, 50000, 443, "TCP", 0, FLAG_SYN, tcp_seq=1)] + pk


def dns_tunnel(bytes_per_minute: float, rng: random.Random, label: int = 40) -> List[Packet]:
    """Base32 carries 0.625 bytes per character."""
    gap = 60 / (bytes_per_minute / (label * 0.625))
    word = lambda: "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(label))
    return [Packet(i * gap, ME, "10.0.0.1", 50000 + i % 9000, 53, "UDP", label + 40, dns_qname=f"{word()}.evil-example.com", dns_qtype="TXT")
            for i in range(min(4000, int(900 / gap) + 1))]


def beacon(jitter: float, rng: random.Random, hours: float = 24, pad: int = 0) -> List[Packet]:
    t, pk, i = 0.0, [], 0
    while t < hours * 3600:
        pk += session(t, 20000 + i, 300 + rng.randint(0, pad), 200)
        t += 300 * (1 + rng.uniform(-jitter, jitter))
        i += 1
    return pk


def shy_beacon(longest: float, rng: random.Random, hours: float = 24) -> List[Packet]:
    """Fully random pauses, cut off at `longest` times the average."""
    t, pk, i = 0.0, [], 0
    while t < hours * 3600:
        pk += session(t, 20000 + i, 300, 200)
        t += 300 * min(rng.expovariate(1.0), longest) + 1
        i += 1
    return pk


def syn_flood(rate: float, rng: random.Random) -> List[Packet]:
    return [Packet(i / rate, f"{rng.randint(11, 200)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}.{rng.randint(1, 250)}",
                   "10.0.0.80", rng.randint(1025, 65000), 80, "TCP", 0, FLAG_SYN) for i in range(int(rate * 60))]


def ping_flood(rate: float, rng: random.Random) -> List[Packet]:
    return [Packet(i / rate, ME, "198.51.100.80", 0, 0, "ICMP", 1000) for i in range(int(rate * 30))]


def days(seconds: float) -> str:
    for name, unit in (("days", 86400), ("hours", 3600), ("minutes", 60)):
        if seconds >= unit:
            return f"{seconds / unit:.1f} {name}"
    return f"{seconds:.0f} seconds"


JOBS: Dict[str, dict] = {
    "Scan 1,000 ports on one machine": dict(
        run=scan, threats=["port_scan"], knob="ports per minute", settings=[600, 60, 20, 10, 5, 4, 3, 2.5, 2, 1],
        price=lambda x: f"{days(1000 / x * 60)} instead of {days(1000 / 600 * 60)}"),
    "Sweep 65,000 machines for one open port": dict(
        run=sweep, threats=["port_scan"], knob="machines per minute", settings=[600, 60, 20, 10, 6, 5, 4, 3, 2],
        price=lambda x: f"{days(65000 / x * 60)} instead of {days(65000 / 600 * 60)}"),
    "Steal 1 GB to one server": dict(
        run=upload, threats=["data_exfiltration"], knob="MB per five minutes", settings=[500, 100, 20, 10, 6, 5, 4, 2],
        price=lambda x: f"{days(1000 / x * 300)} instead of {days(1000 / 500 * 300)}"),
    "Smuggle 10 MB out inside DNS": dict(
        run=dns_tunnel, threats=["dns_tunnelling"], knob="bytes per minute", settings=[30000, 6000, 3000, 1000, 500, 250, 100, 75, 50],
        price=lambda x: f"{days(10e6 / x * 60)} instead of {days(10e6 / 30000 * 60)}"),
    "Knock a server over with SYNs": dict(
        run=syn_flood, threats=["syn_flood"], knob="SYNs per second", settings=[2000, 500, 100, 60, 40, 30, 20],
        price=lambda x: f"{x:g} a second, which no real server feels"),
    "Flood a line with pings": dict(
        run=ping_flood, threats=["icmp_flood"], knob="pings per second", settings=[5000, 1000, 400, 200, 150, 100],
        price=lambda x: f"about {x * 1028 * 8 / 1e6:.1f} Mbit/s, which no real line feels"),
    "Call home every five minutes for a day": dict(
        run=beacon, threats=["c2_beaconing", "many_clocks", "encrypted_c2"], knob="random delay, share of the interval",
        settings=[0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.7, 0.9],
        price=lambda x: f"answers up to {300 * x / 60:.1f} minutes late. That is cheap"),
    "The same, but with completely random pauses": dict(
        run=shy_beacon, threats=["c2_beaconing", "many_clocks", "encrypted_c2"], knob="longest silence, in average gaps",
        settings=[1.5, 2, 2.5, 3, 4, 5, 6],
        price=lambda x: f"has to go silent for {300 * x / 60:.0f} minutes at a time, and write its own scheduler"),
}


def main() -> None:
    out = {}
    for name, j in JOBS.items():
        curve, quiet = {}, None
        for x in j["settings"]:
            hits = sum(noticed(j["run"](x, random.Random(1000 * i + 7)), j["threats"]) for i in range(TRIALS))
            curve[str(x)] = hits / TRIALS
            if quiet is None and hits < TRIALS / 2:
                quiet = x
        out[name] = {"knob": j["knob"], "noticed": curve, "quiet_at": quiet, "price": j["price"](quiet) if quiet is not None else "never got quiet"}
        print(f"{name}\n    {j['knob']}: {curve}\n    quiet at {quiet}: {out[name]['price']}", flush=True)
    (ROOT / "eval" / "results" / "evasion.json").write_text(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main()
