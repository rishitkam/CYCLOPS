"""62 malware families, and a rule: half of them we never look at.

    python3 datasets/fetch_mcfp.py
    python3 -m eval.archive_test             # scores both halves, explains only the first

Runs the production Analyzer on what each infected machine SENT, nothing it received.
Families are split in two by a hash of their name. The "open" half may be studied and
the detectors improved on it. The "sealed" half is only ever scored, so its number is
what a new family should expect. The clean machines are split the same way.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import hashlib
import json
from collections import Counter, defaultdict
from pathlib import Path

from halfsight.analyzer import Analyzer
from halfsight.home import HomeNet
from halfsight.pcap import read_pcap
from halfsight.pipeline import Pipeline

HERE = Path(__file__).resolve().parents[1]
DATA = HERE / "datasets"
OUT = HERE / "eval" / "results" / "archive_test.json"
HOME = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "147.32.0.0/16"]
LOUD = ("high", "critical")


def sealed(name: str) -> bool:
    return hashlib.sha256(name.encode()).digest()[0] % 2 == 1


def machine(path: Path, home: HomeNet) -> str | None:
    """The inside address that starts the most outside conversations."""
    calls = defaultdict(set)
    for p in read_pcap(str(path)):
        if home.inside(p.src_ip) and home.outside(p.dst_ip):
            calls[p.src_ip].add((p.dst_ip, p.src_port, p.dst_port))
    return max(calls, key=lambda ip: len(calls[ip])) if calls else None


def run(name: str) -> dict:
    path, home, found = DATA / "mcfp" / f"{name}.pcap", HomeNet(HOME), []
    me = machine(path, home)
    if me is None:
        return {"name": name, "hours": 0, "packets": 0, "alerts": []}
    an = Analyzer(Pipeline(home=home), window_s=300.0, peek_s=10.0,
                  on_alerts=lambda alerts, now: found.extend((now, a) for a in alerts))
    for p in read_pcap(str(path)):
        if p.src_ip == me:
            an.add_packet(p)
    an.finish()
    return {"name": name, "hours": round((an.clock - (an.first_ts or an.clock)) / 3600, 2), "packets": an.packets,
            "alerts": [{"after_min": round((now - an.first_ts) / 60, 1), "threat": a.threat, "severity": a.severity,
                        "confidence": a.confidence, "title": a.title} for now, a in found]}


def score(rows: list) -> dict:
    """Per family: the best that any of its captures did."""
    fams = defaultdict(list)
    for r in rows:
        fams[r["family"]].append(max((2 if a["severity"] in LOUD else 1 for a in r["alerts"]), default=0))
    n = len(fams)
    return {"families": n, "captures": len(rows), "raised_loudly": sum(max(v) == 2 for v in fams.values()),
            "noticed_at_all": sum(max(v) >= 1 for v in fams.values()),
            "captures_loud": sum(max((2 if a["severity"] in LOUD else 1 for a in r["alerts"]), default=0) == 2 for r in rows)}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--save", action="store_true")
    a = ap.parse_args()
    listed = {c["dir"].replace("CTU-Malware-Capture-Botnet-", "M"): c["family"] for c in json.loads((DATA / "mcfp.json").read_text())}
    names = [n for n in listed if (DATA / "mcfp" / f"{n}.pcap").exists()]
    with cf.ProcessPoolExecutor(a.jobs) as pool:
        rows = [r | {"family": listed[r["name"]]} for r in pool.map(run, names)]
    rows = [r for r in rows if r["packets"]]
    bad = [r for r in rows if r["family"] != "normal"]
    clean = [r for r in rows if r["family"] == "normal"]
    out = {"open": score([r for r in bad if not sealed(r["family"])]), "sealed": score([r for r in bad if sealed(r["family"])])}
    for half, want in (("open", False), ("sealed", True)):
        mine = [r for r in clean if sealed(r["name"]) is want]
        hours = sum(r["hours"] for r in mine)
        c = Counter("loud" if x["severity"] in LOUD else "quiet" for r in mine for x in r["alerts"])
        out[half]["clean_machines"] = {"captures": len(mine), "hours": round(hours, 1), "loud": c["loud"], "quiet": c["quiet"]}
    for r in sorted(bad, key=lambda r: r["family"]):
        if not sealed(r["family"]):
            best = Counter((x["threat"], x["severity"]) for x in r["alerts"])
            print(f"{r['family']:15}{r['name']:8}{r['hours']:7.1f}h {r['packets']:7} pk  " + ", ".join(f"{t} {s} x{n}" for (t, s), n in best.most_common(5)))
    for r in clean:
        if not sealed(r["name"]):
            print(f"{'clean':15}{r['name'][:14]:15}{r['hours']:6.1f}h  " + "; ".join(f"{x['severity']} {x['title'][:70]}" for x in r["alerts"][:4]))
    print(json.dumps(out, indent=1))
    if a.save:
        OUT.write_text(json.dumps(out | {"captures": [{k: v for k, v in r.items() if k != "alerts"} | {
            "threats": sorted({x["threat"] for x in r["alerts"]}), "loud": sorted({x["threat"] for x in r["alerts"] if x["severity"] in LOUD}),
            "first_loud_min": min((x["after_min"] for x in r["alerts"] if x["severity"] in LOUD), default=None)} for r in rows]}, indent=1) + "\n")


if __name__ == "__main__":
    main()
