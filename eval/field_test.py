"""Would anyone keep this switched on? The production pipeline on a real campus network.

    python3 datasets/fetch_ctu13.py
    python3 -m eval.field_test               # every scenario on disk
    python3 -m eval.field_test 4 --add       # one more, filed with the rest

Runs the same Analyzer that live capture uses over CTU-13, keeping only the packets that
leave the university, as a one-way tap would. Counts what an analyst would see: alerts on
the infected machines, alerts on the machines CTU labelled normal, and alerts on everyone
else. "Everyone else" is unlabelled, so those are not all mistakes, but someone still has
to read them.
"""
from __future__ import annotations

import argparse
import bz2
import concurrent.futures as cf
import json
import time
from collections import Counter
from pathlib import Path

from halfsight.analyzer import Analyzer
from halfsight.home import HomeNet
from halfsight.pcap import PacketDecoder
from halfsight.pipeline import Pipeline
from halfsight.sources import frames

from .ctu13_extract import DATA, FAMILY, INFECTED, NORMAL

HOME = "147.32.0.0/16"
OUT = Path(__file__).parent / "results" / "field_test.json"
LOUD = ("high", "critical")


def _dotted(ip: int) -> str:
    return ".".join(str(ip >> k & 255) for k in (24, 16, 8, 0))


def run(s: int, window_s: float) -> dict:
    began, alerts, hosts = time.time(), [], set()
    home = HomeNet([HOME])
    bots, normal = ({_dotted(i) for i in table[s]} for table in (INFECTED, NORMAL))
    first_bot_packet = None
    an = Analyzer(Pipeline(home=home), window_s=window_s, peek_s=10.0,
                  on_alerts=lambda found, now: alerts.extend((now, a) for a in found),
                  on_window=lambda flows, now: hosts.update(f.src_ip for f in flows))
    decoder = PacketDecoder()
    with bz2.open(DATA / f"S{s}.truncated.pcap.bz2") as f:
        for ts, link, frame in frames(f):
            p = decoder.decode(ts, link, frame)
            if p is None or not home.inside(p.src_ip) or home.inside(p.dst_ip) and p.dst_ip not in TARGETS:
                continue
            if first_bot_packet is None and p.src_ip in bots:
                first_bot_packet = ts
            an.add_packet(p)
    an.finish()
    hours = (an.clock - an.first_ts) / 3600

    def group(a) -> str:
        who = a.flow_key.split("->")[0]
        if who == "*":                      # a flood: credit it to the bots if it hit their target
            return "infected" if a.flow_key.split("->")[1] in TARGETS else "background"
        return "infected" if who in bots else "normal" if who in normal else "background"

    rows = [{"t": round(now - first_bot_packet, 1) if first_bot_packet else None, "group": group(a),
             "threat": a.threat, "severity": a.severity, "confidence": a.confidence, "title": a.title}
            for now, a in alerts]
    count = Counter((r["group"], "loud" if r["severity"] in LOUD else "quiet") for r in rows)
    bot_loud = [r["t"] for r in rows if r["group"] == "infected" and r["severity"] in LOUD]
    return {"scenario": s, "family": FAMILY[s], "hours": round(hours, 2), "hosts": len(hosts),
            "packets_kept": an.packets, "seconds": round(time.time() - began),
            "counts": {f"{g}_{v}": n for (g, v), n in sorted(count.items())},
            "bot_first_loud_s": min(bot_loud) if bot_loud else None, "alerts": rows}


TARGETS = {"147.32.96.69"}          # the DoS victim is inside the university


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("scenarios", nargs="*", type=int)
    ap.add_argument("--jobs", type=int, default=5)
    ap.add_argument("--window", type=float, default=300.0)
    ap.add_argument("--show", action="store_true", help="print every alert")
    ap.add_argument("--add", action="store_true", help="file these scenarios with the saved results")
    a = ap.parse_args()
    todo = a.scenarios or [s for s in FAMILY if (DATA / f"S{s}.truncated.pcap.bz2").exists()]
    with cf.ProcessPoolExecutor(a.jobs) as pool:
        rows = sorted(pool.map(run, todo, [a.window] * len(todo)), key=lambda r: r["scenario"])
    print(f"{'':4}{'family':9}{'hours':>6}{'hosts':>7} | {'infected':>14} | {'normal':>12} | {'everyone else':>16} | loud/hour")
    for r in rows:
        c = Counter(r["counts"])
        cells = [f"{c[g + '_loud']:>4} loud {c[g + '_quiet']:>3}" for g in ("infected", "normal", "background")]
        rate = (c["normal_loud"] + c["background_loud"]) / r["hours"]
        print(f"S{r['scenario']:<3}{r['family']:9}{r['hours']:>6}{r['hosts']:>7} | {cells[0]:>14} | {cells[1]:>12} | {cells[2]:>16} | {rate:.1f}")
        if a.show:
            for x in sorted(r["alerts"], key=lambda x: (x["group"] != "infected", -x["confidence"])):
                print(f"      {x['group']:10} {x['severity']:8} {x['confidence']:.2f} {x['threat']:18} {x['title'][:100]}")
    if a.add:
        saved = json.loads(OUT.read_text())
        assert saved["window_s"] == a.window, "the saved results used another window"
        rows = sorted(rows + [r for r in saved["scenarios"] if r["scenario"] not in todo], key=lambda r: r["scenario"])
    if a.add or not a.scenarios:
        OUT.write_text(json.dumps({"window_s": a.window, "home": HOME, "scenarios": rows}, indent=1))
        print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
