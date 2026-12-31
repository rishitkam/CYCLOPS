#!/usr/bin/env python3
"""
Run the CYCLOPS pipeline on a REAL packet capture.

    python3 -m halfsight.ingest path/to/capture.pcap
    python3 -m halfsight.ingest capture.pcap --json out.json --backend pure

Reads real link-layer bytes (Ethernet/raw-IP/Linux-cooked, IPv4, TCP/UDP, DNS,
partial-HTTP), assembles one-directional half-flows, runs every detector bank,
and prints ranked, evidence-sealed alerts. This is the same pipeline the eval
harness measures — pointed at a file instead of synthetic packets.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .analyzer import Analyzer
from .pcap import read_pcap
from .pipeline import FlowTable, Pipeline
from .triage import Triage


def run(path: str, backend: str = "auto", window_s: float = 60.0):
    ft = FlowTable()
    n = 0
    first_ts = last_ts = None
    for p in read_pcap(path, backend=backend):
        ft.ingest(p)
        n += 1
        first_ts = p.ts if first_ts is None else min(first_ts, p.ts)
        last_ts = p.ts if last_ts is None else max(last_ts, p.ts)
    flows = ft.snapshot()
    now = (last_ts or 0.0) + 1.0
    pipe = Pipeline(sensor_id="pcap-ingest")
    alerts = pipe.run_window(flows, now=now, window_s=window_s)
    pipe.seal(now)
    triage = Triage()
    triage.add_window(flows, now)
    span = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0.0
    return {"packets": n, "flows": len(flows), "span_s": round(span, 2),
            "alerts": alerts, "ledger": pipe.ledger.summary(), "triage": triage.report()}


def run_streaming(path: str, backend: str = "auto", window_s: float = 600.0,
                  max_channels: int = 200_000):
    """Bounded-memory ingest for VERY large captures: the live analyzer, fed from a file."""
    alerts: list = []
    an = Analyzer(Pipeline(sensor_id="pcap-stream"), window_s=window_s, max_channels=max_channels,
                  on_alerts=lambda found, now: alerts.extend(found), triage=Triage())
    for p in read_pcap(path, backend=backend):
        an.add_packet(p)
    an.finish()
    an.pipe.seal(an.clock + 1.0)
    span = an.clock - an.first_ts if an.first_ts is not None else 0.0
    return {"packets": an.packets, "windows": an.windows, "window_s": window_s,
            "span_s": round(span, 2), "alerts": alerts, "ledger": an.pipe.ledger.summary(),
            "triage": an.triage.report()}


def print_triage(t: dict, out=None) -> None:
    """A list to work through, for networks big enough to need an order."""
    if t["judged"] < 3:
        return
    print(f"\n  LOOK HERE FIRST: {t['judged']} of our machines, by how infected they act (a ranking, not an alarm)", file=out)
    for m in t["machines"][:5]:
        print(f"  {m['place']:3}. {m['host']:39} {'; '.join(m['why'])}", file=out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Run CYCLOPS on a real pcap capture")
    ap.add_argument("pcap", help="path to a .pcap (classic) or .pcapng (needs dpkt/scapy)")
    ap.add_argument("--json", help="also write the full result as JSON to this path")
    ap.add_argument("--backend", default="auto", choices=["auto", "pure", "dpkt"])
    ap.add_argument("--window", type=float, default=None, help="analysis window seconds")
    ap.add_argument("--home", metavar="NETS", help="the networks you protect, e.g. 147.32.0.0/16,10.0.0.0/8")
    ap.add_argument("--stream", action="store_true",
                    help="bounded-memory streaming mode (tumbling windows) for very large captures")
    args = ap.parse_args(argv)

    if args.home:
        os.environ["CYCLOPS_HOME"] = args.home
    window = args.window if args.window is not None else (600.0 if args.stream else 60.0)
    try:
        r = (run_streaming(args.pcap, backend=args.backend, window_s=window) if args.stream
             else run(args.pcap, backend=args.backend, window_s=window))
    except FileNotFoundError:
        print(f"error: no such file: {args.pcap}", file=sys.stderr); return 2
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr); return 2

    print("=" * 72)
    print(f"  CYCLOPS · pcap ingest — {args.pcap}" + ("  [streaming]" if args.stream else ""))
    print("=" * 72)
    flows_line = (f"{r['windows']} windows × {int(r['window_s'])}s" if args.stream
                  else f"{r['flows']} half-flows")
    print(f"  {r['packets']} packets · {flows_line} · {r['span_s']}s span\n")
    alerts = sorted(r["alerts"], key=lambda a: -a.confidence)
    if not alerts:
        print("  no threats detected.")
    else:
        print(f"  ALERTS ({len(alerts)}) — ranked by confidence")
        print("  " + "-" * 68)
        for a in alerts:
            print(f"  [{a.severity.upper():8}] {a.confidence:5.2f}  {a.threat:22} {a.title}")
            ev = list(a.evidence.items())[:3]
            if ev:
                print("             " + ", ".join(f"{k}={v}" for k, v in ev))
    print_triage(r["triage"])
    led = r["ledger"]
    print(f"\n  WIRESEAL: {led['blocks']} blocks · chain "
          f"{'INTACT ✓' if led['chain_intact'] else 'BROKEN ✗'} · head {led['head']}")
    print("=" * 72)

    if args.json:
        out = dict(r); out["alerts"] = [a.to_record() for a in r["alerts"]]
        with open(args.json, "w") as f:
            json.dump(out, f, indent=2)
        print(f"  wrote {args.json}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
