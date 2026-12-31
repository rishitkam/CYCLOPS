"""The `cyclops` command.

    cyclops scan capture.pcap                             one file, one report
    sudo tcpdump -i eth0 -U -w - | cyclops live -         a live interface
    cyclops watch /var/captures                           a folder that fills up
    cyclops listen --port 2055 --bind 0.0.0.0             NetFlow, IPFIX and sFlow
    cyclops replay capture.pcap --speed 20                a file, at its own pace
    cyclops serve --listen 2055                           any of these, plus the console

Live commands print one line per alert, or one JSON object per line with --json, which is
what a SIEM wants. CYCLOPS only ever reads: it opens no connection and sends no packet.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from typing import List, Optional

from . import ingest, sources
from .analyzer import Analyzer
from .home import HomeNet
from .pipeline import Pipeline
from .triage import Triage
from .types import Alert


def _source_from(args) -> Optional[sources.Source]:
    if getattr(args, "live", None):
        if args.live == "-":
            return sources.pipe(sys.stdin.buffer)
        return sources.pipe(open(args.live, "rb"))
    if getattr(args, "watch", None):
        return sources.Folder(args.watch)
    if getattr(args, "listen", None) is not None:
        return sources.Exporters(args.listen, args.bind, args.exporter)
    if getattr(args, "replay", None):
        return sources.replay(args.replay, args.speed)
    return None


def _print_alerts(as_json: bool):
    def show(alerts: List[Alert], now: float) -> None:
        for a in alerts:
            if as_json:
                print(json.dumps(a.to_record()), flush=True)
            else:
                when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(a.ts))
                print(f"{when}  {a.severity.upper():8}  {a.confidence:4.2f}  {a.threat:24}  "
                      f"{_plain(a.title)}", flush=True)
    return show


def _plain(text: str) -> str:
    """Names come from the wire. Keep them from driving the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def run_source(source: sources.Source, args) -> int:
    an = Analyzer(Pipeline(sensor_id=args.sensor), window_s=args.window, peek_s=args.peek,
                  repeat_s=args.repeat, on_alerts=_print_alerts(args.json), triage=Triage())
    signal.signal(signal.SIGTERM, lambda *_: source.stop())
    print(f"cyclops: watching {source.name}, full check every {args.window:g} s, "
          f"floods and scans every {args.peek:g} s", file=sys.stderr)
    try:
        source.run(an)
    except KeyboardInterrupt:
        source.stop()
    an.pipe.seal(an.clock + 1.0)
    ingest.print_triage(an.triage.report(), sys.stderr)
    led = an.pipe.ledger.summary()
    seen = f"{an.packets:,} packets" + (f", {an.records:,} flow records" if an.records else "")
    print(f"cyclops: {seen}, {an.windows} windows, ledger head {led['head']}", file=sys.stderr)
    if source.error:
        print(f"cyclops: {source.error}", file=sys.stderr)
        return 1
    return 0


def _serve(args) -> int:
    try:
        import uvicorn
        from backend.app import main as api
    except ImportError as e:
        print(f"cyclops: the console needs `pip install -r backend/requirements.txt` ({e})", file=sys.stderr)
        return 2
    source = _source_from(args)
    if source is not None:
        api.service.start_live(source, window_s=args.window, peek_s=args.peek, repeat_s=args.repeat)
    if args.host not in ("127.0.0.1", "localhost", "::1") and not os.getenv("CYCLOPS_PASSWORD"):
        print("cyclops: the console is open to the network without a password. Set CYCLOPS_PASSWORD to lock it.",
              file=sys.stderr)
    uvicorn.run(api.app, host=args.host, port=args.port, log_level="warning")
    api.service.stop_live()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["scan"]:
        return ingest.main(argv[1:])

    ap = argparse.ArgumentParser(prog="cyclops", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("scan", help="analyse one capture file and print a report")

    timing = argparse.ArgumentParser(add_help=False)
    timing.add_argument("--window", type=float, default=300.0, metavar="S", help="seconds per full check")
    timing.add_argument("--peek", type=float, default=10.0, metavar="S", help="seconds between flood and scan checks")
    timing.add_argument("--repeat", type=float, default=3600.0, metavar="S", help="raise the same alert again after this long")
    timing.add_argument("--sensor", default=os.getenv("CYCLOPS_SENSOR", "cyclops-01"), help="name written into the evidence")
    timing.add_argument("--home", metavar="NETS", help="the networks you protect, e.g. 147.32.0.0/16,10.0.0.0/8")
    timing.add_argument("--json", action="store_true", help="one JSON object per alert")
    net = argparse.ArgumentParser(add_help=False)
    net.add_argument("--bind", default="127.0.0.1", help="address for flow exporters (0.0.0.0 for all)")
    net.add_argument("--exporter", action="append", default=[], metavar="IP", help="accept flows from this address only (repeatable)")

    p = sub.add_parser("live", parents=[timing], help="packets from a pipe or named pipe")
    p.add_argument("live", metavar="PIPE", help="- for standard input")
    p = sub.add_parser("watch", parents=[timing], help="captures as they appear in a folder")
    p.add_argument("watch", metavar="FOLDER")
    p = sub.add_parser("listen", parents=[timing, net], help="NetFlow v5/v9, IPFIX and sFlow v5 over UDP")
    p.add_argument("--port", dest="listen", type=int, default=2055)
    p = sub.add_parser("replay", parents=[timing], help="play a capture back in real time or faster")
    p.add_argument("replay", metavar="FILE")
    p.add_argument("--speed", type=float, default=1.0)

    p = sub.add_parser("serve", parents=[timing, net], help="the web console, optionally with a live source")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--speed", type=float, default=1.0, help="for --replay")
    one = p.add_mutually_exclusive_group()
    one.add_argument("--live", metavar="PIPE")
    one.add_argument("--watch", metavar="FOLDER")
    one.add_argument("--listen", type=int, metavar="UDP_PORT")
    one.add_argument("--replay", metavar="FILE")

    args = ap.parse_args(argv)
    if args.home:
        os.environ["CYCLOPS_HOME"] = args.home      # read by every part that asks what is ours
    try:
        HomeNet()                                   # a typo should stop us here, not an hour in
        return _serve(args) if args.command == "serve" else run_source(_source_from(args), args)
    except (OSError, ValueError) as e:
        print(f"cyclops: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
