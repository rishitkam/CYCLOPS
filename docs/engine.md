# The engine

`halfsight/` is the part that finds things. It needs Python, numpy and `cryptography`,
and never sends a packet.

```
packets or flow records
  -> flows seen from one side        types.py, pipeline.py (FlowTable)
  -> the missing side, with a range  halfflow.py, caliber.py
  -> detectors                       detectors/
  -> alerts, each with its evidence  pipeline.py
  -> sealed blocks                   evidence/ledger.py
```

## Ways in

| Source | Module |
|---|---|
| `.pcap`, `.pcapng`, a folder that keeps filling, a live interface | `pcap.py`, `sources.py` |
| NetFlow v5/v9, IPFIX, sFlow v5 | `netflow.py` |
| Captures of many gigabytes, for the evaluation | `fastpath.py` |

`analyzer.py` sits behind all of them. It keeps the memory that has to outlive one window:
who calls whom on a clock, and which long connections are still open.

## The missing side

| Name in the code | Question | How |
|---|---|---|
| GHOSTFLOW | How much came back? | The acknowledgement numbers we can see. 32-bit wrap and old packets are handled |
| CALIBER | How far off could that be? | Ranges measured on CTU-13 (`ghost_ranges.json`) |
| PULSE | How far away are they? Is that one real machine? | The gap in the client's own handshake, and the clock inside TCP timestamps |
| VANTAGE | Who started this? | Flags and ports |
| Blind-spot meter | What could we not judge, and why? | `coverage.py` |

An acknowledgement counts what arrived. If a caller hangs up in the middle of a reply, the
rest was sent but never received, and we will not know about it.

## The detectors

| File | Finds | What it needs to see |
|---|---|---|
| `floods.py` | SYN, UDP and ping floods, reflection, Slowloris | rates in the busiest ten seconds, real or forged callers, small helpings that never end |
| `recon.py` | scans, data leaving | who never answers; how much went out against the rebuilt return |
| `beaconing.py` | calls on a clock | start times, or bursts inside one long connection |
| `encrypted.py` | malware inside TLS | the greeting (JA3, JA4), sizes and timing |
| `dns_tunnel.py` | data hidden in names | how much a machine could be sending through its questions |
| `dga.py`, `dga_model.py` | machine-made domains | the names, and whether chance alone explains how many look odd |

One signal alone is rarely a confession. A clock proves software and not malware, so a beacon
by itself stays a quiet note until something else points the same way.

## Look here first

`triage.py` orders our machines by how infected they act. Two things decide it: a forest
trained on 57 malware families (`forest.py`, `hostfeatures.py`) and how many machines never
answered. It never raises an alert.

The model files are plain arrays (`.npz`). No pickles, so loading one cannot run code.

## Use it from Python

```python
from halfsight import FlowTable, Pipeline
from halfsight.pcap import read_pcap

flows, last = FlowTable(), 0.0
for p in read_pcap("pcaps/real/campus-one-infected.pcap"):
    flows.ingest(p)
    last = max(last, p.ts)

for a in Pipeline().run_window(flows.snapshot(), last):
    print(a.severity, a.title)
```

## Run the evaluation

| Command | Measures | Time |
|---|---|---|
| `python3 -m eval.run_eval 30` | every threat on generated traffic with known answers | a minute |
| `python3 -m eval.validate_real` | 8 public attack captures | a minute |
| `python3 -m eval.evasion` | what hiding costs | minutes |
| `python3 -m eval.name_rarity` | ordinary browsing | minutes |
| `python3 -m eval.archive_test` | 62 malware families | tens of minutes |
| `python3 -m eval.field_test` | the campus, one direction | hours |
| `python3 -m eval.ctu13_extract`, then `ghost_ranges`, `train_hosts` | rebuilding and ranking | an hour |

The first two need `pcaps/real/fetch_real_captures.sh`. The others need the scripts in
`datasets/`. CI runs the tests and the first one, and fails if the numbers drop.
