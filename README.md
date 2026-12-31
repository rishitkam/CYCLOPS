# CYCLOPS

**Finds attacks on a network when you can only see one direction of the traffic.**

Smart India Hackathon 2026, problem statement 26145 (NTRO).

Sensitive networks are often watched through a data diode: traffic is copied one way into
a monitoring room, and nothing can go back. Usually only one side of each conversation makes
it across. Most detectors quietly need both sides. CYCLOPS was built for the one.

It works out the missing side where the traffic gives it away, says so when it cannot, and
seals every alert so that someone who does not trust you can check it was never edited.

```bash
pip install -e ".[console]"
python demo.py          # every attack in the brief, found from one direction
cyclops scan pcaps/real/campus-one-infected.pcap    # 15 real minutes of a campus. Who is infected?
cyclops serve           # the console, at http://localhost:8000
```

[Setup](docs/SETUP.md) · [on a live link](docs/DEPLOY.md) · [a five-minute demo](docs/demo.md) · [how it works inside](docs/engine.md) · [what it cannot do yet](docs/progress.md)

## How do you see what is not there?

Every TCP packet carries a receipt for what its sender has received so far. We watch one side,
add up its receipts, and know how much the other side sent.

On 13 days of real traffic from a university, we hid each side of every conversation in
turn and worked it out from the other. The hidden sides had sent **439.3 GB**. We got
**438.1 GB**. Some came out high and some low, so here is the stricter number: of the
6.1 million hidden sides that carried anything, half were right to within 0.1%, and 91% to
within 10%.

Each answer comes with a range that should hold the truth nine times in ten. On days left out
when the ranges were made, it did 92 to 94% of the time.

You can try this in the console: **Cover one eye** takes a two-way capture, throws half away,
rebuilds it, and only then shows you the real half.

## What it finds

| | How, from one side |
|---|---|
| SYN, UDP and ping floods, reflected floods | rates, and whether the callers are real machines or forged addresses |
| Slowloris | many connections that are held open and hardly speak |
| DNS tunnels | how much could be hidden in the names a machine asks for |
| Machine-made domains (DGA) | a model trained on 25 malware families, then a test of whether luck explains it |
| Malware calling home | calls on a clock, new connections or one kept open for days |
| Malware inside TLS | what the greeting looks like, plus sizes and timing. Nothing is decrypted |
| Scans, and data leaving | who never answers, and how much went out against what came back |

It reads captures, live interfaces, NetFlow v5/v9, IPFIX and sFlow.

## Does it work?

All of this comes from scripts in `eval/`, and the console shows the same files under
**Field results**. Nothing is typed in by hand.

**A real campus.** 111 hours of CTU-13, 291 million packets leaving a university with a
few hundred machines busy at a time, some of them infected on purpose. We kept one direction only.

| Day, malware | Hours | Machines | Infected: loud alerts | Everyone else: loud | Everyone else: quiet |
|---|---|---|---|---|---|
| **1, Neris** | 6.1 | 383 | 2 (scan) | 4 | 272 |
| **2, Neris** | 4.2 | 381 | 2 (scan) | 4 | 249 |
| **3, Rbot** | 66.8 | 389 | 2 (scan) | 8 | 217 |
| 4, Rbot | 4.2 | 374 | 2 (scan) | 4 | 232 |
| 5, Virut | 0.5 | 261 | 1 (scan) | 0 | 36 |
| 6, Donbot | 2.1 | 354 | 2 (scan) | 0 | 167 |
| 7, Sogou | 0.3 | 251 | missed | 0 | 39 |
| 8, Murlo | 1.5 | 360 | 1 (scan) | 0 | 142 |
| **9, Neris** | 5.2 | 389 | 20 (scan) | 2 | 243 |
| 10, Rbot | 2.5 | 351 | 2 (ping flood, UDP flood) | 1 | 168 |
| 11, Rbot | 0.3 | 231 | 1 (ping flood) | 0 | 23 |
| 12, NSIS.ay | 1.2 | 314 | missed | 0 | 97 |
| 13, Virut | 16.4 | 376 | 2 (scan) | 1 | 157 |

Days in bold were opened once, at the very end, with the detectors frozen. Machines known to be
clean got no loud alert on any day.

"Everyone else" was never labelled. That is 24 loud alerts in 111 hours, and we count every one,
because someone has to read them. Some are real scans: one machine tried 1,000 ports on another in two
seconds. Eight went to the BitTorrent port and are most likely just that. We left them in, because
tuning them away after seeing the answers would make this table worth less.

**62 malware families.** 159 captures, 6,635 hours. We built with one half of the families
open and the other half sealed, and scored the sealed half without looking at why it missed.

| | Families | Noticed | Loud alert |
|---|---|---|---|
| Open | 34 | 28 | 8 |
| Sealed | 28 | 23 | 7 |
| Clean machines, 25.6 hours | | 0 | 0 |

Most malware gets a quiet note and not a loud alarm. A program that calls a server on a clock
could be malware or a weather widget, and we do not pretend to know which.

**Which machine to open first.** For the quiet ones there is a ranking. Most of it is a model
trained on 11,297 five-minute windows of 57 malware families, never the one it is tested
on. The rest is one plain count: how many machines never answered.

| How far down the list is the infected machine? | Model, seen side only | Model | Plain count | Both |
|---|---|---|---|---|
| Nine days we learned from | 20.4% | 6.8% | 16.5% | 5.8% |
| **Four days opened once, at the end** | 2.2% | 0.9% | first | **0.1%** |

We committed the rule before opening those four days. All four had scanners or spammers on
them, which the plain count finds by itself. The model earns its place on machines that flood
one victim, where the count is lost.

**Ordinary browsing.** 800 machines visiting 20 to 1,000 real websites each: no loud alerts.
This was a real bug once. 300 normal sites used to get you called infected two times in three.

**Public attack captures.** 8 out of 8, with the right name and nothing else raised.

**What hiding costs.** Anyone can hide by going slowly, so we measured how slowly.

| To do this unseen | It takes |
|---|---|
| Scan 1,000 ports on one machine | 6.7 hours instead of 1.7 minutes |
| Try 65,000 machines for one open port | 15 days instead of 1.8 hours |
| Steal 1 GB | 20.8 hours instead of 10 minutes |
| Smuggle 10 MB out in DNS | 139 days instead of 5.6 hours |

## Where it is blind

- Traffic that never crosses the tap. One infected machine attacking its neighbour is invisible.
- QUIC hides the greeting and the receipts, so the hidden side stays hidden.
- Flow records have no receipts and no names in them. Packets are better.
- Malware that talks to popular web services a few times a day looks like a person doing that.
- Made-up domains built from dictionary words, when there are only a few to go on.
- The campus recordings are from 2011. The malware is newer, but was mostly run in a lab.

## Evidence nobody has to take on trust

Each alert is sealed with the packets' hashes and the measurements behind it into a chain of
signed blocks. Change a byte anywhere and the check fails and says where. Scan the code on the
**Proof** page with a phone: later, the phone works out the whole chain itself and compares it with
the moment you scanned, while the sensor reads every record behind it again.

Marking something as normal also goes into the chain, with the reason. That is the first thing
an intruder would do.

## What is not ours

Measuring round trips from one side is from 2002. Beacon hunting by its rhythm, DGA models and
Merkle trees are all well known, and Suricata has a one-sided mode. In a short search we found
no tool built around working out the missing side and carrying the doubt into the alert.
What we read and what we did with it is in [docs/research.md](docs/research.md), including the
ideas that did not work.

## Data

- [CTU-13](https://www.stratosphereips.org/datasets-ctu13): García, Grill, Stiborek and Zunino, *An empirical comparison of botnet detection methods*, 2014. CC BY 4.0. The campus capture in `pcaps/real/` is 15 minutes of its day 6, headers only, every address swapped
- [Malware Capture Facility Project](https://www.stratosphereips.org/datasets-malware), Stratosphere Laboratory, CTU Prague
- [Tranco](https://tranco-list.eu) top sites, OpenDNS top domains, and a public 25-family DGA set
- Attack captures from [StopDDoS](https://github.com/StopDDoS/packet-captures), [DNS-Tunnel-Datasets](https://github.com/ggyggy666/DNS-Tunnel-Datasets), [abastin99/PCAP_files](https://github.com/abastin99/PCAP_files) and [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/)

The [original pitch](product/cyclops-dossier.html) is still here. It describes where we
wanted to go, and some of it is not built. This page is what is.
