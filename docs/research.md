# What we read, and what we took from it

Every design choice below traces back to a paper. The status column is honest:
"full" means the whole paper was read, not the abstract.

| # | Paper | Read |
|---|---|---|
| 1 | Jiang & Dovrolis, *Passive Estimation of TCP Round-Trip Times*, CCR 2002 | full |
| 2 | Veal, *Passive RTT estimation* (MSc thesis, Univ. of Georgia, 2005) | full |
| 3 | Arp et al., *Dos and Don'ts of Machine Learning in Computer Security*, USENIX Sec 2022 | full, minus appendices |
| 4 | Barbero et al., *Transcending Transcend*, IEEE S&P 2022 | full, minus appendices |
| 5 | Flood et al., *Bad Design Smells in Benchmark NIDS Datasets*, EuroS&P 2024 | full, minus appendices |
| 6 | Novo & Morla, *Flow-based detection and proxy-based evasion of encrypted malware C2*, 2020 | full |
| 7 | *Striking Back at Cobalt* (NetFlow detection of Cobalt Strike), 2025 | full |
| 8 | *MCP agents look like beacons*, 2026 | full |
| 9 | *Multi-view C2 detection and leakage*, 2026 | nearly all |
| 10 | *The Illusion of Model Efficacy* (NIDS generalisation), 2026 | full |
| 11 | Pendlebury et al., *TESSERACT: Eliminating Experimental Bias in Malware Classification*, USENIX Sec 2019 | first two thirds (the rules and the results; not the part on active learning) |
| 12 | Limmer & Dressler, *Flow-based TCP Connection Analysis*, 2009 | full |
| 13 | Global analysis of campus beaconing, ACSAC 2023 | the slides, not the paper |
| 14 | Campos, *Validation Practices for ML-Based Network Intrusion Detection*, 2026 | introduction only |
| 15 | *ARTS: Unsupervised C2 Detection in TLS 1.3*, 2026 | introduction only |

Could not get hold of: the original CTU-13 paper (García et al. 2014), BAYWATCH,
and Veal et al.'s PAM 2005 paper (we read the thesis behind it instead). We cite
García because we use the dataset, not because we claim to have read the paper.

## Seeing with one eye (1, 2)

A round trip can be timed from one side only.

- **Watching the client:** SYN to first ACK is one round trip. The paper throws it
  away above 3 s (that is a retransmit timer, not a network) and so do we.
- **Watching the server:** nothing in the handshake helps, so use slow start. The
  server sends a burst, waits one round trip for ACKs, sends a bigger burst. The gap
  between bursts is the RTT. Needs five or more segments in a row, the first ones
  full-sized, and no loss.
- **Mid-transfer:** a busy sender is clocked by returning ACKs, so its packet timing
  repeats every round trip. Autocorrelate packets-per-millisecond over 500 ms and the
  peak lag is the RTT. If the peak is weak, or the link is saturated, say nothing.

Reported accuracy in (1): about 90% of estimates within 10% or 5 ms. Ours, on 2.6 million
round trips of a real campus: 76%.

**What a receipt cannot tell you.** An acknowledgement counts what arrived, not what was sent.
On day 3 of CTU-13 our range for replies of 100 kB to 1 MB held only 67% of the time, against
95% or better on every other day. The cause was one outside machine guessing remote desktop
passwords on many campus computers. It hung up in the middle of every answer, so the end of
each was sent and never received. Nobody had labelled that attack. We found it by asking why
our numbers were wrong.

## Not fooling ourselves (3, 5, 9, 10)

These four shaped the whole evaluation.

- **Split by capture, never by flow.** Paper 9 found 17,577 flows were really 2,132
  groups, and one leaky feature was worth a fake +0.28 F1.
- **Always show a dumb baseline.** Paper 3 beat a deep autoencoder with a boxplot on
  packet counts. If one feature does as well as our model, the model is decoration.
- **Report recall at a low false-alarm rate.** At 1% FPR, paper 9's recall fell to 13%.
  An average like F1 hides that.
- **Tune on training scenarios only.** Thresholds picked on the test set are pitfall P5.
- **Keep the ambiguous rows.** Unlabelled background traffic is not "benign". We report
  its alert rate on its own line instead of quietly dropping it (P2).
- **Know the dataset's smells.** Paper 5 found that 97.8% of CTU-13 scenario 5's
  malicious flows are a single nmap scan. So we count infected *hosts*, not flows.
- **Never feed the model an address, a port owner or a clock time.** It would learn
  the lab, not the attack (P4).

### The year is not the disease (11)

Paper 11 has a table of ways to fool yourself. The third row is ours: healthy samples
from one period, sick ones from another. Our healthy machines are a campus in 2011. Most
of our malware was run in a lab between 2013 and 2018. A model could learn the year.

So we asked it about **healthy lab machines**. If it only knew infection, they would look
like healthy campus machines.

| Put these two side by side | The model picks the first as sicker |
|---|---|
| infected lab machine, healthy campus machine | 97% of the time |
| **healthy** lab machine, healthy campus machine | 91% of the time |
| infected lab machine, healthy lab machine | 74% of the time |

The first row is what a slide would show. The second row says most of it is recognising a
lab. We quote neither: our ranking results compare machines on the same campus on the
same day, where the year cannot help.

We also tried to remove the bias by dropping the seven measurements that give the lab
away. On the days we tuned on, infected machines moved from the top 11.3% to the top
7.9%. On the three days we had not tuned on, they went from the top 5.1% to the top 6.8%.
It did not hold up, so it is not in the product.

`python3 -m eval.train_hosts` reruns the check every time the model is trained.

## A router's clock is not a robot (12)

Routers do not wait for a connection to end. They cut it into a record every 1 to 30
minutes. Paper 12 measures how often: to keep 95% of connections in one piece you must
wait out silences of up to 120 seconds.

We read that and tested our own NetFlow input. Every VPN and every SSH session came out as
"calls on a clock, jitter 0.0%", because each piece was counted as a new call. Now a piece
that carries on an open connection is not a call. Tested over 24 hours of traffic, TCP and
UDP, cut every 1, 2, 5 and 30 minutes, idle and busy: silent. Real beacons still show.

## Read this first, then that (13)

A campus with 500,000 names a day has 15,000 that look periodic. The authors do not alert
on them. They rank them and hand an analyst about ten a day. That is the shape of our
"Look here first" list, and why the host model is never allowed to raise an alarm.

### The dumb baseline nearly won (3)

Paper 3 says to always show one, so we did: order the machines by how many others never
answered them. No learning at all. How far down the list is the infected machine?

| | Our model | Dumb count | Both together |
|---|---|---|---|
| Nine days we had seen, average | 6.8% | 16.5% | 5.8% |
| Nine days we had seen, worst | 14.0% | 71.7% | 24.4% |
| **Four sealed days, average** | 0.9% | 0.0% | 0.1% |

The count finds every machine that scans or sends spam. It is lost when a machine floods one
victim, which is where the model earns its place. So the product adds them up.

We wrote that rule and its weight into git (`ab30945`) before opening days 1, 2, 3 and 9, and
opened them once. They agree with it, but do not prove the model is needed: all four had
scanners or spammers on them, and there the plain count alone was just as good. The model's
case rests on days 10 and 11, which we had seen.

## Saying "I can't tell" (4, 8)

- **Conformal rejection.** Compare a new score with held-out scores of the same class.
  If it looks like nothing we calibrated on, quarantine it rather than guess. The
  simplest variant (one held-out split) is enough; the paper recommends it when
  compute is tight.
- **Rising rejections mean the model is ageing.** That is worth a gauge on the console.
- **"Not enough data" is not "clean".** Paper 8 shows RITA scoring 0.0 on channels it
  simply had too few connections to judge. We report those separately.

## Thinking like the attacker (6)

- Malware behind a proxy can only **add**: more time, more bytes, more packets. It
  cannot send less than it needs to. That gives a fair threat model.
- 10x slower evaded 66.7% of their detections, 100x slower evaded 91.9%.
- So we do not claim "undetectable is impossible". We measure what evasion **costs**.

## C2 features worth having (7, 8)

- Client-side sizes matter most, which is lucky, because that is the half we see.
- A constant check-in size gives the implant away even when timing is jittered.
- Drop flow duration and ECN/CWR flags: they encoded that paper's lab, not Cobalt Strike.
- AI agents poll with log-normal gaps and look a bit like beacons, so they belong in
  our benign test set.

## What we do not claim

- One-directional inference is not our invention. Papers 1 and 2 are 20 years old, and
  Suricata has an `async-oneside` mode.
- In a short search we found no tool built around rebuilding the missing half and
  carrying its uncertainty into the alert. That is a search result, not a proof.
