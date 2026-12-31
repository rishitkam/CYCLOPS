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

Reported accuracy in (1): about 90% of estimates within 10% or 5 ms.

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
