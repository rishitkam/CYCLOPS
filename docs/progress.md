# Where things stand

What works is in the [README](../README.md), with the numbers. This page is what does not,
and what we would do next.

## Known limits

- **The model of a healthy machine comes from one campus in 2011.** The ranking compares
  machines on the same network, so it should travel. We have not tested it anywhere newer.
- **It has never run on a real data diode.** It has run on captures with one direction thrown
  away, on a live interface, and on flow records sent to it.
- **No side-by-side run against Suricata, Zeek or RITA** on the same half of the traffic.
- **Speed.** A live link of 55,000 to 90,000 packets a second on one laptop core. A busy
  10 Gbit/s link needs flow records or sampling.
- **Slow malware on popular services.** A few calls a day to a well-known site look like a
  person.
- **Slow DGAs.** Odd names are counted per window. A bot that tries two a window is missed.
- **UDP beacons that keep one socket open** are only noticed on TCP.
- **Anything encrypted harder.** QUIC and DNS over HTTPS hide what several detectors need.
  The blind-spot meter says so on screen, but it cannot give the data back.
- **BitTorrent most likely gets taken for a sweep.** Port 6881 is 8 of the 24 loud alerts on unmarked
  campus machines. Found when we opened the last four days, so it stays in that score.
- **An internal vulnerability scanner or a backup will be noticed.** That is what "Mark as
  expected" is for.
- **The seal proves nobody edited the record afterwards.** It cannot prove the sensor was
  honest in the first place.

## Next

1. Tell BitTorrent from a scan: its peers answer on many other ports. Then score it on a
   network we have not seen.
2. Remember odd names across windows, the way calls on a clock already are.
3. Run Suricata in its one-sided mode on the same captures and publish both columns.
4. A week on a real network that somebody is responsible for.
