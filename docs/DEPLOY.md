# Running it for real

CYCLOPS only reads. It opens no connection to the network it watches and sends nothing into
it, so it can sit behind a data diode, a passive tap or a mirror port.

## Feed it

| You have | Use |
|---|---|
| An interface behind a tap or diode | `sudo tcpdump -i eth0 -U -w - \| cyclops live -` |
| Routers that export NetFlow v5/v9, IPFIX or sFlow | `cyclops listen --port 2055 --bind 0.0.0.0 --exporter 10.0.0.1` |
| A recorder that drops files in a folder | `cyclops watch /var/captures` |
| One capture | `cyclops scan capture.pcap` |

Swap in `cyclops serve --listen 2055`, `--watch FOLDER` or `--live PIPE` to get the console
with it. Add `--json` to the others to send one JSON object per alert to a SIEM.

Packets tell more than flow records. A record has no acknowledgement numbers, so the hidden
side cannot be worked out from it, and there are no names in it. The console says so under
"What we could not see" instead of showing a zero.

### On a stage

Any Ethernet or fibre link where only the receiving side is connected will do: one leg of a
passive tap, or fibre with a single strand plugged in. The receiving interface needs no
address. Nothing in CYCLOPS notices that it cannot answer, because it never tries to.

## Tell it what is yours

```bash
export CYCLOPS_HOME=10.0.0.0/8,147.32.0.0/16
```

Without it, private addresses count as yours. With it, a server that many of your machines
call on a clock is treated as an ordinary service and not as a control server.

## Lock the console

```bash
export CYCLOPS_PASSWORD='something long'
cyclops serve --host 0.0.0.0
```

Every page and API call then asks for it, with any user name. The password travels as it is,
so put a TLS proxy in front unless the network between is yours. `/proof.html` stays open on
purpose: it lets someone who does not trust you check the ledger. It shows hashes, times and
signatures, never an address or an alert.

## Docker

```bash
CYCLOPS_PASSWORD='something long' docker compose up --build
```

Alerts, evidence and the signing key live in the `cyclops-data` volume.

## Settings

| Variable | Default | What it does |
|---|---|---|
| `CYCLOPS_HOME` | private addresses | the networks you protect |
| `CYCLOPS_PASSWORD` | none | locks the console |
| `CYCLOPS_STATE_DIR` | `var/`, or `~/.cyclops` when installed from a package | database and signing key. Back up the key: without it, new evidence is signed by a new sensor |
| `DATABASE_URL` | SQLite in the state folder | a PostgreSQL address, if you want one |
| `CYCLOPS_MAX_UPLOAD_BYTES` | 1 GiB | largest capture the console accepts |

## Living with it

- **Start with "Needs a look".** Those are sealed alerts. On a real campus of a few
  hundred machines, 24 in 111 hours had nothing to do with the infection. See Field results
  in the console.
- **Then "Look here first".** It ranks your machines by how infected they act. It is a
  reading order. Being first on it is not evidence.
- **"That is normal here"** takes one click and a reason. The rule covers that one finding
  between those addresses, hides nothing more serious, and is sealed in the ledger, so nobody
  can quietly teach the sensor to look away.
- **One sensor process holds one ledger.** Run one per tap.

## What it can carry

55,000 to 90,000 packets a second on one core of a laptop, depending on the traffic. That is
a busy office uplink and not a backbone. Above that, use flow records.
