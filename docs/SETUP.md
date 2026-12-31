# Setup

Python 3.11 or newer. Everything here works offline: the trained models ship with the code.

## Install

```bash
git clone https://github.com/rishitkam/CYCLOPS.git
cd CYCLOPS
pip install -e ".[console]"
```

The engine alone needs only numpy and cryptography. `[console]` adds the web console.

To carry it to a machine without the repository, build one file and install that. The console,
the results and the campus capture are inside it.

```bash
pip install build
python -m build --wheel
pip install "dist/cyclops_ndr-0.5.0-py3-none-any.whl[console]"
```

Its database and signing key go to `~/.cyclops`.

## Check that it works

```bash
python demo.py
```

That makes one-way traffic with every attack in it, finds them, seals the evidence, then
edits one byte and shows that the edit is noticed.

```bash
cyclops scan pcaps/real/campus-one-infected.pcap
cyclops serve
```

That capture is 15 minutes of a real university (CTU-13, addresses swapped, headers only).
One of its machines is infected. The answer is in the text file next to it.

The console is at http://localhost:8000. Drop a capture on it, or press one of the samples.

## Tests

```bash
pip install pytest httpx
python -m pytest -q
python -m eval.ci_gate
```

## Real traffic to try it on

```bash
./pcaps/real/fetch_real_captures.sh      # eight public attack captures, about 35 MB
python -m eval.validate_real             # should say 8/8
```

The larger datasets are only needed to redo the evaluation. They are gigabytes and stay out
of git.

```bash
python datasets/fetch_ctu13.py 5 7 11    # CTU-13: a real campus. Leave the numbers out for all 13 days
python datasets/fetch_mcfp.py            # 159 malware captures, 62 families
./datasets/fetch_datasets.sh             # domain names: 25 malware families, and a million real sites
python datasets/make_campus_sample.py    # rebuilds the campus capture above, needs CTU-13 day 6
```

| To redo | Run |
|---|---|
| How much of the hidden side we work out | `python -m eval.ctu13_extract && python -m eval.ghost_ranges` |
| A real campus, day by day | `python -m eval.field_test` |
| 62 malware families | `python -m eval.archive_test --save` |
| Which machine to open first (retrains the model) | `python -m eval.mcfp_extract && python -m eval.train_hosts` |
| Honest browsing against made-up names | `python -m eval.name_rarity` |
| What hiding costs an attacker | `python -m eval.evasion` |
| Generated traffic, all threat types | `python -m eval.run_eval 30` |

These need scikit-learn for training. Running CYCLOPS does not.

## Where things are

```
halfsight/   the engine: capture, the half-flow work, detectors, evidence ledger, command line
backend/     the API and storage behind the console
frontend/    the console. Plain HTML, CSS and JavaScript, no build step
eval/        every number we quote comes out of here, and lands in eval/results/
datasets/    scripts that fetch or build data
tests/       pytest
docs/        research notes, decisions, deployment
```
