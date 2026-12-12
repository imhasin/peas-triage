# peas-triage benchmark

Reading-burden-vs-recall comparison: peas-triage is a *reader* over linPEAS output, so the
question isn't "does it detect more" (it can't — it only sees what linPEAS printed) but **"how
few lines do I have to read to reach the same vectors?"**

## What's here

| file | what |
|---|---|
| `inputs/linpeas.seeded.txt` | a real linPEAS run against a seeded lab (Ubuntu 22.04, 15 planted privesc vectors) |
| `inputs/linpeas.clean.txt` | a linPEAS run against the same image with no planted vectors (control) |
| `vectors.tsv` | the 15 ground-truth vectors + the evidence regex that marks each as "surfaced" |
| `run_bench.py` | runs every workflow, counts lines-to-read and vectors-surfaced, writes `results.json` |
| `results.json` | the generated results (what the README/docs tables cite) |

The seeded/clean inputs are produced by the sibling
[imhasin/LocalPrivEsc](https://github.com/imhasin/LocalPrivEsc) benchmark lab (a Docker image
with 15 seeded vectors); they're committed here so this comparison reproduces without rebuilding
the lab.

## Reproduce

```bash
pip install -e .            # peas-triage importable
python3 bench/run_bench.py  # reads bench/inputs/, writes bench/results.json
```

## Method

For each workflow (raw log, three grep patterns, and several peas-triage views) `run_bench.py`
counts:

- **lines_seeded / lines_clean_control** — how many lines the workflow puts in front of the
  operator, on the seeded log and on the clean control.
- **vectors_surfaced / 15** — how many planted vectors appear in those lines, matched by the
  `vectors.tsv` evidence regexes with ANSI stripped.

## Honesty

- The corpus is **synthetic** (one seeded lab, one linPEAS run) — it measures reading burden and
  relative recall, not an absolute detection rate on real hosts.
- peas-triage **cannot exceed linPEAS's own recall** (14/15 in the raw log; the one nobody
  catches — a readable root SSH-key backup — linPEAS never flags). Its value is reaching 13/15
  in ~600 lines instead of 1,508, while keeping every hit's original line number.
- "Surfaced" is a line match against known evidence strings, so a vector buried among hundreds of
  other lines still counts — which is exactly why the *lines-to-read* column sits next to it.
