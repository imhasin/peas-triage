# Benchmark

peas-triage is a **reader over linPEAS output, not a scanner**, so the honest question isn't
"does it detect more than linPEAS" (it can't — it only sees what linPEAS printed) but **"how
much do I have to read to reach the same vectors?"**

## Method

Against one real linPEAS run on a seeded lab — Ubuntu 22.04 with **15 planted privesc
vectors**, built by [imhasin/LocalPrivEsc](https://github.com/imhasin/LocalPrivEsc)'s benchmark
harness — we count, per workflow:

- **Lines to read** — how many lines the workflow puts in front of the operator.
- **Vectors surfaced** — how many of the 15 planted vectors (same evidence regexes as the
  LocalPrivEsc lab, ANSI stripped) appear in those lines.

Everything regenerates from [`bench/`](https://github.com/imhasin/peas-triage/tree/main/bench):

```bash
python3 bench/run_bench.py          # reads bench/inputs/, writes bench/results.json
```

A clean-control linPEAS run (no planted vectors) is included in `bench/inputs/` so you can see
how much each workflow puts up on a boring box too.

## Results

| Workflow | Lines to read | Vectors surfaced |
|---|---:|---:|
| Raw linPEAS log (read everything) | 1,508 | 14 / 15 |
| `grep` linPEAS's 95% red/yellow marker | 24 | 8 / 15 |
| `grep` red + red/yellow | 257 | 14 / 15 |
| `grep` a keyword list (`pass\|key\|sudo\|…`) | 306 | 8 / 15 |
| **peas-triage `--overview`** (section map) | **37** | 0 / 15 — *by design, it's the index* |
| **peas-triage `--quick-wins`** | **120** | 12 / 15 |
| **peas-triage `--quick-wins -v`** | **633** | **14 / 15** |
| **peas-triage `-s <all> -l 2`** (CRIT+HIGH) | **401** | **14 / 15** |

The clean control is unchanged at 46 lines for `--quick-wins`, so no new noise was added.
Before the December fixes these rows read 9/15 (110 lines), 13/15 (608) and 13/15 (392). The
benchmark exposed three gaps, all now fixed:

- **V02, `env_keep+=LD_PRELOAD`:** the row was CRIT, but the table clipped long lines from the
  left, so the evidence at the end of the sudo `Defaults` line was hidden behind
  `[-a for full text]`. Clipping now keeps a window around the rule match or linPEAS highlight.
- **V05, a root cron job running a world-writable script:** linPEAS prints the cron line and the
  `-rwxrwxrwx` listing about 600 lines apart and colours neither. peas-triage now joins them
  and raises the cron line to CRIT.
- **V08, a readable `/etc/shadow`:** linPEAS's own check prints the shadow line it read
  (`Can I read shadow files? ... root:*:...`). That line is now a CRIT rule instead of colour only.

## Reading it honestly

- **It can't beat the raw log's recall.** The raw log surfaces 14/15. The one nobody catches,
  V12, is a readable root SSH-key backup that linPEAS itself never flags. peas-triage now
  matches that ceiling.
- **The win is the trade curve.** `--quick-wins -v` reaches the same 14/15 in **633 lines vs
  1,508**, about 2.4× less to read. `--quick-wins` alone gets 12/15 in 120 lines. The 37-line overview gets you oriented before you read a single finding.
- **Grepping for colour is worse than it looks.** The tight "95% marker" grep is only 24 lines
  but catches 8/15 — it silently drops the uncoloured hits (a world-writable cron script, a
  readable `/etc/shadow`, a password in a web config). peas-triage's structural rules keep those.
- **Line-number traceability.** Every workflow row above is just lines; peas-triage additionally
  tags each hit with its original `L<n>`, so nothing is lost on the way to the short view.

## Limits

- The corpus is **synthetic** — one seeded lab, one linPEAS run. It measures reading burden and
  relative recall, not an absolute detection rate on real-world hosts.
- "Vectors surfaced" is a line-match against known evidence strings; a vector shown but buried
  among hundreds of other lines still counts as surfaced, which flatters the high-line
  workflows. The point of the table is the *lines* column next to it.
- Timing isn't included because all workflows run in well under a second on a 1,508-line log;
  the cost here is human reading time, not CPU.
