# peas-triage — linPEAS / winPEAS reader

**Full manual & recipes: https://imhasin.github.io/peas-triage/**

A reading layer over a saved linPEAS/winPEAS log. linPEAS dumps 1,500+ lines; peas-triage
turns that into a one-row-per-section **overview** map, then lets me drill into just the
sections that have a quick win. It groups lines into attack-path combos, re-ranks them with
its own rules on top of linPEAS's colour, and guarantees **nothing is dropped** — every input
line lands in exactly one section, the footer reports what's hidden, and integrity is
re-checked on every run. Python 3.6+, stdlib only, zero network, and it never crashes on a
truncated/half-ANSI/empty/huge capture. Why it exists: reading the raw log is slow, grepping
for linPEAS's red/yellow colour misses the uncoloured hits, and `peas2json` throws away the
log's own verdicts — peas-triage keeps the verdicts, cuts the reading, and never hides a line
from me.

**100% passive/offline against the target.** peas-triage only ever reads an already-saved
linPEAS/winPEAS text capture (or stdin) — it never opens a connection, re-runs linPEAS/winPEAS,
or touches the box itself. Whatever noise/footprint the engagement generated happened when
linPEAS/winPEAS ran there; this tool is a reader over what they already captured, with nothing
left to throttle.

## Benchmark

On a seeded lab's linPEAS log (15 planted vectors, 1,508 lines), `--quick-wins` surfaces 12/15 in 120
lines and `--quick-wins -v` surfaces 14/15 in 633 lines. 14/15 is everything linPEAS itself
printed. The method, the grep baselines and the caveats are in the
[benchmark write-up](https://imhasin.github.io/peas-triage/benchmark/).

## Install

```bash
pipx install git+https://github.com/imhasin/peas-triage.git
```

Installs three commands: `peas-triage` (`-m linux|windows|auto`), `linpeas-triage`,
`winpeas-triage`. `pipx` puts them on `$PATH` in an isolated venv; after this one install the
tool never touches the network again.

**Offline / air-gapped box?** Each engine is also a single standalone script — copy the one
you need out of [`standalone/`](standalone/), `python3` runs it directly, no install:
`linpeas_triage.py` / `winpeas_triage.py` / `peas_triage.py`.

```bash
pipx upgrade peas-triage          # pulls latest main; version is git-derived so it never no-ops
```

## Capture the log (keep the colours)

Colour is linPEAS's own verdict — red-on-yellow = "95% PE vector", red = look at it, yellow =
notable. Keep it:

```bash
./linpeas.sh -a 2>&1 | tee lin.txt            # tee preserves ANSI
.\winPEASx64.exe | Tee-Object win.txt          # UTF-16 is auto-detected
```

No colours (a stripped log)? The built-in rules still flag the big stuff and the tool says so.
`peas2json` `.json` is accepted too, but it's derived from the raw log — prefer the raw file.

## Quick start

```bash
peas-triage lin.txt                 # full depth: overview map + every section with a CRIT/HIGH/MED hit, context + why/try notes
peas-triage lin.txt --overview      # narrow: just the compact map, one row per section
peas-triage lin.txt --quick-wins    # narrow: only sections with a CRIT-tier hit
peas-triage lin.txt --quick-wins -v # same, with context + why/try notes
peas-triage lin.txt --list-sections # numbered sections, for -s
peas-triage lin.txt -s cred -v      # drill into one section by name (or index)
peas-triage lin.txt --toc           # every section + max severity — nothing hides by accident
```

No flags = the deepest useful view (CRIT+HIGH+MED rows, context, notes, overview map on top;
a log with no CRIT line still shows its HIGH/MED leads). Flags only narrow it: `--overview` for
the short map, `--quick-wins` for CRIT-only sections, `-l 1|2` for a higher threshold, `-s` for
specific sections, `-a` to widen to every line.

## Reading the output

- **Overview** — one row per *section* (an attack-path combo, e.g. sudo/SUID/caps grouped
  together), with a CRIT count, a HIGH/MED lead count, and a status (`QUICK WIN ×N` / `leads
  only` / `clear`). `-v` is a no-op here on purpose.
- **Severity ≠ linPEAS's colour.** Colour is one input. Independent rules promote command-line
  creds (`sshpass -p`, `mysql -p…`), private keys, cloud metadata keys, `no_root_squash`,
  unquoted service paths, `AlwaysInstallElevated`, token privileges — so a stripped log still
  gets them — and demote stock SUID/caps/CA-cert noise and repeated listings. A hit resting on
  colour alone gets a `↳ linPEAS coloured this; no rule here backs it up` caution.
- **Nothing is dropped.** Levels 1–3 are *views*, never summaries. Every line is parsed into
  one section, the footer reports total/shown/hidden + per-section hidden counts, `--dump-hidden
  FILE` saves them, and a level-4 render in both views is re-verified to contain all N lines —
  on mismatch the tool aborts with exit 2 instead of showing you a partial picture.

Each hit shows `L<n>` (its line number in the original file, for `sed -n <n>p lin.txt`) and,
once per kind, a `↳ why | try: …` hint.

## Full manual

Every flag — with a worked example and real example output — plus the attack-path section
model and a copy-paste **recipes cheat-sheet** live in the docs site, so this README stays a
skimmable front door:

- **Manual (every flag + examples):** https://imhasin.github.io/peas-triage/manual/
- **Recipes cheat-sheet:** https://imhasin.github.io/peas-triage/recipes/
- **Methodology / flow:** https://imhasin.github.io/peas-triage/methodology/

Quick flag summary:

| flag | effect |
|---|---|
| *(no flags)* | full depth: overview map + every section with a CRIT/HIGH/MED hit, with context + notes |
| `--overview` | narrow to the compact one-row-per-section map |
| `-s SEC` | drill into section(s): 1-based index or name substring (comma list / repeatable) |
| `--quick-wins` | like `-s`, but auto-picks sections with a CRIT-tier hit |
| `-v` / `-vv` / `-vvv` | with `-s`/`--quick-wins`: add context + notes; alone: raise the level threshold |
| `-l N` | set the severity threshold directly (1=CRIT … 4=ALL) |
| `-C N` | fixed N-line context instead of smart auto-context (`-C 0` = none) |
| `--toc` | every section, line count, max severity — then exit |
| `--list-sections` | numbered sections for `-s`, then exit |
| `--grep REGEX` | search the whole log (legacy raw view) |
| `--out-dir DIR` | write level1–4, section view, `findings.json`, `report.md` |
| `--format json` (or `--json`) | shared cross-tool finding schema (`schema_version`/`tool`/`tool_version`/`target`/`generated_at`/`findings[]`) |
| `--format markdown` (or `--report`) | same findings as a SysReptor/Obsidian-ready Markdown report |
| `--color {auto,always,never}` | keep linPEAS's colours through a pipe (`… | less -R`) |

See the [manual](https://imhasin.github.io/peas-triage/manual/) for the rest (`-a`, `--cat`,
`--section`, `--view`, `--dump-hidden`, `--no-notes`, `--encoding`, `-m`).

## Methodology

A real triage goes overview → quick-wins → drill, not line-by-line:

1. **Just captured a log, don't know where to look** → run with no flags. The overview says
   which sections have a quick win vs. only leads vs. nothing.
2. **Act on a quick win** → `--quick-wins` jumps into the CRIT sections; add `-v` for context +
   why/try notes.
3. **Want a specific area** → `-s cred` / `-s 1,2` (name or index).
4. **Worried the overview skipped something** → `--toc` lists every section with its line count
   and max severity, so nothing hides.
5. **Hunting one string across the whole log** → `--grep 'mysql|backup'`.
6. **Keep a copy** → `--out-dir out/` (level1–4 + `findings.json` + `report.md`) or `--format
   json`/`--json`; colour stripped by a pipe → `--color always`.
7. **Feed a report tool** → `--report` (or `--format markdown`) writes a SysReptor/Obsidian-ready
   Markdown findings report, same findings as `--json`.

## Limits

- Severity is only as good as the colours + rule list; rules are regex lists near the top of
  `src/peas_triage/engine.py` (add your own with `rule(...)`). Sanity-check CRIT hits; INFO is
  not "safe", just uncoloured.
- Section detection targets linPEAS and winPEAS-ng (`╔═╣ title`, old `É═¹`). `.bat` winPEAS
  output isn't sectioned but all lines are kept and rules still run.
- Kernel/CVE lines are hints; confirm version ranges.
- The benchmark corpus is synthetic (one seeded lab); it measures reading burden, not absolute
  detection rate on real-world shares.

## Development

`src/peas_triage/engine.py` is the single source of truth. After editing it, regenerate the
standalone copies:

```bash
python3 standalone/_build_standalone.py
python3 -m peas_triage.engine --selftest
```

## License

[MIT](LICENSE).
