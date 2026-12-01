# peas-triage — linPEAS / winPEAS reader

Python 3.6+, stdlib only, zero network at runtime. A triage layer over a saved linPEAS/winPEAS log: quick wins surface first, nothing is ever dropped, and it never crashes on a messy/partial capture.

## Install
```
pipx install git+https://github.com/imhasin/peas-triage.git
```
Installs three commands: `peas-triage` (either, `-m linux|windows|auto`), `linpeas-triage`, `winpeas-triage`. `pipx` puts them in an isolated venv on your `$PATH` — after this one install (which needs internet, like any `pip`/`pipx` install), the tool itself never touches the network again.

**No pipx, or working on an offline/air-gapped box?** Each engine file also works as a single standalone script — just copy the one you need, `python3` runs it directly, no install step: see `standalone/` in the repo for `linpeas_triage.py` / `winpeas_triage.py` / `peas_triage.py`.

## Upgrade

```bash
pipx upgrade peas-triage
```

Pulls latest `main` and prints `upgraded package peas-triage from <old> to <new>`.
The version is derived from git (last `vX.Y.Z` tag + commits since, e.g.
`X.Y.(Z+1).devN+g<hash>`), so every push is a new version and the upgrade can't
silently no-op.

Gotchas:

- An install from before git-derived versions (stuck on a static version) needs
  one `pipx upgrade` to move onto the new scheme; after that plain upgrades work.
- If pipx ever says the package is *unchanged ... installed from the local
  source* and suggests `pipx install --force peas-triage`, don't run that: the tool
  isn't on PyPI, so that resolves the bare name against PyPI, not this repo.
  A clean rebuild from GitHub is:

  ```bash
  pipx install --force git+https://github.com/imhasin/peas-triage.git
  ```
- Cutting a release: `git tag vX.Y.Z && git push origin vX.Y.Z`.

## Offline / isolated-box notes
- **No network at runtime.** Nothing in here calls out — not for CVE lookups, not for anything. Every "try:" hint is plain text (a tool name like GTFOBins/searchsploit, or a reminder to check your own notes), never a URL this tool fetches itself. Safe on an isolated VM with no internet.
- **Python 2 isn't supported, on purpose.** This targets Python 3.6+ stdlib only (e.g. `open(..., encoding=...)`). Python 2 reached end-of-life in 2020 and most current distros have dropped it; supporting it as well isn't worth the risk of a subtler bug for an interpreter you're unlikely to have. Check `python3 --version` if you're unsure.
- **Won't choke on a bad capture.** Tested against: a log truncated mid-line, one truncated mid-ANSI-escape-sequence, a completely empty file, and a 30k-line/~3MB log (parses in ~2s) — no crash, no hang, clean exit on all of them.
- **Time-pressure shortcuts:** `--toc` to see every section at a glance if you suspect something's missing from Quick Wins; `--grep <keyword>` to jump straight to something specific across the whole log regardless of level.

## Capture (keep the colours!)
```
./linpeas.sh -a 2>&1 | tee lin.txt           # tee keeps ANSI
.\winPEASx64.exe | Tee-Object win.txt         # UTF-16 is auto-detected
```
Colour = linPEAS's own verdict (red-on-yellow = "95% PE vector", red = look at it, yellow = notable). No colours (stripped log)? Built-in rules still flag the big stuff, and the tool tells you it's doing that.
peas2json `.json` is accepted too, but it's derived from the raw log → prefer the raw file.

## How to read it (overview first, then drill in)
Run it with no flags. You get a compact **OVERVIEW** table, PrivescCheck-style: one row per *section* (an attack-path combo, see below), with a CRIT count, a HIGH/MED lead count, and a STATUS (`QUICK WIN xN` / `leads only` / `clear`). `-v` changes nothing here on purpose — it's a map, not a dump, so it's always this short regardless of verbosity.

Pick a section to actually see its lines:
```
linpeas-triage lin.txt --list-sections     # numbered sections for this mode
linpeas-triage lin.txt -s 1,2              # drill into sections 1 and 2: a real LINE | SEV | TEXT table
linpeas-triage lin.txt -s cred -v          # same, now with the rest of each hit's block + why/try notes
linpeas-triage lin.txt --quick-wins        # auto-pick whichever sections have a CRIT hit, no need to name them
linpeas-triage lin.txt --quick-wins -v     # same, with context + notes
```
`-s` takes a 1-based index (from `--list-sections`) or a case-insensitive substring of the section name, comma-separated or repeatable. Every run ends with a **COVERAGE** block (what's hidden and how to get it) no matter which view you used.

| flag | effect |
|---|---|
| (default, no `-s`) | compact overview, every section, one row each. `-v` is a no-op here. |
| `-s SEC` | that section (or sections) as a table: matched rows only, at the `-l`/`-v` threshold |
| `-s SEC -v` / `-vv` / `-vvv` | + the rest of each hit's flagged block (context) + `↳ why / try:` notes underneath |
| `--quick-wins` | like `-s`, but auto-picks sections with a CRIT-tier hit |
| `-a` (alone, or with `--cat`/`--section`/`--grep`) | **legacy**: the old full per-category FINDINGS dump, every line, unchanged — see "Legacy raw filters" below |

### Which view, when
- **Just captured a log, don't know where to look** → run with no flags. The overview tells
  you which sections have a quick win vs. only leads vs. nothing.
- **Overview shows a `QUICK WIN` and you want to act** → `--quick-wins` jumps straight into
  the sections that have a CRIT hit; add `-v` for context + why/try notes.
- **You want a specific area** → `-s <index|name>` (e.g. `-s cred`, `-s 1,2`). Add `-v` to
  expand each hit's surrounding block and annotations.
- **Worried the overview skipped something** → `--toc` lists every section with its line
  count and max severity, so nothing hides by accident.
- **Hunting one specific string across the whole log** → `--grep 'mysql|backup'` (legacy
  view, searches everything regardless of level).
- **Need the raw log verbatim** → `-a` prints every line unchanged; `--out-dir` dumps
  level1–4 + section view + `findings.json` for later.
- **Colour got stripped by a redirect/pipe** → `--color always`, e.g. `... | less -R`.

Noise that is demoted (still visible at the right level, never deleted): `╚ https://...` link lines, check-title lines, process capability sets (CapBnd/CapEff...), stock SUID binaries with legacy `--->` hints, stock file-caps (snap-confine, ping...), CA cert paths, "not vulnerable"/"No" answers, keyword-highlighted process/port lists. Long lines are cut for table display (`…[-a for full text]`); `-a` is verbatim.
Command-line creds (`sshpass -p`, `mysql -p..`, `curl -u u:p`), cloud IAM keys from metadata, `LIKELY VULNERABLE` and sudo CVE ranges are promoted to CRIT (quick wins).

## Smart context
Every hit auto-expands to the rest of its *flagged block*: a blank line is treated as the natural boundary between one PEAS sub-listing and the next (a port, a process, an SUID entry, a JSON blob of cloud creds...), capped at 8 lines each way so one giant unbroken listing can't flood the view. So a red/orange hit in the network section comes with the rest of that same networking block PEASS flagged, a root-cron credential comes with the surrounding cron table, cloud creds come with the surrounding JSON — not just the one line.
`-C N` overrides this with a fixed N-line window instead (`-C 0` disables context entirely).

## Sections = attack-path combos
Both the overview table and `-s`/`--sections` group by **attack-path combo**, not raw category — categories that tend to chain together into one real win are counted and shown together as one "section":
- Linux: direct privesc primitive (sudo/SUID/capabilities), credential reuse, writable execution path (cron/service/PATH), container/cloud escape, group membership, network pivot/NFS, kernel/version exploit (last resort), other.
- Windows: token privilege abuse, credential reuse, service/task/path misconfig, policy misconfig (AlwaysInstallElevated/UAC/WDigest), group membership, network pivot, kernel/version exploit (last resort), other.

Run `--list-sections` (optionally with `-m windows`) to see the numbered list for a mode without needing a log file.

The legacy `--cat`/`-a` FINDINGS dump still breaks things out by the finer per-category list (`--list-categories`), for when you need that granularity across the whole log at once.

## Severity isn't just linPEAS's colour
Colour (red-on-yellow/red/yellow) is one input, not the verdict. Independent of colour:
- **Frequency collapse** — the same line repeated 3+ times in a section (e.g. one capability set echoed for every PID, the same process line for every tick) is display noise, not N findings. It's shown once as `(×N identical: L.., L.., …)`, but every one of those line numbers still counts as shown in COVERAGE and still exists as-is if you dump that section or run `-a` (level 4 is always one row per line, uncollapsed).
- **Baseline/outlier checks**, not colour, decide most SUID/SGID, capability, sudo and group severities: a SUID binary is only interesting if it has a GTFOBins entry, sits outside `/usr/bin` etc., or isn't on the stock-binary list — a plain `/usr/bin/passwd` never ranks up regardless of colour. Same idea for file capabilities (`snap-confine`, `ping`-style stock caps are demoted) and sudo rules (binary matched against GTFOBins, not just "a sudo rule exists").
- **Structural rules that never look at colour**: cleartext passwords on a command line or in cron (`sshpass -p`, `mysql -p..`), private keys, hashes, cloud metadata keys, `no_root_squash`, unquoted service paths, `AlwaysInstallElevated`, token privileges — these fire on the text itself, so a stripped/plain-text log still gets them.
- **Caution flag on colour-only hits**: if a line's severity rests on linPEAS's red/yellow alone and no rule here independently confirms it, the line still shows (nothing hidden) but gets `↳ linPEAS coloured this ...; no rule here backs that up — read the line yourself`, so you know when you're trusting linPEAS's own judgement vs. this tool's.

Every hit shows `L<n>` (the line number in the original file, for e.g. `sed -n 640,660p lin.txt`) and, once per kind, a `↳ why | try: ...` hint.

## Switches
```
-s SEC, --sections SEC   drill into section(s): 1-based index or name substring (comma list / repeatable)
--list-sections          numbered sections for -s, for this mode, then exit
--quick-wins             like -s, but auto-picks sections with a CRIT-tier hit
-v / -vv / -vvv          with -s/--quick-wins: add context + why/try notes; alone: raise the legacy -l threshold
-l N                     set the severity threshold directly (1=CRIT .. 4=ALL) instead of stacking -v
-C N                     fixed N-line context instead of smart auto-context (-C 0 = none)
--toc                    every section, line count, max severity -> nothing skipped by accident
--color always           keep linPEAS's original colours:  ... | less -R
--no-notes               hide why/try lines
--dump-hidden F          write every hidden line (+ line no, severity, section) to F
--out-dir D              level1-4.txt, full_by_section.txt, findings.json
--format json            machine-readable, every line with shown flag
--selftest

legacy raw filters (bypass sections entirely, go straight to the old full per-category dump):
--cat sudo,cred      only categories containing text      (implies -a unless -l given)
--section REGEX      only sections whose title matches
--grep REGEX         search the whole log
--view section       original order instead of category grouping
--list-categories    the finer per-category list these use (vs. --list-sections' combos)
-a                   everything, every line, verbatim
```

## Examples
```
linpeas-triage lin.txt                       # compact overview: one row per section
linpeas-triage lin.txt --list-sections       # see the numbered sections for -s
linpeas-triage lin.txt -s 1,2                # drill into sections 1 and 2, matched rows only
linpeas-triage lin.txt -s cred -v --color always | less -R   # same, with context + notes
linpeas-triage lin.txt --quick-wins          # auto-pick whichever sections have a CRIT hit
winpeas-triage win.txt -vv --cat token,cred  # legacy: raw category filter, full detailed dump
linpeas-triage lin.txt --grep 'backup|\.bak' # legacy: search whole log (implies -a)
linpeas-triage lin.txt -a --view section > full.txt   # legacy: everything, original order
```
(standalone scripts: same flags, just `python3 linpeas_triage.py ...` instead of `linpeas-triage ...`.)

## No data is dropped (how it's enforced)
- Levels 1-3 are **views**, not summaries. Source text is never rewritten or truncated.
- Every input line goes into exactly one section (preamble catches anything before the first header; unrecognised formats/old winPEAS land in the preamble, still visible at `-a`).
- Every run re-verifies: sections partition the file (line numbers 1..N, no gaps/dupes) and a level-4 render in both views prints all N lines. Mismatch → tool aborts with exit 2 instead of showing a partial view.
- Footer always reports: total, by severity, shown, hidden (by level vs by filter), top sections with hidden lines. `--dump-hidden` saves them.
- Only change: control/escape chars other than colours are stripped from displayed text (terminal safety).

## Limits
- Severity is only as good as the colours + rule list; rules are regex lists near the top of `src/peas_triage/engine.py` (add your own with `rule(...)`). Always sanity-check CRIT hits manually; INFO is not "safe", just uncoloured.
- Section detection targets linPEAS and winPEAS-ng (`╔═╣ title`, old `É═¹`). `.bat` winPEAS output isn't sectioned but all lines are kept and rules still run.
- Kernel/CVE lines are hints; confirm version ranges.

## Development
`src/peas_triage/engine.py` is the single source of truth. After editing it, regenerate the standalone copies with:
```
python3 standalone/_build_standalone.py
```
