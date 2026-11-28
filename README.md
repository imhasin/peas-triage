# peas-triage — linPEAS / winPEAS reader

Python 3.6+, stdlib only, zero network at runtime. A triage layer over a saved linPEAS/winPEAS log: quick wins surface first, nothing is ever dropped, and it never crashes on a messy/partial capture.

## Install
```
pipx install git+https://github.com/imhasin/peas-triage.git
```
Installs three commands: `peas-triage` (either, `-m linux|windows|auto`), `linpeas-triage`, `winpeas-triage`. `pipx` puts them in an isolated venv on your `$PATH` — after this one install (which needs internet, like any `pip`/`pipx` install), the tool itself never touches the network again.

**No pipx, or working on an offline/air-gapped box?** Each engine file also works as a single standalone script — just copy the one you need, `python3` runs it directly, no install step: see `standalone/` in the repo for `linpeas_triage.py` / `winpeas_triage.py` / `peas_triage.py`.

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

## How to read it (default = quick wins first)
Run it with no flags. You get:
1. **CHECKLIST** - one line per privesc check, in the order that wins boxes most often (Linux: sudo, SUID/GTFOBins, creds, cron, writable files, capabilities, docker/lxd groups, services, NFS, ... kernel last. Windows: token privileges, services, creds, AlwaysInstallElevated, ...). `[!!]` quick win found, `[ ?]` only weaker leads, `[ -]` nothing flagged. So "nothing there" is explicit, not silence.
2. **QUICK WINS** - only the lines that are very likely the way in, grouped by check, each with a one-time `↳ why | try:` hint.
3. **COVERAGE** - what is hidden and how to get it.

| flag | adds |
|---|---|
| (default) / `-l 1` | quick wins: linPEAS red-on-yellow + curated rules, after noise removal |
| `-v` / `-l 2` | leads: plain red + rule hits (CVE candidates, odd SUID, ssh files ...) |
| `-vv` / `-l 3` | yellow / weak hits (cron lines, password-ish strings, loopback ports) |
| `-vvv` / `-a` / `-l 4` | **every line**, verbatim |

Noise that is demoted (still visible at the right level, never deleted): `╚ https://...` link lines, check-title lines, process capability sets (CapBnd/CapEff...), stock SUID binaries with legacy `--->` hints, stock file-caps (snap-confine, ping...), CA cert paths, "not vulnerable"/"No" answers, keyword-highlighted process/port lists. Long lines are cut for display at levels 1-3 only (`…[+N chars, full text: L123]`); `-a` is verbatim.
Command-line creds (`sshpass -p`, `mysql -p..`, `curl -u u:p`), cloud IAM keys from metadata, `LIKELY VULNERABLE` and sudo CVE ranges are promoted to quick wins.

## Severity isn't just linPEAS's colour
Colour (red-on-yellow/red/yellow) is one input, not the verdict. Independent of colour:
- **Frequency collapse** — the same line repeated 3+ times in a section (e.g. one capability set echoed for every PID, the same process line for every tick) is display noise, not N findings. It's shown once as `(×N identical: L.., L.., …)`, but every one of those line numbers still counts as shown in COVERAGE and still exists as-is if you dump that section or run `-a` (level 4 is always one row per line, uncollapsed).
- **Baseline/outlier checks**, not colour, decide most SUID/SGID, capability, sudo and group severities: a SUID binary is only interesting if it has a GTFOBins entry, sits outside `/usr/bin` etc., or isn't on the stock-binary list — a plain `/usr/bin/passwd` never ranks up regardless of colour. Same idea for file capabilities (`snap-confine`, `ping`-style stock caps are demoted) and sudo rules (binary matched against GTFOBins, not just "a sudo rule exists").
- **Structural rules that never look at colour**: cleartext passwords on a command line or in cron (`sshpass -p`, `mysql -p..`), private keys, hashes, cloud metadata keys, `no_root_squash`, unquoted service paths, `AlwaysInstallElevated`, token privileges — these fire on the text itself, so a stripped/plain-text log still gets them.
- **Caution flag on colour-only hits**: if a line's severity rests on linPEAS's red/yellow alone and no rule here independently confirms it, the line still shows (nothing hidden) but gets `↳ linPEAS coloured this ...; no rule here backs that up — read the line yourself`, so you know when you're trusting linPEAS's own judgement vs. this tool's.

Every hit shows `L<n>` (the line number in the original file, for e.g. `sed -n 640,660p lin.txt`) and, once per kind, a `↳ why | try: ...` hint.

## Switches
```
-C N                 N neighbouring lines of context (same section)
--cat sudo,cred      only categories containing text      (filters imply -a unless -l given)
--section REGEX      only sections whose title matches
--grep REGEX         search the whole log
--view section       original order instead of category grouping
--toc                every section, line count, max severity -> nothing skipped by accident
--color always       keep linPEAS's original colours:  ... | less -R
--no-notes           hide why/try lines
--dump-hidden F      write every hidden line (+ line no, severity, section) to F
--out-dir D          level1-4.txt, full_by_section.txt, findings.json
--format json        machine-readable, every line with shown flag
--selftest
```

## Examples
```
linpeas-triage lin.txt                       # first look
linpeas-triage lin.txt -v -C 2 --color always | less -R
winpeas-triage win.txt -vv --cat token,cred
linpeas-triage lin.txt --grep 'backup|\.bak'
linpeas-triage lin.txt -a --view section > full.txt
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
