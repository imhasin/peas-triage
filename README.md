# peas-triage — linPEAS / winPEAS reader

Python 3.6+, stdlib only, zero network *at runtime*. Built for exam conditions: offline, drop-in, never crashes on a messy/partial log.

## Install (do this before exam day — it needs internet once)
```
pipx install git+https://github.com/imhasin/peas-triage.git
```
Installs three commands: `peas-triage` (either, `-m linux|windows|auto`), `linpeas-triage`, `winpeas-triage`. `pipx` puts them in an isolated venv on your `$PATH` — after this one install, nothing it does ever touches the network again. No PyPI account/token was needed for this, and you're not depending on anyone else's package name.

**No pipx / no internet on the exam box?** Each engine file also works as a single standalone script — just `scp` the one you need, python3 runs it directly, no install step: see `standalone/` in the repo (or ask for it regenerated) for `linpeas_triage.py` / `winpeas_triage.py` / `peas_triage.py`.

## Exam-day notes
- **No network at runtime.** Nothing in here calls out once installed — not for CVE lookups, not for anything. Every "try:" hint is plain text (tool names like GTFOBins/searchsploit, or a `§` pointer into your own notes), never a URL this tool fetches. Safe on an isolated exam VM. (The one exception is the `pipx install` step itself — do that ahead of time, with internet, not during the exam.)
- **Python 2 isn't supported, on purpose.** Current Kali hasn't shipped python2 since 2021, and this runs on your attacking box, not the target, so matching the target's interpreter doesn't apply. Supporting 2.7 as well would mean dropping f-string-free-but-still-py3-only bits like `open(..., encoding=...)` for the sake of an interpreter Kali no longer has — not worth the risk of a subtler bug under time pressure. If you're on an unusually old Kali, `python3 --version` first.
- **Won't choke on a bad capture.** Tested against: truncated mid-line, truncated mid-ANSI-escape-sequence, a completely empty file, and a 30k-line/~3MB log (parses in ~2s) — no crash, no hang, exit 0 on all of them.
- **Time-pressure shortcuts:** `--toc` to see every section at a glance if you suspect something's missing from Quick Wins; `--grep <servicename>` to jump straight to a keyword across the whole log regardless of level.
- **Check your own exam rules** on running a pipx-installed personal script during the test, same as you would for any other custom tool you bring in.

## Capture (keep the colours!)
```
./linpeas.sh -a 2>&1 | tee lin.txt           # tee keeps ANSI
.\winPEASx64.exe | Tee-Object win.txt         # UTF-16 is auto-detected
```
Colour = linPEAS's own verdict (red-on-yellow = "95% PE vector", red = look at it, yellow = notable). No colours (stripped log)? built-in rules still flag the big stuff, tool warns you.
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

Every hit shows `L<n>` (line number in the original file, for `sed -n 640,660p lin.txt`) and, once per kind, `↳ why | try: ... [notes §x]` (§17 Windows, §18 Linux, §19 tunnelling in the PEN-200 notes).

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
- Severity is only as good as the colours + rule list; rules are regex lists at the top of `src/peas_triage/engine.py` (add your own with `rule(...)`). Always sanity-check CRIT hits manually; INFO is not "safe", just uncoloured.
- Section detection targets linPEAS and winPEAS-ng (`╔═╣ title`, old `É═¹`). `.bat` winPEAS output isn't sectioned but all lines are kept and rules still run.
- Kernel/CVE lines are hints; confirm version ranges.
