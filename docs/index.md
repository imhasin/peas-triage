# peas-triage

A reading layer over a saved **linPEAS / winPEAS** log. linPEAS dumps 1,500+ lines across
~130 sections; peas-triage turns that into a one-row-per-section **overview** map, then lets
you drill into just the sections that have a quick win — re-ranking lines with its own rules on
top of linPEAS's colour, and **never dropping a line**.

- **Overview-first.** One compact row per attack-path section, with CRIT/lead counts, shown on top of the full-depth view (`--overview` for the map alone). A map, not a dump.
- **Quick-wins.** `--quick-wins` auto-picks the sections with a CRIT-tier hit.
- **Nothing dropped.** Every input line lands in exactly one section; the footer reports what's hidden; integrity is re-checked on every run; mismatch → hard abort, never a partial view.
- **Its own severity.** Command-line creds, private keys, cloud keys, `no_root_squash`, unquoted service paths, token privileges and `AlwaysInstallElevated` fire on the *text*, so a colour-stripped log still gets them. Stock SUID/caps noise and repeated listings are demoted.
- **Robust & offline.** Python 3.6+, stdlib only, zero network. Survives a truncated / half-ANSI / empty / 30k-line capture.
- **100% passive against the target.** peas-triage only reads an already-saved linPEAS/winPEAS
  text capture (or stdin) — it never connects to the target or re-runs linPEAS/winPEAS itself.
  Whatever noise the engagement made happened when linPEAS/winPEAS ran there; there's nothing
  here to throttle.

## Install

```bash
pipx install git+https://github.com/imhasin/peas-triage.git
```

Installs three commands:

| command | input |
|---|---|
| `peas-triage` | either; `-m linux\|windows\|auto` |
| `linpeas-triage` | a saved linPEAS log |
| `winpeas-triage` | a saved winPEAS log |

```bash
pipx upgrade peas-triage     # version is git-derived, so the upgrade never silently no-ops
```

**Offline / air-gapped box?** Each engine is a single standalone script — copy the one you need
out of [`standalone/`](https://github.com/imhasin/peas-triage/tree/main/standalone), and
`python3` runs it directly with the same flags, no install:

```bash
python3 linpeas_triage.py lin.txt --quick-wins
```

## Capture the log (keep the colours)

Colour is linPEAS's own verdict — keep it:

```bash
./linpeas.sh -a 2>&1 | tee lin.txt            # tee preserves ANSI
.\winPEASx64.exe | Tee-Object win.txt          # UTF-16 is auto-detected
```

A stripped (no-colour) log still works — the built-in rules flag the big stuff and the tool
says it's doing that.

## Quick start

```bash
peas-triage lin.txt                 # full depth: overview map + every section with a CRIT/HIGH/MED hit, with context + why/try notes
peas-triage lin.txt --overview      # narrow: just the compact map, one row per section
peas-triage lin.txt --quick-wins    # narrow: only sections with a CRIT-tier hit
peas-triage lin.txt --quick-wins -v # same, with context + why/try notes
```

With no flags you get the deepest useful view. A log with no CRIT line still shows its HIGH/MED
leads. Flags only narrow it: `--overview` for the short map, `--quick-wins` for CRIT-only
sections, `-l 1|2` for a higher threshold, `-s` for specific sections, `-a` to widen to every
line. The map looks like this:

```text
  # | SECTION                                               | CRIT | HIGH/MED | STATUS
  --+-------------------------------------------------------+------+----------+-------------
  1 | Direct privesc primitive (sudo / SUID / capabilities) | 6    | 4/11     | QUICK WIN x6
  2 | Credential reuse (found creds -> su / ssh / service)  | 1    | 68/5     | QUICK WIN x1
  3 | Writable execution path (cron / service / PATH)       | 7    | 33/12    | QUICK WIN x7
  ...
```

Then:

- **[Manual](manual.md)** — every flag, with a worked example and real output.
- **[Recipes](recipes.md)** — a flat copy-paste cheat-sheet grouped by task.
- **[Methodology](methodology.md)** — the capture → triage flow and which flag when.
- **[Benchmark](benchmark.md)** — reading burden vs recall against the raw log and grep workflows.
- **[Development](development.md)** — the single-source engine, regenerating the standalone scripts, and the self-test.
- **[Changelog](https://github.com/imhasin/peas-triage/blob/main/CHANGELOG.md)** — what changed, grouped by theme.
