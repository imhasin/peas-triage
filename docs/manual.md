# Manual

Every flag, built from the tool's own argument parser. `peas-triage`, `linpeas-triage` and
`winpeas-triage` share these flags; the standalone scripts take them too
(`python3 linpeas_triage.py …`).

```text
peas-triage [-m {auto,linux,windows}] [-l {1,2,3,4}] [-v] [-a]
            [--view {category,section}] [-C N] [-s SEC] [--list-sections]
            [--quick-wins] [--cat CAT] [--section SECTION] [--grep GREP]
            [--color {auto,always,never}] [--no-notes] [--toc]
            [--list-categories] [--dump-hidden FILE] [--out-dir DIR]
            [--format {text,json,markdown}] [--json] [--report]
            [--overview] [--encoding ENCODING] [--selftest] [file]
```

`file` is the saved linPEAS/winPEAS output (`-` = stdin; a `.json` is treated as `peas2json`
output — the raw log is more complete, so prefer it).

**100% passive/offline against the target.** peas-triage only reads an already-saved
linPEAS/winPEAS text capture (or stdin) — it never opens a connection, re-runs linPEAS/winPEAS,
or touches the target itself; `-m` only picks the ruleset/section model used to read that saved
text. Any noise/footprint on the target happened when linPEAS/winPEAS itself ran there, so
there is nothing here to throttle.

## The views

With no flags you get the **full-depth view**: the overview map on top, then every section that
has a CRIT/HIGH/MED hit, with context and `↳ why / try` notes (level 3). A log with no CRIT line
still shows its HIGH/MED leads. Flags only narrow or widen that: `--overview` gives the map
alone, `-s` / `--quick-wins` give a per-line table for chosen sections. `-l`/`-v`/`-a` only
change the severity *threshold* inside whichever view is active — they never delete anything.
Each hit shows `L<n>`, its line number in the original file (for `sed -n <n>p lin.txt`), and,
once per kind, a `↳ why | try: …` hint.

### Overview (`--overview`)

One row per section (an attack-path combo), with a CRIT count, a HIGH/MED lead count and a
status (`QUICK WIN ×N` / `leads only` / `clear`). Always this compact — `-v` is a no-op here.

```console
$ peas-triage lin.txt --overview
  # | SECTION                                               | CRIT | HIGH/MED | STATUS
  --+-------------------------------------------------------+------+----------+-------------
  1 | Direct privesc primitive (sudo / SUID / capabilities) | 6    | 4/11     | QUICK WIN x6
  2 | Credential reuse (found creds -> su / ssh / service)  | 1    | 68/5     | QUICK WIN x1
  3 | Writable execution path (cron / service / PATH)       | 7    | 33/12    | QUICK WIN x7
  4 | Container / cloud escape                              | 6    | 32/7     | QUICK WIN x6
  5 | Interesting group membership                          | -    | 6/0      | leads only
  6 | Network pivot / NFS                                   | 3    | 1/0      | QUICK WIN x3
  7 | Kernel / version exploit (last resort)                | -    | 3/10     | leads only
  8 | Other                                                 | 1    | 53/15    | QUICK WIN x1

== COVERAGE (no data deleted) ==
  input lines : 1508  (1400 content + 108 section-title lines)
  by severity : CRIT 24 | HIGH 200 | MED 60 | INFO 1116
```

### `--quick-wins` — auto-pick the CRIT sections

Drills into whichever sections have a CRIT-tier hit, as a `LINE | SEV | TEXT` table. Add `-v`
for context + why/try notes.

```console
$ peas-triage lin.txt --quick-wins
=== Direct privesc primitive (sudo / SUID / capabilities) ===
  -- Checking 'sudo -l', sudoers files, and privileged Python paths --
    LINE | SEV  | TEXT
    -----+------+-------------------------------------------------
    826  | CRIT | (root) NOPASSWD: /usr/bin/find
  -- SUID - Check easy privesc, exploits and write perms --
    1086 | CRIT | -rwsr-xr-x 1 root root /usr/local/bin/python3 (Unknown SUID …[-a for full text]
  -- Capabilities --
    1129 | CRIT | /usr/local/bin/perl cap_setuid=ep
```

### `-s SEC` — drill into named section(s)

`SEC` is a **1-based index** (from `--list-sections`) or a **case-insensitive substring** of the
section name; comma-separated or repeatable (`-s 1,3`, `-s cred -s sudo`). Without `-v`, just
the flagged rows; with `-v`/`-vv`/`-vvv`, adds each hit's surrounding block plus `↳ why / try`
notes.

```console
$ peas-triage lin.txt -s cred -v
=== Credential reuse (found creds -> su / ssh / service) ===
  -- Searching passwords in history files --
    1404 | CRIT | /home/lowpriv/.bash_history:mysql -u root -p<password> -h 127.0.0.1
      ↳ password on a command line (cron / process / history) | try: reuse it: su <user>, ssh <user>@host, root, other services
```

## Commands and input

| Command | Same as |
|---|---|
| `peas-triage` | auto-detects Linux or Windows from the log (override with `-m`) |
| `linpeas-triage` | `peas-triage -m linux` |
| `winpeas-triage` | `peas-triage -m windows` |

The standalone scripts in `standalone/` behave the same way: `peas_triage.py` is the full tool, `linpeas_triage.py` and `winpeas_triage.py` pin `-m linux` / `-m windows`. All three are generated from `src/peas_triage/engine.py`.

Input handling:

- `file` is required, except with `--selftest`, `--list-categories` and `--list-sections`, which need no input.
- `-` reads stdin (`cat lin.txt | peas-triage - --quick-wins`).
- Encoding is detected automatically: UTF-8 (BOM stripped), UTF-16 with a BOM, and BOM-less UTF-16-LE as written by PowerShell redirection. `--encoding` forces one (for example `cp437`).
- A path ending in `.json`, or content starting with `{`, is read as `peas2json` output and re-synthesised into text; the header line then reports the source as derived data.
- If the log has no colour codes, a note says severity comes from the built-in rules only.

## Option reference

| Flag | Argument | Effect |
|---|---|---|
| `-m`, `--mode` | `auto`\|`linux`\|`windows` | force the ruleset/section model (default: auto-detect from the log) |
| *(no flags)* | — | full depth: overview map + every section with a CRIT/HIGH/MED hit, with context + notes |
| `--overview` | — | narrow to the compact one-row-per-section map |
| `-s`, `--sections` | `SEC` | drill into section(s): 1-based index or name substring (comma list / repeatable) |
| `--quick-wins` | — | auto-pick sections with a CRIT-tier hit and drill into just those |
| `--list-sections` | — | print the numbered sections (attack-path combos) for this mode, then exit |
| `-v`, `--verbose` | *(stackable)* | with `-s`/`--quick-wins`: add context + notes. Alone: raise the level (`-v`=2, `-vv`=3, `-vvv`=4) |
| `-l`, `--level` | `1`–`4` | set the severity threshold directly: 1=CRIT, 2=+HIGH, 3=+MED, 4=ALL (with a narrowing flag the default is CRIT, or HIGH when the log has no CRIT line) |
| `-a`, `--all` | — | level 4; also switches to the legacy full raw dump |
| `-C`, `--context` | `N` | fixed N-line context window instead of smart auto-context (`-C 0` = none) |
| `--toc` | — | every section, line count, max severity — then exit |
| `--grep` | `REGEX` | search the whole log, every line, regardless of level (legacy view, implies `-a`) |
| `--cat` | `CAT` | legacy raw dump, only categories containing this text (comma list / repeatable) |
| `--section` | `REGEX` | legacy raw dump, only sections whose title matches |
| `--view` | `category`\|`section` | legacy dump grouping: privesc category (default) or original log order |
| `--list-categories` | — | the finer per-category list the legacy `--cat` uses, then exit |
| `--color` | `auto`\|`always`\|`never` | keep linPEAS's original colours through a pipe (`… | less -R`) |
| `--no-notes` | — | hide the `↳ why / try` annotations |
| `--dump-hidden` | `FILE` | write every line hidden by the current view (with original line numbers) to `FILE` |
| `--out-dir` | `DIR` | write `level1..4.txt`, `full_by_section.txt`, `findings.json`, `report.md` |
| `--format` | `text`\|`json`\|`markdown` | `text` (default); `json` = shared cross-tool finding schema; `markdown` = the same findings as a SysReptor/Obsidian-ready report |
| `--json` | — | shorthand for `--format json` |
| `--report` | — | shorthand for `--format markdown` |
| `--encoding` | `ENC` | force input encoding (e.g. `cp437`, `utf-16`) |
| `--selftest` | — | run the built-in self-test and exit |

## Output notes

- `--format json` and `--format markdown` (and their `--json` / `--report` aliases) print the findings and return immediately. In that mode `--out-dir` and `--dump-hidden` are not written; use a text run for those.
- `--out-dir DIR` creates `DIR` (mode `0700`) and writes `level1.txt` to `level4.txt` (the text view at each level), `full_by_section.txt` (level 4 in original section order), `findings.json` and `report.md`. The last two cover every content line. A confirmation goes to stderr.
- `--dump-hidden FILE` writes one tab-separated line per hidden line: `L<number>`, `[severity]`, section title, text. Files are created `0600`.
- `--color auto` colours only when stdout is a terminal; `--color always` keeps colours through a pipe.
- `-l` and `-v` set the same threshold, and `-a` overrides both. With `--cat`, `--section` or `--grep` and no `-l`/`-v`, the level defaults to 4 so the filter searches everything.
- With `--list-sections`, `-m auto` lists the Linux sections; add `-m windows` for the Windows set. `--list-categories` takes precedence if both are given.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Normal run, including when nothing is flagged; `--toc`, `--list-sections`, `--list-categories` and the JSON/Markdown formats. |
| 1 | `--selftest` found a failure. (An unreadable input file raises a Python error and also exits 1.) |
| 2 | Bad usage (no input file, bad flag value), `-s` matched no section (the valid choices are printed), or the integrity check failed. |

There are no environment variables or config files.

## Levels

The level is the severity floor used by whichever view is active — **nothing above it is
deleted, lower lines are just hidden** (and reported in COVERAGE):

| Level | Set by | Shows |
|---|---|---|
| 1 | `-l 1` / `--quick-wins` | **CRIT**: linPEAS red-on-yellow ("95% PE vector") + strong rule hits |
| 2 | `-v` / `-l 2` | + **HIGH**: plain red |
| 3 (default with no flags) | `-vv` / `-l 3` | + **MED**: yellow / weak rule hits |
| 4 | `-vvv` / `-a` / `-l 4` | **ALL**: every line, original wording |

## Sections = attack-path combos

Both the overview and `-s` group by **attack-path combo**, not raw linPEAS category —
categories that chain into one real win are counted together. See the live list with
`--list-sections` (add `-m windows` for the Windows set):

- **Linux:** direct privesc primitive (sudo/SUID/caps), credential reuse, writable execution
  path (cron/service/PATH), container/cloud escape, group membership, network pivot/NFS,
  kernel/version exploit (last resort), other.
- **Windows:** token-privilege abuse, credential reuse, service/task/path misconfig, policy
  misconfig (AlwaysInstallElevated/UAC/WDigest), group membership, network pivot, kernel/version
  exploit, other.

## No data is dropped (how it's enforced)

- Levels 1–3 are **views**, not summaries — source text is never rewritten or truncated.
- Every input line goes into exactly one section (anything before the first header lands in a
  preamble section, still visible at `-a`).
- Every run re-verifies that the sections partition the file (lines `1..N`, no gaps/dupes) and
  that a level-4 render in both views prints all N lines. Mismatch → exit 2, not a partial view.
- The footer always reports total / by-severity / shown / hidden, and the top sections with
  hidden lines. `--dump-hidden FILE` saves every hidden line with its original line number.
- The only text change is stripping control/escape chars other than colours (terminal safety).

## Severity isn't just linPEAS's colour

Colour is one input, not the verdict:

- **Structural rules that never look at colour** — cleartext passwords on a command line
  (`sshpass -p`, `mysql -p…`), private keys, hashes, cloud metadata keys, `no_root_squash`,
  unquoted service paths, `AlwaysInstallElevated`, token privileges — fire on the text itself,
  so a stripped log still gets them.
- **Baseline/outlier checks** decide most SUID/SGID, capability, sudo and group severities: a
  stock `/usr/bin/passwd` never ranks up; a GTFOBins binary or an out-of-`/usr/bin` SUID does.
- **Frequency collapse** — the same line repeated 3+ times in a section is shown once as
  `(×N identical: L.., …)`; every line number still counts in COVERAGE and still appears at `-a`.
- **Caution flag on colour-only hits** — a line whose severity rests on linPEAS's colour alone,
  with no rule here confirming it, still shows but gets
  `↳ linPEAS coloured this …; no rule here backs that up — read the line yourself`.

Every hit shows `L<n>` (its line number in the original file) and, once per kind, a
`↳ why | try: …` hint.

## Shared finding schema (`--json` / `--format json`)

`--json` (alias for `--format json`) and `--out-dir`'s `findings.json` both emit the same
schema, shared verbatim across imhasin's tools so output from any of them can be merged:

```jsonc
{
  "schema_version": "1.0",
  "tool": "peas-triage",
  "tool_version": "1.3.0",                 // installed package version; "0.0.0+unknown" if unavailable
  "target": "WS01",                        // hostname parsed from the log header, else the input path, else "stdin"
  "generated_at": "2026-01-01T00:00:00Z",
  "findings": [
    {
      "target": "WS01",
      "finding_type": "sudo-nopasswd",     // slug: the rule id that fired, or a slug of the privesc category
      "severity": "critical",              // critical | high | medium | low | info (this engine never emits "low")
      "evidence": {"line": "(root) NOPASSWD: /usr/bin/find", "line_no": 826},
      "timestamp": "2026-01-01T00:00:00Z",
      "description": "sudo rule that needs no password",       // the tool's own why note, when present
      "recommendation": "match each allowed binary on GTFOBins (sudo); ...",  // the try note, when present
      "metadata": {"line_no": 826, "section": "...", "category": "Sudo"}
    }
  ]
}
```

`--json`/`--format json` reports exactly the lines the equivalent text view would show for the
same `-l`/`-v`/`-s`/`--quick-wins`/`--cat`/`--section`/`--grep` options — pair it with
`--quick-wins` or `-a` the same way you would for the text view. `--out-dir`'s `findings.json`
is the comprehensive version instead (every content line, matching `level4.txt`), for the
offline/no-data-loss bundle.

## Markdown findings report (`--report` / `--format markdown`)

`--report` (alias for `--format markdown`) renders the same findings as a Markdown report —
one heading per finding, grouped by privesc category then severity (highest first), with
target/severity/section/evidence/description/recommendation — designed to paste straight into
a SysReptor finding/section or an Obsidian vault note:

```console
$ peas-triage lin.txt --quick-wins --report > report.md
```

`--out-dir`'s `report.md` is the comprehensive version (every content line), matching
`findings.json` in that same directory.

## Limits

- Severity is only as good as the colours and the rule list. The rules are regex lists near the
  top of `src/peas_triage/engine.py` (add your own with `rule(...)`). Sanity-check CRIT hits;
  INFO is not "safe", just uncoloured.
- Section detection targets linPEAS and winPEAS-ng (`╔═╣ title`, old `É═¹`). `.bat` winPEAS
  output isn't sectioned, but all lines are kept and the rules still run.
- Kernel/CVE lines are hints; confirm version ranges.
- The benchmark corpus is synthetic (one seeded lab). It measures reading burden, not absolute
  detection rate on real-world shares.
