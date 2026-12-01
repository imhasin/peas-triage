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
            [--format {text,json}] [--encoding ENCODING] [--selftest] [file]
```

`file` is the saved linPEAS/winPEAS output (`-` = stdin; a `.json` is treated as `peas2json`
output — the raw log is more complete, so prefer it).

## The views

The default view is the **overview**; `-s` / `--quick-wins` turn it into a per-line table.
`-l`/`-v`/`-a` only change the severity *threshold* inside whichever view is active — they
never delete anything.

### Overview (no `-s`)

One row per section (an attack-path combo), with a CRIT count, a HIGH/MED lead count and a
status. Always this compact — `-v` is a no-op here.

```console
$ peas-triage lin.txt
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
    1404 | CRIT | /home/lowpriv/.bash_history:mysql -u root -pHistPass2024! -h 127.0.0.1
      ↳ password on a command line (cron / process / history) | try: reuse it: su <user>, ssh <user>@host, root, other services
```

## Option reference

| Flag | Argument | Effect |
|---|---|---|
| `-m`, `--mode` | `auto`\|`linux`\|`windows` | force the ruleset/section model (default: auto-detect from the log) |
| `-s`, `--sections` | `SEC` | drill into section(s): 1-based index or name substring (comma list / repeatable) |
| `--quick-wins` | — | auto-pick sections with a CRIT-tier hit and drill into just those |
| `--list-sections` | — | print the numbered sections (attack-path combos) for this mode, then exit |
| `-v`, `--verbose` | *(stackable)* | with `-s`/`--quick-wins`: add context + notes. Alone: raise the level (`-v`=2, `-vv`=3, `-vvv`=4) |
| `-l`, `--level` | `1`–`4` | set the severity threshold directly: 1=CRIT, 2=+HIGH, 3=+MED, 4=ALL |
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
| `--out-dir` | `DIR` | write `level1..4.txt`, `full_by_section.txt`, `findings.json` |
| `--format` | `text`\|`json` | machine-readable output: every line with its section, severity and a `shown` flag |
| `--encoding` | `ENC` | force input encoding (e.g. `cp437`, `utf-16`) |
| `--selftest` | — | run the built-in self-test and exit |

## Levels

The level is the severity floor used by whichever view is active — **nothing above it is
deleted, lower lines are just hidden** (and reported in COVERAGE):

| Level | Set by | Shows |
|---|---|---|
| 1 (default) | — | **CRIT**: linPEAS red-on-yellow ("95% PE vector") + strong rule hits |
| 2 | `-v` / `-l 2` | + **HIGH**: plain red |
| 3 | `-vv` / `-l 3` | + **MED**: yellow / weak rule hits |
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
