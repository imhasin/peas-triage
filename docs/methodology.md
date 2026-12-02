# Methodology

peas-triage doesn't find vectors — linPEAS already did. It changes *how the output is read*:
overview → quick-wins → drill, instead of scrolling 1,500 lines. The flow below is how it fits
a real engagement.

## 1. Capture — keep the colours

Colour is linPEAS's own verdict (red-on-yellow = "95% PE vector", red = look, yellow =
notable). peas-triage uses it as one severity input, so don't throw it away:

```bash
./linpeas.sh -a 2>&1 | tee lin.txt            # tee preserves ANSI
.\winPEASx64.exe | Tee-Object win.txt          # UTF-16 auto-detected
```

A stripped log still works — the structural rules (cmdline creds, keys, `no_root_squash`,
unquoted paths, token privileges…) fire on the text, and the tool prints a NOTE that colour was
missing.

## 2. Orient — the overview

```bash
peas-triage lin.txt             # full depth, map on top
peas-triage lin.txt --overview  # the map alone
```

One row per section tells you which attack paths have a quick win (`QUICK WIN ×N`), which have
only leads, and which are clear. The map is about 37 lines regardless of how big the log is.
With no flags it sits on top of the full-depth view; `--overview` prints it alone. Read it
first before opening a finding.

## 3. Act — the quick wins

```bash
peas-triage lin.txt --quick-wins -v
```

This drills into exactly the sections with a CRIT-tier hit and nothing else — the sudo
NOPASSWD, the writable cron, the SUID GTFOBins binary — each with its original line number and a
`↳ why | try` hint. This is the fastest path from "I have a shell" to "I have a vector".

## 4. Widen — one area at a time

When you want a specific area rather than the auto-picked CRIT ones:

```bash
peas-triage lin.txt -s cred -v        # credential reuse
peas-triage lin.txt -s 3 -vv          # writable execution path, down to MED
```

Use the name (substring) or the index from `--list-sections`. Stack `-v` to lower the severity
floor for just that section.

## 5. Make sure nothing hid

```bash
peas-triage lin.txt --toc
```

The TOC lists every section with its line count and max severity. If something interesting sits
in a section the overview called "leads only", it shows here. For a literal string:

```bash
peas-triage lin.txt --grep 'tomcat|jenkins|\.kdbx'
```

## 6. Record

```bash
peas-triage lin.txt --out-dir triage/     # level1-4 + findings.json + report.md for the notes/report
peas-triage lin.txt --quick-wins --json > findings.json     # shared cross-tool finding schema
peas-triage lin.txt --quick-wins --report > report.md       # SysReptor/Obsidian-ready Markdown
```

## Which flag, when

| Situation | Flag |
|---|---|
| Just captured a log, don't know where to look | *(no flags: map plus every CRIT/HIGH/MED section)*; `--overview` for the map alone |
| Ready to act on the obvious wins | `--quick-wins` (`-v` for context) |
| Want one specific area | `-s <name\|index>` (`-v`/`-vv` to go deeper) |
| Worried the overview skipped something | `--toc` |
| Hunting one string anywhere in the log | `--grep REGEX` |
| Need every line, verbatim | `-a` |
| Keep a copy for the report | `--out-dir` / `--json` / `--report` |
| Colour got stripped by a redirect/pipe | `--color always` |
| Auto-detect guessed the wrong OS | `-m linux` / `-m windows` |

## Why trust it won't hide a vector

Levels are **views, not summaries**. Every line is parsed into exactly one section; the footer
reports shown/hidden counts and per-section hidden lines; `--dump-hidden` saves them; and a
full level-4 render is re-verified on every run to contain all N input lines — on mismatch the
tool aborts rather than show a partial picture. So hiding is always reversible and always
reported, never silent.
