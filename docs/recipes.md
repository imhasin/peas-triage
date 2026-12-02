# Recipes

Flat, copy-paste cheat-sheet, grouped by what you're trying to do. `lin.txt` / `win.txt` is a
saved PEAS log captured with colours (`./linpeas.sh -a 2>&1 | tee lin.txt`). Swap `peas-triage`
for `linpeas-triage` / `winpeas-triage` / `python3 linpeas_triage.py` as you like.

## Where do I even look?

```bash
# Full depth: overview map + every section with a CRIT/HIGH/MED hit, with context + notes.
peas-triage lin.txt

# The map alone: one row per section, CRIT/lead counts, status.
peas-triage lin.txt --overview

# Table of contents — every section + its max severity, so nothing hides by accident.
peas-triage lin.txt --toc

# What sections even exist for this mode (for -s by index)?
peas-triage lin.txt --list-sections
```

## Jump straight to the quick wins

```bash
# Drill into whichever sections have a CRIT-tier hit.
peas-triage lin.txt --quick-wins

# ...with the surrounding block + why/try notes for each hit.
peas-triage lin.txt --quick-wins -v

# Windows log, same idea.
winpeas-triage win.txt --quick-wins -v
```

## Pull just one area

```bash
# By name (case-insensitive substring).
peas-triage lin.txt -s cred
peas-triage lin.txt -s sudo -s suid        # repeatable
peas-triage lin.txt -s 1,3                  # by index (from --list-sections)

# With context + notes, paged, colours kept.
peas-triage lin.txt -s cred -v --color always | less -R
```

## Find one specific string across the whole log

```bash
# Searches every line regardless of level (does not hide anything).
peas-triage lin.txt --grep 'mysql|backup|\.bak'
peas-triage lin.txt --grep 'cpassword|unattend'      # Windows GPP / unattend
```

## Raise / lower how much you see

```bash
peas-triage lin.txt -s cred            # CRIT only (default floor)
peas-triage lin.txt -s cred -v         # + HIGH
peas-triage lin.txt -s cred -vv        # + MED
peas-triage lin.txt -a                 # everything, every line, raw
```

## Keep a copy / feed another tool

```bash
# level1-4.txt + full_by_section.txt + findings.json + report.md in one dir.
peas-triage lin.txt --out-dir triage/

# Shared cross-tool finding schema (schema_version/tool/target/findings[]).
peas-triage lin.txt --quick-wins --json > findings.json
peas-triage lin.txt --quick-wins --format json > findings.json   # same thing

# Markdown findings report, SysReptor/Obsidian-ready - same findings as --json.
peas-triage lin.txt --quick-wins --report > report.md

# Save every line the current view hides (with original line numbers).
peas-triage lin.txt --quick-wins --dump-hidden hidden.txt
```

## Colour survived a pipe / a stripped log

```bash
# Force linPEAS's colours through a pipe.
peas-triage lin.txt --quick-wins --color always | less -R

# Colour was stripped upstream? It still runs on built-in rules and tells you so.
peas-triage lin-nocolor.txt --quick-wins
```

## Odd captures

```bash
# Force the ruleset if auto-detect guesses wrong.
peas-triage weird.txt -m windows

# Force the input encoding (old winPEAS .bat, cp437, utf-16...).
peas-triage win.txt --encoding cp437

# Read from stdin.
cat lin.txt | peas-triage - --quick-wins

# Confirm the install is healthy.
peas-triage --selftest
```
