# peas-triage

A reading layer over a saved linPEAS/winPEAS log. It turns 1,500+ lines into a one-row-per-section overview, then lets me drill into just the sections that have a quick win, re-ranking lines with its own rules on top of linPEAS's colour. Every input line lands in exactly one section, so nothing is dropped.

**Docs: https://imhasin.github.io/peas-triage/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/peas-triage.git
```

This installs `peas-triage`, `linpeas-triage` and `winpeas-triage`. Python 3.6+, standard library only. Update with `pipx upgrade peas-triage`. On a box without pipx, each engine is also a single script in [`standalone/`](standalone/) that `python3` runs directly with no install.

## Usage

I run it on a saved linPEAS/winPEAS capture: first the one-row-per-section overview, then a drill-down into whichever sections have a quick win. It auto-detects Linux or Windows logs, and also reads stdin (`-`).

| Flag | What it does |
|---|---|
| *(none)* | Overview map plus every section with a CRIT/HIGH/MED hit, with context and why/try notes |
| `--overview` | Just the compact map, one row per section |
| `--quick-wins` | Drill into only the sections that have a CRIT-tier hit |
| `-s SEC` | Drill into sections by number or name (comma list, repeatable); `--list-sections` shows them |
| `-v` / `-vv` / `-vvv`, `-a` | Widen the severity threshold: +HIGH, +MED, everything |
| `--grep REGEX` | Search every line of the log |
| `--toc` | Every section with its line count and highest severity |
| `--json`, `--report` | Findings as the shared JSON schema, or as a Markdown report |
| `--out-dir DIR` | Write the level 1-4 views, `findings.json` and `report.md` |
| `-m {auto,linux,windows}` | Force the ruleset (`linpeas-triage` and `winpeas-triage` pin it) |

```bash
# overview plus every section with a hit
peas-triage lin.txt

# only the CRIT-tier sections, as a line-numbered table
peas-triage lin.txt --quick-wins

# drill into the credential sections with context and notes
peas-triage lin.txt -s cred -v

# search the whole log
peas-triage lin.txt --grep 'mysql|backup'

# Windows log, MED and above
winpeas-triage win.txt -vv

# Markdown findings report from stdin
cat lin.txt | peas-triage - --quick-wins --report > report.md
```

Every flag, output format and exit code is in the [manual](https://imhasin.github.io/peas-triage/manual/).

## How it works

peas-triage only reads an already-saved linPEAS/winPEAS capture (or stdin) and never touches the target. It parses the log into attack-path sections, assigns each line a severity from linPEAS's colour plus its own text rules (so a colour-stripped log still gets the big findings), and prints an overview map followed by the sections with hits, each with original line numbers and why/try hints. Every run re-checks that all input lines are accounted for and aborts rather than show a partial picture.

## Why it exists

Reading the raw log is slow, grepping for linPEAS's red/yellow colour misses the uncoloured hits, and `peas2json` throws away the log's own verdicts. peas-triage keeps the verdicts, cuts the reading, and never hides a line from me. On a seeded lab log, `--quick-wins -v` surfaces 14 of 15 planted vectors in 633 of 1,508 lines, which is everything linPEAS itself printed; the method and caveats are in the [benchmark write-up](https://imhasin.github.io/peas-triage/benchmark/).

## Documentation

The [docs site](https://imhasin.github.io/peas-triage/) has the [manual](https://imhasin.github.io/peas-triage/manual/) (every flag, output, limits), the [recipes](https://imhasin.github.io/peas-triage/recipes/) cheat-sheet, the [methodology](https://imhasin.github.io/peas-triage/methodology/), the [benchmark](https://imhasin.github.io/peas-triage/benchmark/) and [development](https://imhasin.github.io/peas-triage/development/) notes. Sources are in [`docs/`](docs/).

## License

[MIT](LICENSE).
