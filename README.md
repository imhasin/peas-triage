# peas-triage

A reading layer over a saved linPEAS/winPEAS log. It turns 1,500+ lines into a one-row-per-section overview, then lets me drill into just the sections that have a quick win, re-ranking lines with its own rules on top of linPEAS's colour. Every input line lands in exactly one section, so nothing is dropped.

**Docs: https://imhasin.github.io/peas-triage/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/peas-triage.git
```

This installs `peas-triage`, `linpeas-triage` and `winpeas-triage`. Python 3.6+, standard library only. Update with `pipx upgrade peas-triage`. On a box without pipx, each engine is also a single script in [`standalone/`](standalone/) that `python3` runs directly with no install.

## How it works

peas-triage only reads an already-saved linPEAS/winPEAS capture (or stdin) and never touches the target. It parses the log into attack-path sections, assigns each line a severity from linPEAS's colour plus its own text rules (so a colour-stripped log still gets the big findings), and prints an overview map followed by the sections with hits, each with original line numbers and why/try hints. Every run re-checks that all input lines are accounted for and aborts rather than show a partial picture.

## Why it exists

Reading the raw log is slow, grepping for linPEAS's red/yellow colour misses the uncoloured hits, and `peas2json` throws away the log's own verdicts. peas-triage keeps the verdicts, cuts the reading, and never hides a line from me. On a seeded lab log, `--quick-wins -v` surfaces 14 of 15 planted vectors in 633 of 1,508 lines, which is everything linPEAS itself printed; the method and caveats are in the [benchmark write-up](https://imhasin.github.io/peas-triage/benchmark/).

## Documentation

The [docs site](https://imhasin.github.io/peas-triage/) has the [manual](https://imhasin.github.io/peas-triage/manual/) (every flag, output, limits), the [recipes](https://imhasin.github.io/peas-triage/recipes/) cheat-sheet, the [methodology](https://imhasin.github.io/peas-triage/methodology/), the [benchmark](https://imhasin.github.io/peas-triage/benchmark/) and [development](https://imhasin.github.io/peas-triage/development/) notes. Sources are in [`docs/`](docs/).

## License

[MIT](LICENSE).
