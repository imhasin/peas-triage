# Changelog

All notable changes to peas-triage are recorded here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); versions are derived from git
(`vX.Y.Z` tag + commits since), so the list below groups the major changes by theme
rather than by a hand-maintained version number.

## [Unreleased]

### Added
- **Benchmark harness** (`bench/`): reading-burden-vs-recall comparison of peas-triage
  against reading the raw linPEAS log and three grep workflows, on a seeded linPEAS run
  (15 planted privesc vectors from the LocalPrivEsc lab + a clean control). Regenerates
  via `python3 bench/run_bench.py` into `bench/results.json`.
- **Docs site** (`docs/`, `mkdocs.yml`, GitHub Pages workflow): MkDocs + Material site with
  the full per-flag manual (worked examples + real output), a PowerView-style recipes
  cheat-sheet, a methodology page, and the benchmark write-up. Published to
  <https://imhasin.github.io/peas-triage/>.

### Changed
- README rewritten as a 4-part front door (what/why, benchmark, condensed manual,
  methodology); the exhaustive per-flag reference now lives in the docs site.
- Filled in `--help` strings for `-m/--mode`, `-l/--level`, `--color`, `--format`,
  `--list-categories` and `--selftest` so the in-tool help is self-complete; standalone
  copies regenerated to match. No behaviour or flags changed.

## Security hardening
- ReDoS-safe rule regexes, C1 control-character stripping on displayed text, and
  `0600` permissions on files written by `--out-dir` / `--dump-hidden`.

## Section drill-down & quick-wins
- Sections turned into real `LINE | SEV | TEXT` tables with `-s`/`--sections` drill-down
  (by index or name substring).
- `--quick-wins` auto-picks whichever sections have a CRIT-tier hit.
- Smart auto-context around each hit (pulls in the rest of its flagged block), with
  `-C N` to override; combo-grouped quick wins.
- "Which view, when" scenario guidance in the docs.

## Packaging
- Version derived from git so `pipx upgrade` picks up every push and never silently
  no-ops.
- pipx package (`peas-triage` / `linpeas-triage` / `winpeas-triage`) plus single-file
  standalone scripts in `standalone/` for offline/air-gapped use.

## Initial release
- linPEAS/winPEAS log triage: group by privesc category, rank by severity, annotate with
  why/try notes; nothing dropped, integrity re-verified on every run; offline, stdlib
  only. Generic privesc framing (no exam/second-person wording).
