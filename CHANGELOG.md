# Changelog

All notable changes to peas-triage are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). Installed builds take their version from the
latest `vX.Y.Z` git tag (plus commits since); the standalone scripts carry the release number.

## [Unreleased]

## [2.1.0] - 2026-12-04

### Changed
- **Readable `/etc/shadow` (or `/etc/passwd`) backups now rank CRIT, not HIGH.** A readable
  `shadow.bak`/`shadow.old`/`passwd.backup` is a near-game-over primitive (crack the root hash
  offline), so it belongs in the quick-wins view. The match is tightened to real backup suffixes
  (`.bak/.old/.backup/.save/.orig/.copy/.dump`) so the distro's non-readable rotated `/etc/shadow-`
  and dpkg package names in logs no longer trip it.
- **Version-named SUID / sudo GTFOBins binaries now rank CRIT.** A version suffix
  (`screen-4.5.0`, `exim-4.x`) hid both the GTFOBins match and the "pinned version = likely a
  known-vulnerable build" signal; the name is now version-stripped before the GTFOBins check
  (`suid-gtfo-ver` / `sudo-gtfo-ver`), and a standard-dir SUID with a version suffix but no
  GTFOBins hit is flagged as a searchsploit lead (`suid-ver`). Found during a live-lab evaluation
  against public privesc writeups (`screen-4.5.0`, CVE-2017-5618).

### Fixed
- A missing input file or an unknown `--encoding` crashed with a traceback; both now print one line to stderr and exit 2.

## [2.0.0] - 2026-12-02

**Major release.** What broke for anyone scripting against 1.x:

- `--format json` (and `--out-dir`'s `findings.json`) changed shape. The 1.x document
  `{mode, total_lines, level, integrity, lines[...]}` is replaced by the shared cross-tool
  finding schema `{schema_version, tool, tool_version, target, generated_at, findings[]}`.
  Parsers written for 1.x need updating.
- The no-flags view changed from the compact overview map to full depth (overview plus every
  CRIT/HIGH/MED section with context). `--overview` gives the old output.
- `-l`/`-v` without `-s` now drill into every section with a hit instead of doing nothing.

### Changed
- With no flags the tool now shows the overview map plus every section with a CRIT/HIGH/MED hit, with context and why/try notes (level 3, detail on). Flags only narrow or widen it: `--overview` restores the old compact map, `--quick-wins` keeps CRIT-only sections, `-l`/`-v`/`-a` set the threshold, `-s` picks sections. `--json`/`--report` follow the same default view.
- README rewritten as a 4-part front door (what/why, benchmark, condensed manual,
  methodology); the exhaustive per-flag reference now lives in the docs site.
- Filled in `--help` strings for `-m/--mode`, `-l/--level`, `--color`, `--format`,
  `--list-categories` and `--selftest` so the in-tool help is self-complete; standalone
  copies regenerated to match. No behaviour or flags changed.
- README trimmed to install, how it works, why it exists and a docs link; the docs pages that
  still described the old overview-only default are corrected.
- Version derived from git (`setuptools-scm`) so `pipx upgrade` picks up every push.
- Between 1.2.0 and this release the package version came from git with no tag, so installs
  reported `0.1.devN`; tagging `v2.0.0` restores a monotonic version for `pipx upgrade`.

### Added
- "Which view, when" scenario guidance in the docs.
- **Shared cross-tool finding schema** (`--json`, alias for `--format json`): findings are now
  emitted as `{schema_version, tool, tool_version, target, generated_at, findings[]}`, the same
  shape used across imhasin's tool suite, so output from different tools can be merged. Each
  finding carries `target`, `finding_type` (a rule-id/category slug), `severity`
  (critical/high/medium/low/info), `evidence` (`{line, line_no}`), `timestamp`, and optional
  `description`/`recommendation` (the tool's existing why/try notes) plus `metadata`
  (`line_no`/`section`/`category`). `target` is a hostname parsed from the linPEAS/winPEAS
  header when present, else the input path, else `"stdin"`. `tool_version` comes from
  `importlib.metadata`, falling back to `"0.0.0+unknown"`. `--format json` now emits this shape
  (replacing the previous ad hoc `{mode, total_lines, level, integrity, lines[...]}` document);
  `-m/--mode` selection and `--out-dir`'s `findings.json` both map onto the same schema.
- **`--report` / `--format markdown`**: a Markdown findings report over the same shared
  findings - one heading per finding, grouped by privesc category then severity, with
  target/severity/section/evidence/description/recommendation - formatted to paste straight
  into a SysReptor finding/section or an Obsidian vault note. `--out-dir` now also writes
  `report.md` alongside `findings.json`.
- **Passive/offline note**: `-h`/usage and the docs site now state explicitly that peas-triage
  is 100% passive/offline against the target - it only ever reads an already-saved
  linPEAS/winPEAS capture (or stdin) and never touches the target itself; any noise/footprint
  happened when linPEAS/winPEAS ran there, not here.
- **Benchmark harness** (`bench/`): reading-burden-vs-recall comparison of peas-triage
  against reading the raw linPEAS log and three grep workflows, on a seeded linPEAS run
  (15 planted privesc vectors from the LocalPrivEsc lab + a clean control). Regenerates
  via `python3 bench/run_bench.py` into `bench/results.json`.
- **Docs site** (`docs/`, `mkdocs.yml`, GitHub Pages workflow): MkDocs + Material site with
  the full per-flag manual (worked examples + real output), a PowerView-style recipes
  cheat-sheet, a methodology page, and the benchmark write-up. Published to
  <https://imhasin.github.io/peas-triage/>.
- `tests/test_detection_regressions.py`:
  - labelled positive and negative cases for the fixes above
  - a hostile-line speed test
  - a standalone-in-sync check
  - a benchmark gate
- CI (`.github/workflows/ci.yml`): Python 3.9–3.13 with a coverage gate, plus the standalone copies run in isolation.
- Benchmark re-run: `--quick-wins` went from 9/15 to 12/15, and `--quick-wins -v` from 13/15 to 14/15. 14/15 is the linPEAS-log ceiling, and clean-control noise is unchanged.

### Fixed
- **Evidence hidden by truncation.** Long table rows were cut from the left, so evidence at the
  end of a line, such as `env_keep+=LD_PRELOAD` in the sudo Defaults, was hidden. Rows now keep a
  window around the rule match or linPEAS's own highlight.
- **Root cron running a world-writable script** is now CRIT. The cron line and the `-rwxrwxrwx`
  listing of its script are correlated across sections.
- **Readable `/etc/shadow`** (linPEAS's "Can I read shadow files? ... root:*:" line) is now a CRIT
  rule, not colour only. Root-owned files listed under "Writable root-owned executables" are
  HIGH.
- **Quadratic regexes on hostile logs.** Several rules took about 2 s per long repetitive line.
  A 20 MB crafted log ran for over 10 minutes; it now takes about 5 s. Fixed with bounded gaps
  and an 8 KiB match window.
- On a real winPEAS run with hundreds of HIGH leads and no CRIT line, `--quick-wins` picked 0
  sections, `-s` showed "nothing at this tier" and `-l`/`-v` without `-s` did nothing. With no
  `-l`/`-v`/`-a`, the views now drop to HIGH when there is no CRIT line and say so; `-l`/`-v`
  without `-s` drill into every section with a hit; `-l 1` still forces CRIT only.
- The VIEW header said "detail (-v)" for `-vv`; it now names the flag and threshold.
- COVERAGE "shown here" counted rows from a different view than the one printed.
- `SeImpersonatePrivilege=not present` was rated CRIT by the potato rule.
- winPEAS noise demoted: `Folder: None (PATH Injection)`, `DefaultLayouts.xml` regex hits, the
  PEAS credits box. New HIGH lead: a non-standard `.exe` in a user folder.

### Security
- ReDoS-safe rule regexes, C1 control-character stripping on displayed text, and
  `0600` permissions on files written by `--out-dir` / `--dump-hidden`.
- Docs deploy moved to `actions/upload-pages-artifact` v4 (v3 is retired and the deploy was
  failing); `contents: read` by default, Pages write only on the deploy job.

## [1.2.0] - 2026-11-29

### Added
- Sections turned into real `LINE | SEV | TEXT` tables with `-s`/`--sections` drill-down
  (by index or name substring).

## [1.1.0] - 2026-11-29

### Added
- `--quick-wins` auto-picks whichever sections have a CRIT-tier hit.
- Smart auto-context around each hit (pulls in the rest of its flagged block), with
  `-C N` to override; combo-grouped quick wins.

## [1.0.0] - 2026-11-28

### Added
- linPEAS/winPEAS log triage: group by privesc category, rank by severity, annotate with
  why/try notes; nothing dropped, integrity re-verified on every run; offline, stdlib
  only. Generic privesc framing (no exam/second-person wording).
- pipx package (`peas-triage` / `linpeas-triage` / `winpeas-triage`) plus single-file
  standalone scripts in `standalone/` for offline/air-gapped use.

[Unreleased]: https://github.com/imhasin/peas-triage/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/imhasin/peas-triage/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/imhasin/peas-triage/compare/v1.2.0...v2.0.0
[1.2.0]: https://github.com/imhasin/peas-triage/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/imhasin/peas-triage/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/imhasin/peas-triage/releases/tag/v1.0.0
