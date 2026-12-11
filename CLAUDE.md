# CLAUDE.md — peas-triage

Reading layer over saved linPEAS/winPEAS logs: one-row-per-section overview, drill-down into quick-win sections, own re-ranking rules on top of linPEAS colour. Every input line lands in exactly one section. Python >=3.6, standard library only. CLIs `peas-triage`, `linpeas-triage`, `winpeas-triage`.

## Commands

```bash
pip install -e '.[dev]'                  # dev install (pytest, pytest-cov)
python -m pytest -q                      # full suite
python -m pytest -q --cov=peas_triage --cov-report=term --cov-fail-under=88   # CI gate
python3 standalone/_build_standalone.py  # regenerate standalone/ single-file scripts
pip install -r requirements.txt && mkdocs build --strict   # docs (CI)
```

No Makefile; no linter is configured in CI.

## Layout

- `src/peas_triage/engine.py` — all parsing/ranking; entry points `main`, `run_linux`, `run_windows`; `samples/`
- `standalone/` — generated single-file scripts for boxes without pipx (`peas_triage.py`, `linpeas_triage.py`, `winpeas_triage.py`); built by `_build_standalone.py`
- `tests/` — pytest (`slow` marker), `fixtures/`, regression and robustness tests
- `bench/`, `lab/` (Docker), `docs/` + `mkdocs.yml`
- CI: `.github/workflows/ci.yml`, `deploy.yml`

## Conventions

- `main` is protected by a ruleset (PR required, `Analyze (python)` check, signed commits, restricted updates). Work on a branch and open a PR; imhasin merges. Never push to `main` directly.
- Stay standard-library only and Python 3.6 compatible.
- Never drop an input line: every line maps to exactly one section; tests enforce it.
- After editing `src/peas_triage/engine.py`, rebuild `standalone/` and commit both.
- Log input is untrusted: strip terminal escapes on output, no catastrophic regexes.
- Version comes from git tags (setuptools_scm). Record user-visible changes in `CHANGELOG.md`.

## Standing rules

- **Sync first.** `git fetch origin && git status` before any edit, test or push. Remote `main` wins: drop stale local commits and reapply on top of `origin/main`. Never push from a stale clone.
- **Single source of truth.** This repo is the canonical copy. No authoritative copies in threads, chat or local files; supersede and remove stale duplicates.
- **Secure-code review on every code change**, before reporting done or pushing. Patch findings first. Threat model:
  - command/code injection; unsafe subprocess/shell use (argv lists only, no `shell=True`, no string-built commands)
  - path traversal and zip-slip on any archive or path taken from input
  - unsafe deserialization (pickle, `yaml.load`, XML entities)
  - TLS and LDAP certificate verification (never silently disabled)
  - secrets in argv, logs or world-readable files (temp files `0600`, masked output)
  - ReDoS in regexes run over untrusted text
  - resource exhaustion (size/depth/count caps on input, archives, decompression)
  - crash-safety on hostile input (malformed files, hostile servers, terminal escapes in output)
  - Preserve the tool's intended offensive-security functionality; harden it, don't remove it.
- **No secrets committed.** No credentials, tokens, keys, client/lab identifiers or personal data in code, tests, fixtures, docs or CI. Test data is synthetic.
- **Least privilege.** Read-only by default; write/push only when the task needs it. Keep GitHub Actions `permissions:` minimal; review CI secrets and file modes. Never weaken branch protection or a ruleset to get work through; surface it instead.
- **Commits.** Keep the `Co-Authored-By: Claude ...` trailer for AI-use disclosure. Never add a `Claude-Session:` trailer.
- **No public trace without explicit per-action approval** on any repo, project or tracker not owned by imhasin: no PRs (incl. drafts), issues, comments, reviews, reactions, stars, forks. Applies indirectly too: no external issue/PR numbers, `owner/repo#N` refs or issue/PR URLs in commit messages, branch names, PR text or docs here (GitHub auto-posts backlinks). Write external refs as plain text or omit them. Approval for one step does not carry to the next.

## Workflow (Superpowers loop)

1. `brainstorming` then `writing-plans`: commit the plan to the repo (e.g. `docs/plans/`) so work resumes from it instead of being re-derived.
2. `executing-plans` / `subagent-driven-development` to implement; `test-driven-development` for every feature and fix.
3. `systematic-debugging` for any bug or failing test before proposing a fix.
4. `requesting-code-review` plus the secure-code review above before any push; patch findings first.

Token discipline: targeted `grep` / `gh api` / partial reads over whole-file reads; delegate sweeps to lighter subagents and keep only conclusions; re-run only failing tests while fixing.
