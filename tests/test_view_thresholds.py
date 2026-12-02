"""Regression: views on a winPEAS log with HIGH leads but no CRIT line.

A real winPEAS run (Server 2022, 13k lines, 287 HIGH, 0 CRIT) rendered empty views:
--quick-wins picked 0 sections, -s showed "nothing at this tier", -l/-v alone did nothing,
-vv was labelled "-v", and COVERAGE counted rows the view never printed. The fixture below
is synthetic, in the same format (box-drawing headers, MITRE suffixes, ANSI red), no real data.
"""
import importlib
import io
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
eng = importlib.import_module("peas_triage.engine")

R, Z, G = "\x1b[1;31m", "\x1b[0m", "\x1b[1;32m"


def chap(t):
    return "═" * 36 + "╣ %s ╠" % t + "═" * 36


def sub(t):
    return G + "╔══════════╣ " + t + Z


NO_CRIT = "\n".join([
    "ANSI color bit for Windows is not set.",
    chap("System Information"),
    sub("Basic System Information (T1082)"), "    Hostname: LAB01",
    chap("Users Information"),
    sub("Current Token privileges (T1134)"),
    "╚   Token-manipulation context: SeDebugPrivilege=not present, SeImpersonatePrivilege=not present",
    "    SeImpersonatePrivilege=not present",
    "    SeChangeNotifyPrivilege: SE_PRIVILEGE_ENABLED_BY_DEFAULT, SE_PRIVILEGE_ENABLED",
    chap("Applications Information"),
    sub("Autorun Applications (T1547.001)"),
    "    RegPath: HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "    " + R + "File: C:\\Program Files\\Vendor\\agent.exe -n x (Unquoted and Space detected) - C:\\" + Z,
    "    " + R + "Folder: None (PATH Injection)" + Z,
    "    " + R + "Folder: None (PATH Injection)" + Z,
    chap("Interesting files and registry"),
    sub("Found Password Files Files (T1552.001)"),
    "    " + R + "C:\\Users\\All Users\\Microsoft\\UEV\\InboxTemplates\\RoamingCredentialSettings.xml" + Z,
    sub("Found APIs-Base64 Regexes (T1552.001)"),
    "    " + R + "C:\\Users\\bob\\AppData\\Local\\Microsoft\\Windows\\Shell\\DefaultLayouts.xml: placeholdertiles" + Z,
    sub("Searching executable files in non-default folders with write (equivalent) permissions (can be slow) (T1574.001)"),
    '     File Permissions "C:\\Users\\bob\\Documents\\winpeas.exe": bob [Allow: AllAccess]',
    '     File Permissions "C:\\Users\\bob\\admintool.exe": bob [Allow: AllAccess]',
    "    " + R + "|         Follow on Twitter         :     @hacktricks_live" + Z,
]) + "\n"


def run(text, *argv):
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
        f.write(text)
        path = f.name
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main([path, "--color", "never", *argv])
    except SystemExit:
        pass
    return out.getvalue()


def rows(out):
    return re.findall(r"^\s+(\d+)\s+\|\s+(CRIT|HIGH|MED|INFO)\s+\|", out, re.M)


def shown(out):
    return int(re.search(r"shown here\s+:\s+(\d+)", out).group(1))


def test_fixture_has_high_but_no_crit():
    out = run(NO_CRIT, "--quick-wins")
    sev = re.search(r"CRIT (\d+) \| HIGH (\d+)", out)
    assert sev.group(1) == "0" and int(sev.group(2)) > 0


# label: argv -> (expected threshold label, rows must be non-empty, auto-fallback note shown)
@pytest.mark.parametrize("argv,label,has_rows,note", [
    (["--quick-wins"], "HIGH+ (auto, level 2/4)", True, True),
    (["--quick-wins", "-v"], "HIGH+ (-v, level 2/4)", True, False),
    (["--quick-wins", "-vv"], "MED+ (-vv, level 3/4)", True, False),
    (["-s", "3"], "MED+ (default full depth, level 3/4)", True, False),
    (["-s", "cred", "-v"], "HIGH+ (-v, level 2/4)", True, False),
    (["-l", "2"], "HIGH+ (-l 2, level 2/4)", True, False),
    (["-v"], "HIGH+ (-v, level 2/4)", True, False),
    (["-l", "1"], "CRIT+ (-l 1, level 1/4)", False, False),   # explicit CRIT-only is honoured
])
def test_every_view_flag_shows_the_leads(argv, label, has_rows, note):
    out = run(NO_CRIT, *argv)
    assert "threshold " + label in out
    assert bool(rows(out)) == has_rows
    assert ("NOTE: no CRIT-tier hit here" in out) == note
    if not has_rows:
        assert "no section has a hit at this threshold" in out


@pytest.mark.parametrize("argv", [["--quick-wins"], ["-s", "3"], ["-l", "2"], ["-s", "2", "-v"]])
def test_coverage_counts_only_rows_actually_printed(argv):
    out = run(NO_CRIT, *argv)
    printed = [r for r in rows(out)]
    assert shown(out) == len({n for n, _ in printed})


def test_default_overview_points_at_the_leads():
    out = run(NO_CRIT, "--overview")
    assert "no CRIT-tier hit in this log" in out


def test_json_uses_the_same_fallback():
    import json
    doc = json.loads(run(NO_CRIT, "--json"))
    assert doc["findings"], "no CRIT in the log must not mean an empty JSON report"


def test_logs_with_crit_keep_the_crit_threshold():
    sample = (Path(eng.__file__).parent / "samples" / "winpeas_sample.txt").read_text(encoding="utf-8")
    out = run(sample, "--quick-wins")
    assert "threshold CRIT+ (auto, level 1/4)" in out and "NOTE: no CRIT" not in out
    assert all(sev == "CRIT" for _, sev in rows(out))


def _sev_of(out, needle):
    m = re.search(r"\[(CRIT|HIGH|MED|INFO)\s*\]\s+.*" + re.escape(needle), out)
    return m.group(1) if m else None


# labelled winPEAS lines: what they must rate in the full (-a) view
@pytest.mark.parametrize("needle,sev", [
    ("admintool.exe", "HIGH"),                       # custom binary in a home folder: a lead
    ("winpeas.exe", "INFO"),                         # the scanner itself is not
    ("Folder: None (PATH Injection)", "MED"),        # no folder: nothing to hijack
    ("DefaultLayouts.xml: placeholdertiles", "MED"), # stock layout file matched a token regex
    ("@hacktricks_live", "MED"),                     # PEAS credits box at the end of the run
    ("SeImpersonatePrivilege=not present", "INFO"),  # absent privilege: was CRIT (potato rule)
])
def test_winpeas_line_ratings(needle, sev):
    assert _sev_of(run(NO_CRIT, "-a"), needle) == sev


def test_no_flags_is_full_depth_not_empty_or_crit_only():
    out = run(NO_CRIT)
    assert "threshold MED+ (default full depth, level 3/4)" in out
    assert "== OVERVIEW" in out and rows(out)           # map plus drilled rows (HIGH/MED), with no CRIT in the log
    assert "matched rows + context + notes" in out
    assert len(out) > len(run(NO_CRIT, "--overview"))


def test_flags_only_narrow_the_default():
    full = len(rows(run(NO_CRIT)))
    assert len(rows(run(NO_CRIT, "-l", "2"))) <= full
    assert "== OVERVIEW" not in run(NO_CRIT, "--quick-wins")
