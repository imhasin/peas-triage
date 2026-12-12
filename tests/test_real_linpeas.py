"""Integration tests against a REAL linpeas.sh capture (tests/fixtures/linpeas_real_ubuntu24.txt):
158 KB of genuine ANSI-coloured linPEAS output from a misconfigured Ubuntu 24.04 box. See lab/README.md."""
import importlib
import io
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
eng = importlib.import_module("peas_triage.engine")

FIX = Path(__file__).parent / "fixtures" / "linpeas_real_ubuntu24.txt"


def run(*argv):
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main(list(argv))
    except SystemExit:
        pass
    return re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())


def test_detected_as_linux_and_parsed():
    out = run(str(FIX), "--color", "never")
    assert "LINUX" in out
    assert "parsed as raw text/ANSI" in out


def test_integrity_no_lines_dropped():
    out = run(str(FIX), "--color", "never")
    m = re.search(r"integrity\s+:\s+OK - level-4 render contains every input line \((\d+)/(\d+)\)", out)
    assert m, "integrity line missing"
    assert m.group(1) == m.group(2), "some input lines were dropped"


@pytest.mark.parametrize("needle", [
    "NOPASSWD: /usr/bin/find",       # planted sudo misconfig
    "/usr/bin/python3.12 cap_setuid",  # planted capability
    "NOPASSWD: /usr/bin/python3",    # planted lowpriv sudo
])
def test_planted_crit_findings_surface(needle):
    out = run(str(FIX), "-a", "--color", "never")
    assert needle in out


def test_quick_wins_prioritises_direct_privesc():
    out = run(str(FIX), "--quick-wins", "--color", "never")
    assert "Direct privesc primitive" in out
    assert "NOPASSWD" in out


def test_suid_find_flagged_crit_and_std_suid_not():
    out = run(str(FIX), "-s", "1", "-a", "--color", "never")
    # the planted SUID find is flagged CRIT
    assert re.search(r"\[CRIT\][^\n]*-rwsr-xr-x[^\n]*/usr/bin/find", out)
    # a standard SUID binary (mount) must not be escalated to CRIT
    assert not re.search(r"\[CRIT\][^\n]*/usr/bin/mount\b", out)


def test_gtfobins_hint_present():
    out = run(str(FIX), "-s", "1", "-vv", "--color", "never")
    assert "GTFOBins" in out or "gtfobins" in out.lower()


def test_toc_lists_sections():
    out = run(str(FIX), "--toc", "--color", "never")
    assert "Sudo" in out or "SUID" in out
    assert out.count("[") > 20  # many sections with severity tags


def test_section_view_matches_category_view_integrity():
    cat = run(str(FIX), "--view", "category", "--color", "never")
    sec = run(str(FIX), "--view", "section", "--color", "never")
    assert "integrity          : OK" in cat and "integrity          : OK" in sec


# --- shared finding schema (--format json / --json / --report) ------------

def run_raw(*argv):
    """Like run(), but without ANSI stripping - for --format json/markdown, which never emit colour."""
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main(list(argv))
    except SystemExit:
        pass
    return out.getvalue()


def test_format_json_matches_shared_schema():
    import json
    out = run_raw(str(FIX), "--format", "json", "--quick-wins")
    doc = json.loads(out)
    assert doc["schema_version"] == "1.0"
    assert doc["tool"] == "peas-triage"
    assert doc["target"]  # hostname parsed from the real capture, or the file path
    assert doc["findings"]
    for f in doc["findings"]:
        assert f["severity"] in ("critical", "high", "medium", "low", "info")
        assert isinstance(f["evidence"], dict) and "line" in f["evidence"]


def test_json_flag_is_an_alias_for_format_json():
    import json
    a = json.loads(run_raw(str(FIX), "--format", "json", "-a"))
    b = json.loads(run_raw(str(FIX), "--json", "-a"))
    assert [f["evidence"]["line_no"] for f in a["findings"]] == [f["evidence"]["line_no"] for f in b["findings"]]


def test_report_flag_is_an_alias_for_format_markdown():
    strip_ts = lambda s: re.sub(r"\*\*Generated:\*\* \S+", "**Generated:** X", s)
    a = run_raw(str(FIX), "--format", "markdown", "--quick-wins")
    b = run_raw(str(FIX), "--report", "--quick-wins")
    assert strip_ts(a) == strip_ts(b)
    assert a.startswith("# peas-triage findings report")


def test_report_markdown_groups_by_category_and_includes_recommendation():
    out = run_raw(str(FIX), "--report", "-s", "cred", "-v")
    assert out.count("## ") >= 1
    assert "### L" in out
    assert "**Severity:**" in out
    assert "**Evidence:**" in out


def test_mode_selection_feeds_the_same_schema():
    import json
    lin = json.loads(run_raw(str(FIX), "--json", "-m", "linux", "--quick-wins"))
    auto = json.loads(run_raw(str(FIX), "--json", "-m", "auto", "--quick-wins"))
    assert lin["tool"] == auto["tool"] == "peas-triage"
    assert [f["evidence"]["line_no"] for f in lin["findings"]] == [f["evidence"]["line_no"] for f in auto["findings"]]


def test_help_mentions_passive_offline():
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main(["--help"])
    except SystemExit:
        pass
    assert "PASSIVE" in out.getvalue() or "passive" in out.getvalue().lower()
