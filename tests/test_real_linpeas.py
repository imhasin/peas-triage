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
