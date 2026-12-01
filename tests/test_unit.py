"""Pure-logic unit tests for the engine (no files, no network)."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
eng = importlib.import_module("peas_triage.engine")


def test_detect_mode_linux_vs_windows():
    assert eng.detect_mode("uid=0(root) sudo -l /etc/passwd /usr/bin/find SUID getcap") == "linux"
    assert eng.detect_mode(r"C:\Windows NT AUTHORITY\SYSTEM HKLM SeImpersonatePrivilege AppLocker .exe") == "windows"
    assert eng.detect_mode("linpeas was here") == "linux"
    assert eng.detect_mode("winpeas was here") == "windows"


def test_safe_raw_strips_terminal_hijacks_keeps_sgr():
    # OSC title change + clear-screen must go; the SGR colour must stay; text preserved
    raw = "\x1b]0;PWNED\x07\x1b[2J\x1b[1;31mRED\x1b[0m tail"
    out = eng.safe_raw(raw)
    assert "PWNED" not in out and "\x1b]" not in out and "\x1b[2J" not in out
    assert "\x1b[1;31m" in out and "RED" in out and "tail" in out


def test_safe_raw_drops_bare_control_chars():
    out = eng.safe_raw("a\x07\x08\x00b\x1b[0mc")
    assert "\x07" not in out and "\x00" not in out
    assert "a" in out and "b" in out and "c" in out


def test_restore_esc_rebuilds_stripped_escapes():
    # a capture that lost its ESC bytes but kept the [..m sequences is repaired
    txt = "[1;32m# A[0m\n[1;31m# B[0m\n[0;33mC[0m\n[1;34mD[0m\n[1;35mE[0m"
    assert "\x1b" not in txt
    out = eng.restore_esc(txt)
    assert out.count("\x1b[") >= 5


def test_restore_esc_leaves_real_escapes_alone():
    txt = "\x1b[1;32mA\x1b[0m"
    assert eng.restore_esc(txt) == txt


def test_analyze_red_is_high_severity():
    # SGR 31 (red) / 103 (yellow bg) is linPEAS's "95% a PE vector" colour
    _clean, sev, _hl, _has = eng.analyze("\x1b[1;31;103m-rwsr-xr-x root /usr/bin/find\x1b[0m")
    assert sev >= 3


def test_gtfobins_set_has_core_binaries():
    for b in ("find", "vim", "python3", "awk", "tar", "nmap"):
        assert b in eng.GTFO
