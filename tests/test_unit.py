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


# --- shared finding schema -------------------------------------------------

def test_slugify_basic():
    assert eng.slugify("Writable/Perms") == "writable-perms"
    assert eng.slugify("OS/Kernel/Exploits") == "os-kernel-exploits"
    assert eng.slugify("") == "finding"
    assert eng.slugify(None) == "finding"


def test_schema_tool_version_has_a_sane_fallback():
    v = eng.schema_tool_version()
    assert isinstance(v, str) and v


def test_detect_hostname_plain_and_ansi():
    assert eng.detect_hostname("Hostname: WS01\nmore text") == "WS01"
    assert eng.detect_hostname("\x1b[1;37mHostname: \x1b[0mefade9b68c36\nabc") == "efade9b68c36"
    assert eng.detect_hostname("System hostname: db01.local") == "db01.local"
    assert eng.detect_hostname("COMPUTERNAME=WS01\n") == "WS01"
    assert eng.detect_hostname("no hostname anywhere in here") is None


def test_detect_hostname_only_scans_the_head():
    # a hostname line far past HOSTNAME_SCAN_MAX must not be found (keeps the scan bounded)
    text = ("x" * (eng.HOSTNAME_SCAN_MAX + 100)) + "\nHostname: toolate\n"
    assert eng.detect_hostname(text) is None


def test_resolve_target_prefers_hostname_then_file_then_stdin():
    assert eng.resolve_target("lin.txt", "Hostname: WS01\n") == "WS01"
    assert eng.resolve_target("lin.txt", "no hostname here") == "lin.txt"
    assert eng.resolve_target("-", "no hostname here") == "stdin"


def test_md_fence_grows_past_any_backtick_run_in_text():
    assert eng.md_fence("plain text") == "```"
    assert "`" * 4 not in "a``b"  # sanity
    fence = eng.md_fence("a```b")
    assert fence not in "a```b"
    assert len(fence) == 4


def test_build_schema_doc_shape():
    text = open(str(Path(__file__).parent.parent / "src" / "peas_triage" / "samples" / "linpeas_sample.txt"),
                encoding="utf-8").read()
    m = eng.parse(text, "linux")
    lines = eng.findings_all(m)
    doc = eng.build_schema_doc("linux", "lin.txt", lines)
    assert doc["schema_version"] == "1.0"
    assert doc["tool"] == "peas-triage"
    assert isinstance(doc["tool_version"], str) and doc["tool_version"]
    assert doc["target"] == "lin.txt"
    assert "T" in doc["generated_at"] and doc["generated_at"].endswith("Z")
    assert isinstance(doc["findings"], list) and doc["findings"]
    crit = [f for f in doc["findings"] if f["severity"] == "critical"]
    assert crit, "expected at least one critical finding in the linpeas sample"
    f = crit[0]
    assert f["target"] == "lin.txt"
    assert set(["finding_type", "severity", "evidence", "timestamp", "metadata"]) <= set(f)
    assert isinstance(f["evidence"], dict) and "line" in f["evidence"] and "line_no" in f["evidence"]
    assert f["metadata"]["line_no"] == f["evidence"]["line_no"]
    assert f["severity"] in ("critical", "high", "medium", "low", "info")
    # finding_type is a plain slug: lowercase, digits, hyphens only
    import re as _re
    assert _re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", f["finding_type"])
