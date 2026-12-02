"""winPEAS tests. winPEAS can't be run here (no Windows host), so these use the committed
sample plus synthetic winPEAS-format fixtures - clearly marked as such."""
import importlib
import io
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
eng = importlib.import_module("peas_triage.engine")

SAMPLE = Path(__file__).parent.parent / "src" / "peas_triage" / "samples" / "winpeas_sample.txt"

SYNTH = r"""
�������������͹ System Information ͼ������������
Hostname: WS01
�������������͹ Checking token privileges
    SeImpersonatePrivilege: Enabled
    SeDebugPrivilege: Enabled
�������������͹ Checking AlwaysInstallElevated
    AlwaysInstallElevated set to 1 in HKLM and HKCU
�������������͹ Looking for unquoted service paths
    C:\Program Files\My App\service.exe  - "MyVulnSvc" (Auto)
�������������͹ Looking for credentials in files
    C:\Users\admin\unattend.xml
    cpassword found in Groups.xml
"""


def run(text, *argv):
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
        f.write(text)
        path = f.name
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main([path, *argv])
    except SystemExit:
        pass
    return re.sub(r"\x1b\[[0-9;]*m", "", out.getvalue())


def test_committed_sample_detected_windows():
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main([str(SAMPLE), "--color", "never"])
    except SystemExit:
        pass
    assert "WINDOWS" in out.getvalue()


def test_synthetic_winpeas_mode_detected():
    assert eng.detect_mode(SYNTH) == "windows"


def test_synthetic_winpeas_surfaces_token_privs():
    out = run(SYNTH, "-a", "--color", "never")
    assert "SeImpersonatePrivilege" in out
    assert "AlwaysInstallElevated" in out


def test_synthetic_winpeas_integrity():
    out = run(SYNTH, "--color", "never")
    m = re.search(r"integrity\s+:\s+OK - level-4 render contains every input line \((\d+)/(\d+)\)", out)
    assert m and m.group(1) == m.group(2)


def test_synthetic_winpeas_json_schema_and_hostname_target():
    import json
    out = run(SYNTH, "-a", "--format", "json")
    doc = json.loads(out)
    assert doc["tool"] == "peas-triage"
    assert doc["target"] == "WS01"  # parsed from "Hostname: WS01" in the synthetic header
    types = {f["finding_type"] for f in doc["findings"]}
    assert any("tok" in t for t in types)


def test_synthetic_winpeas_report_markdown():
    out = run(SYNTH, "-a", "--report")
    assert out.startswith("# peas-triage findings report")
    assert "Token Privileges" in out
