"""The README promises peas-triage 'never crashes on a messy/partial capture'. These feed it
truncated, binary, empty, hostile, non-UTF8 and large inputs and assert it exits cleanly."""
import importlib
import io
import os
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
eng = importlib.import_module("peas_triage.engine")

FIX = Path(__file__).parent / "fixtures" / "linpeas_real_ubuntu24.txt"


def run_file(data: bytes, *argv):
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(data)
        path = f.name
    out = io.StringIO()
    code = 0
    try:
        with redirect_stdout(out):
            eng.main([path, *argv])
    except SystemExit as e:
        code = e.code or 0
    finally:
        os.unlink(path)
    return out.getvalue(), code


def test_empty_file_does_not_crash():
    out, code = run_file(b"", "--color", "never")
    assert code in (0, None)


def test_binary_garbage_does_not_crash():
    out, code = run_file(os.urandom(50000), "--color", "never")
    assert code in (0, None)


def test_truncated_capture_does_not_crash():
    data = FIX.read_bytes()[:90000]  # cut mid-line / mid-section
    out, code = run_file(data, "--color", "never", "-a")
    assert code in (0, None)
    assert "LINUX" in out


def test_latin1_is_decoded_not_fatal():
    out, code = run_file("café sudo NOPASSWD: /bin/vim\n".encode("latin-1"), "-a", "--color", "never")
    assert code in (0, None)
    assert "NOPASSWD" in out


def test_utf16_powershell_redirect_output():
    out, code = run_file("SeDebugPrivilege Enabled\nHKLM AlwaysInstallElevated\n".encode("utf-16"), "-a", "--color", "never")
    assert code in (0, None)


def test_terminal_hijack_escapes_are_neutralised():
    payload = "ok\n\x1b]0;PWNED\x07\x1b[2J\x1b[1;1H(root) NOPASSWD: /bin/bash\n\x1bc\n".encode()
    out, code = run_file(payload, "-a", "--color", "never")
    assert code in (0, None)
    assert "\x1b]" not in out and "\x1b[2J" not in out and "\x1bc" not in out
    assert "PWNED" not in out
    assert "NOPASSWD" in out  # the real content is still parsed


@pytest.mark.slow
def test_large_input_completes():
    import time
    big = FIX.read_bytes() * 40  # ~6 MB
    t = time.time()
    out, code = run_file(big, "--color", "never")
    assert code in (0, None)
    assert time.time() - t < 60


def test_binary_garbage_json_format_does_not_crash():
    out, code = run_file(os.urandom(50000), "--json")
    assert code in (0, None)
    import json
    doc = json.loads(out)
    assert doc["schema_version"] == "1.0"


def test_binary_garbage_report_format_does_not_crash():
    out, code = run_file(os.urandom(50000), "--report")
    assert code in (0, None)
    assert out.startswith("# peas-triage findings report")


def test_backtick_heavy_line_does_not_blow_up_report_fencing():
    # a hostile linpeas.txt line made almost entirely of backticks must not make the markdown
    # fence-growing logic do quadratic work, and must still produce a safely-fenced report.
    payload = ("NOPASSWD: " + "`" * 20000 + "\n").encode()
    t0 = __import__("time").time()
    out, code = run_file(payload, "--report", "-a")
    assert code in (0, None)
    assert __import__("time").time() - t0 < 10
    assert "# peas-triage findings report" in out


def test_findings_json_file_permissions_are_0600():
    import json
    data = FIX.read_bytes()[:40000]
    with tempfile.NamedTemporaryFile("wb", delete=False) as f:
        f.write(data)
        path = f.name
    outdir = tempfile.mkdtemp()
    try:
        eng.main([path, "--out-dir", outdir])
    except SystemExit:
        pass
    fj = os.path.join(outdir, "findings.json")
    rm = os.path.join(outdir, "report.md")
    assert os.path.exists(fj) and os.path.exists(rm)
    assert oct(os.stat(fj).st_mode & 0o777) == "0o600"
    assert oct(os.stat(rm).st_mode & 0o777) == "0o600"
    doc = json.loads(open(fj, encoding="utf-8").read())
    assert doc["schema_version"] == "1.0"
    os.unlink(path)


def test_stdin_dash(monkeypatch):
    data = FIX.read_bytes()[:40000]
    monkeypatch.setattr("sys.stdin", type("S", (), {"buffer": io.BytesIO(data)})())
    out = io.StringIO()
    try:
        with redirect_stdout(out):
            eng.main(["-", "-m", "linux", "--color", "never"])
    except SystemExit:
        pass
    assert "LINUX" in out.getvalue()


def test_missing_file_and_bad_encoding_are_clean_errors(tmp_path, capsys):
    from peas_triage import engine
    assert engine.main([str(tmp_path / "nope.txt")]) == 2
    err = capsys.readouterr().err
    assert "cannot read" in err and "Traceback" not in err
    f = tmp_path / "log.txt"
    f.write_text("hello\n")
    assert engine.main(["--encoding", "no-such-codec", str(f)]) == 2
    assert "unknown --encoding" in capsys.readouterr().err


def test_non_object_json_roots_do_not_crash():
    for data in (b"[1, 2]", b'{"a": [1]}', b'{"x": {"lines": 5, "sections": []}}', b"[" * 100000):
        out, code = run_file(data, "--color", "never")
        assert code in (0, None)


def test_whitespace_heavy_headers_are_linear():
    import time
    big = "═══╣" + " " * 200000 + "x\n╔══╣" + " " * 200000 + "y\n"
    t = time.time()
    out, code = run_file(big.encode(), "--color", "never")
    assert code in (0, None)
    assert time.time() - t < 20
