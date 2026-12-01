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
