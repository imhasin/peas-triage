"""Labelled cases for the detection fixes found by the benchmark, plus the benchmark itself
as a regression gate: recall on the seeded lab may not drop and clean-control noise may not
rise without this test being updated on purpose."""
import importlib
import io
import json
import subprocess
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(ROOT / "src"))
eng = importlib.import_module("peas_triage.engine")


def parse(lines):
    return eng.parse("linpeas\n" + "\n".join(lines) + "\n", "linux")


def line(m, needle):
    return next(L for L in m.lines if needle in L.clean)


HDR = "╔══════════╣ %s"


# (case, log lines, needle, expected rule_id or None, min severity)
CASES = [
    ("shadow-read-yes", [HDR % "Permissions in init, init.d, systemd", "═╣ Can I read shadow files? ............. root:*:20771:0:99999:7:::"],
     "Can I read shadow", "shadow-read-check", 3),
    ("shadow-read-no", [HDR % "Permissions in init, init.d, systemd", "═╣ Can I read shadow files? ............. No"],
     "Can I read shadow", None, 0),
    ("root-exe-writable", [HDR % "Writable root-owned executables I can modify (T1574)", "-rwxrwxrwx 1 root root 47 Dec  1 18:14 /opt/bkp_job.sh"],
     "/opt/bkp_job.sh", "writable-root-exe", 2),
    ("root-exe-other-section", [HDR % "Files inside others home", "-rwxrwxrwx 1 root root 47 Dec  1 18:14 /opt/x.sh"],
     "/opt/x.sh", None, 0),
    ("cron-runs-writable", [HDR % "Check for vulnerable cron jobs (T1053.003)", "* * * * * root /opt/bkp_job.sh",
                            HDR % "Interesting writable files", "-rwxrwxrwx 1 root root 47 Dec  1 18:14 /opt/bkp_job.sh"],
     "* * * * * root", "cron-writable-script", 3),
    ("cron-runs-readonly", [HDR % "Check for vulnerable cron jobs (T1053.003)", "* * * * * root /opt/bkp_job.sh",
                            HDR % "Interesting files", "-rwxr-xr-x 1 root root 47 Dec  1 18:14 /opt/bkp_job.sh"],
     "* * * * * root", "cron-line", 1),
    ("grp-docker", [HDR % "My user", "User & Groups: uid=1000(lowpriv) gid=1000(lowpriv) groups=1000(lowpriv),1001(docker)"],
     "uid=1000", "grp-docker", 2),
    ("grp-none", [HDR % "My user", "uid=1000(lowpriv) gid=1000(lowpriv) groups=1000(lowpriv)"],
     "uid=1000", None, 0),
    # OSCP-solve lab: a version suffix hid the GTFOBins match and the "known-vuln build" signal.
    ("suid-version-gtfo", [HDR % "SUID - Check easy privesc, exploits and write perms",
                           "-rwsr-xr-x 1 root root 27K Dec  2 16:39 /usr/bin/screen-4.5.0  --->  GNU_Screen"],
     "screen-4.5.0", "suid-gtfo-ver", 3),
    # a plain stock SUID with no version suffix must NOT be dragged up by the version rules
    ("suid-stock-still-stock", [HDR % "SUID - Check easy privesc, exploits and write perms",
                                "-rwsr-xr-x 1 root root 68K Mar 14  2024 /usr/bin/passwd"],
     "/usr/bin/passwd", None, 0),
    # OSCP-solve lab: a readable shadow backup is near-game-over, not a mid-tier cred file.
    ("shadow-backup-crit", [HDR % "Searching backup files", "-rw-r--r-- 1 root root 555 Dec  2 16:39 /var/backups/shadow.bak"],
     "/var/backups/shadow.bak", "shadow-backup", 3),
    # the distro's stock rotated /etc/shadow- (not a readable copy, no hashes for us) must stay quiet
    ("shadow-rotated-not-crit", [HDR % "Interesting writable files", "/etc/shadow-"],
     "/etc/shadow-", None, 0),
]


@pytest.mark.parametrize("case,lines,needle,rule,sev", CASES, ids=[c[0] for c in CASES])
def test_detection_case(case, lines, needle, rule, sev):
    L = line(parse(lines), needle)
    if rule is None:
        assert L.rule_id in (None, "color-only"), (case, L.rule_id)
    else:
        assert L.rule_id == rule, (case, L.rule_id)
        assert L.sev >= sev


def test_sudo_version_named_gtfobin_tagged_crit():
    """A version-named sudo-allowed GTFOBins binary (screen-4.5.0 -> screen) keeps the CRIT
    severity and adds the version/GTFOBins note, even though the generic sudo-nopasswd rule
    also claims the line's rule_id."""
    L = line(parse([HDR % "Checking 'sudo -l', sudoers files", "(root) NOPASSWD: /usr/bin/screen-4.5.0"]), "screen-4.5.0")
    assert "sudo-gtfo-ver" in L.tags
    assert L.sev >= 3


def test_long_line_clip_keeps_the_evidence():
    """The sudo Defaults line puts env_keep+=LD_PRELOAD at the very end; the table used to
    cut it off behind '[-a for full text]'."""
    text = ("env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:"
            "/usr/bin\\:/sbin\\:/bin\\:/snap/bin, use_pty, env_keep+=LD_PRELOAD")
    m = parse([HDR % "Checking 'sudo -l', sudoers files", "\x1b[1;31;103menv_keep\x1b[0m".join(text.split("env_keep"))])
    L = line(m, "use_pty")
    clipped = eng.clip_text(L, L.clean.strip())
    assert "LD_PRELOAD" in clipped and len(clipped) < len(text) + 25


def test_short_line_is_not_clipped():
    L = line(parse([HDR % "x", "(root) NOPASSWD: /usr/bin/find"]), "NOPASSWD")
    assert eng.clip_text(L, L.clean.strip()) == "(root) NOPASSWD: /usr/bin/find"


@pytest.mark.parametrize("chunk", ["writable ", "-rw-rw-rw- ", "uid=1(a) groups=", "PATH ", ".. ", "root:", "* * * * * root /opt/x "])
def test_hostile_long_lines_stay_fast(chunk):
    """Several rules were quadratic on long repetitive lines (2 s per 64 KiB line, so a hostile
    log of a few hundred such lines took >10 min). Bounded gaps + an 8 KiB match window."""
    hostile = (chunk * (65536 // len(chunk) + 1))[:65536]
    t = time.perf_counter()
    eng.parse("linpeas\n" + HDR % "Writable root-owned executables" + "\n" + "\n".join([hostile] * 20), "linux")
    assert time.perf_counter() - t < 5


def test_standalone_builds_are_in_sync(tmp_path):
    """standalone/*.py are generated from engine.py; a stale copy ships old detection logic."""
    import shutil
    work = tmp_path / "repo"
    shutil.copytree(ROOT / "src", work / "src")
    shutil.copytree(ROOT / "standalone", work / "standalone")
    subprocess.run([sys.executable, str(work / "standalone" / "_build_standalone.py")], check=True,
                   capture_output=True)
    for name in ("peas_triage.py", "linpeas_triage.py", "winpeas_triage.py"):
        assert (work / "standalone" / name).read_text() == (ROOT / "standalone" / name).read_text(), \
            f"standalone/{name} is stale: run python3 standalone/_build_standalone.py"


def test_benchmark_gate():
    out = subprocess.run([sys.executable, str(ROOT / "bench" / "run_bench.py")], capture_output=True, text=True,
                         check=True, cwd=ROOT).stdout
    r = json.loads(out)
    qw, qwv = r["peas-triage --quick-wins"], r["peas-triage --quick-wins -v"]
    assert qw["vectors_surfaced"] >= 12 and qw["lines_clean_control"] <= 46
    assert qwv["vectors_surfaced"] >= 14  # = everything linPEAS itself printed (V12 never appears in the log)
