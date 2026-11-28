#!/usr/bin/env python3
"""
Dev-only build step: NOT part of the delivered toolset, don't ship/scp this one.

peas_triage.py is the single source of truth. This regenerates linpeas_triage.py
and winpeas_triage.py as full standalone copies (mode hard-wired, no shared import,
no sys.path trick) so that scp'ing ANY ONE of the three files to a Kali box - with
nothing else alongside it - is enough to run it. Run after editing peas_triage.py:

    python3 _build_standalone.py
"""
import re

SRC = open("peas_triage.py", encoding="utf-8").read()
TAIL = '\nif __name__ == "__main__":\n    sys.exit(main())\n'
assert SRC.endswith(TAIL), "peas_triage.py tail changed - update this build script"
BODY = SRC[: -len(TAIL)]

for mode, fname, label in (("linux", "linpeas_triage.py", "linPEAS"), ("windows", "winpeas_triage.py", "winPEAS")):
    out = BODY
    out = out.replace(
        '"""\npeas_triage.py - triage/reader for saved linPEAS / winPEAS output.  stdlib only.',
        '"""\n%s - standalone %s triage/reader (mode fixed to %s). Self-contained: this one file is\nall you need on the box/Kali - no other file required, no network use, stdlib only (py3.6+).\nGenerated from peas_triage.py by _build_standalone.py - edit that file, not this one.' % (fname, label, mode),
        1,
    )
    out = out.replace('prog="peas_triage.py"', 'prog="%s"' % fname, 1)
    out += (
        '\nif __name__ == "__main__":\n'
        '    sys.exit(main(["-m", "%s"] + sys.argv[1:]))\n' % mode
    )
    open(fname, "w", encoding="utf-8").write(out)
    print("wrote", fname)
