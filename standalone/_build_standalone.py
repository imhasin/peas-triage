#!/usr/bin/env python3
"""
Dev-only build step: NOT part of the delivered toolset, don't ship/scp this one.

src/peas_triage/engine.py is the single source of truth. This regenerates the
standalone/ copies from it, so that copying ANY ONE of peas_triage.py /
linpeas_triage.py / winpeas_triage.py to another machine - with nothing else
alongside it - is enough to run. Run from the repo root after editing engine.py:

    python3 standalone/_build_standalone.py
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.path.join(HERE, "..", "src", "peas_triage", "engine.py")
SRC = open(ENGINE, encoding="utf-8").read()
TAIL = '\nif __name__ == "__main__":\n    sys.exit(main())\n'
assert "def run_linux():" in SRC and SRC.endswith(TAIL), "engine.py tail changed - update this build script"
BODY = SRC[: SRC.index("\ndef run_linux():")]

BANNER = (
    "# --- standalone build, generated from src/peas_triage/engine.py by standalone/_build_standalone.py ---\n"
    "# --- edit engine.py, not this file ---\n"
)

open(os.path.join(HERE, "peas_triage.py"), "w", encoding="utf-8").write(BANNER + SRC)

for mode, fname in (("linux", "linpeas_triage.py"), ("windows", "winpeas_triage.py")):
    out = BANNER + BODY + '\nif __name__ == "__main__":\n    sys.exit(main(["-m", "%s"] + sys.argv[1:]))\n' % mode
    open(os.path.join(HERE, fname), "w", encoding="utf-8").write(out)

print("wrote standalone/peas_triage.py, standalone/linpeas_triage.py, standalone/winpeas_triage.py")
