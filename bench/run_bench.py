#!/usr/bin/env python3
"""Reading-burden vs recall benchmark: peas-triage vs the usual ways of reading a linPEAS log.

Inputs (bench/inputs/) are real linPEAS runs against the privchk lab from imhasin/LocalPrivEsc
(bench/lab/: Ubuntu 22.04 with 15 seeded vectors, plus a clean control built from the same image).
For each workflow we count the lines an operator has to read and which seeded vectors appear in
those lines (same evidence regexes as LocalPrivEsc bench/vectors.tsv, ANSI stripped).

  python3 bench/run_bench.py            # needs peas-triage importable (pip install -e .)
"""
import io, json, pathlib, re, subprocess, sys, contextlib
HERE = pathlib.Path(__file__).resolve().parent
ANSI = re.compile(r'\x1b\[[0-9;]*[mK]')
KEYWORDS = r'passw|pwd|secret|token|key|sudo|suid|nopasswd|writable|cron|no_root_squash|docker|capab|cap_'

def triage(log, *args):
    from peas_triage import engine
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try: engine.main([str(log), '-m', 'linux', '--color', 'never', *args])
        except SystemExit: pass
    return buf.getvalue().splitlines()

def workflows(log):
    raw = log.read_text(errors='replace').splitlines()
    return {
        'raw log (read everything)': raw,
        'grep linPEAS 95% marker (red/yellow)': [l for l in raw if '1;31;103m' in l],
        'grep red + red/yellow': [l for l in raw if '1;31;103m' in l or '1;31m' in l],
        'grep keyword list': [l for l in raw if re.search(KEYWORDS, ANSI.sub('', l), re.I)],
        'peas-triage (overview)': triage(log, '--overview'),
        'peas-triage --quick-wins': triage(log, '--quick-wins'),
        'peas-triage --quick-wins -v': triage(log, '--quick-wins', '-v'),
        'peas-triage -s all -l 2 (CRIT+HIGH)': triage(log, '-s', '1,2,3,4,5,6,7,8', '-l', '2'),
    }

def main():
    vecs = [l.split('\t') for l in (HERE / 'vectors.tsv').read_text().splitlines()[1:] if l.strip()]
    seeded = workflows(HERE / 'inputs/linpeas.seeded.txt')
    clean = workflows(HERE / 'inputs/linpeas.clean.txt')
    out = {}
    for name, lines in seeded.items():
        txt = [ANSI.sub('', l) for l in lines]
        hit = {vid: any(re.search(rx, l, re.I) for l in txt) for vid, _, rx in vecs}
        out[name] = {'lines_seeded': len(lines), 'lines_clean_control': len(clean[name]),
                     'vectors_surfaced': sum(hit.values()), 'of': len(vecs),
                     'missed': [v for v, h in hit.items() if not h]}
    json.dump(out, sys.stdout, indent=2)

if __name__ == '__main__':
    main()
