# Capturing a real linPEAS run

`tests/fixtures/linpeas_real_ubuntu24.txt` is the actual (158 KB, ANSI-coloured)
output of linpeas.sh run as an unprivileged user inside a deliberately
misconfigured Ubuntu 24.04 container: sudo NOPASSWD on GTFOBins binaries
(`find`, `vim`, `python3`), a SUID `find`, `cap_setuid` on python, a
world-writable root cron script and service binary, and planted creds. It is
used by `tests/test_real_linpeas.py` so the parser is tested against genuine
linPEAS output, not a hand-written sample.

To regenerate it:

```bash
cd lab
docker build -t linuxbox .
docker run -d --name lbox linuxbox
curl -sSL -o /tmp/linpeas.sh https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh
docker cp /tmp/linpeas.sh lbox:/tmp/
docker exec -u neel lbox sh -c 'cd /tmp && sh linpeas.sh -a 2>/dev/null' > ../tests/fixtures/linpeas_real_ubuntu24.txt
docker rm -f lbox
```

winPEAS can't be captured here (it needs a real Windows host); the winPEAS
tests use the committed `src/peas_triage/samples/winpeas_sample.txt` plus
synthetic winPEAS-format fixtures in `tests/test_windows.py`.
