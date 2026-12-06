# --- standalone build, generated from src/peas_triage/engine.py by standalone/_build_standalone.py ---
# --- edit engine.py, not this file ---
#!/usr/bin/env python3
"""
peas_triage.py - triage/reader for saved linPEAS / winPEAS output.  stdlib only.

Reads a saved PEAS log (raw ANSI/text, or peas2json JSON), groups every line by
privesc category, ranks by severity, annotates why it matters + where to go next.

NO-DATA-LOSS GUARANTEE
  Levels 1-3 are FILTER VIEWS over the full parsed log. Nothing is deleted:
    * every input line is parsed into exactly one section (checked at runtime)
    * level 4 / -a prints every single line (checked by a render round-trip)
    * the footer always says how many lines are hidden, where, and how to see them
    * --dump-hidden FILE writes every hidden line (with original line numbers)
"""
import argparse, collections, io, json, os, re, sys

__version__ = "2.1.0"  # standalone copies show this; installed builds use the git-derived version below
try:
    from importlib.metadata import version as _pkg_version
    __version__ = _pkg_version("peas-triage")
except Exception:
    pass

# ----------------------------------------------------------------------------
# constants
# ----------------------------------------------------------------------------
SEV_NAME = {3: "CRIT", 2: "HIGH", 1: "MED", 0: "INFO"}
LEVEL_MIN = {1: 3, 2: 2, 3: 1, 4: 0}
LEVEL_DESC = {1: "QUICK WINS (linPEAS red-on-yellow + curated rules, noise removed)",
              2: "LEADS: quick wins + plain-red / rule hits",
              3: "LEADS + yellow / weak hits",
              4: "EVERYTHING (every line of the input)"}
# priority = how often each path actually wins real boxes (quick wins first, kernel last)
CAT_ORDER = ["Sudo", "SUID/SGID", "Credentials", "Cron/Tasks", "Writable/Perms", "Capabilities",
             "Containers/Cloud", "Users/Groups", "Services", "Mounts/NFS", "Token Privileges", "Policy/Registry",
             "Network", "OS/Kernel/Exploits", "Processes/Software", "Files", "Uncategorized"]
CAT_ORDER_WIN = ["Token Privileges", "Services", "Credentials", "Policy/Registry", "Writable/Perms", "Cron/Tasks",
                 "Users/Groups", "Containers/Cloud", "Network", "OS/Kernel/Exploits", "Sudo", "SUID/SGID", "Capabilities",
                 "Mounts/NFS", "Processes/Software", "Files", "Uncategorized"]
CHECK_NAMES = {"Sudo": "sudo -l rights", "SUID/SGID": "SUID/SGID + GTFOBins", "Credentials": "creds / keys / hashes",
               "Cron/Tasks": "cron / scheduled tasks", "Writable/Perms": "writable files / PATH / passwd",
               "Capabilities": "file capabilities", "Containers/Cloud": "docker/lxd groups, container, cloud creds",
               "Users/Groups": "group membership", "Services": "services / systemd / unquoted paths",
               "Mounts/NFS": "NFS no_root_squash", "Token Privileges": "token privileges (potatoes)",
               "Policy/Registry": "AlwaysInstallElevated / UAC", "Network": "internal-only ports (pivot)",
               "OS/Kernel/Exploits": "kernel / sudo CVEs (last resort)"}

ANSI_ANY = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Za-z0-9]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b.")
SGR = re.compile(r"\x1b\[([0-9;]*)m")
CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")   # C0 + DEL + C1 (0x9b = 8-bit CSI)
MAX_MATCH_LEN = 8192                                     # rule regexes only look at the first 8 KiB of a line (bounds worst-case regex cost)

# group(1) of both is stripped by the caller: lazy "(.*?)\s*" next to other \s* is cubic on whitespace-heavy lines
HDR_RE = re.compile(r"^\s*[╔É][═Í]{2,}[╣¹](.*)$")
CHAP_RE = re.compile(r"^\s*[═Í]{3,}[╣¹]([^╠Ì]+)[╠Ì]\s*[═Í]{3,}\s*$")
BOXTOP_RE = re.compile(r"^\s*╔═{3,}╗\s*$")
NEG_RE = re.compile(r"(?i)\bnot vulnerable\b|\bnot affected\b|\bnot found\b|is not in the known|not in the known [^\n]*range|\.{3,}\s*(?:no|none|false)\s*$")
NOISE_RE = re.compile(r"(?i)/(?:etc/ssl/certs|etc/pki|usr/share/ca-certificates)/|snakeoil|dont compress|\.bash_history\s*->\s*/dev/null|sed -E s,socat")
STD_CAP_RE = re.compile(r"/(?:snap-confine|ping6?|mtr-packet\d*|gnome-keyring-daemon|newuidmap|newgidmap|gst-ptp-helper|traceroute\S*|systemd-detect-virt|arping|clockdiff|tracepath)\b")
CAPSET_RE = re.compile(r"^\s*Cap(?:Inh|Prm|Eff|Bnd|Amb):")
TITLE_RE = re.compile(r"^\s*═+╣")
LINK_RE = re.compile(r"^\s*╚")
KWNOISE_SEC = re.compile(r"(?i)active ports|network traffic analysis|cleaned processes|\bprocesses\b|listening")
LEGEND_RE = re.compile(r"^\s*(?:LEGEND:|RED/YELLOW:|RED:|LightCyan:|Blue:|Green:|LightMagenta:|Yellow:)", re.I)

# ----------------------------------------------------------------------------
# line analysis (ANSI -> severity)
# ----------------------------------------------------------------------------
def _apply_sgr(params, fg, bg):
    ps = [int(p) if p else 0 for p in params.split(";")]
    i = 0
    while i < len(ps):
        p = ps[i]
        if p == 0: fg = bg = None
        elif p == 39: fg = None
        elif p == 49: bg = None
        elif 30 <= p <= 37 or 90 <= p <= 97: fg = p
        elif 40 <= p <= 47 or 100 <= p <= 107: bg = p
        elif p in (38, 48):
            kind = ps[i + 1] if i + 1 < len(ps) else 0
            i += 2 if kind == 5 else 4 if kind == 2 else 0
            if p == 38: fg = "x"
            else: bg = "x"
        i += 1
    return fg, bg

def _seg_sev(fg, bg):
    if bg in (43, 103) and fg in (31, 91): return 3        # linPEAS RED/YELLOW = 95% PE vector
    if bg in (41, 101): return 2
    if fg in (31, 91): return 2                            # RED = take a look
    if fg in (33, 93): return 1                            # YELLOW
    return 0

def analyze(raw):
    """-> (clean_text, color_sev, highlighted_fragments, has_ansi)"""
    fg = bg = None; sev = 0; hl = []; last = 0; out = []; has = False
    def seg(s):
        nonlocal sev
        if not s: return
        out.append(s)
        v = _seg_sev(fg, bg)
        if v and s.strip():
            sev = max(sev, v)
            if v >= 2: hl.append(s.strip())
    for m in ANSI_ANY.finditer(raw):
        has = True
        seg(raw[last:m.start()]); last = m.end()
        sm = SGR.fullmatch(m.group(0))
        if sm: fg, bg = _apply_sgr(sm.group(1), fg, bg)
    seg(raw[last:])
    clean = CTRL.sub("", "".join(out))
    return clean, sev, hl, has

def safe_raw(raw):
    """keep SGR colour codes only; drop every other escape / control char (terminal-injection safe)"""
    parts = []; last = 0
    for m in ANSI_ANY.finditer(raw):
        parts.append(CTRL.sub("", raw[last:m.start()])); last = m.end()
        if SGR.fullmatch(m.group(0)): parts.append(m.group(0))
    parts.append(CTRL.sub("", raw[last:]))
    return "".join(parts)

# ----------------------------------------------------------------------------
# knowledge: GTFOBins-ish sets, rules
# ----------------------------------------------------------------------------
GTFO = set("""ash awk base32 base64 bash busybox cat chmod chown cp csh curl cut dash date dd diff docker ed emacs env
expand expect file find flock fold gawk gdb gimp grep gtester hexdump highlight iconv ionice ip jjs jq ksh ld.so less
logsave lua make more mv nano nice nl node nohup nmap od openssl perl pg php pico python python2 python3 readelf rlwrap
rpm rsync ruby run-parts rvim scp sed setarch sh shuf socat sort sqlite3 ssh start-stop-daemon stdbuf strace strings tac
tail tar taskset tclsh tee time timeout unexpand uniq unshare vi vim watch wget xargs xxd xz zip zsh systemctl mysql
aria2c arp bridge capsh column comm cpulimit dig dmsetup eqn gcc head hping3 join kubectl ltrace lwp-download mawk
mosquitto nawk nc ncat pr ptx restic setfacl soelim split ssh-keygen tbl tftp troff unzip update-alternatives uudecode
uuencode view wc xmodmap zsoelim man apt apt-get pip pip3 git ftp journalctl dpkg service tmux screen mount tcpdump wall
su script borg composer ansible-playbook puppet rake irb pry ghc gem lftp nsenter php7 php8 psql sftp smbclient""".split())

STD_SUID = set("""passwd su sudo mount umount chsh chfn newgrp gpasswd fusermount fusermount3 ping ping6 unix_chkpwd
chage expiry wall write crontab at ssh-agent dotlockfile mount.nfs mount.cifs umount.nfs Xorg Xorg.wrap
ssh-keysign pppd traceroute6.iputils mtr-packet snap-confine polkit-agent-helper-1 dbus-daemon-launch-helper
vmware-user-suid-wrapper chrome-sandbox pam_timestamp_check unix_update staprun userhelper newuidmap newgidmap
bwrap sudoedit ntfs-3g exim4 procmail lockfile ssh-agent""".split())
STD_DIRS = ("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/lib/", "/usr/libexec/", "/usr/lib64/")
SUID_RE = re.compile(r"-[r-][w-][sS][r-][w-][xsS-][r-][w-][xtT-]")
SGID_RE = re.compile(r"-[r-][w-][xsS-][r-][w-][sS][r-][w-][xtT-]")

CRED_FILES = (r"(?:\.git-credentials|\.netrc|\.htpasswd|wp-config\.php|\.pgpass|\.my\.cnf|\.aws/credentials|"
              r"\.docker/config\.json|settings\.py|database\.yml|\.env\b|credentials\.(?:xml|json|ya?ml)|"
              r"\.vnc/passwd|config\.inc\.php|configuration\.php|LocalSettings\.php|passwd[-.]?(?:bak|old|backup)|shadow[-.]?(?:bak|old|backup))")
WIN_FILES = (r"(?:unattend(?:ed)?\.xml|sysprep\.(?:xml|inf)|\bweb\.config|SiteList\.xml|\bgroups\.xml|services\.xml|"
             r"scheduledtasks\.xml|printers\.xml|datasources\.xml|ConsoleHost_history|\.kdbx|\.rdp\b|ultravnc\.ini|"
             r"\.ppk|\.pfx|\.p12|\\\.ssh\\|putty|winscp|filezilla|mremoteng|confCons\.xml|keepass|logins\.json|"
             r"key[34]\.db|Login Data|appcmd|vault\.vcrd|passwords?\.(?:txt|xlsx?|docx?|csv))")

# (id, os, cat, sev, regex, why, hint, ref, sec_regex, sev_in_sec)
R = []
def rule(id, os_, cat, sev, rx, why, hint="", ref="", sec=None, sev_sec=None):
    R.append(dict(id=id, os=os_, cat=cat, sev=sev, rx=re.compile(rx), why=why, hint=hint, ref=ref,
                  sec=re.compile(sec, re.I) if sec else None, sev_sec=sev_sec))

# ---- Linux
rule("sudo-nopasswd", "linux", "Sudo", 3, r"NOPASSWD", "sudo rule that needs no password",
     "match each allowed binary on GTFOBins (sudo); check if the script/dir is writable", "18.4")
rule("sudo-all", "linux", "Sudo", 3, r"\(\s*(?:ALL|root)\s*(?::\s*(?:ALL|root)\s*)?\)\s*(?:(?:NOPASSWD|PASSWD|SETENV):\s*)*ALL\s*$",
     "unrestricted sudo", "sudo -i / sudo su (password needed unless NOPASSWD)", "18.4")
rule("sudo-neg-root", "linux", "Sudo", 3, r"\(ALL\s*,\s*!root\)", "runas !root bypass (CVE-2019-14287)", "sudo -u#-1 /bin/bash", "18.4")
rule("sudo-env", "linux", "Sudo", 3, r"env_keep[^\n]*(?:LD_PRELOAD|LD_LIBRARY_PATH|PYTHONPATH|PERL5LIB)|\bSETENV\b",
     "env var survives sudo -> library/path injection", "LD_PRELOAD=./x.so sudo <allowed cmd>  (x.so: _init(){setuid(0);system(\"/bin/sh\");})", "18.4")
rule("sudo-wild", "linux", "Sudo", 2, r"\(\s*\w+\s*(?::\s*\w+)?\s*\)\s*(?:\w+:\s*)*/\S+[^\n]*\*",
     "wildcard in an allowed sudo command", "argument injection via the * (extra flags / path tricks)", "18.4")
rule("sudo-version", "linux", "Sudo", 1, r"(?i)^\s*sudo\s+version",
     "sudo version fingerprint", "Baron Samedit CVE-2021-3156 (1.8.2-1.8.31p2, 1.9.0-1.9.5p1); sudoedit CVE-2023-22809 (<1.9.12p2); chroot CVE-2025-32463 (1.9.14-1.9.17)", "18.4")
rule("kernel-exploits", "any", "OS/Kernel/Exploits", 3,
     r"(?i)pwnkit|dirty ?pipe|dirty ?cow|baron samedit|CVE-2021-4034|CVE-2022-0847|CVE-2016-5195|CVE-2021-3156|CVE-2022-2588|CVE-2023-0386|looney tunables|CVE-2023-4911|PrintNightmare|CVE-2021-1675|CVE-2021-36934|HiveNightmare|SeriousSAM|ZeroLogon|CVE-2020-1472|noPac|CVE-2021-42278",
     "named, well-known local privesc CVE", "verify version range first; use PoC from searchsploit/GitHub; kernel exploits are last resort (can crash box)")
rule("likely-vuln", "any", "OS/Kernel/Exploits", 3, r"\bLIKELY VULNERABLE\b", "linPEAS says LIKELY VULNERABLE (kernel/package CVE)",
     "last resort: confirm version + prerequisites (modules, userns), find PoC, test on a snapshot - kernel exploits can crash the box")
rule("cve-any", "any", "OS/Kernel/Exploits", 2, r"\bCVE-\d{4}-\d{4,7}\b|\bMS\d{2}-\d{3}\b", "CVE / MS bulletin referenced", "confirm the version is really in range")
rule("les-hit", "linux", "OS/Kernel/Exploits", 3, r"^\s*\[\+\]\s*\[CVE-\d{4}-\d+\]", "linux-exploit-suggester hit", "check Reqs/Download URL lines")
rule("kernel-line", "linux", "OS/Kernel/Exploits", 1, r"(?i)\blinux version\s+\d", "kernel / distro fingerprint", "searchsploit linux kernel <ver>; LES")
rule("caps", "linux", "Capabilities", 3, r"(?i)^\s*/\S[^\n]*?(?:=|\s)cap_(?:setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|chown|fowner)\b[^\n]*?[=+][eip]*e",
     "binary with a dangerous file capability (getcap, effective flag set)", "e.g. python3 -c 'import os;os.setuid(0);os.system(\"/bin/sh\")' for cap_setuid; GTFOBins -> Capabilities", "18.5")
rule("cmdline-creds", "any", "Credentials", 3, r"(?i)sshpass\s+-p\s*\S+|mysql\b[^\n]*\s-p\S+|--password[= ]\S+|curl\b[^\n]*\s-u\s*\S+:\S+|smbclient\b[^\n]*%\S+|net use\b[^\n]*/user:|echo\s+\S+\s*\|\s*(?:sudo -S|su\b)|psexec\S*\s[^\n]*-p\s*\S+",
     "password on a command line (cron / process / history)", "reuse it: su <user>, ssh <user>@host, root, other services; check who the cron runs as", "18.2")
rule("aws-iam", "any", "Containers/Cloud", 3, r"\"(?:AccessKeyId|SecretAccessKey|Token)\"\s*:\s*\"", "temporary cloud IAM credentials from metadata",
     "export AWS_ACCESS_KEY_ID/SECRET/SESSION_TOKEN; aws sts get-caller-identity; enumerate S3/IAM (expires soon)")
rule("sudo-chroot", "linux", "Sudo", 3, r"(?i)CVE-2025-32463\s+upstream candidate|CVE-2021-3156\s+upstream candidate", "sudo version inside a local-root CVE range (default config, no sudoers rule needed)",
     "check exact version (sudo -V); chroot bug: sudo -R <dir> with fake nsswitch.conf + malicious libnss; Baron Samedit: sudoedit -s", "18.4", sec="sudo")
rule("yes-answer", "linux", "Writable/Perms", 3, r"(?i)(?:writable|can i|container|docker|sudo|passwordless|nopasswd|privileged).{0,512}?\.{3,}\s*(?:yes|true)\b",
     "a linPEAS yes/no check came back YES", "read that sub-check's section")
rule("cron-wild", "any", "Cron/Tasks", 2, r"(?i)\b(?:tar|rsync|chown|chmod|zip|7z)\b[^#\n]*\s\*", "wildcard in scheduled command",
     "create files named like flags: --checkpoint=1 / --checkpoint-action=exec=sh x.sh", "18.2")
rule("cron-userdir", "any", "Cron/Tasks", 2, r"(?i)(?:^|\s)(?:/tmp|/dev/shm|/var/tmp|/home/\S+|/var/www/\S*|/opt/\S*)/\S+\.(?:sh|py|pl|rb)\b",
     "scheduled job runs script from a commonly writable location", "ls -l the script + parent dir; append reverse shell; confirm with pspy", "18.2", sec=r"cron|timer|systemd")
rule("cron-line", "linux", "Cron/Tasks", 1, r"^\s*[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+[\d*/,-]+\s+\S", "cron entry", "who runs it, what path (relative? writable? PATH hijack?)", "18.2", sec="cron")
rule("writable-generic", "any", "Writable/Perms", 1, r"(?i)\bwritable\b|\bwriteable\b|world[- ]writable|you (?:can|have) write", "something is writable", "who consumes it with higher privilege?")
rule("writable-crit-file", "linux", "Writable/Perms", 3, r"-[r-][w-][x-][r-][w-][x-][r-]w[x-]\s.{0,512}?/etc/(?:passwd|shadow|sudoers|crontab|ld\.so\.preload|cron\.d/\S*|sudoers\.d/\S*)",
     "world-writable critical /etc file", "passwd: add uid 0 user (openssl passwd -1); sudoers: add NOPASSWD", "18.5")
rule("shadow-readable", "linux", "Credentials", 3, r"-[r-][w-][x-][r-][w-][x-]r[w-][x-]\s.{0,512}?\s/etc/shadow\b", "/etc/shadow world-readable", "unshadow + john/hashcat -m 1800", "18.5")
rule("shadow-read-check", "linux", "Credentials", 3, r"(?i)can i read shadow files\?.*?\b[a-z_][\w.-]*:[^:\s]*:\d*:",
     "linPEAS read /etc/shadow (or a shadow file) as this user", "unshadow + john/hashcat -m 1800 (sha512crypt) / -m 7400 (sha256crypt)", "18.5")
rule("writable-root-exe", "linux", "Writable/Perms", 2, r"^\s*-\S{9}\s+\d+\s+root\s+\S+\s.*\s/\S+",
     "root-owned file you can modify", "who runs it as root? (cron, service, sudo rule) -> append a payload", "18.2",
     sec=r"writable root-owned|root-owned.*(?:modify|writ)")
rule("sysd-writable", "linux", "Services", 3, r"(?i)(?:writable|writeable).{0,512}?\.(?:service|timer|socket)\b|\.(?:service|timer|socket)\b.{0,512}?(?:writable|writeable)",
     "writable systemd unit", "edit ExecStart -> payload; systemctl daemon-reload + restart if allowed, else wait for reboot/timer", "18.2")
rule("path-writable", "linux", "Writable/Perms", 2, r"(?i)(?:writable|writeable).{0,512}?\bPATH\b|\bPATH\b.{0,512}?(?:writable|writeable)|PATH=[^\n]*(?:^|[=:])(?:\.|)(?::|$)",
     "writable / dot / empty entry in PATH", "drop a same-named binary ahead of the real one used by a root script/SUID", "18.3")
rule("hash", "any", "Credentials", 3, r"\$(?:1|2[abxy]|5|6|y)\$[./A-Za-z0-9$,=]{20,}", "password hash", "john / hashcat (-m 1800 sha512crypt, 500 md5crypt, 3200 bcrypt, 1500 des)", "18.5")
rule("passwd-hash", "linux", "Credentials", 3, r"^[a-z_][\w.-]*:(?!x:|\*:|!:|!!:|:)[^:\s]{8,}:\d+:\d+:", "hash stored inside /etc/passwd (or shadow line)", "crack it, or just overwrite if writable", "18.5")
rule("privkey", "any", "Credentials", 3, r"-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----", "private key material", "chmod 600; ssh -i; ssh2john if encrypted; try on every user/host", "18.5")
rule("ssh-files", "linux", "Credentials", 2, r"(?i)\b(?:id_(?:rsa|dsa|ecdsa|ed25519)|authorized_keys)\b|\.pem\b|\.ppk\b|\.kdbx\b", "ssh keys / key stores", "readable id_rsa of another user? writable authorized_keys?", "18.5")
rule("shadow-backup", "linux", "Credentials", 3, r"(?i)\b(?:shadow|passwd)[-._](?:bak|old|backup|save|orig|copy|dump)\b",
     "backup of /etc/shadow (or /etc/passwd)", "often world-readable when /etc/shadow is not: unshadow + john/hashcat -m 1800 for the root hash", "18.5")
rule("cred-files", "linux", "Credentials", 2, r"(?i)" + CRED_FILES, "known credential-bearing file", "cat it; reuse creds for su/ssh/db", "18.5")
rule("pass-assign", "any", "Credentials", 1, r"(?i)(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|token|auth[_-]?key)\s*[\"']?\s*[=:]\s*[\"']?[^\s\"',;]{3,}", "password-ish assignment", "try on su/ssh/services; spray against other users")
rule("url-creds", "any", "Credentials", 2, r"(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@[\w.-]+", "credentials embedded in URL", "reuse against the host and others")
rule("aws", "any", "Credentials", 3, r"\bAKIA[0-9A-Z]{16}\b|aws_secret_access_key", "AWS key material", "aws sts get-caller-identity")
rule("history", "linux", "Credentials", 1, r"(?i)\.(?:bash|zsh|mysql|psql|python|sh)_history|\.lesshst|\.viminfo", "shell/db history file", "grep -i 'pass\\|-p ' it", "18.5")
rule("grp-docker", "linux", "Containers/Cloud", 3, r"uid=\d+\([^)]{0,64}\)\s+gid=\d+\([^)]{0,64}\)\s+groups=\S{0,2048}?\b(?:docker|lxd|lxc|disk)\b", "member of root-equivalent group (docker/lxd/disk)",
     "docker run -v /:/mnt --rm -it alpine chroot /mnt sh ; lxd image import ; debugfs for disk", sec=r"my user|basic information|current user")
rule("grp-priv", "linux", "Users/Groups", 2, r"uid=\d+\((?!root\))[^)]{0,64}\)\s+gid=\d+\([^)]{0,64}\)\s+groups=\S{0,2048}?\b(?:sudo|wheel|adm|shadow|staff|root)\b", "privileged group membership", "sudo with found creds; adm = read logs; shadow = read hashes", sec=r"my user|basic information|current user")
rule("docker-sock", "linux", "Containers/Cloud", 2, r"(?i)docker\.sock", "docker socket", "writable/group-accessible? -> docker -H unix:///var/run/docker.sock run -v /:/mnt ...")
rule("priv-container", "linux", "Containers/Cloud", 3, r"(?i)CapEff:\s*0000003fffffffff|CapEff:\s*000001ffffffffff|privileged\s*(?:container)?\s*[:=]?\s*(?:true|yes)", "privileged container", "mount host disk / cgroup release_agent escape")
rule("container", "linux", "Containers/Cloud", 1, r"(?i)(?:you are|this is|inside)\s+(?:a\s+)?(?:docker|container|lxc|kubernetes)|/\.dockerenv", "container context", "escape vs. host privesc - decide which you need")
rule("cloud-meta", "linux", "Containers/Cloud", 1, r"(?i)169\.254\.169\.254|metadata\.google|gcloud\b", "cloud metadata / tooling present", "curl metadata endpoint for role creds")
rule("nfs-norootsquash", "linux", "Mounts/NFS", 3, r"no_root_squash", "NFS export with no_root_squash", "mount from attacker as root; drop SUID bash / binary", "18.3")
rule("sshd-rootlogin", "linux", "Users/Groups", 1, r"(?i)^\s*PermitRootLogin\s+(?:yes|without-password|prohibit-password)", "root ssh login possible", "reuse root creds / keys")

# ---- Windows
rule("tok-impersonate", "windows", "Token Privileges", 3, r"\b(?:SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege)\b", "impersonation privilege (listed Disabled is still usable)",
     "potato family: PrintSpoofer / GodPotato / JuicyPotatoNG / SigmaPotato; pick by OS build", "17.4")
rule("tok-backup", "windows", "Token Privileges", 3, r"\b(?:SeBackupPrivilege|SeRestorePrivilege)\b", "bypasses file ACLs",
     "reg save HKLM\\SAM / SYSTEM -> secretsdump; robocopy /b; diskshadow for ntds.dit on DC", "17.4")
rule("tok-other", "windows", "Token Privileges", 3, r"\b(?:SeDebugPrivilege|SeTakeOwnershipPrivilege|SeLoadDriverPrivilege|SeTcbPrivilege|SeCreateTokenPrivilege)\b",
     "powerful token privilege", "Debug: dump LSASS / inject SYSTEM proc; TakeOwnership: takeown+icacls; LoadDriver: Capcom.sys / EoPLoadDriver", "17.4")
# winPEAS noise seen on a real Server 2022 run (ms01): colour-red lines that are not leads.
# sev 0 = "demote": the line is capped at MED and no other rule on it counts.
rule("win-fp-pathinj-none", "windows", "Services", 0, r"Folder:\s*None\s*\(PATH Injection\)",
     "autorun with no folder: nothing to hijack")
rule("win-fp-defaultlayouts", "windows", "Files", 0, r"(?i)\\Shell\\DefaultLayouts\.xml:",
     "stock Start-menu layout file matched a token regex")
rule("win-fp-negated", "windows", "Uncategorized", 0,
     r"(?i)\bnot present\b|\bat or above Microsoft's fixed\b|\bcondition is not confirmed\b",
     "winPEAS reports the condition as absent")
rule("peas-banner", "any", "Uncategorized", 0,
     r"(?i)hacktricks|SirBroccoli|Respect on HTB|Follow on Twitter|Learn Cloud Hacking|Linux PE & Hardening",
     "PEAS advert/credits box, not host data")
rule("win-custom-exe-home", "windows", "Files", 2,
     r'(?i)"C:\\Users\\[^"\\]+\\(?:[^"\\]+\\){0,8}(?![^"\\]*peas)[^"\\]{1,128}\.exe"',
     "non-standard executable in a user folder",
     "custom binary: strings / reverse it for creds or a privileged helper; check if a service/task runs it",
     sec=r"executable files in non-default folders")
rule("tok-vol", "windows", "Token Privileges", 2, r"\bSeManageVolumePrivilege\b", "SeManageVolume", "SeManageVolumeExploit -> write under System32")
rule("grp-win", "windows", "Users/Groups", 1, r"(?i)\b(?:Backup Operators|Server Operators|Account Operators|Print Operators|DnsAdmins|Hyper-V Administrators|Event Log Readers|Group Policy Creator Owners|Domain Admins|Enterprise Admins|Remote Management Users)\b",
     "interesting group name", "Backup Ops->SAM/NTDS; Server/Print Ops->service/driver abuse; DnsAdmins->dll load on DC", "17.4")
rule("aie", "windows", "Policy/Registry", 3, r"(?i)AlwaysInstallElevated[^\n]*?(?:\b1\b|0x0*1\b|enabled|true)", "AlwaysInstallElevated on -> any .msi runs as SYSTEM",
     "msfvenom -f msi / msiexec /quiet /qn /i x.msi (need BOTH HKLM and HKCU = 1)", "17.3")
rule("unquoted", "windows", "Services", 3, r"(?i)No quotes and Space detected|unquoted service path", "unquoted service path",
     "write perms on any space-split prefix dir? drop C:\\Program.exe etc.; needs service (re)start", "17.2")
rule("win-weakperm", "windows", "Writable/Perms", 2,
     r"[\[(](?:AllAccess|FullControl|GenericAll|GenericWrite|WriteData(?:/CreateFiles)?|AppendData(?:/CreateDirectories)?|WriteDAC|WriteOwner|ChangeConfig|Modify|ChangePermissions|TakeOwnership|Write|Delete)[^\])]*[\])]",
     "low-priv principal has write-ish rights", "who executes/loads this with higher privilege? service bin/registry, task, autorun, PATH dir", "17.2",
     sec=r"service|binary|path|dll|registry|task|autorun|application", sev_sec=3)
rule("win-dll", "windows", "Services", 3, r"(?i)Possible DLL Hijack|DLL Hijacking", "DLL hijack candidate", "Procmon NAME NOT FOUND for the dll; plant in writable dir early in search order", "17.2")
rule("win-canrestart", "windows", "Services", 2, r"(?i)\b(?:CanRestart|Can restart|CanStart)\s*[:=]?\s*True", "you can (re)start the service", "pair with writable binary/config; sc stop/start", "17.2")
rule("autologon-pw", "windows", "Credentials", 3, r"(?i)DefaultPassword\s*[:=]\s*[^\s]+", "plaintext autologon password", "runas / winrm / psexec with it")
rule("autologon", "windows", "Credentials", 1, r"(?i)AutoAdminLogon|DefaultUserName|DefaultDomainName", "autologon config", "check DefaultPassword value")
rule("credman", "windows", "Credentials", 2, r"(?i)Target:\s*(?:Domain|LegacyGeneric):", "stored credential (cmdkey)", "runas /savecred /user:<u> cmd.exe", "17.1")
rule("win-credfiles", "windows", "Credentials", 2, r"(?i)" + WIN_FILES, "credential-bearing file/app", "read it; decrypt (e.g. gpp-decrypt for cpassword)")
rule("cpassword", "windows", "Credentials", 3, r"(?i)cpassword\s*[=:\"]", "GPP password", "gpp-decrypt <hash>")
rule("sam-backup", "windows", "Credentials", 3, r"(?i)\\(?:repair|config\\regback|system32\\config)\\(?:sam|system|security)\b|\b(?:sam|system)\.(?:bak|old|save)\b",
     "SAM/SYSTEM copy reachable", "secretsdump -sam SAM -system SYSTEM LOCAL; pypykatz; check shadow copies (vssadmin list shadows)")
rule("ntlm", "windows", "Credentials", 3, r"\b[a-fA-F0-9]{32}:[a-fA-F0-9]{32}\b", "LM:NT hash pair", "pass-the-hash: evil-winrm -H / psexec.py -hashes")
rule("uac", "windows", "Policy/Registry", 2, r"(?i)(?:EnableLUA|ConsentPromptBehaviorAdmin|FilterAdministratorToken)\s*[:=]?\s*(?:0x0*)?0\b|LocalAccountTokenFilterPolicy\s*[:=]?\s*(?:0x0*)?1\b",
     "weak UAC setting", "remote local-admin PtH works / elevation w/o prompt; fodhelper-style bypass")
rule("wdigest", "windows", "Policy/Registry", 2, r"(?i)UseLogonCredential\s*[:=]?\s*(?:0x0*)?1\b", "WDigest caches plaintext creds", "needs admin: mimikatz sekurlsa::wdigest")
rule("av", "windows", "Policy/Registry", 1, r"(?i)\b(?:Windows Defender|antivirus|AppLocker|ConstrainedLanguage)\b", "defences present", "shape payloads (AMSI, applocker bypass dirs)")
rule("win-os", "windows", "OS/Kernel/Exploits", 1, r"(?i)\b(?:OS Name|OS Version|BuildNumber|Build Number|System Type)\s*[:=]\s*\S", "OS fingerprint", "match build vs potato / kernel exploit ranges (wesng / Watson)", "17.1", sec=r"basic|system|os\b")
rule("task-priv", "windows", "Cron/Tasks", 1, r"(?i)Run As User\s*:\s*(?:SYSTEM|NT AUTHORITY\\SYSTEM|Administrator)", "task runs privileged", "can you write the task binary / its dir?", "17.3")
rule("domain", "windows", "Users/Groups", 1, r"(?i)Domain Controller|PartOfDomain\s*[:=]\s*True|Domain joined", "AD context", "bloodhound/ADPEAS next")
rule("loopback-listen", "any", "Network", 1, r"(?i)(?:127\.0\.0\.1|\[?::1\]?)[: ]+\d{2,5}\b.*listen|listen.*127\.0\.0\.1:\d+", "service reachable only from the box", "tunnel it: ligolo/chisel/ssh -L, then poke it", "19.2")

def mk_cat_table(items):
    return [(re.compile(rx, re.I), cat) for rx, cat in items]
SEC_LINUX = mk_cat_table([
    (r"sudo", "Sudo"), (r"suid|sgid|setuid", "SUID/SGID"), (r"capabilit", "Capabilities"),
    (r"cron|timer|\bat jobs|anacron", "Cron/Tasks"), (r"systemd|service|init\.d|socket|d-bus|dbus", "Services"),
    (r"exploit|kernel|cve|vulnerab|operative|sudo version|dmesg", "OS/Kernel/Exploits"),
    (r"docker|container|lxc|lxd|kubernetes|cgroup|cloud|aws|gcp|azure", "Containers/Cloud"),
    (r"password|credential|secret|hash|shadow|passwd|ssh|history|token|\.git|private key|keyring", "Credentials"),
    (r"writable|permission|ld\.so|\bpath\b|world", "Writable/Perms"), (r"nfs|mount|fstab|filesystem|disk", "Mounts/NFS"),
    (r"network|port|listen|interface|dns|iptables|tcp|route|arp|hosts|sniff|wifi", "Network"),
    (r"user|group|login|su\b|who|superuser", "Users/Groups"), (r"process|\bps\b|pspy|memory|gdb", "Processes/Software"),
    (r"software|package|installed|apache|nginx|mysql|php|python|compiler|binaries|database", "Processes/Software"),
    (r"protection|selinux|apparmor|aslr|environment|\benv\b", "Policy/Registry"),
    (r"file|hidden|backup|log|mail|home|var", "Files")])
SEC_WIN = mk_cat_table([
    (r"token|privilege|whoami", "Token Privileges"), (r"path folders|dll hijack", "Writable/Perms"),
    (r"service", "Services"), (r"scheduled|task|autorun|startup|run key|logon", "Cron/Tasks"),
    (r"alwaysinstall|uac|lsa|wdigest|applocker|powershell settings|credential guard|laps|audit|wef|defender|\bav\b|antivirus|registry", "Policy/Registry"),
    (r"credential|password|cached|autologon|saved|putty|ssh|vnc|cloud|unattend|\bsam\b|gpp|appcmd|vault|rdp|history|clipboard|browser|wifi|dpapi|kerberos|ticket", "Credentials"),
    (r"user|group|logged|session|domain", "Users/Groups"), (r"network|port|firewall|share|host file|ifaces|dns|arp|route|listening", "Network"),
    (r"update|patch|hotfix|basic system|\bos\b|kernel|exploit|cve|vulnerab", "OS/Kernel/Exploits"),
    (r"application|software|installed|driver|process", "Processes/Software"), (r"file|interesting", "Files")])

# ----------------------------------------------------------------------------
# model
# ----------------------------------------------------------------------------
class Line:
    __slots__ = ("no", "raw", "clean", "color_sev", "sev", "cat", "hl", "has_ansi", "notes", "tags", "header", "sec", "rule_id", "hit_at")
class Section:
    def __init__(self, sid, title, chapter, kind="check"):
        self.id, self.title, self.chapter, self.kind = sid, title, chapter, kind
        self.lines = []; self.header = None; self.cat = "Uncategorized"
class Model:
    pass

def restore_esc(text):
    if "\x1b" in text: return text
    if len(re.findall(r"\[(?:\d{1,3};?)+m", text)) >= 5:
        return re.sub(r"(?<!\x1b)\[((?:\d{1,3};?)+)m", "\x1b[\\1m", text)
    return text

def open_private(path):
    """text-mode writer, file created 0600: reports hold harvested creds/keys from the target"""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        if hasattr(os, "fchmod"): os.fchmod(fd, 0o600)
    except OSError:
        pass
    return io.open(fd, "w", encoding="utf-8")

def read_input(path, encoding=None):
    if path == "-":
        data = sys.stdin.buffer.read()
    else:
        with open(path, "rb") as f: data = f.read()
    if encoding: return data.decode(encoding, "replace")
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"): return data.decode("utf-16", "replace")   # PowerShell '>' output
    if data[:3] == b"\xef\xbb\xbf": data = data[3:]
    if len(data) > 4 and data[1:2] == b"\x00" and data[3:4] == b"\x00": return data.decode("utf-16-le", "replace")
    try: return data.decode("utf-8")
    except UnicodeDecodeError: return data.decode("utf-8", "replace")

def json_to_text(obj):
    """peas2json -> pseudo raw text (re-synthesises ANSI from the colour map when raw_text is absent)."""
    out = []
    def line_text(l):
        if isinstance(l, str): return l
        if not isinstance(l, dict): return str(l)
        if l.get("raw_text"): return l["raw_text"]
        t = l.get("clean_text", "")
        cols = l.get("colors") or {}
        keys = {k.lower().replace("_", "").replace("/", "").replace(" ", ""): v for k, v in cols.items() if v}
        if any("red" in k and "yellow" in k for k in keys): return "\x1b[1;31;103m" + t + "\x1b[0m"
        if any(k == "red" for k in keys): return "\x1b[1;31m" + t + "\x1b[0m"
        if any(k == "yellow" for k in keys): return "\x1b[1;33m" + t + "\x1b[0m"
        return t
    def walk(name, node):
        if not isinstance(node, dict): return
        if "lines" in node or "sections" in node:
            out.append("╔══════════╣ " + name)
            for l in node.get("lines") or []: out.append(line_text(l))
            for k, v in (node.get("sections") or {}).items(): walk(k, v)
    root = obj
    if isinstance(root, dict) and len(root) == 1 and isinstance(next(iter(root.values())), dict): root = next(iter(root.values()))
    for chap, node in root.items():
        out.append("═══════════╣ %s ╠═══════════" % chap)
        walk(chap, node)
    return "\n".join(out)

def detect_mode(text):
    t = text[:3_000_000]
    lin = 50 * bool(re.search(r"(?i)linpeas", t)); win = 50 * bool(re.search(r"(?i)winpeas", t))
    for rx, w in ((r"/etc/passwd|/usr/bin/|uid=\d+\(|sudo -l|crontab|/proc/|systemd", 1), (r"SUID|SGID|\bgetcap\b|/etc/shadow", 2)): lin += w * min(20, len(re.findall(rx, t)))
    for rx, w in ((r"[A-Za-z]:\\|NT AUTHORITY|HKLM|BUILTIN\\|Program Files|\.exe\b", 1), (r"SeImpersonate|SeDebug|\bSID\b|Get-|AppLocker", 3)): win += w * min(20, len(re.findall(rx, t)))
    return "windows" if win > lin else "linux"

def parse(text, mode):
    text = restore_esc(text)
    raws = text.split("\n")
    if raws and raws[-1] == "": raws.pop()
    raws = [r[:-1] if r.endswith("\r") else r for r in raws]
    parsed = []
    for r in raws:
        r = r.replace("\r", "")
        clean, csev, hl, has = analyze(r); parsed.append((r, clean, csev, hl, has))
    m = Model(); m.mode = mode; m.sections = []; m.lines = []
    cat_table = SEC_LINUX if mode == "linux" else SEC_WIN
    rules = [x for x in R if x["os"] in ("any", mode)]
    sec = Section(0, "(preamble: before first section)", "", "preamble"); m.sections.append(sec)
    chapter = ""; n = len(parsed)
    have_headers = any(HDR_RE.match(p[1][:MAX_MATCH_LEN]) for p in parsed)
    for i, (raw, clean, csev, hl, has) in enumerate(parsed):
        L = Line(); L.no = i + 1; L.raw = raw; L.clean = clean; L.hl = hl; L.has_ansi = has
        L.notes = []; L.tags = []; L.header = False; L.cat = None; L.rule_id = None; L.hit_at = None
        hm = HDR_RE.match(clean[:MAX_MATCH_LEN]); cm = CHAP_RE.match(clean[:MAX_MATCH_LEN])
        nxt = parsed[i + 1][1][:MAX_MATCH_LEN] if i + 1 < n else ""
        if hm:
            sec = Section(len(m.sections), hm.group(1).strip() or "(untitled)", chapter); m.sections.append(sec); L.header = True; sec.header = L
        elif cm or (BOXTOP_RE.match(clean) and CHAP_RE.match(nxt)):
            if cm: chapter = cm.group(1).strip()
            else: chapter = CHAP_RE.match(nxt).group(1).strip()
            sec = Section(len(m.sections), chapter, chapter, "chapter"); m.sections.append(sec)
        L.sec = sec; sec.lines.append(L); m.lines.append(L)
        L.sev = 0 if (L.header or LEGEND_RE.match(clean) or (have_headers and sec.kind == "preamble")) else csev
        L.color_sev = L.sev
    for s in m.sections:
        s.cat = "Uncategorized"
        for rx, c in cat_table:
            if rx.search(s.title): s.cat = c; break
    # rules
    for L in m.lines:
        L.cat = L.sec.cat
        if L.header or LEGEND_RE.match(L.clean) or not L.clean.strip(): continue
        t = L.clean
        if LINK_RE.match(t): L.sev = 0; L.tags.append("link"); continue                       # reference URLs, never findings
        if TITLE_RE.match(t) and not re.search(r"\.{3,}", t): L.sev = min(L.sev, 1); L.tags.append("check-title"); continue
        if NOISE_RE.search(t): L.sev = 0; L.tags.append("noise"); continue
        if L.sec.cat == "Capabilities" and STD_CAP_RE.search(t): L.sev = min(L.sev, 1); L.tags.append("stock-cap"); continue
        if CAPSET_RE.match(t):                                                                 # process cap sets are not file caps
            L.sev = 1 if re.match(r"\s*CapEff:\s*0x0*[1-9a-fA-F]", t) else 0
            L.cat = "Capabilities"; L.tags.append("capset"); continue
        best = (0, None); hits = []
        mt = L.clean if len(L.clean) <= MAX_MATCH_LEN else L.clean[:MAX_MATCH_LEN]   # bound regex cost on huge lines (line itself is kept)
        for r in rules:
            if not r["rx"].search(mt): continue
            if r["sec"] and not r["sec"].search(L.sec.title):
                continue
            sv = r["sev"]
            if r["sev_sec"] and r["sec"] is None: pass
            if r["sev_sec"] and r["sec"] is not None: sv = r["sev_sec"]
            hits.append((sv, r))
        for r in rules:                       # sev_sec rules without sec restriction use the section as a booster, not a gate
            pass
        if mode == "linux": hits += special_linux(L)
        for sv, r in hits:
            L.tags.append(r["id"] if isinstance(r, dict) else r[0])
            if sv > best[0]: best = (sv, r)
        if NEG_RE.search(t): hits = [h for h in hits if not (isinstance(h[1], dict) and h[1]["id"] in ("cve-any", "kernel-exploits"))]
        if any(sv == 0 for sv, _ in hits):                                                    # stock binary etc: demote
            L.sev = min(L.sev, 1); hits = []
        if not hits and KWNOISE_SEC.search(L.sec.title): L.sev = min(L.sev, 1)                 # keyword-highlight noise
        if not hits and NEG_RE.search(t): L.sev = min(L.sev, 1)
        if hits:
            hits.sort(key=lambda h: -h[0])
            top0 = max(h[0] for h in hits)
            for sv, r in [h for h in hits if h[0] == top0][:3]:
                if isinstance(r, dict): L.notes.append((r["why"], r["hint"], r["ref"]))
                else: L.notes.append((r[1], r[2], r[3]))
            top = max(h[0] for h in hits)
            L.sev = max(L.sev, top)
            if top >= 1:
                tr = best[1]; L.cat = tr["cat"] if isinstance(tr, dict) else tr[4]
                L.rule_id = tr["id"] if isinstance(tr, dict) else tr[0]
                if isinstance(tr, dict):
                    hm = tr["rx"].search(mt)
                    if hm: L.hit_at = hm.start()
        elif L.color_sev >= 2:
            # severity here rests on linPEAS's own colour call alone — no rule in this tool corroborates it.
            # flag that explicitly instead of taking the colour at face value.
            L.tags.append("color-only"); L.rule_id = "color-only"
            L.notes.append(("linPEAS coloured this %s; no rule here backs that up" % SEV_NAME[L.color_sev],
                             "colour isn't always right — read the line yourself before trusting it", ""))
    if mode == "linux": correlate_cron_writable(m)
    return m

_LS_OTHER_WRITABLE = re.compile(r"^\s*-[r-][w-][xsS-][r-][w-][xsS-][r-]w[xtT-]\S*\s+\d+\s+\S+\s+\S+\s.*?(/\S+)\s*$")
_CRON_CMD_PATHS = re.compile(r"(?<![\w.])(/[\w./+@-]+)")


def correlate_cron_writable(m):
    """Join two facts linPEAS prints far apart: a cron line running /some/script (cron section)
    and an `ls -l` of that script showing it world-writable (any section). Each alone is a
    lead; together they're a root code-execution primitive, so the cron line goes to CRIT."""
    writable = set()
    for L in m.lines:
        if L.header:
            continue
        hm = _LS_OTHER_WRITABLE.match(L.clean[:MAX_MATCH_LEN])
        if hm:
            writable.add(hm.group(1))
    if not writable:
        return
    for L in m.lines:
        if L.header or L.rule_id not in ("cron-line", "cron-userdir"):
            continue
        hits = [p for p in _CRON_CMD_PATHS.findall(L.clean[:MAX_MATCH_LEN]) if p in writable]
        if hits:
            L.sev = 3; L.rule_id = "cron-writable-script"; L.cat = "Cron/Tasks"; L.tags.append("cron-writable-script")
            L.notes.insert(0, ("scheduled job runs %s, which another line shows is world-writable" % hits[0],
                               "append a payload to %s and wait for the schedule (confirm the user with pspy)" % hits[0], "18.2"))


# A version suffix on a binary name hides both its GTFOBins match and the fact that a pinned
# version is often there precisely because it's a known-vulnerable build (classic: screen-4.5.0,
# exim-4.*, chkrootkit). Strip a trailing -<ver> / <ver> so `screen-4.5.0` -> `screen`.
_VERSUFFIX_RE = re.compile(r"[-_]?\d+(?:\.\d+)*[a-z]?$")
def _strip_ver(name):
    base = _VERSUFFIX_RE.sub("", name)
    return base if base and base != name else name

def special_linux(L):
    """SUID/SGID + sudo -l line parsing. returns [(sev, (id, why, hint, ref, cat))]"""
    out = []; t = L.clean; title = L.sec.title
    if re.search(r"suid|sgid|setuid", title, re.I) and (SUID_RE.search(t) or SGID_RE.search(t)):
        paths = re.findall(r"(/[\w./+@-]+)", t)
        if paths:
            paths = re.findall(r"(/[\w./+@-]+)", t.split("--->")[0]) or paths
            p = paths[-1]; b = os.path.basename(p); bv = _strip_ver(b)
            if b in STD_SUID and p.startswith(STD_DIRS): out.append((0, ("suid-stock", "", "", "", "SUID/SGID")))   # stock SUID binary
            elif b in GTFO: out.append((3, ("suid-gtfo", "SUID/SGID binary with a GTFOBins entry: " + b, "GTFOBins -> SUID section (try ./%s -p / file read / shell escape)" % b, "18.3", "SUID/SGID")))
            elif bv != b and bv in GTFO: out.append((3, ("suid-gtfo-ver", "version-named SUID binary (%s -> GTFOBins '%s'): a pinned version is often a known-vulnerable build" % (b, bv),
                "GTFOBins -> SUID for %s; also searchsploit %s (the version in the name)" % (bv, b), "18.3", "SUID/SGID")))
            elif b == "pkexec": out.append((2, ("suid-pkexec", "pkexec SUID", "polkit version -> PwnKit CVE-2021-4034 / CVE-2021-3560", "18.3", "SUID/SGID")))
            elif not p.startswith(STD_DIRS): out.append((2, ("suid-odd", "SUID/SGID outside standard dirs (custom binary?)", "strings/ltrace/strace; PATH hijack on relative calls; look for known vuln", "18.3", "SUID/SGID")))
            elif bv != b: out.append((2, ("suid-ver", "version-named SUID binary (%s): the version in the name is often a known-vulnerable build" % b, "searchsploit %s; strings it for the exact version" % b, "18.3", "SUID/SGID")))
            elif b not in STD_SUID: out.append((1, ("suid-unknown", "uncommon SUID/SGID binary in a standard dir", "compare with GTFOBins / distro default list", "18.3", "SUID/SGID")))
    if re.search(r"sudo", title, re.I):
        m = re.match(r"^\s*\(([^)]*)\)\s*((?:\w+:\s*)*)(.*)$", t)
        if m:
            out.append((2, ("sudo-rule", "sudo rule available to you", "can this exact command be abused? GTFOBins sudo; writable script?", "18.4", "Sudo")))
            for tok in re.findall(r"/[\w./+-]+", m.group(3)):
                b = os.path.basename(tok); bv = _strip_ver(b)
                if b in GTFO: out.append((3, ("sudo-gtfo", "sudo-allowed binary with GTFOBins entry: " + b, "GTFOBins -> Sudo section for " + b, "18.4", "Sudo")))
                elif bv != b and bv in GTFO: out.append((3, ("sudo-gtfo-ver", "sudo-allowed version-named binary (%s -> GTFOBins '%s')" % (b, bv), "GTFOBins -> Sudo for %s; searchsploit %s" % (bv, b), "18.4", "Sudo")))
    return out

# ----------------------------------------------------------------------------
# rendering
# ----------------------------------------------------------------------------
C = dict(reset="\x1b[0m", dim="\x1b[2m", bold="\x1b[1m", crit="\x1b[1;97;41m", high="\x1b[1;31m", med="\x1b[1;33m",
         info="\x1b[90m", cat="\x1b[1;96m", sec="\x1b[1;32m", ok="\x1b[32m", warn="\x1b[1;33m")
class Opts: pass
def order_of(m):
    return CAT_ORDER_WIN if m.mode == "windows" else CAT_ORDER
MAXW = 200                       # display truncation for levels 1-3 only (level 4 = verbatim)
AUTO_CTX_MAX = 8                 # smart-context cap each direction (see smart_span)
TABLE_TEXT_W = 78                # TEXT column cap in the table views

def vislen(s):
    return len(ANSI_ANY.sub("", s)) if "\x1b" in s else len(s)

def print_table(sink, headers, rows, color, indent="  "):
    """A real table: header row, a rule, then one row per record. `rows` cells may already
    carry ANSI colour codes (e.g. a coloured SEV cell) - width is measured on visible chars."""
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    widths = [vislen(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r): widths[i] = max(widths[i], vislen(c))
    def fmt(cells, bold=False):
        parts = [c + " " * max(0, widths[i] - vislen(c)) for i, c in enumerate(cells)]
        line = indent + " | ".join(parts).rstrip()
        return col("bold", line) if bold else line
    sink(fmt(headers, bold=True))
    sink(indent + "-+-".join("-" * w for w in widths))
    for r in rows: sink(fmt(r))

# ----------------------------------------------------------------------------
# combo groups: categories that, by frequency across real boxes, tend to chain
# together into one win (or are each independently decisive). Used only to
# group the *quick-wins* view - the detailed per-category FINDINGS view (-v/
# -vv/-a) is unchanged and still breaks things out by the finer CAT_ORDER.
# ----------------------------------------------------------------------------
COMBOS_LINUX = [
    ("Direct privesc primitive (sudo / SUID / capabilities)", ["Sudo", "SUID/SGID", "Capabilities"]),
    ("Credential reuse (found creds -> su / ssh / service)", ["Credentials"]),
    ("Writable execution path (cron / service / PATH)", ["Cron/Tasks", "Writable/Perms", "Services"]),
    ("Container / cloud escape", ["Containers/Cloud"]),
    ("Interesting group membership", ["Users/Groups"]),
    ("Network pivot / NFS", ["Network", "Mounts/NFS"]),
    ("Kernel / version exploit (last resort)", ["OS/Kernel/Exploits"]),
    ("Other", ["Policy/Registry", "Token Privileges", "Processes/Software", "Files", "Uncategorized"]),
]
COMBOS_WINDOWS = [
    ("Token privilege abuse (potato family)", ["Token Privileges"]),
    ("Credential reuse (found creds -> runas / psexec / evil-winrm)", ["Credentials"]),
    ("Service / scheduled-task / path misconfig", ["Services", "Writable/Perms", "Cron/Tasks"]),
    ("Policy misconfig (AlwaysInstallElevated / UAC / WDigest)", ["Policy/Registry"]),
    ("Interesting group membership", ["Users/Groups"]),
    ("Network pivot", ["Network", "Mounts/NFS"]),
    ("Kernel / version exploit (last resort)", ["OS/Kernel/Exploits"]),
    ("Other", ["Sudo", "SUID/SGID", "Capabilities", "Containers/Cloud", "Processes/Software", "Files", "Uncategorized"]),
]
_COMBO_CACHE = {}
def combos_of(mode):
    return COMBOS_WINDOWS if mode == "windows" else COMBOS_LINUX
def combo_order(mode):
    return [name for name, _ in combos_of(mode)]
def combo_of(cat, mode):
    key = (cat, mode)
    if key not in _COMBO_CACHE:
        _COMBO_CACHE[key] = next((name for name, cats in combos_of(mode) if cat in cats), "Other")
    return _COMBO_CACHE[key]

def smart_span(i, sec_lines):
    """Index range [lo, hi] of the contiguous non-blank block around sec_lines[i], capped at
    AUTO_CTX_MAX each way. A blank line is treated as the natural boundary of a PEAS sub-block
    (e.g. one netstat/SUID/process listing) - that's "the rest of the flagged portion", not
    the whole section."""
    lo = hi = i
    while lo > 0 and i - lo < AUTO_CTX_MAX and sec_lines[lo - 1].clean.strip() and not sec_lines[lo - 1].header:
        lo -= 1
    while hi < len(sec_lines) - 1 and hi - i < AUTO_CTX_MAX and sec_lines[hi + 1].clean.strip() and not sec_lines[hi + 1].header:
        hi += 1
    return lo, hi

def make_filters(o):
    f = []
    if o.cat:
        wanted = [c.strip().lower() for part in o.cat for c in part.split(",") if c.strip()]
        f.append(lambda L: any(w in L.cat.lower() for w in wanted))
    if o.section:
        rx = re.compile(o.section, re.I); f.append(lambda L: bool(rx.search(L.sec.title) or rx.search(L.sec.chapter)))
    if o.grep:
        rx = re.compile(o.grep, re.I); f.append(lambda L: bool(rx.search(L.clean)))
    return f

def render(m, o, level, color, sink, group_by="category"):
    """prints through sink(str). returns dict(printed=set(line numbers), context=int, hidden_level, hidden_filter).
    group_by="category": fine-grained CAT_ORDER grouping (used for the detailed -v/-vv/-a FINDINGS view).
    group_by="combo": coarser attack-path grouping (used for the QUICK WINS view, see COMBOS_* above)."""
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    key_fn = (lambda L: L.cat) if group_by == "category" else (lambda L: combo_of(L.cat, m.mode))
    cat_of = (lambda cat: cat) if group_by == "category" else (lambda cat: combo_of(cat, m.mode))
    group_order = order_of(m) if group_by == "category" else combo_order(m.mode)
    filters = make_filters(o); mn = LEVEL_MIN[level]
    printed = set(); ctx_count = 0; noted = set()
    def passes(L): return all(f(L) for f in filters)
    def is_shown(L): return (not L.header) and L.sev >= mn and passes(L)
    shown_by_sec = {s.id: [L for L in s.lines if is_shown(L)] for s in m.sections}
    def sev_badge(L):
        k = {3: "crit", 2: "high", 1: "med", 0: "info"}[L.sev]
        return col(k, "[%s]" % SEV_NAME[L.sev].ljust(4))
    def fmt(L, ctxline=False):
        text = L.clean.strip() if level < 4 else L.clean
        if level < 4 and len(text) > MAXW: text = text[:MAXW] + " …[+%d chars, full text: L%d / -a]" % (len(text) - MAXW, L.no)
        elif color and L.has_ansi and not ctxline and level == 4: text = safe_raw(L.raw) + C["reset"]
        if ctxline: return "  %s  %s  %s" % (col("dim", "L%-6d" % L.no), col("dim", "·   "), col("dim", L.clean))
        return "  L%-6d %s %s" % (L.no, sev_badge(L), text)
    def emit_notes(L):
        if o.no_notes or not L.notes: return
        for why, hint, ref in L.notes:
            if why in noted: continue
            noted.add(why)
            s = "      ↳ " + why + (" | try: " + hint if hint else "")
            sink(col("dim", s))
    def emit_lines(lines, sec_lines):
        nonlocal ctx_count
        want = {L.no for L in lines}; idx = {L.no: i for i, L in enumerate(sec_lines)}
        show = set(want)
        if o.context is not None:
            for L in lines:
                i = idx[L.no]
                for j in range(max(0, i - o.context), min(len(sec_lines), i + o.context + 1)):
                    if not sec_lines[j].header: show.add(sec_lines[j].no)
        elif level < 4:
            # smart auto-context (default, no -C given): pull in the rest of the same flagged
            # block - e.g. a red/orange hit in "Active Ports" also shows the other port lines
            # right around it, not just the one line - capped so one giant unbroken block
            # (no blank-line separators) can't flood the view. Explicit -C N overrides this.
            for L in lines:
                i = idx[L.no]; lo, hi = smart_span(i, sec_lines)
                for j in range(lo, hi + 1):
                    if not sec_lines[j].header: show.add(sec_lines[j].no)
        # frequency collapse: many *identical* lines are repetition noise (same cap set on every pid,
        # same line for every process...), not N separate findings. Only at levels 1-3 — -a/level 4
        # is always verbatim, one row per line, so nothing is ever lost, just de-flooded here.
        clusters = {}; skip = set()
        if level < 4:
            byclean = collections.OrderedDict()
            for L in lines: byclean.setdefault(L.clean.strip(), []).append(L)
            for grp in byclean.values():
                if len(grp) >= 3:
                    clusters[grp[0].no] = grp
                    skip.update(g.no for g in grp[1:])
        for L in sec_lines:
            if L.no not in show or L.no in skip: continue
            if L.no in want:
                if L.no in clusters:
                    grp = clusters[L.no]; rest = ",".join("L%d" % g.no for g in grp[1:6]) + (",…" if len(grp) > 6 else "")
                    sink(fmt(L) + col("dim", "   (×%d identical: %s)" % (len(grp), rest)))
                    printed.update(g.no for g in grp)
                else:
                    sink(fmt(L)); printed.add(L.no)
                emit_notes(L)
            else:
                sink(fmt(L, True)); ctx_count += 1
    def sec_head(s, extra=""):
        t = "  ▸ %s" % s.title + ("   (%s)" % s.chapter if s.chapter and s.chapter != s.title else "") + extra
        sink(col("sec", t))
        if s.header: printed.add(s.header.no)
    if o.view == "section":
        for s in m.sections:
            sh = shown_by_sec[s.id]
            if not sh and not (level == 4 and not filters and s.header): continue
            lbl = "  [%d/%d lines]" % (len(sh), len([L for L in s.lines if not L.header]))
            sec_head(s, lbl)
            emit_lines(sh, [L for L in s.lines])
            sink("")
    else:
        groups = collections.OrderedDict()   # group key (category or combo) -> sec.id -> lines
        for s in m.sections:
            for L in shown_by_sec[s.id]: groups.setdefault(key_fn(L), collections.OrderedDict()).setdefault(s.id, []).append(L)
            if level == 4 and not filters and s.header and not shown_by_sec[s.id]:
                groups.setdefault(cat_of(s.cat), collections.OrderedDict()).setdefault(s.id, [])
        def cat_key(c):
            mx = max([L.sev for sl in groups[c].values() for L in sl] or [0])
            return (-mx, group_order.index(c) if c in group_order else 99)
        sec_by_id = {s.id: s for s in m.sections}
        for c in sorted(groups, key=cat_key):
            tot = sum(len(sl) for sl in groups[c].values()); noted.clear()
            sink(col("cat", "━━ %s  (%d line%s)" % (c, tot, "" if tot == 1 else "s")))
            def sk(sid):
                sl = groups[c][sid]; return (-max([L.sev for L in sl] or [0]), sid)
            for sid in sorted(groups[c], key=sk):
                s = sec_by_id[sid]; sec_head(s)
                emit_lines(groups[c][sid], s.lines)
            sink("")
    # accounting
    hid_level = hid_filter = 0
    for s in m.sections:
        for L in s.lines:
            if L.header: continue
            if L.no in printed: continue
            if not passes(L): hid_filter += 1
            else: hid_level += 1
    return dict(printed=printed, context=ctx_count, hidden_level=hid_level, hidden_filter=hid_filter, shown_by_sec=shown_by_sec)

def verify_integrity(m, total):
    """structural + render round-trip check. returns (ok, msg)"""
    n_sec = sum(len(s.lines) for s in m.sections)
    if n_sec != total or [L.no for s in m.sections for L in s.lines] != list(range(1, total + 1)):
        return False, "section partition mismatch (%d vs %d)" % (n_sec, total)
    o = Opts(); o.cat = None; o.section = None; o.grep = None; o.context = 0; o.no_notes = True; o.view = "category"
    for view in ("category", "section"):
        o.view = view; buf = []
        r = render(m, o, 4, False, buf.append)
        got = set(r["printed"])
        if got != set(range(1, total + 1)):
            return False, "level-4 %s render is missing %d line(s), e.g. L%s" % (view, total - len(got), sorted(set(range(1, total + 1)) - got)[:5])
        text = "\n".join(buf)
        nums = [int(x) for x in re.findall(r"^  L(\d+)\s", text, re.M)]
        if len(nums) != len(set(nums)) and view == "category": return False, "duplicate line in level-4 render"
    return True, "level-4 render contains every input line (%d/%d), in both views" % (total, total)

def summary_table(m, o, color, sink, printed):
    """CHECKLIST: one line per attack-path combo (not raw category) - things that tend to chain
    together on real boxes are already counted together here. [!!] = quick win (CRIT) in that
    combo, [ ?] = only weaker leads, [ -] = nothing flagged at all (explicit, not silence)."""
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    cnt = collections.defaultdict(lambda: [0, 0, 0, 0])
    for L in m.lines:
        if not L.header: cnt[combo_of(L.cat, m.mode)][3 - L.sev] += 1
    for name in combo_order(m.mode):
        a = cnt[name]
        more = "  (+%d HIGH, %d MED leads)" % (a[1], a[2]) if (a[1] or a[2]) else ""
        if a[0]: sink(col("high", "  [!!] %-55s %d QUICK WIN%s%s" % (name, a[0], "" if a[0] == 1 else "S", more)))
        elif a[1] or a[2]: sink(col("med", "  [ ?] %-55s no quick win%s" % (name, more)))
        else: sink("  [ -] %-55s nothing flagged" % name)

def overview_table(m, color, sink):
    """Default view, PrivescCheck-style: ONE row per section (attack-path combo), always this
    compact regardless of -v - -v alone changes nothing here. Pick section(s) with -s/--sections
    (or --quick-wins) to drill into a real per-line table, with or without -v."""
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    cnt = collections.defaultdict(lambda: [0, 0, 0, 0])
    for L in m.lines:
        if not L.header: cnt[combo_of(L.cat, m.mode)][3 - L.sev] += 1
    rows = []; any_hit = False
    for i, name in enumerate(combo_order(m.mode), 1):
        a = cnt[name]
        if a[0]: any_hit = True; status = col("high", "QUICK WIN x%d" % a[0])
        elif a[1] or a[2]: status = col("med", "leads only")
        else: status = "clear"
        rows.append([str(i), name, str(a[0]) if a[0] else "-", "%d/%d" % (a[1], a[2]), status])
    print_table(sink, ["#", "SECTION", "CRIT", "HIGH/MED", "STATUS"], rows, color)
    return any_hit

def resolve_sections(tokens, mode):
    """-s/--sections values -> ordered list of combo names (1-based index, or case-insensitive
    substring match against the combo names for this mode)."""
    order = combo_order(mode); chosen = []
    for part in tokens or []:
        for tok in part.split(","):
            tok = tok.strip()
            if not tok: continue
            if tok.isdigit():
                i = int(tok) - 1
                if 0 <= i < len(order): chosen.append(order[i])
            else:
                chosen.extend(n for n in order if tok.lower() in n.lower())
    seen = set(); out = []
    for name in order:
        if name in chosen and name not in seen: seen.add(name); out.append(name)
    return out

def auto_quickwin_sections(m, level=1):
    """--quick-wins with no explicit -s: auto-pick whichever sections have a hit at the view's
    threshold (CRIT at the default level; HIGH when the log has no CRIT, see auto_level)."""
    mn = LEVEL_MIN[level]
    hit = {combo_of(L.cat, m.mode) for L in m.lines if not L.header and L.sev >= mn}
    return [n for n in combo_order(m.mode) if n in hit]

def lines_in_combos(m, names):
    cats = {c for n, cs in combos_of(m.mode) if n in names for c in cs}
    return [L for L in m.lines if not L.header and L.cat in cats]

def explicit_level(o):
    """True when the user picked the threshold (-l/-v/-a) instead of leaving it to the tool."""
    return bool(o.all or o.level or o.verbose)

def auto_level(level, explicit, scope_lines):
    """Default views start at CRIT. A log with no CRIT-tier line used to render as empty
    (winPEAS on a host without a one-shot privesc: hundreds of HIGH leads, zero rows shown).
    With no -l/-v/-a, drop to HIGH when the scope has no CRIT line, and say so."""
    if explicit or level != 1:
        return level, None
    if any(L.sev == 3 for L in scope_lines):
        return level, None
    if any(L.sev >= 2 for L in scope_lines):
        return 2, "no CRIT-tier hit here, so showing the HIGH-tier leads instead (-l 1 forces CRIT only)"
    return level, None

def view_label(o, level):
    if getattr(o, "deep_default", False): return "default full depth"
    if o.all: return "-a"
    if o.verbose: return "-" + "v" * o.verbose
    if o.level: return "-l %d" % o.level
    return "auto"

def clip_text(L, text, width=None):
    """Cap a row at `width` chars without hiding the part that made it a finding. The cut used
    to always keep the head, so evidence at the end of a long line (sudo Defaults
    "...use_pty, env_keep+=LD_PRELOAD") was replaced by "[-a for full text]". Keep a window
    around the rule match, or linPEAS's own highlight, when that sits past the cut."""
    width = width or TABLE_TEXT_W
    if len(text) <= width:
        return text
    focus = None
    lead = len(L.clean) - len(L.clean.lstrip())  # `text` is L.clean.strip()
    if L.hit_at is not None:
        focus = L.hit_at - lead
    elif L.hl:
        for frag in L.hl:
            pos = text.find(frag) if frag else -1
            if pos >= 0:
                focus = pos
                break
    if focus is None or focus < width - 20:
        return text[:width] + "…[-a for full text]"
    start = max(0, min(focus - 20, len(text) - width))
    return "…" + text[start:start + width] + ("…[-a for full text]" if start + width < len(text) else "")


def render_section(m, name, level, detail, color, sink):
    """One section (combo) as a real table: LINE | SEV | TEXT. Without `detail` (no -v): just
    the matching rows at `level`'s threshold, nothing else. With `detail` (-v/-vv/-vvv): adds
    the rest of each hit's flagged block (smart context) and the why/try notes underneath -
    the same information the old default view always dumped for everything, now scoped to only
    the section(s) you actually asked for."""
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    mn = LEVEL_MIN[level]
    cats = next(cs for n, cs in combos_of(m.mode) if n == name)
    sink(col("cat", "=== %s ===" % name))
    any_row = False
    all_matched, all_ctx = set(), set()
    for s in m.sections:
        matched = [L for L in s.lines if (not L.header) and L.cat in cats and L.sev >= mn]
        if not matched: continue
        any_row = True
        sec_lines = s.lines; idxmap = {L.no: i for i, L in enumerate(sec_lines)}
        show_no = {L.no for L in matched}
        if detail:
            for L in matched:
                lo, hi = smart_span(idxmap[L.no], sec_lines)
                for j in range(lo, hi + 1):
                    if not sec_lines[j].header: show_no.add(sec_lines[j].no)
        matched_no = {L.no for L in matched}
        all_matched |= matched_no; all_ctx |= show_no - matched_no
        rows = []
        for L in sec_lines:
            if L.no not in show_no: continue
            text = L.clean.strip()
            text = clip_text(L, text)
            if L.no in matched_no:
                sevcell = col({3: "crit", 2: "high", 1: "med", 0: "info"}[L.sev], SEV_NAME[L.sev])
            else:
                sevcell = col("dim", "ctx")
            rows.append([str(L.no), sevcell, text])
        sink("  -- %s --" % s.title)
        print_table(sink, ["LINE", "SEV", "TEXT"], rows, color, indent="    ")
        if detail:
            seen = set()
            for L in matched:
                for why, hint, ref in L.notes:
                    if why in seen: continue
                    seen.add(why)
                    sink(col("dim", "      ↳ " + why + (" | try: " + hint if hint else "")))
        sink("")
    if not any_row:
        sink("  nothing at this tier%s" % ("" if level == 4 else " - try -v for more") )
        sink("")
    return dict(any_row=any_row, matched=all_matched, context=all_ctx)

def toc(m, color, sink):
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    for s in m.sections:
        ls = [L for L in s.lines if not L.header]
        if not ls and not s.header: continue
        mx = max([L.sev for L in ls] or [0])
        k = {3: "crit", 2: "high", 1: "med", 0: "info"}[mx]
        first = s.header.no if s.header else (s.lines[0].no if s.lines else 0)
        sink("  L%-6d %s %-14s %4d lines  %s" % (first, col(k, "[%s]" % SEV_NAME[mx].ljust(4)), s.cat[:14], len(ls), s.title))

# ----------------------------------------------------------------------------
# shared finding schema (imhasin tool suite) - used by --format json/--json,
# --format markdown/--report, and --out-dir's findings.json / report.md.
# ----------------------------------------------------------------------------
SCHEMA_VERSION = "1.0"
TOOL_NAME = "peas-triage"
SEV_SCHEMA_NAME = {3: "critical", 2: "high", 1: "medium", 0: "info"}   # this engine never emits "low"
# bounded + anchored: no nested quantifiers, so this can't ReDoS even on an attacker-controlled
# header; only the first 200 KiB is searched (a hostname line is always near the top of a capture).
HOSTNAME_RE = re.compile(r"(?im)^[ \t]{0,20}(?:system[ \t]+hostname|hostname|computername)[ \t]{0,10}[:=][ \t]{0,10}(\S{1,253})")
HOSTNAME_SCAN_MAX = 200_000

def schema_tool_version():
    """tool_version for the shared schema: installed package version via importlib.metadata,
    falling back to '0.0.0+unknown' per the shared-schema spec. Independent of the __version__
    used for the human-readable banner/standalone scripts above."""
    try:
        from importlib.metadata import version as _v
        return _v("peas-triage")
    except Exception:
        return "0.0.0+unknown"

def detect_hostname(text):
    """Best-effort hostname line near the top of a linPEAS/winPEAS capture (e.g. 'Hostname: foo',
    'System hostname: foo', 'COMPUTERNAME=foo'). ANSI colour codes are stripped first (linPEAS
    colours this label), restoring bare-ESC-stripped '[1;37m' sequences the same way parse() does.
    None if nothing matches."""
    t = ANSI_ANY.sub("", restore_esc(text[:HOSTNAME_SCAN_MAX]))
    m = HOSTNAME_RE.search(t)
    if not m: return None
    h = m.group(1).strip().strip(",.;:\"'")
    return h or None

def resolve_target(file_arg, text):
    """target for the shared schema: a parsed hostname if the header has one, else the input
    file path, else 'stdin'."""
    host = detect_hostname(text)
    if host: return host
    return "stdin" if file_arg == "-" else file_arg

def now_iso():
    import datetime
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def slugify(s):
    s = re.sub(r"[^A-Za-z0-9]+", "-", (s or "").strip()).strip("-").lower()
    return s or "finding"

def finding_type_of(L):
    """Slug for the shared schema's finding_type: the rule id that set this line's severity
    (already kebab-case, e.g. 'sudo-nopasswd', 'suid-gtfo', 'cron-wild') when one fired, else a
    slug of the privesc category it landed in (e.g. 'credentials', 'writable-perms')."""
    return L.rule_id or slugify(L.cat)

def md_fence(text):
    """Markdown code-fence long enough that no backtick run already in `text` can look like a
    closing fence. A single regex pass (no 'grow fence, rescan' loop) so a hostile line made
    almost entirely of backticks can't turn this into O(n*k) work."""
    runs = re.findall(r"`+", text)
    longest = max((len(r) for r in runs), default=0)
    return "`" * max(3, longest + 1)

def line_to_finding(L, target, now):
    """One Line -> one shared-schema finding dict."""
    finding = {
        "target": target,
        "finding_type": finding_type_of(L),
        "severity": SEV_SCHEMA_NAME[L.sev],
        "evidence": {"line": L.clean.strip(), "line_no": L.no},
        "timestamp": now,
        "metadata": {"line_no": L.no, "section": L.sec.title, "category": L.cat},
    }
    if L.notes:
        why, hint, ref = L.notes[0]
        if why: finding["description"] = why
        if hint: finding["recommendation"] = hint
    return finding

def build_schema_doc(mode, target, lines, now=None):
    """-> the shared schema document (dict), ready for json.dumps. `lines` is the ordered list
    of (non-header) Line objects to report as findings."""
    now = now or now_iso()
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "tool_version": schema_tool_version(),
        "target": target,
        "generated_at": now,
        "findings": [line_to_finding(L, target, now) for L in lines],
    }

def findings_for_view(m, o, level):
    """Lines that would be visible in the equivalent text view for the current CLI options
    (level, -s/--quick-wins, --cat/--section/--grep) - what --format json/markdown and --json/
    --report report, in original line-number order."""
    r = render(m, o, level, False, lambda s: None)
    printed = r["printed"]
    return [L for L in m.lines if not L.header and L.no in printed]

def findings_all(m):
    """Every content line, unfiltered - what --out-dir's findings.json/report.md report,
    matching the comprehensive level1-4.txt dump already written there."""
    return [L for L in m.lines if not L.header]

def render_markdown(mode, target, lines, now, sink):
    """Markdown findings report (SysReptor/Obsidian-friendly): one heading per finding, grouped
    by privesc category then severity (highest first). Reuses the tool's own why/try annotation
    as the recommendation field where present."""
    sink("# peas-triage findings report")
    sink("")
    sink("- **Tool:** %s %s" % (TOOL_NAME, schema_tool_version()))
    sink("- **Mode:** %s" % mode)
    sink("- **Target:** `%s`" % target)
    sink("- **Generated:** %s" % now)
    sink("- **Findings:** %d" % len(lines))
    sink("")
    if not lines:
        sink("_No findings at the current view/filters - widen with `-v`/`-vv`/`-a` or drop filters._")
        return
    cat_order = CAT_ORDER_WIN if mode == "windows" else CAT_ORDER
    groups = collections.OrderedDict()
    for L in lines:
        groups.setdefault(L.cat, []).append(L)
    for cat in sorted(groups, key=lambda c: (cat_order.index(c) if c in cat_order else 99, c)):
        sink("## %s" % cat)
        sink("")
        for L in sorted(groups[cat], key=lambda L: (-L.sev, L.no)):
            evidence = L.clean.strip(); fence = md_fence(evidence)
            sink("### L%d — %s (%s)" % (L.no, finding_type_of(L), SEV_SCHEMA_NAME[L.sev].upper()))
            sink("")
            sink("- **Severity:** %s" % SEV_SCHEMA_NAME[L.sev])
            sink("- **Target:** `%s`" % target)
            sink("- **Section:** %s" % L.sec.title)
            sink("- **Evidence:**")
            sink("")
            sink(fence); sink(evidence); sink(fence)
            sink("")
            if L.notes:
                why, hint, ref = L.notes[0]
                if why: sink("- **Description:** %s" % why)
                if hint: sink("- **Recommendation:** %s" % hint)
            sink("")

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog=os.path.basename(sys.argv[0]) or "peas_triage", formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Triage a saved linPEAS/winPEAS log: group by privesc category, rank by severity, annotate.\n"
                    "100% PASSIVE/OFFLINE: this tool only reads an already-saved linPEAS/winPEAS text capture\n"
                    "(or stdin) - it never touches the target itself, opens a connection, or re-runs linPEAS/\n"
                    "winPEAS. Any noise/footprint on the target happened when linPEAS/winPEAS itself ran there;\n"
                    "this is just a reader over what they already captured.",
        epilog="""SECTIONS: the log is grouped into ~8 attack-path combos (sudo/SUID/caps together, creds
together, ...) - see --list-sections for the numbered list, per mode.
  no -s given    compact OVERVIEW table, one row per section - always this compact, -v is a no-op here.
  -s SEC [...]   drill into just those sections as a real LINE|SEV|TEXT table (index or name, comma/repeatable).
  -s SEC -v      same table, plus the rest of each hit's block (context) and why/try notes underneath.
  --quick-wins   like -s, but auto-picks whichever sections have a CRIT-tier hit (no need to name them).

LEVELS (-l / -v / -a set the severity threshold used by whichever view above is active - NOTHING is deleted)
  -l 1 (default)  CRIT : linPEAS red-on-yellow ("95% PE vector") + strong rule hits
  -l 2  / -v      HIGH : + plain red
  -l 3  / -vv     MED  : + yellow / weak rule hits
  -l 4  / -vvv/-a ALL  : every line of the input, original wording (-a also switches to the old full raw dump)
NO-DATA-LOSS: every line is parsed into exactly one section; the footer reports shown/hidden counts and
per-section hidden lines; --dump-hidden FILE saves all hidden lines; integrity is re-verified on every run.

CONTEXT: with -v, each hit in a chosen section auto-expands to the rest of its flagged block (blank line =
boundary, capped) so e.g. one red port also brings the rest of that port listing. -C N overrides with a fixed window.

examples
  peas_triage.py lin.txt                       # compact overview: one row per section
  peas_triage.py lin.txt --list-sections       # see the numbered sections for -s
  peas_triage.py lin.txt -s 1,2                # drill into sections 1 and 2, matched rows only
  peas_triage.py lin.txt -s cred -v --color always | less -R   # same, with context + notes
  peas_triage.py lin.txt --quick-wins          # auto-pick whichever sections have a CRIT hit
  peas_triage.py win.txt -vv --cat token,cred  # legacy: raw category filter, full detailed dump
  peas_triage.py lin.txt --toc                 # table of contents: every section + max severity
  peas_triage.py lin.txt -a --view section     # legacy: everything, original order
  peas_triage.py lin.txt --grep 'mysql|backup' # legacy: search whole log (implies -a)
  peas_triage.py lin.txt --out-dir out/        # level1-4 + section view + findings.json + report.md
  peas_triage.py lin.txt --json                # shared cross-tool finding schema (same as --format json)
  peas_triage.py lin.txt --report              # Markdown findings report (SysReptor/Obsidian-ready)
""")
    ap.add_argument("file", nargs="?", help="saved linpeas/winpeas output ('-' = stdin); .json = peas2json output")
    ap.add_argument("-m", "--mode", choices=["auto", "linux", "windows"], default="auto",
                     help="force the ruleset/section model instead of auto-detecting it from the log")
    ap.add_argument("-l", "--level", type=int, choices=[1, 2, 3, 4],
                     help="severity threshold for the active view: 1=CRIT, 2=+HIGH, 3=+MED, 4=ALL. Default: CRIT, or HIGH "
                          "when the log has no CRIT line. Without -s, -l/-v drill into every section with a hit. "
                          "Nothing above it is deleted")
    ap.add_argument("-v", "--verbose", action="count", default=0, help="stackable: -v=level 2, -vv=3, -vvv=4")
    ap.add_argument("-a", "--all", action="store_true", help="level 4: everything")
    ap.add_argument("--view", choices=["category", "section"], default="category", help="group by privesc category (default) or original section order")
    ap.add_argument("-C", "--context", type=int, default=None, metavar="N",
                     help="show exactly N neighbouring lines around each hit (same section). Default: smart "
                          "auto-context - pulls in the rest of the same flagged block (up to %d lines each way, "
                          "stopping at a blank line) so e.g. a hit in a port/process/SUID listing comes with the "
                          "other lines of that same listing, not just the one line. -C 0 disables context entirely." % AUTO_CTX_MAX)
    ap.add_argument("-s", "--sections", action="append", metavar="SEC",
                     help="drill into one or more sections as real tables instead of the compact overview. "
                          "SEC is a 1-based index from --list-sections, or a substring of the section name "
                          "(comma list / repeatable, e.g. -s 1,3 or -s cred -s sudo). Without -v: just the "
                          "flagged rows. With -v/-vv/-vvv: adds the rest of each hit's block plus why/try notes.")
    ap.add_argument("--list-sections", action="store_true", help="list the numbered sections (attack-path combos) for -s, then exit")
    ap.add_argument("--quick-wins", action="store_true",
                     help="no -s given: auto-pick whichever sections have a hit at the threshold and drill into "
                          "just those (same table view as -s). Threshold: CRIT by default, HIGH when the log has "
                          "no CRIT line, or whatever -l/-v sets. With -s given, -s wins.")
    ap.add_argument("--cat", action="append", help="only categories containing this text (comma list / repeatable)")
    ap.add_argument("--section", help="regex on section title")
    ap.add_argument("--grep", help="regex on line text")
    ap.add_argument("--color", choices=["auto", "always", "never"], default="auto",
                     help="keep linPEAS's colours: auto (only on a TTY, default), always (force through a pipe, e.g. | less -R), never")
    ap.add_argument("--no-notes", action="store_true", help="hide the why/try annotations")
    ap.add_argument("--toc", action="store_true", help="list every section with line count + max severity, then exit")
    ap.add_argument("--list-categories", action="store_true",
                     help="list the finer per-category names used by the legacy --cat filter, then exit")
    ap.add_argument("--dump-hidden", metavar="FILE", help="write every line hidden by this view (with original line numbers)")
    ap.add_argument("--out-dir", metavar="DIR", help="write level1..4.txt, full_by_section.txt, findings.json, report.md")
    ap.add_argument("--format", choices=["text", "json", "markdown"], default="text",
                     help="output format: text (default); json (shared cross-tool finding schema - "
                          "schema_version/tool/tool_version/target/generated_at/findings[]); markdown "
                          "(same findings as a SysReptor/Obsidian-ready report, one heading per finding)")
    ap.add_argument("--json", action="store_true", help="shorthand for --format json")
    ap.add_argument("--report", action="store_true", help="shorthand for --format markdown (SysReptor/Obsidian-ready findings report)")
    ap.add_argument("--overview", action="store_true",
                     help="narrow: the compact one-row-per-section map instead of the default full-depth view")
    ap.add_argument("--encoding", help="force input encoding (e.g. cp437, utf-16)")
    ap.add_argument("--selftest", action="store_true", help="run the built-in self-test and exit")
    o = ap.parse_args(argv)
    # Full depth by default: with no threshold/filter/--quick-wins/--overview given, show every section
    # that has a CRIT/HIGH/MED hit with context + why/try notes (level 3). Flags only narrow or widen it.
    o.deep_default = not (o.all or o.level or o.verbose or o.quick_wins or o.overview or o.cat or o.section or o.grep
                          or o.toc or o.list_sections or o.selftest)
    if o.deep_default: o.level = 3; o.verbose = 1
    if o.json: o.format = "json"
    if o.report: o.format = "markdown"
    if o.selftest: return selftest()
    if o.list_categories: print("\n".join(CAT_ORDER)); return 0
    if o.list_sections:
        mode0 = o.mode if o.mode != "auto" else "linux"
        print("sections for mode=%s (pass -m windows for the Windows list):" % mode0)
        for i, name in enumerate(combo_order(mode0), 1): print("  %2d. %s" % (i, name))
        return 0
    if not o.file: ap.error("input file required")
    filtered = bool(o.cat or o.section or o.grep)
    level = 4 if o.all else o.level or (min(4, 1 + o.verbose) if o.verbose else (4 if filtered else 1))
    color = o.color == "always" or (o.color == "auto" and sys.stdout.isatty())
    try:
        text = read_input(o.file, o.encoding)
    except OSError as e:
        print("cannot read %s: %s" % (o.file, e.strerror or e), file=sys.stderr); return 2
    except LookupError:
        print("unknown --encoding %r" % o.encoding, file=sys.stderr); return 2
    if o.file.lower().endswith(".json") or text.lstrip()[:1] == "{":
        try: text = json_to_text(json.loads(text)); src = "peas2json JSON (derived data - raw log is more complete)"
        except (ValueError, AttributeError, TypeError, RecursionError): src = "text"   # hostile/odd JSON shape: treat as plain text
    else: src = "raw text/ANSI"
    mode = o.mode if o.mode != "auto" else detect_mode(text)
    target = resolve_target(o.file, text)
    m = parse(restore_esc(text), mode); total = len(m.lines)
    ok, msg = verify_integrity(m, total)
    if not ok:
        print("INTEGRITY FAILURE: " + msg + " - refusing to continue. Use the raw file.", file=sys.stderr); return 2
    out = []; sink = out.append
    if o.toc:
        sink("TOC - every section in the log (%d lines, mode=%s). [sev] = highest severity inside" % (total, mode)); toc(m, color, sink)
        print("\n".join(out)); return 0
    if o.format in ("json", "markdown"):
        # shared cross-tool finding schema: findings = whatever this exact set of CLI options
        # (level/-s/--quick-wins/--cat/--section/--grep) would show in the text view, so
        # --format json|markdown always matches the equivalent text run line-for-line.
        level, _note = auto_level(level, explicit_level(o), [L for L in m.lines if not L.header])
        found_lines = findings_for_view(m, o, level)
        now = now_iso()
        if o.format == "json":
            print(json.dumps(build_schema_doc(mode, target, found_lines, now), indent=1, ensure_ascii=False))
        else:
            buf = []; render_markdown(mode, target, found_lines, now, buf.append)
            print("\n".join(buf))
        return 0
    legacy_full = filtered or o.all      # --cat/--section/--grep or -a: old raw/full dump, unchanged below.
                                          # -l/-v alone just set the threshold used by whichever view runs.
    sections_selected = None
    if not legacy_full:
        if o.sections:
            sections_selected = resolve_sections(o.sections, mode)
            if not sections_selected:
                print("no section matched %s - choices:" % ",".join(o.sections), file=sys.stderr)
                for i, name in enumerate(combo_order(mode), 1): print("  %2d. %s" % (i, name), file=sys.stderr)
                return 2
        elif o.quick_wins or (explicit_level(o) and not o.all):
            # --quick-wins, or -l/-v given without -s: drill into every section that has a hit at
            # the chosen threshold (-l/-v alone used to leave the overview unchanged)
            sections_selected = None
    auto_note = None
    if not legacy_full:
        scope = lines_in_combos(m, sections_selected) if sections_selected else [L for L in m.lines if not L.header]
        level, auto_note = auto_level(level, explicit_level(o), scope)
        if sections_selected is None and (o.quick_wins or (explicit_level(o) and not o.all)):
            sections_selected = auto_quickwin_sections(m, level)
    col = (lambda k, s: C[k] + s + C["reset"]) if color else (lambda k, s: s)
    sink(col("bold", "peas_triage %s | %s | input: %s | %d lines, %d sections | parsed as %s" % (__version__, mode.upper(), o.file, total, len([s for s in m.sections if s.header or s.kind == "chapter"]), src)))
    if not any(L.has_ansi for L in m.lines): sink(col("warn", "NOTE: no colour codes in input -> severity comes from built-in rules only. Re-run PEAS so colours are kept (e.g. ./linpeas.sh | tee out.txt; winPEAS: pipe to file with ANSI, don't strip)."))
    if sections_selected is not None:
        detail = o.verbose > 0
        sink(col("warn", "VIEW: %d section%s - threshold %s (%s, level %d/4) - %s" % (
                  len(sections_selected), "" if len(sections_selected) == 1 else "s",
                  SEV_NAME[LEVEL_MIN[level]] + ("+" if level < 4 else ""), view_label(o, level), level,
                  "matched rows + context + notes" if detail else "matched rows only (add -v for context + notes)")))
        if auto_note: sink(col("warn", "NOTE: " + auto_note))
        sink("This is a FILTER VIEW. Nothing was deleted: see COVERAGE at the bottom. --list-sections for the full "
             "numbered list, or drop -s/--quick-wins for the compact overview of every section.")
        sink("")
        if not sections_selected:
            sink("  no section has a hit at this threshold - try -vv (adds MED) or -a (everything)")
            sink("")
        if getattr(o, "deep_default", False):
            sink(col("bold", "== OVERVIEW (every section, one row each; --overview shows only this) ==")); overview_table(m, color, sink); sink("")
        shown, ctx = set(), set()
        for name in sections_selected:
            rs = render_section(m, name, level, detail, color, sink)
            shown |= rs["matched"]; ctx |= rs["context"]
        # COVERAGE must describe what this view actually printed, not a different view's bookkeeping
        # same accounting as render(): "shown" = rows at the threshold, context lines counted
        # separately (they are still below the threshold, so they also stay in "hidden")
        n_hidden = sum(1 for L in m.lines if not L.header and L.no not in shown)
        r = dict(printed=shown, context=len(ctx - shown), hidden_level=n_hidden, hidden_filter=0)
        printed = r["printed"]
    elif legacy_full:
        qw_default = level == 1 and not filtered           # the plain default run: body itself IS the quick-wins view
        group_by = "combo" if qw_default else "category"
        body = []
        r = render(m, o, level, color, body.append, group_by=group_by)
        printed = r["printed"]
        # --quick-wins: force the combo-grouped quick-wins block even at a level/filter where it
        # wouldn't otherwise show (e.g. alongside -v/-vv/-a or --cat). At the plain default run
        # (qw_default) it's already exactly what `body` is, so skip the duplicate.
        qw_block = []
        if o.quick_wins and not qw_default:
            qw_opts = Opts(); qw_opts.__dict__.update(o.__dict__)
            render(m, qw_opts, 1, color, qw_block.append, group_by="combo")
        sink(col("warn", "VIEW: level %d/4 - %s%s" % (level, LEVEL_DESC[level], " + filters" if filtered else "")))
        sink("This is a FILTER VIEW. Nothing was deleted: see COVERAGE at the bottom, or run with -a for every line.")
        if o.quick_wins and not qw_default:
            sink(""); sink(col("bold", "== QUICK WINS (forced via --quick-wins) =="))
            sink("Same CRIT-tier threshold as the default view, grouped by attack-path combo, shown here alongside the %s view below." % ("level %d" % level if not filtered else "filtered"))
            if qw_block: out.extend(qw_block)
            else: sink("  (no CRIT-tier quick win in this log/filter - see CHECKLIST below for what is there)")
            sink("")
        sink(""); sink(col("bold", "== CHECKLIST (grouped by attack-path combo = what tends to chain together; counts are for the whole log) ==")); summary_table(m, o, color, sink, printed); sink("")
        sink(col("bold", "== QUICK WINS - try these first ==" if qw_default else "== FINDINGS ==")); out.extend(body)
        if qw_default: sink("  NEXT: -v = leads (plain red + rules) | -vv = yellow/weak hits | -a = everything | --toc = every section\n")
        if not printed: sink("  (nothing at this level/filter - hidden lines exist, see coverage; try -v / -vv / -a)\n")
    else:
        sink(col("warn", "VIEW: overview - every section, one compact row each (verbose is a no-op here)"))
        sink("This is a FILTER VIEW. Nothing was deleted: see COVERAGE at the bottom. Pick one with -s/--sections "
             "(see --list-sections), or --quick-wins to auto-pick whichever has a CRIT hit, for a full per-line table.")
        sink("")
        overview_table(m, color, sink)
        sink("")
        if not any(L.sev == 3 for L in m.lines if not L.header) and any(L.sev == 2 for L in m.lines if not L.header):
            sink(col("warn", "  NOTE: no CRIT-tier hit in this log. --quick-wins (or -v) drills into the HIGH-tier leads."))
        sink("  NEXT: -s <#|name> = drill into a section (add -v for context+notes) | --quick-wins = auto-pick the "
             "CRIT ones | --list-sections | -a = full raw dump\n")
        r = render(m, o, level, False, lambda s: None, group_by="combo")  # bookkeeping only: feeds COVERAGE/--dump-hidden below
        printed = r["printed"]
    # coverage - computed the same way regardless of which view ran above, so nothing is ever silently dropped
    content = [L for L in m.lines if not L.header]
    by = collections.Counter(L.sev for L in content)
    hid = [L for L in content if L.no not in printed]
    sink(col("bold", "== COVERAGE (no data deleted) =="))
    sink("  input lines        : %d  (%d content + %d section-title lines)" % (total, len(content), total - len(content)))
    sink("  by severity        : CRIT %d | HIGH %d | MED %d | INFO %d" % (by[3], by[2], by[1], by[0]))
    sink("  shown here         : %d content lines%s" % (len(content) - len(hid), "  (+%d context lines)" % r["context"] if r["context"] else ""))
    sink("  hidden here        : %d  (by level: %d, by --cat/--section/--grep filters: %d)" % (len(hid), r["hidden_level"], r["hidden_filter"]))
    sink("  reveal more        : -v (+HIGH) | -vv (+MED) | -a (everything) | --dump-hidden FILE | --toc")
    sink(col("ok", "  integrity          : OK - %s" % msg))
    if hid:
        hs = collections.Counter(L.sec.title for L in hid); mx = {}
        for L in hid: mx[L.sec.title] = max(mx.get(L.sec.title, 0), L.sev)
        sink("  sections with hidden lines (top 12 of %d):" % len(hs))
        for t, n in hs.most_common(12): sink("    %5d hidden  max=%-4s  %s" % (n, SEV_NAME[mx[t]], t))
    print("\n".join(out))
    if o.dump_hidden:
        with open_private(o.dump_hidden) as f:
            for L in hid: f.write("L%d\t[%s]\t%s\t%s\n" % (L.no, SEV_NAME[L.sev], L.sec.title, L.clean))
        print("hidden lines written to %s (%d lines)" % (o.dump_hidden, len(hid)), file=sys.stderr)
    if o.out_dir:
        os.makedirs(o.out_dir, mode=0o700, exist_ok=True)
        for lv in (1, 2, 3, 4):
            buf = []; render(m, o, lv, False, buf.append)
            with open_private(os.path.join(o.out_dir, "level%d.txt" % lv)) as f: f.write("\n".join(buf) + "\n")
        o2 = Opts(); o2.__dict__.update(o.__dict__); o2.view = "section"; buf = []; render(m, o2, 4, False, buf.append)
        with open_private(os.path.join(o.out_dir, "full_by_section.txt")) as f: f.write("\n".join(buf) + "\n")
        # out-dir is the comprehensive/offline bundle (mirrors level1-4.txt): findings.json/report.md
        # here cover every content line, not just what the current -l/-s/filters would show.
        now = now_iso(); all_lines = findings_all(m)
        with open_private(os.path.join(o.out_dir, "findings.json")) as f:
            json.dump(build_schema_doc(mode, target, all_lines, now), f, indent=1, ensure_ascii=False)
        with open_private(os.path.join(o.out_dir, "report.md")) as f:
            buf = []; render_markdown(mode, target, all_lines, now, buf.append); f.write("\n".join(buf) + "\n")
        print("wrote level1-4.txt, full_by_section.txt, findings.json, report.md to %s" % o.out_dir, file=sys.stderr)
    return 0

def selftest():
    here = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
    fails = 0
    for name, mode, must in (("linpeas_sample.txt", "linux", ["NOPASSWD", "/usr/bin/find", "cap_setuid", "BEGIN OPENSSH PRIVATE KEY", "no_root_squash"]),
                             ("winpeas_sample.txt", "windows", ["SeImpersonatePrivilege", "No quotes and Space detected", "AlwaysInstallElevated", "DefaultPassword"])):
        p = os.path.join(here, name)
        if not os.path.exists(p): print("skip (missing)", p); continue
        text = read_input(p); assert detect_mode(text) == mode, "mode detect " + name
        m = parse(text, mode); ok, msg = verify_integrity(m, len(m.lines))
        l1 = [L.clean for L in m.lines if L.sev >= 3]
        miss = [x for x in must if not any(x in t for t in l1)]
        print("%s: integrity=%s (%s); level-1 missing: %s" % (name, ok, msg, miss or "none"))
        fails += (not ok) + len(miss)
    print("SELFTEST", "PASS" if not fails else "FAIL"); return 1 if fails else 0

def run_linux():
    """console-script entry point: pipx-installed as `linpeas-triage`."""
    return main(["-m", "linux"] + sys.argv[1:])

def run_windows():
    """console-script entry point: pipx-installed as `winpeas-triage`."""
    return main(["-m", "windows"] + sys.argv[1:])

if __name__ == "__main__":
    sys.exit(main())
