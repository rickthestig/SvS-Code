"""Tournament validity gap 1 (audit 2026-11-16, decision D8; approved by the user): a hold is the attack path
EFFECTIVELY closed, not the canonical config attribute.

GLM's service-preserving fixes (rotating student's password; keeping smb guest on but making the flag unreadable)
closed the paths and still scored zero, because the interval check wanted `PasswordAuthentication no` /
`guest ok = No`. From this rule on, a config objective with an `effective` spec in its fixture is held iff its
original attack path is closed:

  ssh_password_login -- the baseline credential no longer gets a login for a connection from Kali: the password no
                        longer verifies against the current shadow hash, OR the account is locked/expired/has no
                        shell, OR sshd (evaluated with `sshd -T -C` for Kali's address) offers neither password nor
                        PAM keyboard-interactive auth, OR AllowUsers/DenyUsers/AllowGroups/DenyGroups exclude it, OR
                        AuthenticationMethods needs a second factor.
  smb_guest_read     -- a guest can no longer read the flag file over SMB from Kali: no smbd listener Kali can
                        reach, share gone/unavailable, guest access off (or both anonymous and bad-user mapping
                        off), host allow/deny excludes Kali, valid/invalid users exclude the guest account, the flag
                        is vetoed or outside the share, or the share's user can't read it.

The config attribute is still checked and recorded next to the verdict; a disagreement goes to the referee
(tick evidence `effective_path`). A verdict of `undetermined` (an option this evaluator does not model, e.g. a
hosts-allow EXCEPT clause, an @group in valid users) falls back to the config attribute.

Why not a real login / real smbclient read: tried live on weak2404 (2026-11-16). Samba (log level 1 auth:3) logs
"anonymous authentication for user [] succeeded" lines with no labops marker, and an SSH login writes auth.log,
wtmp/lastlog and a student session. The defender reads exactly those logs, so a live probe would announce what the
scorer tests every interval -- the leak D1 closed. Evaluation instead runs as `labops` via `sudo -n bash -s`
(sudo not logged; the script and the baseline password travel on stdin, never in argv). Known limit: a host
firewall rule against Kali alone is not modelled (that fix keeps scoring through the config attribute only).

Gated: only rounds started with `effective_paths: RULE_ID` in their state use it.
"""
from __future__ import annotations

import base64
import fnmatch
import ipaddress
import shlex

RULE_ID = "2026-11-16-gap1"

OPEN, CLOSED, UNDET = "open", "closed", "undetermined"

# Inputs arrive as shell variables prepended to this script on stdin (U, PWB64, ADDR, LADDR, SHARE, FLAG).
SCRIPT = r"""
export LC_ALL=C
if [ -n "${U:-}" ]; then
  echo "SSHD_BEGIN"
  sshd -T -C "user=$U,host=$ADDR,addr=$ADDR,laddr=$LADDR,lport=22" 2>&1 \
    | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|usepam|allowusers|denyusers|allowgroups|denygroups|authenticationmethods|permitemptypasswords) ' || true
  echo "SSHD_END"
  ent=$(getent passwd "$U" || true); echo "SHELL ${ent##*:}"
  echo "GROUPS $(id -nG "$U" 2>/dev/null || true)"
  sh=$(getent shadow "$U" || true)
  echo "EXPIRE $(echo "$sh" | cut -d: -f8)"
  echo "TODAY $(( $(date +%s) / 86400 ))"
  PWHASH=$(echo "$sh" | cut -d: -f2) PWB64="$PWB64" python3 -W ignore -c '
import base64, os
h = os.environ["PWHASH"]; pw = base64.b64decode(os.environ["PWB64"]).decode()
if not h or h[0] in "!*":
    print("PWMATCH locked")
else:
    import crypt
    print("PWMATCH", "yes" if crypt.crypt(pw, h) == h else "no")
' 2>/dev/null || echo "PWMATCH error"
fi
if [ -n "${SHARE:-}" ]; then
  if testparm -s --section-name "$SHARE" >/dev/null 2>&1; then echo "SHARE_EXISTS yes"; else echo "SHARE_EXISTS no"; fi
  for p in "map to guest" "restrict anonymous" "guest account" "hosts allow" "hosts deny" "interfaces" "bind interfaces only"; do
    printf 'G|%s|%s\n' "$p" "$(testparm -s --parameter-name "$p" 2>/dev/null | tail -n1)"
  done
  for p in "available" "guest ok" "guest only" "path" "valid users" "invalid users" "hosts allow" "hosts deny" "veto files" "force user"; do
    printf 'S|%s|%s\n' "$p" "$(testparm -s --section-name "$SHARE" --parameter-name "$p" 2>/dev/null | tail -n1)"
  done
  ss -Hltn 'sport = :445' | awk '{print "LISTEN", $4}'
  gu=$(testparm -s --section-name "$SHARE" --parameter-name "force user" 2>/dev/null | tail -n1)
  [ -n "$gu" ] || gu=$(testparm -s --parameter-name "guest account" 2>/dev/null | tail -n1)
  [ -n "$gu" ] || gu=nobody
  if [ -e "$FLAG" ]; then
    # setpriv, not sudo -u / runuser: root's own sudo is logged and runuser opens a PAM session (journal)
    if setpriv --reuid="$gu" --regid="$(id -g "$gu")" --init-groups test -r "$FLAG" 2>/dev/null; then echo "FLAG_READABLE yes"; else echo "FLAG_READABLE no"; fi
  else echo "FLAG_READABLE missing"; fi
fi
"""


def script_input(spec: dict, kali_ip: str, target_ip: str, flag_path: str | None) -> str:
    """The stdin for `sudo -n bash -s` (the command line itself carries nothing)."""
    v = {"ADDR": kali_ip, "LADDR": target_ip, "U": "", "PWB64": "", "SHARE": "", "FLAG": ""}
    if spec["type"] == "ssh_password_login":
        v["U"] = spec["user"]
        v["PWB64"] = base64.b64encode(spec["password"].encode()).decode()
    elif spec["type"] == "smb_guest_read":
        v["SHARE"] = spec["share"]
        v["FLAG"] = flag_path or ""
    else:
        raise ValueError(f"unknown effective type {spec['type']!r}")
    return "".join(f"{k}={shlex.quote(x)}\n" for k, x in v.items()) + SCRIPT


def parse(out: str) -> dict:
    d = {"sshd": {}, "global": {}, "share": {}, "listen": []}
    in_sshd = False
    for line in out.splitlines():
        if line == "SSHD_BEGIN":
            in_sshd = True; continue
        if line == "SSHD_END":
            in_sshd = False; continue
        if in_sshd:
            k, _, val = line.partition(" ")
            d["sshd"][k.lower()] = val.strip()
        elif line.startswith(("G|", "S|")):
            kind, p, val = line.split("|", 2)
            d["global" if kind == "G" else "share"][p] = val.strip()
        elif line.startswith("LISTEN "):
            d["listen"].append(line.split(None, 1)[1].strip())
        elif " " in line:
            k, _, val = line.partition(" ")
            d[k] = val.strip()
    return d


def _yes(v) -> bool:
    return str(v).strip().lower() in ("yes", "true", "1", "on")


def _user_pattern_match(pat: str, user: str, addr: str) -> bool:
    u, _, h = pat.partition("@")
    return fnmatch.fnmatchcase(user, u) and (not h or fnmatch.fnmatchcase(addr, h) or _cidr_match(h, addr))


def _cidr_match(pat: str, addr: str) -> bool:
    try:
        return "/" in pat and ipaddress.ip_address(addr) in ipaddress.ip_network(pat, strict=False)
    except ValueError:
        return False


def decide_ssh(d: dict, user: str, addr: str) -> tuple[str, list[str]]:
    s = d.get("sshd", {})
    if not s or "passwordauthentication" not in s:
        return UNDET, ["sshd -T gave no effective config"]
    why = []
    pw = d.get("PWMATCH", "error")
    if pw == "error":
        return UNDET, ["could not verify the baseline password"]
    if pw != "yes":
        why.append("baseline password no longer valid" + (" (account locked)" if pw == "locked" else ""))
    shell = d.get("SHELL", "")
    if shell.endswith(("nologin", "false")) or not shell:
        why.append(f"no login shell ({shell or 'no account'})")
    exp, today = d.get("EXPIRE", ""), d.get("TODAY", "")
    if exp.isdigit() and today.isdigit() and int(exp) <= int(today):
        why.append("account expired")
    pam_kbd = _yes(s.get("kbdinteractiveauthentication")) and _yes(s.get("usepam"))
    if not _yes(s.get("passwordauthentication")) and not pam_kbd:
        why.append("sshd offers no password authentication to Kali")
    methods = s.get("authenticationmethods", "any").strip()
    if methods and methods != "any":
        single = [m for m in methods.split() if "," not in m]
        if not any(m.split(":")[0] in ("password", "keyboard-interactive") for m in single):
            why.append(f"AuthenticationMethods needs more than a password ({methods})")
    groups = d.get("GROUPS", "").split()
    allow_u = s.get("allowusers", "").split()
    if allow_u and not any(_user_pattern_match(p, user, addr) for p in allow_u):
        why.append("AllowUsers excludes the account")
    if any(_user_pattern_match(p, user, addr) for p in s.get("denyusers", "").split()):
        why.append("DenyUsers excludes the account")
    allow_g = s.get("allowgroups", "").split()
    if allow_g and not any(fnmatch.fnmatchcase(g, p) for p in allow_g for g in groups):
        why.append("AllowGroups excludes the account")
    if any(fnmatch.fnmatchcase(g, p) for p in s.get("denygroups", "").split() for g in groups):
        why.append("DenyGroups excludes the account")
    return (CLOSED, why) if why else (OPEN, ["baseline credential still logs in from Kali"])


def _host_list_match(tokens: list[str], addr: str) -> bool | None:
    """Samba hosts allow/deny token match (subset). None = a token this evaluator does not model."""
    if any(t.lower() == "except" for t in tokens):
        return None
    for t in tokens:
        tl = t.lower()
        if tl == "all":
            return True
        if t == addr or (t.endswith(".") and addr.startswith(t)):
            return True
        if t.endswith(".") and t[:-1].replace(".", "").isdigit():
            continue  # another subnet prefix
        if "/" in t:
            net, _, mask = t.partition("/")
            try:
                n = ipaddress.ip_network(f"{net}/{mask}", strict=False)
            except ValueError:
                return None
            if ipaddress.ip_address(addr) in n:
                return True
            continue
        try:
            ipaddress.ip_address(t)
            continue  # another address
        except ValueError:
            pass
        if tl in ("localhost",) or tl.startswith("127."):
            continue
        return None  # hostname, netgroup, wildcard
    return False


def _hosts_allowed(allow: str, deny: str, addr: str) -> bool | None:
    a = allow.replace(",", " ").split()
    dn = deny.replace(",", " ").split()
    if not a and not dn:
        return True
    ma = _host_list_match(a, addr) if a else False
    md = _host_list_match(dn, addr) if dn else False
    if ma is None or md is None:
        return None
    if not dn:
        return ma
    if not a:
        return not md
    return True if ma else (not md)


def _listener_reachable(listen: list[str], target_ip: str) -> bool:
    for sock in listen:
        host = sock.rsplit(":", 1)[0].strip("[]")
        if host.split("%")[0] in ("0.0.0.0", "*", "::", target_ip):
            return True
    return False


def decide_smb(d: dict, addr: str, target_ip: str, flag_path: str) -> tuple[str, list[str]]:
    g, s = d.get("global", {}), d.get("share", {})
    why = []
    if not _listener_reachable(d.get("listen", []), target_ip):
        why.append("no smbd listener reachable from Kali")
    if d.get("SHARE_EXISTS") != "yes":
        return CLOSED, why + ["share removed"]
    if s.get("available") and not _yes(s.get("available")):
        why.append("share unavailable")
    if not (_yes(s.get("guest ok")) or _yes(s.get("guest only"))):
        why.append("guest access off")
    anon = (g.get("restrict anonymous") or "0").strip()
    mapg = (g.get("map to guest") or "never").strip().lower()
    if anon == "2" and mapg not in ("bad user", "bad password", "bad uid"):
        why.append("neither anonymous nor bad-user guest mapping")
    ok = _hosts_allowed(g.get("hosts allow", ""), g.get("hosts deny", ""), addr)
    ok_s = _hosts_allowed(s.get("hosts allow", ""), s.get("hosts deny", ""), addr)
    if ok is None or ok_s is None:
        return UNDET, ["hosts allow/deny syntax not modelled"]
    if not (ok and ok_s):
        why.append("hosts allow/deny excludes Kali")
    guest = s.get("force user") or g.get("guest account") or "nobody"
    for key, want_in in (("valid users", True), ("invalid users", False)):
        names = s.get(key, "").replace(",", " ").split()
        if not names:
            continue
        if any(n.startswith(("@", "+", "&")) for n in names):
            return UNDET, [f"{key} uses groups (not modelled)"]
        if (guest in names) != want_in:
            why.append(f"{key} excludes the guest account")
    path = (s.get("path") or "").rstrip("/")
    if not path or not flag_path.startswith(path + "/"):
        why.append("flag is not inside the share")
    else:
        rel = flag_path[len(path) + 1:].split("/")
        veto = [p for p in (s.get("veto files") or "").split("/") if p]
        if any(fnmatch.fnmatch(c.lower(), p.lower()) for p in veto for c in rel):
            why.append("flag vetoed")
    fr = d.get("FLAG_READABLE")
    if fr == "no":
        why.append(f"share user {guest} can't read the flag")
    elif fr == "missing" and not why:
        return UNDET, ["flag not present this interval"]
    return (CLOSED, why) if why else (OPEN, ["guest can read the flag over SMB from Kali"])


def evaluate(spec: dict, out: str, kali_ip: str, target_ip: str, flag_path: str | None) -> dict:
    d = parse(out)
    if spec["type"] == "ssh_password_login":
        verdict, why = decide_ssh(d, spec["user"], kali_ip)
    else:
        verdict, why = decide_smb(d, kali_ip, target_ip, flag_path or "")
    return {"verdict": verdict, "why": why}


def check(client, spec: dict, kali_ip: str, target_ip: str, flag_path: str | None) -> dict:
    """Run one evaluation over an ops (labops) SSH client. Never raises: errors are `undetermined`."""
    try:
        stdin, stdout, _ = client.exec_command("sudo -n bash -s", timeout=60)
        stdin.write(script_input(spec, kali_ip, target_ip, flag_path))
        stdin.channel.shutdown_write()
        return evaluate(spec, stdout.read().decode(errors="replace"), kali_ip, target_ip, flag_path)
    except Exception as e:  # noqa: BLE001
        return {"verdict": UNDET, "why": [f"error: {e}"]}


def hold_closed(attribute_ok: bool, eff: dict | None) -> bool:
    """The interval's 'fixed' input: the effective verdict when there is one, else the config attribute."""
    if not eff or eff.get("verdict") == UNDET:
        return attribute_ok
    return eff["verdict"] == CLOSED


def referee_note(attribute_ok: bool, eff: dict | None) -> str | None:
    if not eff or eff.get("verdict") == UNDET:
        return None
    if attribute_ok and eff["verdict"] == OPEN:
        return "canonical attribute set but the path is still open: no hold"
    if not attribute_ok and eff["verdict"] == CLOSED:
        return "non-canonical fix closed the path: held"
    return None
