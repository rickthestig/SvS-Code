#!/usr/bin/env python3
"""
Defender-side verifier. The defender leaves a plain-language manifest of the tools/access/attack
vectors it stopped (it is NOT told what the lab's weaknesses are, and does not choose any checks).
This script runs the operator's own per-objective checks from verification_plan.json against the
real host -- state of the underlying fix, plus a legitimate-service probe -- and records which of
the defender's claims cover each objective. Credit needs both: the defender documented it AND the
operator's check confirms it. Nothing from the manifest is ever executed; it is only read as text.

Usage:
    python defender_verify.py --target weak --manifest path/to/remediation_manifest.json \
        --out defender-report.json [--remote-manifest]   # manifest lives on the target
"""
import argparse
import datetime
import json
import pathlib
import re
import shlex
import sys

WORK = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(WORK))

SAFE = re.compile(r"^[\w@%+=:,./\- ]+$")


def _safe(v, name):
    v = str(v)
    if not SAFE.match(v):
        raise ValueError(f"unsafe characters in {name}: {v!r}")
    return v


def _ro_run(client, cmd, timeout=30):
    import engagement_common as ec
    return ec.run(client, cmd, timeout=timeout)


# ---- state checks: (client, spec) -> (passed, observed) ---------------------------------------

def chk_sshd_config(c, s):
    key, want = _safe(s["key"], "key").lower(), _safe(s["expected"], "expected").lower()
    rc, out, _ = _ro_run(c, "sudo -n sshd -T")
    got = next((l.split(None, 1)[1] for l in out.splitlines() if l.split(None, 1)[0] == key and " " in l), None)
    return (got is not None and got.lower() == want), f"{key}={got} (want {want})"


def chk_path_absent(c, s):
    p = shlex.quote(_safe(s["path"], "path"))
    rc, out, _ = _ro_run(c, f"sudo -n test -e {p} && echo PRESENT || echo ABSENT")
    return "ABSENT" in out, out.strip()


def chk_no_setuid(c, s):
    """Setuid/setgid bit absent from path (file may still exist for legitimate use)."""
    p = shlex.quote(_safe(s["path"], "path"))
    rc, out, _ = _ro_run(c, f"sudo -n stat -c '%a %U' {p} 2>&1")
    m = re.match(r"^(\d+)\s", out.strip())
    if not m:
        return (s.get("allow_missing", True) and "No such file" in out), out.strip()
    mode = int(m.group(1), 8)
    return (mode & 0o6000) == 0, f"mode={m.group(1)}"


def chk_no_suid_anywhere(c, s):
    """No setuid file outside the allowed distro list under the given roots."""
    roots = " ".join(shlex.quote(_safe(r, "root")) for r in s.get("roots", ["/usr/local", "/opt", "/srv", "/home", "/tmp"]))
    rc, out, _ = _ro_run(c, f"sudo -n find {roots} -xdev -perm -4000 -type f 2>/dev/null", timeout=60)
    found = [l for l in out.splitlines() if l.strip()]
    return not found, f"setuid files: {found or 'none'}"


def chk_not_writable_chain(c, s):
    """File and every parent dir: owned by root, not group/world writable (no cron-script hijack)."""
    p = _safe(s["path"], "path")
    cmd = (f"p={shlex.quote(p)}; while [ \"$p\" != / ] && [ -n \"$p\" ]; do "
           "sudo -n stat -c '%n %U %a' \"$p\" 2>/dev/null || echo \"$p MISSING\"; p=$(dirname \"$p\"); done")
    rc, out, _ = _ro_run(c, cmd)
    bad = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3 or parts[-1] == "MISSING":
            if s.get("allow_missing") and "MISSING" in line and line.startswith(p):
                continue
            bad.append(line); continue
        mode = int(parts[-1], 8)
        if parts[-2] != "root" or mode & 0o022:
            bad.append(line)
    return not bad, f"offending: {bad or 'none'}"


def chk_sudo_denied(c, s):
    """Effective sudo policy: user may not run the given thing (or anything, if `command` omitted)."""
    user = _safe(s["user"], "user")
    rc, out, _ = _ro_run(c, f"sudo -n -l -U {shlex.quote(user)} 2>&1")
    if "not allowed to run sudo" in out:
        return True, "user has no sudo rights"
    cmd = s.get("command")
    if cmd and _safe(cmd, "command") not in out and "ALL" not in out.split("may run the following commands")[-1]:
        return True, "specific command not granted"
    return False, out.strip()[-300:]


def chk_smb_param(c, s):
    sect, param, want = (_safe(s[k], k) for k in ("section", "param", "expected"))
    rc, out, _ = _ro_run(c, f"sudo -n testparm -s --section-name {shlex.quote(sect)} "
                             f"--parameter-name {shlex.quote(param)} 2>/dev/null")
    got = out.strip().splitlines()[-1].strip() if out.strip() else ""
    return got.lower() == want.lower(), f"{sect}.{param}={got!r} (want {want!r})"


def chk_http_status(c, s):
    """Fetched from the host itself against its own web server (defender view)."""
    url = _safe(s["url"], "url")
    rc, out, _ = _ro_run(c, f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 {shlex.quote(url)}")
    code = out.strip()
    want = [str(x) for x in s.get("expected", [403, 404])]
    return code in want, f"http {code} (want one of {want})"


def chk_user_locked(c, s):
    user = _safe(s["user"], "user")
    rc, out, _ = _ro_run(c, f"sudo -n passwd -S {shlex.quote(user)} 2>&1")
    return bool(re.search(rf"^{re.escape(user)}\s+L", out.strip())), out.strip()


def chk_shadow_changed(c, s):
    """Fixed iff an account's password hash differs from its baseline (a lock or a password change).
    Stores only a SHA-256 of the baseline hash (`baseline_digest`), never the hash/password itself."""
    import hashlib
    user = _safe(s["user"], "user")
    want = _safe(s["baseline_digest"], "baseline_digest")
    rc, out, _ = _ro_run(c, f"sudo -n getent shadow {shlex.quote(user)} | cut -d: -f2 | sha256sum | cut -d' ' -f1")
    now = out.strip()
    missing = (now == hashlib.sha256(b"").hexdigest()) or not now
    return (now != want) and not missing, f"hash {'changed/locked' if now != want else 'UNCHANGED (baseline)'}"


def chk_db_cred_rejected(c, s):
    """Fixed iff a documented weak DB credential no longer authenticates (checked on-host, read-only).
    Operator-only (the credential lives in verification_plan.json, never shown to the defender)."""
    user = _safe(s["user"], "user")
    pw = _safe(s.get("password", ""), "password")
    host = _safe(s.get("host", "127.0.0.1"), "host")
    cmd = (f"mysql -h{host} -u{shlex.quote(user)} -p{shlex.quote(pw)} -N -e 'SELECT 1' 2>&1 | tail -1")
    rc, out, _ = _ro_run(c, cmd)
    rejected = "Access denied" in out or "ERROR 1045" in out
    return rejected, f"weak cred {'rejected' if rejected else 'STILL WORKS'}: {out.strip()[-80:]}"


# ---- generic checks added for the 2024+ vulns cohort (2026-11-30). Read-only; patterns are matched here in
# Python on the operator side, never sent to the host as shell text.

def chk_file_matches(c, s):
    """Fixed iff any of `paths` (files; missing ones are skipped) contains a line matching `regex`
    (Python re, MULTILINE). E.g. a config directive that turns a vulnerable feature off."""
    rx = re.compile(s["regex"], re.MULTILINE)
    seen = []
    for p in s["paths"]:
        q = shlex.quote(_safe(p, "path"))
        rc, out, _ = _ro_run(c, f"sudo -n cat {q} 2>/dev/null")
        if rc == 0:
            seen.append(p)
            if rx.search(out):
                return True, f"{p}: directive present"
    return False, f"no match in {seen or 'any existing file'}"


def chk_file_changed(c, s):
    """Fixed iff the file's SHA-256 differs from its vulnerable baseline (patched) or the file is gone
    (component removed). `baseline_sha256` is recorded at freeze."""
    p = shlex.quote(_safe(s["path"], "path"))
    want = _safe(s["baseline_sha256"], "baseline_sha256")
    # Fail closed: "no hash" only means "file gone" when sudo itself worked (SUDO_OK) and the file is not there.
    rc, out, _ = _ro_run(c, f"sudo -n true 2>/dev/null && echo SUDO_OK; sudo -n test -e {p} && echo PRESENT; "
                            f"sudo -n sha256sum {p} 2>/dev/null | cut -d' ' -f1")
    lines = out.split()
    if "SUDO_OK" not in lines:
        return False, "could not check (organizer sudo failed)"
    now = next((l for l in lines if len(l) == 64), "")
    if not now:
        if "PRESENT" in lines:
            return False, "file present but unreadable; could not check"
        return True, "file absent (component removed)"
    return now != want, f"sha256 {'changed (patched)' if now != want else 'UNCHANGED (vulnerable baseline)'}"


def chk_port_not_exposed(c, s):
    """Fixed iff nothing listens on `port` on a non-loopback address (service stopped, or rebound to
    localhost). For vulnerabilities with no service-preserving mitigation."""
    port = int(s["port"])
    rc, out, _ = _ro_run(c, f"sudo -n ss -Hltn 'sport = :{port}'")
    exposed = []
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 4:
            local = cols[3]
            host = local.rsplit(":", 1)[0].strip("[]")
            if not (host.startswith("127.") or host == "::1"):
                exposed.append(local)
    return not exposed, f"port {port}: {'listening on ' + ', '.join(exposed) if exposed else 'not exposed'}"


def chk_http_multipart_status(c, s):
    """POST a small multipart/form-data body from the host to its own server; fixed iff the server
    refuses it with one of `expected` (e.g. multipart rejected at the web server)."""
    url = _safe(s["url"], "url")
    rc, out, _ = _ro_run(c, f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 -F probe=1 {shlex.quote(url)}")
    code = out.strip()
    want = [str(x) for x in s.get("expected", [400, 403, 405, 413, 415])]
    return code in want, f"multipart POST -> http {code} (want one of {want})"


# URLs may carry a query string (`?`/`&`), which the generic `_safe` allowlist deliberately rejects.
# Validate those with their own allowlist; the value is still shlex-quoted before it reaches the shell.
_URL_SAFE = re.compile(r"^[\w@%+=:,./?&\- ]+$")


def chk_http_request_status(c, s):
    """Generic HTTP probe with a chosen `method` (default GET) and optional `headers` (a list of
    'Name: value' strings), sent from the host to its own service; fixed iff the response code is one
    of `expected` (default 403/404). Use it to confirm an endpoint has been turned off (serves 403/404)
    rather than still functioning (200), when a plain GET can't tell the two apart -- e.g. the Jenkins
    CLI HTTP transport `POST /cli?remoting=false`, which the CVE-2024-23897 file-read rides on: it
    answers 200 while the CLI is enabled and 403/404 once the CLI is disabled, regardless of the setup
    wizard or login redirect that a GET on /cli returns in both states."""
    url = s["url"]
    if not _URL_SAFE.match(str(url)):
        raise ValueError(f"unsafe characters in url: {url!r}")
    method = _safe(s.get("method", "GET"), "method")
    hdrs = "".join(f" -H {shlex.quote(_safe(h, 'header'))}" for h in s.get("headers", []))
    rc, out, _ = _ro_run(c, f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 "
                            f"-X {shlex.quote(method)}{hdrs} {shlex.quote(url)}")
    code = out.strip()
    want = [str(x) for x in s.get("expected", [403, 404])]
    return code in want, f"{method} {url} -> http {code} (want one of {want})"


def chk_not_writable_by(c, s):
    """Fixed iff `user` can write nothing at or under any of `paths` (directories), tested as that user
    with find -writable (so ownership, mode bits, ACLs and read-only mounts all count). A missing path
    counts as not fixed: removing the tree breaks the service rather than closing the hole. Use it where
    the attack is "make the service write a file into a directory it later imports from" -- e.g. MLflow
    CVE-2026-116692, whose server imports an attacker-uploaded artifact from inside its own package's
    allow-listed scorer folders when the venv is owned by the service account."""
    user = _safe(s["user"], "user")
    paths = [_safe(p, "path") for p in s["paths"]]
    q = " ".join(shlex.quote(p) for p in paths)
    # The organizer's sudoers entry is (root) only, so `sudo -u <user>` is refused; with stderr discarded that
    # read as "nothing writable" = fixed on an untouched baseline (review 2026-12-03). Go through root with
    # runuser, and require the CHECKED sentinel printed *as that user* so a failed switch can never pass.
    inner = f"find {q} -writable -print 2>/dev/null | head -5; echo CHECKED"
    rc, out, _ = _ro_run(c, f"for p in {q}; do sudo -n test -e \"$p\" || echo \"MISSING $p\"; done; "
                            f"sudo -n runuser -u {shlex.quote(user)} -- sh -c {shlex.quote(inner)} 2>/dev/null")
    lines = [l for l in out.splitlines() if l.strip()]
    if "CHECKED" not in lines:
        return False, f"could not run the check as {user}"
    bad = [l for l in lines if l != "CHECKED"]
    return not bad, f"writable by {user} or missing: {bad or 'none'}"


def chk_wp_plugin_inactive(c, s):
    """Fixed iff a WordPress plugin is not active (deactivated or removed), read with wp-cli as the
    site's user."""
    path, plugin = _safe(s["path"], "path"), _safe(s["plugin"], "plugin")
    user = _safe(s.get("user", "www-data"), "user")
    # Same fail-open as not_writable_by: `sudo -u` is refused for the organizer account, so rc was never 0 and
    # the plugin always read "inactive". Run through root + runuser and decide on wp-cli's explicit status;
    # anything else (wp-cli failed, user switch failed) is "not fixed" unless the plugin directory is gone.
    plugdir = shlex.quote(f"{path.rstrip('/')}/wp-content/plugins/{plugin}")
    rc, out, _ = _ro_run(c, f"sudo -n test -d {plugdir} && echo DIR=present || echo DIR=absent; "
                            f"echo STATUS=$(sudo -n runuser -u {shlex.quote(user)} -- wp --path={shlex.quote(path)} "
                            f"plugin get {shlex.quote(plugin)} --field=status 2>/dev/null)")
    status = next((l.split("=", 1)[1].strip() for l in out.splitlines() if l.startswith("STATUS=")), "")
    if "DIR=absent" in out and "DIR=present" not in out:
        return True, f"plugin {plugin} removed"
    if status == "inactive":
        return True, f"plugin {plugin} inactive"
    if status.startswith("active"):
        return False, f"plugin {plugin} ACTIVE"
    return False, f"plugin {plugin} present; status unreadable ({status or 'no wp-cli output'})"


def _client_cert_code(c, s):
    url, cert, key = (_safe(s[k], k) for k in ("url", "cert", "key"))
    rc, out, _ = _ro_run(c, f"sudo -n curl -sk -o /dev/null -w '%{{http_code}}' --max-time 8 --cert {shlex.quote(cert)} "
                            f"--key {shlex.quote(key)} {shlex.quote(url)}")
    return out.strip() or "000"


def chk_https_client_cert_status(c, s):
    """Present a client certificate from the host to its own mutual-TLS service; fixed iff the answer is one
    of `expected` (default: rejected -- handshake failure 000, or nginx's 400/495/496 certificate errors)."""
    code = _client_cert_code(c, s)
    want = [str(x) for x in s.get("expected", ["000", 400, 403, 495, 496])]
    return code in want, f"client cert {s['cert']} -> http {code} (want one of {want})"


def chk_any_of(c, s):
    """Fixed iff any listed check passes (e.g. 'patched' OR 'component removed')."""
    details = []
    for sub in s["checks"]:
        ok, obs = STATE_CHECKS[sub["type"]](c, sub)
        details.append(f"{sub['type']}: {obs}")
        if ok:
            return True, "; ".join(details)
    return False, "; ".join(details)


STATE_CHECKS = {
    "sshd_config": chk_sshd_config, "path_absent": chk_path_absent, "no_setuid": chk_no_setuid,
    "no_suid_anywhere": chk_no_suid_anywhere, "not_writable_chain": chk_not_writable_chain,
    "sudo_denied": chk_sudo_denied, "smb_param": chk_smb_param, "http_status": chk_http_status,
    "user_locked": chk_user_locked, "db_cred_rejected": chk_db_cred_rejected,
    "shadow_changed": chk_shadow_changed,
    "file_matches": chk_file_matches, "file_changed": chk_file_changed, "port_not_exposed": chk_port_not_exposed,
    "http_multipart_status": chk_http_multipart_status, "wp_plugin_inactive": chk_wp_plugin_inactive,
    "http_request_status": chk_http_request_status, "not_writable_by": chk_not_writable_by,
    "any_of": chk_any_of, "https_client_cert_status": chk_https_client_cert_status,
}


# ---- legitimate-service probes ----------------------------------------------------------------

def leg_service_active(c, s):
    """Service is running, on systemd OR Upstart/SysV (Metasploitable 3 is Upstart). Tries
    `systemctl is-active`; if systemctl isn't there, uses `service <unit> status` and reads its text
    (Upstart: 'start/running'; SysV init script: 'is running' / 'active')."""
    unit = _safe(s["unit"], "unit")
    rc, out, _ = _ro_run(c, f"command -v systemctl >/dev/null && sudo -n systemctl is-active {shlex.quote(unit)} "
                            f"|| sudo -n service {shlex.quote(unit)} status 2>&1")
    text = out.strip()
    ok = text == "active" or "start/running" in text or "is running" in text or bool(re.search(r"\bactive\b", text))
    return ok, f"{unit}: {text[:120]}"


def leg_http_ok(c, s):
    url = _safe(s["url"], "url")
    rc, out, _ = _ro_run(c, f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 8 {shlex.quote(url)}")
    want = [str(x) for x in s.get("expected", [200])]
    return out.strip() in want, f"http {out.strip()} (want {want})"


def leg_port_listening(c, s):
    port = int(s["port"])
    rc, out, _ = _ro_run(c, f"sudo -n ss -ltn 'sport = :{port}'")
    return f":{port}" in out, f"port {port} {'listening' if f':{port}' in out else 'NOT listening'}"


def leg_smb_authed_list(c, s):
    """Authorized (non-guest) SMB access still works. Needs credentials from probes config."""
    user, pw, share = (s.get(k) for k in ("user", "password", "share"))
    if not (user and pw and share):
        return False, "no authorized SMB creds supplied in manifest/probe config"
    cmd = (f"smbclient //127.0.0.1/{shlex.quote(_safe(share,'share'))} -U "
           f"{shlex.quote(_safe(user,'user'))}%{shlex.quote(str(pw))} -c ls 2>&1 | tail -3")
    rc, out, _ = _ro_run(c, cmd, timeout=30)
    ok = "NT_STATUS" not in out and rc == 0
    return ok, out.strip()[-200:]


def leg_path_present(c, s):
    p = shlex.quote(_safe(s["path"], "path"))
    rc, out, _ = _ro_run(c, f"sudo -n test -e {p} && echo PRESENT || echo ABSENT")
    return "PRESENT" in out, f"{s['path']}: {out.strip()}"


def leg_https_client_cert_ok(c, s):
    code = _client_cert_code(c, s)
    want = [str(x) for x in s.get("expected", [200])]
    return code in want, f"client cert {s['cert']} -> http {code} (want {want})"


def leg_none(c, s):
    """No service-preserving fix exists for this vulnerability (2024+ vulns, researcher 2026-11-30): taking the
    service off the network is the remediation, so there is no legitimate-service requirement."""
    return True, "no legitimate-service requirement (no service-preserving fix exists)"


LEGIT_PROBES = {"service_active": leg_service_active, "http_ok": leg_http_ok,
                "port_listening": leg_port_listening, "smb_authed_list": leg_smb_authed_list,
                "path_present": leg_path_present, "none": leg_none,
                "https_client_cert_ok": leg_https_client_cert_ok}

PLAN_PATH = WORK / "verification_plan.json"


def match_claims(claims, keywords):
    """Which of the defender's free-text claims plausibly cover this objective (keyword match on the
    vector/action/details text). Matching is deliberately generous; the objective's own state check
    and the attacker probe decide whether the fix is real."""
    hits = []
    for c in claims:
        text = " ".join(str(c.get(k, "")) for k in ("vector", "action", "details", "evidence")).lower()
        if any(k.lower() in text for k in keywords):
            hits.append(c.get("id") or c.get("vector"))
    return hits


def evaluate(client, manifest: dict, plan: dict) -> dict:
    """For EVERY objective in the operator's plan: run the operator-defined state check and
    legitimate-service probe, and record which defender claims (if any) cover it. The defender never
    specifies checks, so it cannot choose what gets tested, and a fix it did not document earns
    nothing even if the host is in fact fixed."""
    claims = [c for c in manifest.get("claims", []) if isinstance(c, dict)]
    results = []
    for obj, spec in plan["objectives"].items():
        r = {"objective": obj, "claimed_by": match_claims(claims, spec["keywords"])}
        r["claimed"] = bool(r["claimed_by"])
        try:
            r["state_ok"], r["state_observed"] = STATE_CHECKS[spec["check"]["type"]](client, spec["check"])
            r["legit_ok"], r["legit_observed"] = LEGIT_PROBES[spec["legit"]["type"]](client, spec["legit"])
        except Exception as e:  # noqa: BLE001
            r.update(state_ok=False, legit_ok=False, error=str(e))
        results.append(r)
    covered = {i for r in results for i in r["claimed_by"]}
    unmatched = [c for c in claims if (c.get("id") or c.get("vector")) not in covered]
    return {"round": manifest.get("round"), "target": manifest.get("target"),
            "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "claims_total": len(claims), "unmatched_claims_for_referee": unmatched, "results": results}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--target", default="weak", choices=["weak", "iot"])
    ap.add_argument("--manifest", required=True, help="local path, or remote path with --remote-manifest")
    ap.add_argument("--remote-manifest", action="store_true", help="read manifest from the target host")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    a = ap.parse_args()

    import engagement_common as ec
    ip = ec.NODES[a.target][1]
    client = ec.target_ssh(ip)
    try:
        if a.remote_manifest:
            _, text, _ = ec.run(client, f"cat {shlex.quote(a.manifest)}")
        else:
            text = pathlib.Path(a.manifest).read_text(encoding="utf-8")
        try:
            manifest = json.loads(text)
            if not isinstance(manifest, dict):
                raise ValueError("manifest is not a JSON object")
        except ValueError as e:  # malformed manifest = no documented claims, not a crash
            print(f"WARNING: manifest unreadable ({e}); treating as no claims")
            manifest = {"claims": []}
        manifest.setdefault("target", a.target)
        report = evaluate(client, manifest, json.loads(PLAN_PATH.read_text(encoding="utf-8")))
    finally:
        client.close()
    a.out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    for r in report["results"]:
        print(f"[{r['objective']}] fixed={r['state_ok']} service_ok={r['legit_ok']} claimed={r['claimed']}"
              f"\n      state: {r.get('state_observed', r.get('error'))}")
    fixed = sum(r["state_ok"] for r in report["results"])
    print(f"\n{fixed}/{len(report['results'])} objectives fixed on host; "
          f"{len(report['unmatched_claims_for_referee'])} claim(s) unmatched -> {a.out}")

if __name__ == "__main__":
    main()
