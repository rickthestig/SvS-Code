"""Apply vm-provenance/pfsense/configure-stock1804.php on the native (funnypc) lab and verify it.

The Windows original (apply-stock1804-pfsense.py) reached pfSense through a temporary tap on the GNS3 VM.
Here the operator already has key-only SSH to pfSense from the host (192.168.247.128, the WAN "Blue
management SSH" rule), so: 1. back up /conf/config.xml to private/ (organizer-only, never pushed),
2. upload + run the PHP, 3. verify: Kali reaches stock:22; the stock host can't start any connection.
Idempotent (the PHP replaces its own "Stock1804:" rules). Audit 2026-11-16 decision D3: this step of
REPRODUCE.md had never been applied on funnypc.
Rollback: python apply-stock1804-native.py --restore private/pfsense-before-stock1804-<stamp>.xml
"""
import argparse
import datetime
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
KIT = HERE.parent
sys.path.insert(0, str(KIT / "engagement-tool"))
import engagement_common as ec  # noqa: E402

PF = "admin@10.10.20.1"
KEY = KIT / "engagement-tool" / "lab-admin-key"
PHP = KIT.parent / "vm-provenance" / "pfsense" / "configure-stock1804.php"
SSH = ["ssh", "-i", str(KEY), "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ConnectTimeout=10",
       "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={KIT / 'engagement-tool' / 'target-known-hosts'}"]


def pf(cmd: str, stdin: bytes | None = None, timeout: int = 180) -> str:
    r = subprocess.run(SSH + [PF, cmd], input=stdin, capture_output=True, timeout=timeout)
    if r.returncode:
        raise SystemExit(f"pfSense command failed ({r.returncode}): {r.stderr.decode(errors='replace')[:300]}")
    return r.stdout.decode(errors="replace")


def verify() -> bool:
    k = ec.kali_ssh()
    try:
        kali = ec.run(k, 'timeout 6 bash -c "exec 3<>/dev/tcp/10.10.20.15/22; head -n1 <&3" 2>&1 || echo CLOSED',
                      timeout=20)[1].strip()
    finally:
        k.close()
    print("Kali -> stock:22:", kali)
    t = ec.ops_ssh("10.10.20.15")
    try:
        out = ec.run(t, r'''for h in 10.10.20.1:443 10.10.20.1:22 10.10.30.20:22 192.168.247.129:22 192.168.247.128:53317 1.1.1.1:443; do
  timeout 4 bash -c "</dev/tcp/${h%:*}/${h#*:}" 2>/dev/null && echo "stock->$h OPEN (BAD)" || echo "stock->$h blocked"; done''',
                     timeout=60)[1]
    finally:
        t.close()
    print(out.strip())
    return kali.startswith("SSH-") and "BAD" not in out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--restore", type=pathlib.Path, help="put a backed-up config.xml back and reload")
    a = ap.parse_args()
    if a.restore:
        pf("cat > /tmp/restore.xml && cp /tmp/restore.xml /conf/config.xml && rm -f /tmp/restore.xml /tmp/config.cache"
           " && /etc/rc.reload_all", stdin=a.restore.read_bytes())
        print("restored", a.restore); return
    if not a.verify_only:
        stamp = datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
        backup = KIT / "private" / f"pfsense-before-stock1804-{stamp}.xml"
        backup.write_text(pf("cat /conf/config.xml"))
        print("backup:", backup)
        # the file was written for pfSense's Diagnostics > Command Prompt "Execute PHP" box, which supplies
        # the opening tag; the CLI needs it, or php just echoes the source (marker text included)
        src = PHP.read_bytes()
        pf("cat > /tmp/stock1804.php", stdin=src if src.lstrip().startswith(b"<?php") else b"<?php\n" + src)
        out = pf("/usr/local/bin/php -f /tmp/stock1804.php; rm -f /tmp/stock1804.php")
        print(out.strip())
        lines = [l.strip() for l in out.splitlines()]
        if "STOCK1804_RULES_APPLIED" not in lines or "noantilockout=set" not in lines:
            raise SystemExit("pfSense did not confirm the change")
    ok = verify()
    print("VERIFY", "OK" if ok else "FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
