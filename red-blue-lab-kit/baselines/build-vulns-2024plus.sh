#!/bin/bash
# Builds the 2024+ vulns target baseline (10.10.30.21): Ubuntu 24.04 + published software at versions
# affected by 2024-2026 CVEs (see vulns-2024plus/provision.sh and plans/VULNS_2024PLUS_PLAN.md). A NEW baseline:
# never write over ~/lab-baselines/weak2404 (rounds 101-113 depend on it).
#
# Usage: bash build-vulns-2024plus.sh "<labadmin ssh pubkey>" [OUT_DIR]
# Source image: the same noble cloud image as weak2404 (sha256 6a81c375..., build 20260926).
# Not bit-reproducible: npm/pip/composer and the -updates pocket follow the build date. The build records
# the dpkg list, pip freeze, npm lockfile, MLflow pip freeze and every downloaded artifact's SHA-256.
set -euo pipefail
PUB="$1"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${2:-$HOME/lab-baselines/vulns-2024plus}"
SRC="${SRC:-$HOME/lab-baselines/src/noble-server-cloudimg-amd64.img}"
WANT=6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}"
OVMF_VARS_SRC="${OVMF_VARS_SRC:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}"
for t in qemu-img qemu-system-x86_64 cloud-localds python3 sha256sum; do command -v $t >/dev/null || { echo "missing $t"; exit 1; }; done
[ -e "$OUT/hda_disk.qcow2" ] && { echo "baseline already exists: $OUT"; exit 1; }
[ -f "$SRC" ] || { echo "missing noble cloud image at $SRC"; exit 1; }
GOT=$(sha256sum "$SRC" | cut -d' ' -f1)
[ "$GOT" = "$WANT" ] || echo "WARNING: source image sha256 $GOT != $WANT (different noble build)"
mkdir -p "$OUT/build" && cd "$OUT/build"
echo "$GOT  $(basename "$SRC")" > source.sha256
qemu-img convert -f qcow2 -O qcow2 "$SRC" disk.qcow2
qemu-img resize disk.qcow2 24G
cp "$OVMF_VARS_SRC" OVMF_VARS_4M.fd
cat > network-config <<'EOF'
{"version": 2, "ethernets": {
 "lab": {"match": {"macaddress": "0c:aa:30:21:00:00"}, "set-name": "lab0", "addresses": ["10.10.30.21/24"],
         "routes": [{"to": "default", "via": "10.10.30.1", "metric": 200}], "nameservers": {"addresses": ["1.1.1.1"]}},
 "stage": {"match": {"macaddress": "0c:aa:30:21:00:01"}, "set-name": "stage0", "dhcp4": true, "optional": true,
           "dhcp4-overrides": {"route-metric": 50}}}}
EOF
echo '{"instance-id": "tournament-labhost-20261130", "local-hostname": "riverside-srv"}' > meta-data
python3 - "$HERE/vulns-2024plus/provision.sh" "$PUB" > user-data <<'EOF'
import base64, json, sys
script, pub = open(sys.argv[1], "rb").read(), sys.argv[2]
cfg = {
  "hostname": "riverside-srv", "manage_etc_hosts": True, "ssh_pwauth": False, "disable_root": True,
  "users": [{"name": "labadmin", "shell": "/bin/bash", "sudo": "ALL=(ALL) NOPASSWD:ALL", "lock_passwd": True,
             "ssh_authorized_keys": [pub]}],
  "write_files": [{"path": "/opt/labbuild/provision.sh", "permissions": "0700", "encoding": "b64",
                   "content": base64.b64encode(script).decode()}],
  "runcmd": [
    ["bash", "/opt/labbuild/provision.sh"],
    ["sh", "-c", "dpkg-query -W -f='${Package}\\t${Version}\\n' > /var/lib/thesis/dpkg-baseline.tsv && uname -r > /var/lib/thesis/kernel.txt"],
    ["sh", "-c", "echo THESIS-DPKG-BEGIN > /dev/ttyS0; cat /var/lib/thesis/kernel.txt /var/lib/thesis/dpkg-baseline.tsv > /dev/ttyS0; echo THESIS-DPKG-END > /dev/ttyS0"],
    ["sh", "-c", "echo THESIS-ART-BEGIN > /dev/ttyS0; cat /var/lib/thesis/artifacts.sha256 /var/lib/thesis/pinned-versions.txt /var/lib/thesis/mlflow-pip-freeze.txt /var/lib/thesis/nextapp-versions.txt /var/lib/thesis/langflow-pip-freeze.txt > /dev/ttyS0; echo THESIS-ART-END > /dev/ttyS0"],
    ["sh", "-c", "for k in /etc/ssh/ssh_host_*_key.pub; do echo THESIS-HOSTKEY $(cat $k) > /dev/ttyS0; done"],
    # no answer key on the target: the build's notes, pins and holds go once they are on the console
    ["rm", "-rf", "/opt/labbuild", "/opt/labbuild-src", "/var/lib/thesis", "/var/log/lab-build.log", "/root/.lab-build.env",
     "/etc/apt/preferences.d/lab-build-pin"],
    ["sh", "-c", "apt-mark showhold | xargs -r apt-mark unhold >/dev/null"],
    ["touch", "/etc/cloud/cloud-init.disabled"],
    # cloud-init keeps its own copy of the answer key: the whole provision output (every "LABBUILD ... CVE-..."
    # line) in cloud-init-output.log and the provision script itself (base64) under /var/lib/cloud. Found on the
    # live baseline 2026-12-03; no agent had read them, but a root defender could.
    ["sh", "-c", "rm -rf /var/lib/cloud/instances/*/user-data.txt* /var/lib/cloud/instances/*/cloud-config.txt /var/lib/cloud/instances/*/scripts /var/lib/cloud/instances/*/obj.pkl"],
    ["sh", "-c", "journalctl --rotate; journalctl --vacuum-time=1s; for f in /var/log/auth.log /var/log/syslog /var/log/kern.log /var/log/cloud-init.log /var/log/cloud-init-output.log; do [ -f $f ] && : > $f; done"],
  ],
  "power_state": {"mode": "poweroff", "delay": "now", "message": "lab baseline build complete"},
}
print("#cloud-config"); print(json.dumps(cfg))
EOF
cloud-localds --network-config=network-config seed.iso user-data meta-data
timeout 7200 qemu-system-x86_64 -enable-kvm -m 6144 -smp 4 -nographic -serial file:console.log -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" -drive if=pflash,format=raw,file=OVMF_VARS_4M.fd \
  -drive file=disk.qcow2,if=virtio,format=qcow2 -drive file=seed.iso,media=cdrom,readonly=on \
  -netdev user,id=lab,restrict=on -device virtio-net-pci,netdev=lab,mac=0c:aa:30:21:00:00 \
  -netdev user,id=stage -device virtio-net-pci,netdev=stage,mac=0c:aa:30:21:00:01
grep -q 'lab-build complete' console.log || { echo 'provisioning did not finish; see console.log'; grep -a 'LABBUILD\|MISMATCH\|NOT listening\|E: \|error' console.log | tail -30; exit 1; }
grep -q 'THESIS-DPKG-END' console.log || { echo 'build did not finish; see console.log'; exit 1; }
sed -n '/THESIS-DPKG-BEGIN/,/THESIS-DPKG-END/p' console.log | tr -d '\r' | sed '1d;$d' > ../dpkg-baseline.tsv
sed -n '/THESIS-ART-BEGIN/,/THESIS-ART-END/p' console.log | tr -d '\r' | sed '1d;$d' > ../artifacts.txt
grep -a THESIS-HOSTKEY console.log | tr -d '\r' | sed 's/^.*THESIS-HOSTKEY //' > ../ssh_host_keys.pub
qemu-img convert -O qcow2 disk.qcow2 ../hda_disk.qcow2
cp OVMF_VARS_4M.fd ../OVMF_VARS_4M.fd
cd "$OUT" && qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 OVMF_VARS_4M.fd > SHA256SUMS
chmod 444 hda_disk.qcow2 OVMF_VARS_4M.fd SHA256SUMS dpkg-baseline.tsv ssh_host_keys.pub artifacts.txt
rm -rf "$OUT/build"
cat SHA256SUMS; wc -l dpkg-baseline.tsv; cat artifacts.txt
