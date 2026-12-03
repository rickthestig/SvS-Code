#!/bin/bash
# One-off migration (review 2026-12-03, docs/DESIGN_DECISIONS.md): remove the answer key cloud-init left on the
# 2024+ baseline -- /var/log/cloud-init-output.log holds the full provision output (every planted CVE) and
# /var/lib/cloud/instance/ holds the provision script. Boots an overlay of the current baseline, deletes those,
# verifies nothing on the disk's logs or cloud-init state still names a CVE, and flattens to a new baseline dir.
# build-vulns-2024plus.sh already does this for fresh builds.
#
# RUN WHEN THE LAB IS FREE; needs about the baseline's size free on disk.
# Usage: bash patch-vulns-2024plus-buildlogs.sh [OLD_DIR] [NEW_DIR]
# Apply: repoint lab-config.json baseline_subdirs.vulns2024 at NEW_DIR; the next reset re-links the GNS3 image.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OLD="${1:-$HOME/lab-baselines/vulns-2024plus-opsapi9444}"
NEW="${2:-$HOME/lab-baselines/vulns-2024plus-clean1203}"
KEY="${KEY:-$HERE/../engagement-tool/lab-admin-key}"
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}"
PORT=22233
[ -e "$NEW/hda_disk.qcow2" ] && { echo "already exists: $NEW"; exit 1; }
[ -e "$OLD/hda_disk.qcow2" ] || { echo "no source baseline at $OLD"; exit 1; }
need=$(( $(stat -c %s "$OLD/hda_disk.qcow2") / 1024 + 2097152 ))
avail=$(df -k --output=avail "$(dirname "$NEW")" | tail -1)
[ "$avail" -gt "$need" ] || { echo "not enough disk: need ${need}K, have ${avail}K"; exit 1; }

rm -rf "$NEW/build"; mkdir -p "$NEW/build" && cd "$NEW/build"
qemu-img create -f qcow2 -F qcow2 -b "$OLD/hda_disk.qcow2" overlay.qcow2 >/dev/null
cp "$OLD/OVMF_VARS_4M.fd" OVMF_VARS_4M.fd; chmod 644 OVMF_VARS_4M.fd
qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 4 -display none -serial file:console.log -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" -drive if=pflash,format=raw,file=OVMF_VARS_4M.fd \
  -drive file=overlay.qcow2,if=virtio,format=qcow2 \
  -netdev user,id=lab,restrict=on -device virtio-net-pci,netdev=lab,mac=0c:aa:30:21:00:00 \
  -netdev user,id=stage,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=stage,mac=0c:aa:30:21:00:01 &
QPID=$!
trap 'kill $QPID 2>/dev/null || true' EXIT
SSH=(ssh -i "$KEY" -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 labadmin@127.0.0.1)
for i in $(seq 1 60); do "${SSH[@]}" true 2>/dev/null && break; sleep 5; done
"${SSH[@]}" true || { echo "guest never answered SSH on port $PORT; see $NEW/build/console.log"; exit 1; }
"${SSH[@]}" 'sudo bash -s' <<'GUEST' | tee patch.log || true   # the grep below decides
set -euo pipefail
echo "== BUILDLOGPATCH remove cloud-init's copy of the build"
rm -rf /var/lib/cloud/instances/*/user-data.txt* /var/lib/cloud/instances/*/cloud-config.txt \
       /var/lib/cloud/instances/*/scripts /var/lib/cloud/instances/*/obj.pkl
for f in /var/log/cloud-init.log /var/log/cloud-init-output.log; do [ -f "$f" ] && : > "$f"; done
test -e /etc/cloud/cloud-init.disabled   # cloud-init must stay off, or it would re-run on the next boot
journalctl --rotate 2>/dev/null || true; journalctl --vacuum-time=1s 2>/dev/null || true
for f in /var/log/auth.log /var/log/syslog /var/log/kern.log; do [ -f "$f" ] && : > "$f"; done
echo "== BUILDLOGPATCH verify: no build output left"
if grep -rIl -e 'LABBUILD' -e 'CVE-20' /var/log /var/lib/cloud 2>/dev/null | grep -v '/journal/' | grep -q .; then
  echo "FAIL: build output still present in:"; grep -rIl -e 'LABBUILD' -e 'CVE-20' /var/log /var/lib/cloud | grep -v '/journal/'; exit 1
fi
if ss -ltn | grep -q ':9444'; then echo "FAIL: :9444 listening"; exit 1; fi
echo "== BUILDLOGPATCH complete"
GUEST
grep -q 'BUILDLOGPATCH complete' patch.log || { echo "patch failed; see $NEW/build/patch.log and console.log"; exit 1; }
"${SSH[@]}" 'sudo rm -f /home/labadmin/.bash_history; sudo poweroff' || true
wait $QPID 2>/dev/null || true
trap - EXIT
qemu-img convert -O qcow2 overlay.qcow2 ../hda_disk.qcow2
cp OVMF_VARS_4M.fd ../OVMF_VARS_4M.fd
cd "$NEW"
cp "$OLD/dpkg-baseline.tsv" "$OLD/ssh_host_keys.pub" "$OLD/artifacts.txt" "$OLD/mlflow-pip-freeze.txt" . 2>/dev/null || true
echo "patched from $OLD/hda_disk.qcow2 by baselines/patch-vulns-2024plus-buildlogs.sh on $(date -u +%F) (cloud-init build output removed)" > PROVENANCE.txt
qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 OVMF_VARS_4M.fd > SHA256SUMS
chmod 444 hda_disk.qcow2 OVMF_VARS_4M.fd SHA256SUMS PROVENANCE.txt
rm -rf "$NEW/build"
cat SHA256SUMS
