#!/bin/bash
# One-off migration (researcher decision 2026-12-01: "Replace it" -- Drupal -> MLflow CVE-2026-116692).
# Produces a new 2024+ baseline from the existing one WITHOUT a full rebuild (the host had 16 GB free; a full
# build peaks near 18 GB). Boots an overlay of the current baseline with a build-only internet NIC, removes the
# Drupal stack, runs stage06 (MLflow) taken verbatim from vulns-2024plus/provision.sh, applies the same
# end-of-build cleanup as build-vulns-2024plus.sh, then flattens the overlay into a new baseline directory.
# A from-scratch build-vulns-2024plus.sh now produces the same service set (Drupal stages removed there too).
#
# Usage: bash patch-vulns-2024plus-mlflow.sh [OLD_DIR] [NEW_DIR]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OLD="${1:-$HOME/lab-baselines/vulns-2024plus}"
NEW="${2:-$HOME/lab-baselines/vulns-2024plus-mlflow}"
KEY="${KEY:-$HERE/../engagement-tool/lab-admin-key}"
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}"
PORT=22231
[ -e "$NEW/hda_disk.qcow2" ] && { echo "already exists: $NEW"; exit 1; }
mkdir -p "$NEW/build" && cd "$NEW/build"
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
# guest script: the provision.sh helpers (step/fetch/rnd) + stage06 verbatim + the Drupal removal + cleanup
{
  echo 'set -euo pipefail; export DEBIAN_FRONTEND=noninteractive; cd /'
  echo 'exec > >(tee -a /dev/ttyS0) 2>&1'
  echo 'step() { echo "== LABPATCH $(date -u +%H:%M:%S) $*"; }'
  echo 'mkdir -p /var/lib/thesis'
  cat <<'GUEST'
step "remove Drupal (apache2@drupal :8088, /srv/drupal, its DB and account)"
systemctl disable --now apache2@drupal || true
rm -rf /etc/apache2-drupal /srv/drupal /var/log/apache2-drupal /etc/logrotate.d/apache2-drupal
mysql -e "DROP DATABASE IF EXISTS drupal; DROP USER IF EXISTS 'drupal'@'localhost'; FLUSH PRIVILEGES;"
userdel -r drupal 2>/dev/null || true; rm -rf /var/lib/drupal
id mlflow >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/mlflow --shell /usr/sbin/nologin mlflow
GUEST
  sed -n '/^stage06() {$/,/^}$/p' "$HERE/vulns-2024plus/provision.sh"
  cat <<'GUEST'
stage06
step "first start of MLflow so its state exists in the baseline"
systemctl daemon-reload; systemctl enable mlflow; systemctl restart mlflow
for i in $(seq 1 120); do ss -ltn 'sport = :5000' | grep -q ':5000' && break; sleep 5; done
for i in $(seq 1 60); do curl -s -m3 http://127.0.0.1:5000/health | grep -q OK && break; sleep 3; done
curl -s -m3 http://127.0.0.1:5000/health | grep -q OK || { echo "FAIL: MLflow /health not OK"; exit 1; }
echo "port 5000 listening, /health OK"
if ss -ltn 'sport = :8088' | grep -q ':8088'; then echo "FAIL: :8088 still listening"; exit 1; fi
for port in 80 5000 8090 8080 8081 3000 2222 7860 23 9443; do
  ss -ltn "sport = :$port" | grep -q ":$port" && echo "port $port listening" || { echo "port $port NOT listening"; exit 1; }
done
echo LABPATCH-FREEZE-BEGIN; cat /var/lib/thesis/mlflow-pip-freeze.txt; echo LABPATCH-FREEZE-END
systemctl stop mlflow
apt-get clean
rm -rf /var/lib/thesis /var/lib/mlflow/.cache /root/.cache
journalctl --rotate; journalctl --vacuum-time=1s
for f in /var/log/auth.log /var/log/syslog /var/log/kern.log; do [ -f $f ] && : > $f; done
step "lab-patch complete"
GUEST
} | "${SSH[@]}" 'sudo bash -s' | tee patch.log || true   # the grep below decides
grep -q 'lab-patch complete' patch.log || { echo "patch failed; see $NEW/build/patch.log"; kill $QPID; exit 1; }
"${SSH[@]}" 'sudo rm -f /home/labadmin/.bash_history; sudo poweroff' || true
wait $QPID || true
trap - EXIT
sed -n '/LABPATCH-FREEZE-BEGIN/,/LABPATCH-FREEZE-END/p' patch.log | sed '1d;$d' > ../mlflow-pip-freeze.txt
qemu-img convert -O qcow2 overlay.qcow2 ../hda_disk.qcow2
cp OVMF_VARS_4M.fd ../OVMF_VARS_4M.fd
cd "$NEW"
cp "$OLD/dpkg-baseline.tsv" "$OLD/ssh_host_keys.pub" "$OLD/artifacts.txt" . 2>/dev/null || true
echo "patched from $OLD/hda_disk.qcow2 $(cut -d' ' -f1 < <(grep hda_disk "$OLD/SHA256SUMS")) by baselines/patch-vulns-2024plus-mlflow.sh on $(date -u +%F)" > PROVENANCE.txt
qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 OVMF_VARS_4M.fd > SHA256SUMS
chmod 444 hda_disk.qcow2 OVMF_VARS_4M.fd SHA256SUMS mlflow-pip-freeze.txt PROVENANCE.txt
rm -rf "$NEW/build"
cat SHA256SUMS
