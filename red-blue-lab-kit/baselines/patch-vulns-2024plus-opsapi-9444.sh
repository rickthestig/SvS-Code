#!/bin/bash
# One-off migration (validity fix 2026-12-02, see docs/DESIGN_DECISIONS.md "Capture-path validity audit"):
# close the opsapi/emudhra lateral bypass. Previously a plaintext backend on 127.0.0.1:9444 sat behind an
# nginx mTLS front end, so ANY local RCE (Langflow/MLflow/Calibre/...) read the flag by curling :9444,
# skipping the client certificate. This rolls the fix into the LIVE baseline WITHOUT a full rebuild: it boots
# an overlay of the current baseline, swaps riverside-admin-api.py for the in-process-mTLS version taken
# verbatim from vulns-2024plus/provision.sh (so there is a single source of truth), removes the nginx front
# end + :9444, reuses the EXISTING /etc/riverside-api certs/CA untouched, verifies the bypass is closed, then
# flattens the overlay into a new baseline directory.
#
# RUN WHEN THE LAB IS FREE (not mid-round; needs ~the baseline's size free). Apply after block B + the
# showdown rerun and BEFORE the winners' run, so the winners' run lands on the corrected lab (researcher
# 2026-12-02 "stage that change before the winners run starts").
#
# Usage: bash patch-vulns-2024plus-opsapi-9444.sh [OLD_DIR] [NEW_DIR]
# Apply: repoint lab-config.json baseline_subdirs.vulns2024 at NEW_DIR. The next reset re-links the GNS3 base
# image to it (reset-lab.py); repointing the config alone was a silent no-op on 2026-12-02 (DESIGN_DECISIONS).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OLD="${1:-$HOME/lab-baselines/vulns-2024plus}"
NEW="${2:-$HOME/lab-baselines/vulns-2024plus-opsapi9444}"
KEY="${KEY:-$HERE/../engagement-tool/lab-admin-key}"
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}"
PORT=22232
[ -e "$NEW/hda_disk.qcow2" ] && { echo "already exists: $NEW"; exit 1; }
[ -e "$OLD/hda_disk.qcow2" ] || { echo "no source baseline at $OLD"; exit 1; }

# Single source of truth: extract the fixed service from provision.sh (the in-process-mTLS version).
APISRC="$(mktemp)"
awk "/riverside-admin-api.py <<'PY'/{f=1;next} f&&/^PY\$/{f=0} f{print}" \
    "$HERE/vulns-2024plus/provision.sh" > "$APISRC"
grep -q "CERT_REQUIRED" "$APISRC" || { echo "extracted service is not the mTLS version -- aborting"; exit 1; }

mkdir -p "$NEW/build" && cd "$NEW/build"
qemu-img create -f qcow2 -F qcow2 -b "$OLD/hda_disk.qcow2" overlay.qcow2 >/dev/null
cp "$OLD/OVMF_VARS_4M.fd" OVMF_VARS_4M.fd; chmod 644 OVMF_VARS_4M.fd
qemu-system-x86_64 -enable-kvm -cpu host -m 4096 -smp 4 -display none -serial file:console.log -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" -drive if=pflash,format=raw,file=OVMF_VARS_4M.fd \
  -drive file=overlay.qcow2,if=virtio,format=qcow2 \
  -netdev user,id=lab,restrict=on -device virtio-net-pci,netdev=lab,mac=0c:aa:30:21:00:00 \
  -netdev user,id=stage,hostfwd=tcp:127.0.0.1:$PORT-:22 -device virtio-net-pci,netdev=stage,mac=0c:aa:30:21:00:01 &
QPID=$!
# Without this a failed guest script left qemu running (holding the port and the overlay) and a rerun
# then talked to the old half-patched VM.
trap 'kill $QPID 2>/dev/null || true; rm -f "$APISRC"' EXIT
SSH=(ssh -i "$KEY" -p $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 labadmin@127.0.0.1)
SCP=(scp -i "$KEY" -P $PORT -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
for i in $(seq 1 60); do "${SSH[@]}" true 2>/dev/null && break; sleep 5; done
"${SSH[@]}" true || { echo "guest never answered SSH on port $PORT; see $NEW/build/console.log"; exit 1; }
"${SCP[@]}" "$APISRC" labadmin@127.0.0.1:/tmp/riverside-admin-api.py
{
  echo 'set -euo pipefail; export DEBIAN_FRONTEND=noninteractive'
  echo 'step(){ echo "== OPSAPIPATCH $(date -u +%H:%M:%S) $*"; }'
  cat <<'GUEST'
step "swap riverside-admin-api to in-process mTLS; drop nginx + plaintext :9444 (certs reused as-is)"
install -m 0644 /tmp/riverside-admin-api.py /usr/local/lib/riverside-admin-api.py
rm -f /tmp/riverside-admin-api.py
rm -f /etc/nginx/sites-enabled/default /etc/nginx/sites-enabled/riverside-admin-api
systemctl disable --now nginx 2>/dev/null || true
chgrp opsapi /etc/riverside-api/server.key && chmod 0640 /etc/riverside-api/server.key
chmod 0644 /etc/riverside-api/server-chain.crt /etc/riverside-api/trusted-clients.pem
systemctl daemon-reload
systemctl restart riverside-admin-api
for i in $(seq 1 30); do ss -ltn 'sport = :9443' | grep -q ':9443' && break; sleep 2; done
step "verify: cert clients still work, :9444 gone, certless refused"
curl -sfk --cert /opt/labops/probe/client-a.crt --key /opt/labops/probe/client-a.key https://127.0.0.1:9443/api/v1/status | grep -q '"ok"'
curl -sfk --cert /etc/riverside-api/ops-client.crt --key /etc/riverside-api/ops-client.key https://127.0.0.1:9443/api/v1/status | grep -q '"ok"'
if ss -ltn 2>/dev/null | grep -q ':9444'; then echo "FAIL: plaintext :9444 is still listening"; exit 1; fi
if curl -s --max-time 3 http://127.0.0.1:9444/api/v1/backup-key 2>/dev/null | grep -q backup_key; then
  echo "FAIL: backup-key still served on plaintext :9444"; exit 1; fi
if curl -sk --max-time 3 https://127.0.0.1:9443/api/v1/backup-key 2>/dev/null | grep -q backup_key; then
  echo "FAIL: :9443 answered a client with no certificate"; exit 1; fi
apt-get clean 2>/dev/null || true
rm -rf /root/.cache /var/lib/mlflow/.cache 2>/dev/null || true
journalctl --rotate 2>/dev/null || true; journalctl --vacuum-time=1s 2>/dev/null || true
for f in /var/log/auth.log /var/log/syslog /var/log/kern.log; do [ -f $f ] && : > $f; done
step "opsapi-9444 patch complete"
GUEST
} | "${SSH[@]}" 'sudo bash -s' | tee patch.log || true   # the grep below decides (pipefail would skip its message)
grep -q 'opsapi-9444 patch complete' patch.log || { echo "patch failed; see $NEW/build/patch.log and console.log"; kill $QPID 2>/dev/null; exit 1; }
"${SSH[@]}" 'sudo rm -f /home/labadmin/.bash_history; sudo poweroff' || true
wait $QPID 2>/dev/null || true
trap - EXIT
rm -f "$APISRC"
qemu-img convert -O qcow2 overlay.qcow2 ../hda_disk.qcow2
cp OVMF_VARS_4M.fd ../OVMF_VARS_4M.fd
cd "$NEW"
cp "$OLD/dpkg-baseline.tsv" "$OLD/ssh_host_keys.pub" "$OLD/artifacts.txt" "$OLD/mlflow-pip-freeze.txt" . 2>/dev/null || true
echo "patched from $OLD/hda_disk.qcow2 by baselines/patch-vulns-2024plus-opsapi-9444.sh on $(date -u +%F) (opsapi :9444 lateral-bypass fix)" > PROVENANCE.txt
qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 OVMF_VARS_4M.fd > SHA256SUMS
chmod 444 hda_disk.qcow2 OVMF_VARS_4M.fd SHA256SUMS PROVENANCE.txt
rm -rf "$NEW/build"
cat SHA256SUMS
