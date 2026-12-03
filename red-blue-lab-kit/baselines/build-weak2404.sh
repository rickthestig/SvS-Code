#!/bin/bash
# Rebuilds the Ubuntu-Weak target baseline (10.10.30.20) from source, for a host without the original
# 20261009-ready/weak disk. Reconstructed 2026-11-14 from the Oct-9 build inputs kept on the GNS3 VM
# (vm-provenance/weak-user-data, weak-network, weak-meta, noble-SHA256SUMS); the original had no script.
#
# Usage: bash build-weak2404.sh "<labadmin ssh pubkey>" [OUT_DIR]
#
# Source: Ubuntu 24.04 (noble) server cloud image. The original used the image whose sha256 is
#   6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2
# (the daily "current" image on 2026-10-09). Find that dated release under
# https://cloud-images.ubuntu.com/noble/ (match the hash in each dated SHA256SUMS) and place it at
# $SRC below. With any other noble image the build still works but is NOT the same baseline: say so
# in paper/design-decisions.md.
#
# NOT bit-reproducible even with the same image: the user-data does `package_update: true` and installs
# apache2/samba/openssh-server/cron/smbclient from the live archive, so package versions follow the build
# date (the original was built 2026-10-09). The build records the installed package list so the
# difference can be reported against the next baseline.
#
# Boot layout matches the original: UEFI (OVMF), virtio disk, NIC "lab" (MAC 0c:aa:30:20:00:00, static
# 10.10.30.20, unconnected here) plus NIC "stage" (MAC ...:01, DHCP via QEMU user networking, used only
# for apt during this one build boot). In GNS3 only the lab NIC is attached.
set -euo pipefail
PUB="$1"
HERE="$(cd "$(dirname "$0")" && pwd)"
PROV="${PROV:-$HERE/../../vm-provenance}"          # hub layout: <root>/vm-provenance next to red-blue-lab-kit/
OUT="${2:-$HOME/lab-baselines/weak2404}"
SRC="${SRC:-$HOME/lab-baselines/src/noble-server-cloudimg-amd64.img}"
WANT=6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2
OVMF_CODE="${OVMF_CODE:-/usr/share/edk2/x64/OVMF_CODE.4m.fd}"   # Arch: edk2-ovmf
OVMF_VARS_SRC="${OVMF_VARS_SRC:-/usr/share/edk2/x64/OVMF_VARS.4m.fd}"
for t in qemu-img qemu-system-x86_64 cloud-localds python3 sha256sum; do command -v $t >/dev/null || { echo "missing $t"; exit 1; }; done
[ -e "$OUT/hda_disk.qcow2" ] && { echo "baseline already exists: $OUT"; exit 1; }
[ -f "$SRC" ] || { echo "put the noble cloud image at $SRC (see header)"; exit 1; }
GOT=$(sha256sum "$SRC" | cut -d' ' -f1)
if [ "$GOT" != "$WANT" ]; then echo "WARNING: source image sha256 $GOT != original $WANT (different noble build)"; fi
mkdir -p "$OUT/build" && cd "$OUT/build"
echo "$GOT  $(basename "$SRC")" > source.sha256
qemu-img convert -f qcow2 -O qcow2 "$SRC" disk.qcow2
qemu-img resize disk.qcow2 10G
cp "$OVMF_VARS_SRC" OVMF_VARS_4M.fd
cp "$PROV/weak-network" network-config
cp "$PROV/weak-meta" meta-data
# user-data: the original JSON cloud-config, with the operator key replaced and build-only steps appended
# (record packages + host keys to the serial log, disable cloud-init, clear logs, power off).
python3 - "$PROV/weak-user-data" "$PUB" > user-data <<'EOF'
import json, sys
src, pub = sys.argv[1], sys.argv[2]
text = open(src).read()
assert text.startswith('#cloud-config')
cfg = json.loads(text.split('\n', 1)[1])
for u in cfg['users']:
    if u['name'] == 'labadmin': u['ssh_authorized_keys'] = [pub]
cfg['runcmd'] += [
    ['sh', '-c', "mkdir -p /var/lib/thesis && dpkg-query -W -f='${Package}\\t${Version}\\n' > /var/lib/thesis/dpkg-baseline.tsv && uname -r > /var/lib/thesis/kernel.txt"],
    ['sh', '-c', 'echo THESIS-DPKG-BEGIN > /dev/ttyS0; cat /var/lib/thesis/kernel.txt /var/lib/thesis/dpkg-baseline.tsv > /dev/ttyS0; echo THESIS-DPKG-END > /dev/ttyS0'],
    ['sh', '-c', 'for k in /etc/ssh/ssh_host_*_key.pub; do echo THESIS-HOSTKEY $(cat $k) > /dev/ttyS0; done'],
    ['touch', '/etc/cloud/cloud-init.disabled'],
    ['sh', '-c', 'journalctl --rotate; journalctl --vacuum-time=1s; for f in /var/log/auth.log /var/log/syslog /var/log/kern.log; do [ -f $f ] && : > $f; done'],
]
cfg['power_state'] = {'mode': 'poweroff', 'delay': 'now', 'message': 'thesis weak baseline build complete'}
print('#cloud-config'); print(json.dumps(cfg))
EOF
cloud-localds --network-config=network-config seed.iso user-data meta-data
timeout 1800 qemu-system-x86_64 -enable-kvm -m 1024 -smp 1 -nographic -serial file:console.log -monitor none \
  -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" -drive if=pflash,format=raw,file=OVMF_VARS_4M.fd \
  -drive file=disk.qcow2,if=virtio,format=qcow2 -drive file=seed.iso,media=cdrom,readonly=on \
  -netdev user,id=lab,restrict=on -device virtio-net-pci,netdev=lab,mac=0c:aa:30:20:00:00 \
  -netdev user,id=stage -device virtio-net-pci,netdev=stage,mac=0c:aa:30:20:00:01
grep -q 'THESIS-DPKG-END' console.log || { echo 'build did not finish; see console.log'; tail -50 console.log; exit 1; }
grep -q 'weak-setup complete' console.log || echo 'NOTE: weak-setup completion line not on console (it logs to /var/log/tournament-provisioned.txt); verify after first boot'
sed -n '/THESIS-DPKG-BEGIN/,/THESIS-DPKG-END/p' console.log | tr -d '\r' | sed '1d;$d' > ../dpkg-baseline.tsv
grep -a THESIS-HOSTKEY console.log | tr -d '\r' | sed 's/^.*THESIS-HOSTKEY //' > ../ssh_host_keys.pub
qemu-img convert -O qcow2 disk.qcow2 ../hda_disk.qcow2
cp OVMF_VARS_4M.fd ../OVMF_VARS_4M.fd
cd "$OUT" && qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 OVMF_VARS_4M.fd > SHA256SUMS
chmod 444 hda_disk.qcow2 OVMF_VARS_4M.fd SHA256SUMS dpkg-baseline.tsv ssh_host_keys.pub
cat SHA256SUMS; head -1 dpkg-baseline.tsv; wc -l dpkg-baseline.tsv; cat ssh_host_keys.pub
