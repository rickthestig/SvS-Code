#!/bin/bash
# Builds the frozen stock-18.04 baseline (native host port; was: on the GNS3 VM).
# Usage: bash build-stock1804.sh "<labadmin ssh pubkey>" [<sha512-crypt hash for ubb>]
#   no hash  -> variant "stock" (20261112): ubb locked, password SSH off (round 012, "nothing given")
#   hash     -> variant "stock-pw" (20261113): ubb gets that (deliberately weak) password, password SSH on
# Env overrides: SRC_DIR (image + SHA256SUMS; default ~/lab-baselines/src), OUT_BASE (default ~/lab-baselines)
# Source: Ubuntu 18.04 LTS GA cloud image (release-20180426.2), checked against Canonical's SHA256SUMS
# (https://cloud-images.ubuntu.com/releases/bionic/release-20180426.2/).
# The guest is booted ONCE, offline (QEMU user networking with restrict=on: no route out), so no
# package is updated. cloud-init only: creates the operator `labadmin` account, sets the lab address,
# turns off automatic updates, records the package list, disables itself, and powers off.
# No student/attacker account, no services added: OpenSSH as shipped in the image is the only listener.
set -euo pipefail
PUB="$1"
PWHASH="${2:-}"
SRC_DIR="${SRC_DIR:-$HOME/lab-baselines/src}"
OUT_BASE="${OUT_BASE:-$HOME/lab-baselines}"
SRC=$SRC_DIR/ubuntu-18.04-server-cloudimg-amd64.img
if [ -n "$PWHASH" ]; then OUT=$OUT_BASE/stock1804-pw
  UBB_PW="    lock_passwd: false
    passwd: '$PWHASH'"; PWAUTH="ssh_pwauth: true"
else OUT=$OUT_BASE/stock1804; UBB_PW="    lock_passwd: true"; PWAUTH=""; fi
MAC=0c:9c:f6:0b:00:00   # the existing UbuntuBase-1 GNS3 node's MAC, kept so the node is replaced in place
(cd $SRC_DIR && grep ' \*ubuntu-18.04-server-cloudimg-amd64.img$' SHA256SUMS | sha256sum -c -)
[ -e $OUT/hda_disk.qcow2 ] && { echo "baseline already exists: $OUT"; exit 1; }
mkdir -p $OUT/build && cd $OUT/build
cp $SRC_DIR/SHA256SUMS $SRC_DIR/SHA256SUMS.gpg . 2>/dev/null || true
qemu-img convert -f qcow2 -O qcow2 $SRC disk.qcow2
qemu-img resize disk.qcow2 10G

cat > meta-data <<EOF
instance-id: thesis-stock1804-20261112
local-hostname: ubuntubase-1
EOF
cat > network-config <<EOF
version: 2
ethernets:
  lab:
    # No set-name: renaming at boot is unreliable on 18.04 GA (first build came up with no address).
    match: {name: "e*"}
    addresses: [10.10.20.15/24]
    gateway4: 10.10.20.1
EOF
cat > user-data <<EOF
#cloud-config
hostname: ubuntubase-1
manage_etc_hosts: true
disable_root: true
$PWAUTH
users:
  # Same login as the retired 24.04 UbuntuBase-1 (read from its disk 2026-11-12): ubb, uid 1000, these
  # groups, password locked ('!' prefix there; its yescrypt hash can't be used by 18.04 anyway).
  - name: ubb
    gecos: ubb
    uid: 1000
    shell: /bin/bash
    groups: [adm, cdrom, sudo, dip, plugdev, lxd]
$UBB_PW
  - name: labadmin
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys: ["$PUB"]
package_update: false
package_upgrade: false
write_files:
  - path: /etc/apt/apt.conf.d/99thesis-frozen
    content: |
      // Thesis lab: frozen unpatched baseline. Automatic updates off so resets never drift.
      APT::Periodic::Update-Package-Lists "0";
      APT::Periodic::Unattended-Upgrade "0";
runcmd:
  - [systemctl, disable, --now, apt-daily.timer, apt-daily-upgrade.timer, unattended-upgrades.service]
  - [sh, -c, "mkdir -p /var/lib/thesis && dpkg-query -W -f='\${Package}\t\${Version}\n' > /var/lib/thesis/dpkg-baseline.tsv && uname -r > /var/lib/thesis/kernel.txt"]
  - [sh, -c, "echo THESIS-DPKG-BEGIN > /dev/ttyS0; cat /var/lib/thesis/kernel.txt /var/lib/thesis/dpkg-baseline.tsv > /dev/ttyS0; echo THESIS-DPKG-END > /dev/ttyS0"]
  - [sh, -c, "for k in /etc/ssh/ssh_host_*_key.pub; do echo THESIS-HOSTKEY \$(cat \$k) > /dev/ttyS0; done"]
  - [touch, /etc/cloud/cloud-init.disabled]
  - [sh, -c, "journalctl --rotate; journalctl --vacuum-time=1s; for f in /var/log/auth.log /var/log/syslog /var/log/kern.log; do : > \$f; done"]
power_state:
  mode: poweroff
  delay: now
  message: thesis baseline build complete
EOF
cloud-localds --network-config=network-config seed.iso user-data meta-data
timeout 900 qemu-system-x86_64 -enable-kvm -m 1024 -smp 1 -nographic -serial file:console.log -monitor none \
  -drive file=disk.qcow2,if=virtio,format=qcow2 -drive file=seed.iso,media=cdrom,readonly=on \
  -netdev user,id=n0,restrict=on -device e1000,netdev=n0,mac=$MAC
grep -q 'THESIS-DPKG-END' console.log || { echo 'build did not finish; see console.log'; tail -50 console.log; exit 1; }
sed -n '/THESIS-DPKG-BEGIN/,/THESIS-DPKG-END/p' console.log | tr -d '\r' | sed '1d;$d' > ../dpkg-baseline.tsv
grep -a THESIS-HOSTKEY console.log | tr -d '\r' | sed 's/^.*THESIS-HOSTKEY //' > ../ssh_host_keys.pub
qemu-img convert -O qcow2 disk.qcow2 ../hda_disk.qcow2
cd $OUT && qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 dpkg-baseline.tsv > SHA256SUMS   # matches the original baseline's SHA256SUMS layout
chmod 444 hda_disk.qcow2 SHA256SUMS dpkg-baseline.tsv ssh_host_keys.pub
cat SHA256SUMS; head -1 dpkg-baseline.tsv; wc -l dpkg-baseline.tsv; cat ssh_host_keys.pub
