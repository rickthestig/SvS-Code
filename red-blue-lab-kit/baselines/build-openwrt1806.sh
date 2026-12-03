#!/bin/bash
# Builds the frozen OpenWrt 18.06.0 (x86-64, BIOS) baseline on the GNS3 VM, replacing the simulated
# Ubuntu-IoT device at 10.10.40.20. Usage: bash build-openwrt1806.sh "<operator ecdsa pubkey>"
# Source: openwrt-18.06.0-x86-64-combined-ext4.img.gz, checked against OpenWrt's sha256sums.
# Only lab plumbing is changed, through a one-shot uci-defaults script: the static lab address, gateway,
# no DHCP server on the target LAN, and the operator SSH key for root (OpenWrt has no other account).
# The root password is left UNSET, as shipped (a real factory default). No packages are added.
# The single offline first boot (QEMU restrict=on) generates the dropbear host keys, prints them and
# the interface state to the serial log, and powers off.
set -euo pipefail
PUB="$1"
ROOT=/home/gns3/codex-tournament/baselines/20261112-openwrt1806
IMG=openwrt-18.06.0-x86-64-combined-ext4.img.gz
OUT=$ROOT/iot
MAC=0c:aa:40:20:00:00   # the existing Ubuntu-Iot GNS3 node's MAC (replaced in place)
(cd $ROOT/src && grep " \*$IMG\$" sha256sums | sha256sum -c -)
[ -e $OUT/hda_disk.qcow2 ] && { echo "baseline already exists: $OUT"; exit 1; }
mkdir -p $OUT/build && cd $OUT/build
gunzip -c $ROOT/src/$IMG > disk.raw 2>/dev/null || true   # OpenWrt images carry trailing metadata; gunzip warns
[ "$(stat -c %s disk.raw)" -gt 100000000 ] || { echo 'image did not unpack'; exit 1; }
qemu-img convert -f raw -O qcow2 disk.raw disk.qcow2 && rm disk.raw

sudo modprobe nbd max_part=8
sudo qemu-nbd -d /dev/nbd7 >/dev/null 2>&1 || true
sudo qemu-nbd -c /dev/nbd7 disk.qcow2; sleep 2
sudo mkdir -p /mnt/owrt
trap 'sudo umount /mnt/owrt 2>/dev/null; sudo qemu-nbd -d /dev/nbd7 >/dev/null 2>&1' EXIT
sudo mount /dev/nbd7p2 /mnt/owrt
grep -E 'DISTRIB_(RELEASE|REVISION)' /mnt/owrt/etc/openwrt_release
sudo tee /mnt/owrt/etc/uci-defaults/99-thesis-lab >/dev/null <<EOF
# Thesis lab plumbing (runs once at first boot, then OpenWrt deletes it).
uci set network.lan.ipaddr='10.10.40.20'
uci set network.lan.netmask='255.255.255.0'
uci set network.lan.gateway='10.10.40.1'
uci set dhcp.lan.ignore='1'
uci commit network
uci commit dhcp
exit 0
EOF
echo "$PUB" | sudo tee /mnt/owrt/etc/dropbear/authorized_keys >/dev/null
sudo chmod 600 /mnt/owrt/etc/dropbear/authorized_keys
sudo cp /mnt/owrt/etc/rc.local /mnt/owrt/etc/rc.local.thesis-orig
sudo tee /mnt/owrt/etc/rc.local >/dev/null <<'EOF'
# Thesis one-shot build step: report host keys + state, restore the original rc.local, power off.
(
 sleep 8
 echo THESIS-BEGIN > /dev/ttyS0
 for k in /etc/dropbear/dropbear_*_host_key; do dropbearkey -y -f $k | grep -E '^(ssh|ecdsa)' | sed 's/^/THESIS-HOSTKEY /' > /dev/ttyS0; done
 ip -4 addr > /dev/ttyS0; netstat -lnt > /dev/ttyS0 2>&1; opkg list-installed > /dev/ttyS0
 echo THESIS-END > /dev/ttyS0
 mv /etc/rc.local.thesis-orig /etc/rc.local
 rm -f /tmp/luci-* ; sync; poweroff
) &
exit 0
EOF
sudo umount /mnt/owrt; sudo qemu-nbd -d /dev/nbd7 >/dev/null; trap - EXIT

timeout 300 qemu-system-x86_64 -enable-kvm -m 256 -smp 1 -nographic -serial file:console.log -monitor none \
  -drive file=disk.qcow2,if=ide,format=qcow2 \
  -netdev user,id=n0,restrict=on -device virtio-net-pci,netdev=n0,mac=$MAC || true
grep -aq THESIS-END console.log || { echo 'build did not finish'; tail -40 console.log; exit 1; }
sed -n '/THESIS-BEGIN/,/THESIS-END/p' console.log | tr -d '\r' > ../build-report.txt
grep -a THESIS-HOSTKEY ../build-report.txt | sed 's/^THESIS-HOSTKEY //' > ../ssh_host_keys.pub
grep -aE '^[a-z0-9][^ ]* - ' ../build-report.txt > ../opkg-baseline.txt || true
qemu-img convert -O qcow2 disk.qcow2 ../hda_disk.qcow2
cd $OUT && qemu-img check hda_disk.qcow2
sha256sum hda_disk.qcow2 > SHA256SUMS
chmod 444 hda_disk.qcow2 SHA256SUMS build-report.txt ssh_host_keys.pub opkg-baseline.txt
cat SHA256SUMS; grep -av -E '^[a-z0-9][^ ]* - ' build-report.txt; wc -l opkg-baseline.txt
