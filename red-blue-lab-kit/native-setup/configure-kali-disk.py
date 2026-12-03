#!/usr/bin/env python3
"""Configure the stock Kali lab image offline (no cloud-init in the image, no console needed).

Injects into the ext4 root partition of the qcow2, via debugfs + e2fsck (rootless):
  - /etc/systemd/network/10-lab.link   rename the lab NIC to eth0 (match by MAC)
  - /etc/network/interfaces.d/lab     static address, gateway, route to the lab subnets
  - /etc/resolv.conf                   nameserver
  - ssh.service enabled (multi-user.target.wants symlink)
  - grub.cfg + serial getty            kernel/console on ttyS0 so the GNS3 telnet console works

Usage: configure-kali-disk.py <disk.qcow2> <mac> <ip/cidr> <gateway> <lab-route-cidr> <route-via> <dns>
"""
import subprocess, sys, pathlib, tempfile, shutil

disk = sys.argv[1]
mac, ip_cidr, gw, lab_cidr, lab_via, dns = sys.argv[2:8]
here = pathlib.Path(__file__).parent

def run(cmd, **kw):
    return subprocess.run(cmd, check=True, **kw)

work = pathlib.Path(tempfile.mkdtemp(prefix="kali-cfg-"))
try:
    run(["qemu-img", "convert", "-O", "raw", disk, str(work / "d.raw")])
    # single ext4 partition at sector 2048 (stock Kali qemu image layout)
    part = work / "part.img"
    with open(work / "d.raw", "rb") as src, open(part, "wb") as dst:
        src.seek(2048 * 512)
        while True:
            b = src.read(64 * 1024 * 1024)
            if not b:
                break
            dst.write(b)
        # sparse-ify: rewrite the file sparsely to save space
    run(["/sbin/e2fsck", "-fy", str(part)], stdout=subprocess.DEVNULL)

    def w(name, content):
        p = work / name
        p.write_text(content)
        subprocess.run(["debugfs", "-w", "-R", f"write {p} /etc/{name}", str(part)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def w_at(name, content, dest):
        p = work / name
        p.write_text(content)
        subprocess.run(["debugfs", "-w", "-R", f"write {p} {dest}", str(part)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    w_at("10-lab.link",
         f"[Match]\nMACAddress={mac}\n\n[Link]\nName=eth0\n",
         "/etc/systemd/network/10-lab.link")
    w_at("lab",
         f"auto eth0\niface eth0 inet static\n    address {ip_cidr}\n    gateway {gw}\n"
         + "".join(f"    up ip route replace 10.10.{n}.0/24 via {lab_via} || true\n" for n in (20, 30, 40, 50)),
         "/etc/network/interfaces.d/lab")
    w_at("resolv.conf", f"nameserver {dns}\n", "/etc/resolv.conf")
    subprocess.run(["debugfs", "-w", "-R",
                    "symlink /etc/systemd/system/multi-user.target.wants/ssh.service /lib/systemd/system/ssh.service",
                    str(part)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # serial console: grub kernel cmdline + serial getty
    subprocess.run(["debugfs", "-R", "dump /boot/grub/grub.cfg " + str(work / "grub.cfg"),
                   str(part)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cfg = (work / "grub.cfg").read_text()
    cfg = cfg.replace(" ro  quiet splash", " ro console=tty0 console=ttyS0,115200n8")
    cfg = cfg.replace(" ro single dis_ucode_ldr ", " ro single dis_ucode_ldr console=ttyS0,115200n8 ")
    (work / "grub.cfg.new").write_text(cfg)
    subprocess.run(["debugfs", "-w", "-R", "rm /boot/grub/grub.cfg", str(part)],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["debugfs", "-w", "-R", "write " + str(work / "grub.cfg.new") + " /boot/grub/grub.cfg",
                    str(part)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["debugfs", "-w", "-R",
                    "symlink /etc/systemd/system/getty.target.wants/serial-getty@ttyS0.service "
                    "/lib/systemd/system/serial-getty@.service",
                    str(part)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    run(["/sbin/e2fsck", "-fy", str(part)], stdout=subprocess.DEVNULL)

    # put the partition back and rebuild the qcow2
    with open(part, "rb") as src, open(work / "d.raw", "r+b") as dst:
        dst.seek(2048 * 512)
        while True:
            b = src.read(64 * 1024 * 1024)
            if not b:
                break
            dst.write(b)
    run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(work / "d.raw"), disk])
    print(f"configured {disk}")
finally:
    shutil.rmtree(work, ignore_errors=True)
