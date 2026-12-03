#!/usr/bin/env python3
"""Append an operator SSH key to the OpenWrt baseline's dropbear authorized_keys, rootless.

The hub's prebuilt OpenWrt 18.06 disk (vm-provenance) ships the ORIGINAL operator key whose
private half was not copied off the old host. This appends this host's key (the original line
is kept; dropbear accepts multiple lines), leaving everything else byte-identical. Host keys
are untouched, so the provenance ssh_host_keys.pub still matches.

Usage: openwrt-append-key.py <hda_disk.qcow2> <pubkey-file>
"""
import subprocess, sys, tempfile, pathlib, shutil

disk, pubfile = sys.argv[1], sys.argv[2]
pub = pathlib.Path(pubfile).read_text().strip()
work = pathlib.Path(tempfile.mkdtemp(prefix="owrt-"))
try:
    subprocess.run(["qemu-img", "convert", "-O", "raw", disk, str(work / "d.raw")], check=True)
    # OpenWrt 18.06 x86-64 combined-ext4: p1 boot, p2 rootfs (ext4), MBR at 63/33792 sectors
    import struct
    with open(work / "d.raw", "rb") as f:
        mbr = f.read(512)
        start = struct.unpack("<I", mbr[446+8:446+12])[0]  # first (only real) partition
    # find the ext4 partition: try p2's layout (33792) or scan for the ext magic via disklabel-free
    # heuristic: the OpenWrt image has exactly two partitions; the ext4 one is the larger second.
    # Parse both partition entries and pick the non-boot type 0x83.
    parts = []
    for i in range(4):
        e = mbr[446+16*i:446+16*(i+1)]
        ptype = e[4]
        pstart, psize = struct.unpack("<II", e[8:16])
        if ptype and psize:
            parts.append((pstart, psize))
    start, size = max(parts, key=lambda p: p[1])  # the rootfs is the big one
    part = work / "p.img"
    with open(work / "d.raw", "rb") as src, open(part, "wb") as dst:
        src.seek(start * 512)
        left = size * 512
        while left:
            b = src.read(min(64 << 20, left))
            if not b:
                break
            dst.write(b)
            left -= len(b)
    # current keys + append
    old = subprocess.run(["debugfs", "-R", "cat /etc/dropbear/authorized_keys", str(part)],
                         capture_output=True, text=True, check=True).stdout
    new = old.rstrip("\n") + "\n" + pub + "\n"
    (work / "ak").write_text(new)
    subprocess.run(["debugfs", "-w", "-R", "rm /etc/dropbear/authorized_keys", str(part)],
                   check=True, capture_output=True)
    subprocess.run(["debugfs", "-w", "-R", "write " + str(work / "ak") + " /etc/dropbear/authorized_keys",
                   str(part)], check=True, capture_output=True)
    for cmd in ("sif /etc/dropbear/authorized_keys mode 0100600",
                "sif /etc/dropbear/authorized_keys uid 0",
                "sif /etc/dropbear/authorized_keys gid 0"):
        subprocess.run(["debugfs", "-w", "-R", cmd, str(part)], check=True, capture_output=True)
    # put it back
    with open(part, "rb") as src, open(work / "d.raw", "r+b") as dst:
        dst.seek(start * 512)
        while True:
            b = src.read(64 << 20)
            if not b:
                break
            dst.write(b)
    subprocess.run(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(work / "d.raw"), disk], check=True)
    print(f"appended operator key to {disk}")
finally:
    shutil.rmtree(work, ignore_errors=True)
