#!/usr/bin/env python3
"""pfSense CE 2.7.2 headless install (serial console), manual-partition path.

Why: pfSense 2.7.2's `bsdinstall script`/`scriptedpart` is broken (partedit.c commits the layout
only if geom_gettree() FAILS -- inverted condition), so the scripted installer silently writes no
fstab and mounts nothing. The FreeBSD handbook's advanced-install path works instead: from the
installer's Rescue Shell, partition by hand (MBR + freebsd slice + BSD label, matching pfSense's
own BIOS default scheme), newfs, write /tmp/bsdinstall_etc/fstab, then run the remaining bsdinstall
verbs (mount/checksum/distextract/bootconfig/config/entropy/umount) which are all non-interactive.

The VM powers off right after -- before any first boot; the real config comes from the restored
XML injected into the UFS root with debugfs afterwards.

Usage: ../.venv/bin/python install3.py [disk.qcow2]
"""
import sys, time, pathlib
import pexpect

HERE = pathlib.Path(__file__).parent
ISO = str(HERE / "work/pfSense-serial-install.iso")
disk = sys.argv[1] if len(sys.argv) > 1 else str(HERE / "work/pf-disk.qcow2")
log = open(HERE / "work/install-console.log", "w")

cmd = ("qemu-system-x86_64 -enable-kvm -m 2048 -smp 1 -nographic -serial stdio -monitor none "
       f"-cdrom {ISO} -drive file={disk},if=virtio,format=qcow2 "
       "-netdev user,id=n0,restrict=on -device e1000,netdev=n0,mac=0c:c4:4e:e1:00:00")
c = pexpect.spawn("/bin/bash", ["-c", cmd], encoding="utf-8", codec_errors="replace", timeout=240)
c.logfile_read = log

def step(pat, what, send=None, timeout=240):
    print(f"[..] {what}", flush=True)
    try:
        c.expect(pat, timeout=timeout)
    except pexpect.TIMEOUT:
        print(f"[!!] TIMEOUT at: {what}\n--- console tail ---\n{c.before[-2500:]}", flush=True)
        c.terminate(force=True)
        raise SystemExit(2)
    if send is not None:
        time.sleep(0.5)
        c.send(send)
    print(f"[ok] {what}", flush=True)

def sh(cmdline, timeout=120, ok_rc=0):
    marker = "RC" + str(abs(hash(cmdline)) % 99991)
    c.send(cmdline + f"; echo {marker}=$?\r")
    try:
        c.expect(marker + r"=(\d+)", timeout=timeout)
        rc = int(c.match.group(1))
    except pexpect.TIMEOUT:
        print(f"[TIMEOUT] {cmdline}\n--- tail ---\n{c.before[-1500:]}", flush=True)
        c.terminate(force=True)
        raise SystemExit(2)
    print(f"[{'ok' if rc == ok_rc else f'RC={rc}'}] {cmdline}", flush=True)
    if rc != ok_rc:
        print(f"[!!] unexpected exit code for: {cmdline}", flush=True)
        c.terminate(force=True)
        raise SystemExit(3)
    return c.before

step("Console type", "terminal type prompt", send="\r")
step("Accept", "license dialog", send="\r")
step("Recover config.xml", "welcome menu", send="R")
time.sleep(1)
c.send("\r")
step("# ", "rescue shell prompt")
c.send("echo SHELL_READY\r")
step("SHELL_READY", "shell responds")

# --- clean any leftovers, then pfSense's own BIOS-default layout: MBR + freebsd slice + BSD label
sh("gpart destroy -F vtbd0; true")
sh("gpart create -s MBR vtbd0")
sh("gpart add -t freebsd vtbd0")
sh("gpart create -s BSD vtbd0s1")
sh("gpart add -t freebsd-ufs -s 95g vtbd0s1")
sh("gpart add -t freebsd-swap vtbd0s1")
sh("gpart bootcode -b /boot/mbr vtbd0")
sh("gpart bootcode -b /boot/boot vtbd0s1")
sh("newfs /dev/vtbd0s1a", timeout=300)

# --- fstab for the remaining bsdinstall verbs (spaces only: the interactive shell would eat tabs)
c.send("mkdir -p /tmp/bsdinstall_etc && cat > /tmp/bsdinstall_etc/fstab <<'XEOF'\r")
c.send("/dev/vtbd0s1a / ufs rw 1 1\r")
c.send("/dev/vtbd0s1b none swap sw 0 0\r")
c.send("XEOF\r")
time.sleep(1)
sh("cat /tmp/bsdinstall_etc/fstab")

# --- the standard install verbs, now that the target is mounted for us by `bsdinstall mount`
sh('export DISTRIBUTIONS="base.txz" BSDINSTALL_DISTDIR=/usr/freebsd-dist')
sh("bsdinstall mount", timeout=180)
sh("mount | grep vtbd0s1a")
sh("bsdinstall checksum", timeout=300)
sh("bsdinstall distextract", timeout=2400)
sh("ls /mnt/bin/sh")
sh("bsdinstall bootconfig", timeout=180)
sh("bsdinstall config", timeout=300)
sh("bsdinstall entropy", timeout=120)
sh("bsdinstall umount", timeout=180)

print("[..] powering off (no first boot)", flush=True)
c.send("shutdown -p now\r")
try:
    c.expect(pexpect.EOF, timeout=120)
except pexpect.TIMEOUT:
    print("[!!] VM did not power off; killing QEMU", flush=True)
    c.terminate(force=True)
log.close()
print("DONE: pfSense installed to", disk, flush=True)
