#!/usr/bin/env python3
"""Inject the restored config.xml into the freshly installed pfSense disk, rootlessly.

e2fsprogs' debugfs can't edit FreeBSD UFS, so we boot the installer ISO once more
(QEMU -boot once=d: CD this boot only, disk afterwards) and use its Rescue Shell to
mount the new UFS root and fetch the config from the host over QEMU user-net
(10.0.2.2 = host). The VM powers off immediately after; the disk has still never
booted pfSense itself.

Usage: ../.venv/bin/python inject-config.py <disk.qcow2> <config.xml> [http-port]
"""
import subprocess, sys, time, pathlib
import pexpect

HERE = pathlib.Path(__file__).parent
ISO = str(HERE / "work/pfSense-serial-install.iso")
disk, cfg = sys.argv[1], sys.argv[2]
port = int(sys.argv[3]) if len(sys.argv) > 3 else 8000
cfg_path = pathlib.Path(cfg).resolve()

# serve the config to the guest (10.0.2.2 in user-net)
httpd = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1",
                          "--directory", str(cfg_path.parent)])
time.sleep(1)
try:
    cmd = ("qemu-system-x86_64 -enable-kvm -m 2048 -smp 1 -nographic -serial stdio -monitor none "
           f"-boot once=d -cdrom {ISO} -drive file={disk},if=virtio,format=qcow2 "
           f"-netdev user,id=n0 -device e1000,netdev=n0,mac=0c:c4:4e:e1:00:00")
    c = pexpect.spawn("/bin/bash", ["-c", cmd], encoding="utf-8", codec_errors="replace", timeout=240)
    c.logfile_read = open(HERE / "work/inject-console.log", "w")

    def step(pat, what, send=None, timeout=240):
        print(f"[..] {what}", flush=True)
        try:
            c.expect(pat, timeout=timeout)
        except pexpect.TIMEOUT:
            print(f"[!!] TIMEOUT at: {what}\n--- tail ---\n{c.before[-2000:]}", flush=True)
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
            print(f"[TIMEOUT] {cmdline}\n--- tail ---\n{c.before[-1200:]}", flush=True)
            c.terminate(force=True)
            raise SystemExit(2)
        print(f"[{'ok' if rc == ok_rc else f'RC={rc}'}] {cmdline}", flush=True)
        if rc != ok_rc:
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

    sh("fsck -p /dev/vtbd0s1a", timeout=300)   # clean the fs (a dirty fs silently breaks rw mounts)
    sh("dhclient em0", timeout=90)             # user-net: address + default route to reach 10.0.2.2
    sh("mount /dev/vtbd0s1a /mnt")
    # pfSense's /conf is an absolute symlink to /cf/conf; write the real directory.
    sh("test -d /mnt/cf/conf && echo CONF_PRESENT")
    sh(f"fetch -o /mnt/cf/conf/config.xml http://10.0.2.2:{port}/{cfg_path.name}", timeout=120)
    sh("head -c 40 /mnt/cf/conf/config.xml")
    sh("grep -c '<filter>' /mnt/cf/conf/config.xml")
    sh("umount /mnt")
    print("[..] powering off", flush=True)
    c.send("shutdown -p now\r")
    try:
        c.expect(pexpect.EOF, timeout=120)
    except pexpect.TIMEOUT:
        print("[!!] VM did not power off; killing", flush=True)
        c.terminate(force=True)
    print("DONE: config injected into", disk, flush=True)
finally:
    httpd.terminate()
