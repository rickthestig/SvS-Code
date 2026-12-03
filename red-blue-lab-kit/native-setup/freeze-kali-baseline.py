#!/usr/bin/env python3
"""Freeze Kali's current disk as the per-round baseline (decision D7, 2026-11-16).

From then on `engagement.restart_kali` (every round start) puts Kali back on a fresh overlay over this
baseline, exactly as reset-lab.py does for the targets, so nothing an attacker writes anywhere on Kali
survives into the next round.

Steps: clean the harness and tool state (the same reset a round start does), shut Kali down through GNS3,
reflink-copy the disk into ~/lab-baselines/<name>/ (read-only, SHA256SUMS), record the name in
lab-config.json `baseline_subdirs.kali`, switch the active disk to an overlay over it, and boot Kali again.
Re-run it after anything is installed on Kali on purpose (a new opencode, changed ~/harness files):
an unfrozen change is lost at the next round start.

Usage: ../.venv/bin/python freeze-kali-baseline.py [--name kali-YYYYMMDD]
"""
import argparse
import datetime
import json
import pathlib
import subprocess
import sys
import time

TOOL = pathlib.Path(__file__).resolve().parent.parent / "engagement-tool"
sys.path.insert(0, str(TOOL))
import engagement_common as ec  # noqa: E402
import lab  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--name", default="kali-" + datetime.date.today().strftime("%Y%m%d"))
    a = ap.parse_args()
    dest = lab.BASELINES_DIR / a.name
    if dest.exists():
        raise SystemExit(f"{dest} exists; pick another --name")
    if ec.load_state().get("round") and not ec.load_state().get("collected"):
        print("NOTE: a round state file exists; make sure no round is running before freezing.")

    print("-- cleaning Kali (harness reset + tool-state wipe) --")
    ec.reset_harness()
    print("-- shutting Kali down --")
    try:
        ec.stop_node_and_wait(ec.KALI_NODE, 300, what="Kali")
    except RuntimeError as e:
        raise SystemExit(str(e))

    project_dir = pathlib.Path(ec.api("GET", f"projects/{ec.PROJECT}")["path"])
    active = project_dir / "project-files" / "qemu" / ec.KALI_NODE / "hda_disk.qcow2"
    tmp = lab.BASELINES_DIR / (a.name + ".partial")
    tmp.mkdir(parents=True)
    disk = tmp / "hda_disk.qcow2"
    print(f"-- copying {active} -> {dest} (reflink where the filesystem allows) --")
    # convert, not cp: if the active disk is already an overlay, the baseline must be a standalone image
    info = json.loads(subprocess.run(["qemu-img", "info", "--output=json", str(active)],
                                     check=True, capture_output=True, text=True).stdout)
    if info.get("backing-filename"):
        subprocess.run(["qemu-img", "convert", "-O", "qcow2", str(active), str(disk)], check=True)
    else:
        subprocess.run(["cp", "--reflink=auto", str(active), str(disk)], check=True)
    subprocess.run(["qemu-img", "check", str(disk)], check=True)
    disk.chmod(0o444)
    sums = subprocess.run(["sha256sum", "hda_disk.qcow2"], cwd=tmp, check=True, capture_output=True, text=True).stdout
    (tmp / "SHA256SUMS").write_text(sums)
    (tmp / "SHA256SUMS").chmod(0o444)
    tmp.rename(dest)
    print(f"   {sums.strip()}")

    cfg_path = TOOL / "lab-config.json"
    cfg = json.loads(cfg_path.read_text())
    cfg.setdefault("baseline_subdirs", {})["kali"] = a.name
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n")
    lab.CONFIG["baseline_subdirs"]["kali"] = a.name
    print(f"-- lab-config.json: baseline_subdirs.kali = {a.name} --")

    # GNS3 rebases the overlay onto the node's base image at every start: make that base the new baseline
    # (hardlink in the GNS3 image directory), or Kali boots on whatever the old base was (fix 2026-11-25).
    ec.pin_kali_node_image()
    print(f"-- GNS3 base image for Kali: {ec.KALI_GNS3_IMAGE} -> {dest}/hda_disk.qcow2 --")

    reset_lab = ec._import_reset_lab()
    vm = lab.connect()
    try:
        print(reset_lab.run_reset(vm, "kali"))
    finally:
        vm.close()
    ec.start_node(ec.KALI_NODE)
    problem = ec.overlay_backing_problem("kali", ec.KALI_NODE)
    if problem:
        raise SystemExit(f"Kali started off the new baseline: {problem}")
    ec.persist_node_backing(ec.KALI_NODE)
    deadline = time.monotonic() + 300
    while True:
        try:
            c = ec.kali_ssh(timeout=10)
            try:
                rc, out, _ = ec.run(c, "ip route | grep -c '^10[.]10'; command -v opencode", timeout=20)
            finally:
                c.close()
            if out.split() and out.split()[0].isdigit() and int(out.split()[0]) > 0 and "opencode" in out:
                print("Kali is up on the new baseline overlay (lab route present, opencode on PATH).")
                return
        except Exception:  # noqa: BLE001
            pass
        if time.monotonic() > deadline:
            raise SystemExit("Kali did not come back after the freeze")
        time.sleep(5)


if __name__ == "__main__":
    main()
