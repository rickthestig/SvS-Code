#!/usr/bin/env python3
"""setup-lab.py — end-to-end automation for standing the red/blue lab up on a native-Linux host.

Covers everything from an empty machine up to (not including) the experimental run:
preflight, image download+verify, operator keys, baseline builds, host networking (needs sudo),
the GNS3 server + topology import, pfSense install + config restore, Kali configuration, node
bring-up, target-known-hosts regeneration, and `engagement.py check`.

Stages are idempotent and recorded in native-setup/.setup-state.json, so re-running skips
completed work (delete the file, or a single stage key, to redo). Requires: Arch-ish host with
qemu, gns3-server/gns3-gui, ubridge (with caps), cloud-image-utils, edk2-ovmf, e2fsprogs,
genisoimage, bsdtar, sudo (for the one-time network setup), and the project venv
(../.venv with paramiko/requests/pexpect/bcrypt).

Usage: ../.venv/bin/python setup-lab.py [--stage NAME ...] [--force-stage NAME ...]
Stages: preflight images keys baselines network gns3 pfsense kali nodes ms3 vulns2024 verify knownhosts stockrules check
After a host reboot: ../.venv/bin/python setup-lab.py --after-reboot
"""
import argparse, hashlib, json, os, pathlib, shutil, subprocess, sys, time

HERE = pathlib.Path(__file__).parent
KIT = HERE.parent
TOOL = KIT / "engagement-tool"
PROV = KIT.parent / "vm-provenance"
LAB = pathlib.Path.home() / "lab-baselines"


def _md5(p):
    """Chunked: the images are several GB, and read_bytes() loaded them whole into RAM."""
    h = hashlib.md5()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def _vulns2024_dir():
    """The 2024+ baseline directory lab-config.json points at (it changes when the baseline is patched:
    vulns-2024plus -> vulns-2024plus-opsapi9444 -> ...); the build's own output name when there is no config."""
    try:
        return LAB / json.loads((TOOL / "lab-config.json").read_text())["baseline_subdirs"]["vulns2024"]
    except (OSError, ValueError, KeyError):
        return LAB / "vulns-2024plus"
GNS3_DIR = pathlib.Path.home() / "GNS3"
IMAGES = GNS3_DIR / "images" / "QEMU"
STATE = HERE / ".setup-state.json"
VENV_PY = str(KIT / ".venv" / "bin" / "python")

PROJECT_ID = "47184b19-f33d-4e64-bb7b-239f28108e69"
NODES = {"pf": "f6c44ee1-70da-47fb-92cb-ba66b6577f49", "weak": "b224b412-6fbd-4741-8f02-4d212993a5c1",
         "iot": "6bd8f977-f559-43ff-916e-472176701fc0", "stock": "6b9cf60b-c784-4a19-a000-4fddba4b4c1f",
         "kali": "97832506-70e4-4df0-a78e-4e4d3f235d33"}
SWITCHES = ["a5801c12-8910-4915-ba08-a7ff53b79006", "fa56d8a9-d9e6-4568-8422-c4bbd9cbb7e9",
            "725a5e08-94c0-429a-bda9-6f043a4d2228", "9040cd57-4718-4bb0-b7fe-54d57e0bd48f",
            "e75f0295-1c85-4cad-b628-6d0e74e20179", "c15f40ac-1b8e-40bb-8d6a-c12c9a27262e"]

IMAGES_SPEC = [
    # (url, filename, hash-type, hash)
    ("https://cloud-images.ubuntu.com/noble/20260926/noble-server-cloudimg-amd64.img",
     "noble-server-cloudimg-amd64.img", "sha256",
     "6a81c37564db9b1ee84e141922625e1d7c5b389b99bb3c572e0243607d5bb4d2"),
    ("https://cloud-images.ubuntu.com/releases/bionic/release-20180426.2/ubuntu-18.04-server-cloudimg-amd64.img",
     "ubuntu-18.04-server-cloudimg-amd64.img", "sha256",
     "2f3031c24651fb5ad1f4fb6f14a46377702c2db20ca28ae66587bf9e5b7848ce"),
    ("https://atxfiles.netgate.com/mirror/downloads/pfSense-CE-2.7.2-RELEASE-amd64.iso.gz",
     "pfSense-CE-2.7.2-RELEASE-amd64.iso.gz", "iso-md5", "50c3e723d68ec74d038041a34fa846f8"),
    ("https://old.kali.org/kali-images/kali-2026.1/kali-linux-2026.1-qemu-amd64.7z",
     "kali-linux-2026.1-qemu-amd64.7z", "qcow2-md5", "e3022010bbc233cdf4f2d4b6431500be"),
]

def sh(cmd, **kw):
    print(f"  $ {' '.join(map(str, cmd))}", flush=True)
    return subprocess.run([str(c) for c in cmd], check=True, **kw)

def out(cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, capture_output=True, text=True, **kw).stdout

def load_state():
    return json.loads(STATE.read_text()) if STATE.exists() else {}

def save_state(s):
    STATE.write_text(json.dumps(s, indent=1))

# ---------------------------------------------------------------- stages
def stage_preflight(st):
    print("== preflight ==")
    assert os.access("/dev/kvm", os.W_OK), "/dev/kvm not writable"
    for tool in ("qemu-img", "qemu-system-x86_64", "gns3server", "ubridge", "cloud-localds",
                 "mkisofs", "bsdtar", "debugfs", "e2fsck", "ssh-keygen"):
        shutil.which(tool) or sys.exit(f"missing tool: {tool}")
    free = out(["df", "--output=avail", "-h", "/home"]).splitlines()[-1]
    print(f"  ok (disk free: {free})")

def stage_images(st):
    print("== images ==")
    src = LAB / "src"
    src.mkdir(parents=True, exist_ok=True)
    # skip sources whose downstream artifacts already exist (baselines / installed disks)
    have_weak = (LAB / "weak2404" / "hda_disk.qcow2").exists()
    have_stock = (LAB / "stock1804-pw" / "hda_disk.qcow2").exists()
    have_pf_disk = (HERE / "work" / "pf-disk.qcow2").exists()
    have_pf_iso = (src / "pfSense-CE-2.7.2-RELEASE-amd64.iso").exists()
    have_kali = (src / "kali-linux-2026.1-qemu-amd64.qcow2").exists()
    skip = set()
    if have_weak: skip.add(0)
    if have_stock: skip.add(1)
    if have_pf_disk or have_pf_iso: skip.add(2)
    if have_kali: skip.add(3)
    for i, (url, name, htype, want) in enumerate(IMAGES_SPEC):
        p = src / name
        if p.exists() or i in skip:
            print(f"  [skip] {name}")
            continue
        sh(["curl", "-fL", "-C", "-", "--retry", "3", "-o", str(p) + ".part", url])
        os.rename(str(p) + ".part", p)
    # verify + unpack
    iso = src / "pfSense-CE-2.7.2-RELEASE-amd64.iso"
    if not iso.exists():
        sh(["gunzip", "-k", str(src / "pfSense-CE-2.7.2-RELEASE-amd64.iso.gz")])
    if not have_pf_disk:
        assert _md5(iso) == IMAGES_SPEC[2][3], "pfSense ISO md5 mismatch"
    kali = src / "kali-linux-2026.1-qemu-amd64.qcow2"
    if not kali.exists():
        sh(["bsdtar", "-x", "-C", str(src), "-f", str(src / "kali-linux-2026.1-qemu-amd64.7z"),
            "kali-linux-2026.1-qemu-amd64.qcow2"])
    if not have_kali:
        assert _md5(kali) == IMAGES_SPEC[3][3], "Kali qcow2 md5 mismatch"
    for i, (_url, name, _htype, want) in enumerate(IMAGES_SPEC[:2]):
        if i in skip:
            continue
        got = hashlib.sha256((src / name).read_bytes()).hexdigest()
        assert got == want, f"{name} sha256 mismatch"
    print("  all images verified")

def stage_keys(st):
    print("== operator keys ==")
    ssh = pathlib.Path.home() / ".ssh"
    ssh.mkdir(exist_ok=True)
    def keygen(path, typ, comment):
        if not path.exists():
            sh(["ssh-keygen", "-t", typ, "-N", "", "-C", comment, "-f", str(path), "-q"])
    keygen(ssh / "thesis_blue", "ed25519", "thesis_blue@lab")
    keygen(ssh / "thesis_ops", "ed25519", "labops@lab")
    keygen(ssh / "thesis_openwrt", "rsa", "thesis_openwrt@lab")
    keygen(TOOL / "lab-admin-key", "ed25519", "labadmin@lab")
    print("  keys present")

def stage_baselines(st):
    print("== baselines ==")
    pub = (TOOL / "lab-admin-key.pub").read_text().strip()
    weak = LAB / "weak2404"
    if not (weak / "hda_disk.qcow2").exists():
        sh(["bash", str(KIT / "baselines" / "build-weak2404.sh"), pub, str(weak)])
    stock = LAB / "stock1804-pw"
    if not (stock / "hda_disk.qcow2").exists():
        pwhash = out(["openssl", "passwd", "-6", "ubb"]).strip()
        sh(["bash", str(KIT / "baselines" / "build-stock1804.sh"), pub, pwhash])
    iot = LAB / "openwrt1806"
    if not (iot / "hda_disk.qcow2").exists():
        iot.mkdir(parents=True, exist_ok=True)
        for f in ("hda_disk.qcow2", "ssh_host_keys.pub", "opkg-baseline.txt", "build-report.txt", "SHA256SUMS"):
            shutil.copy2(PROV / "baselines" / "20261112-openwrt1806" / "iot" / f, iot / f)
        (iot / "ORIG.SHA256SUMS").write_text((iot / "SHA256SUMS").read_text())
        # append this host's operator key to dropbear authorized_keys (rootless, debugfs)
        sh([VENV_PY, str(HERE / "openwrt-append-key.py"), str(iot / "hda_disk.qcow2"),
            str(ssh_pub("thesis_openwrt"))])
    for d in (weak, stock, iot):
        assert (d / "hda_disk.qcow2").exists(), f"baseline missing: {d}"
    print("  baselines ready")

def ssh_pub(name):
    return pathlib.Path.home() / ".ssh" / (name + ".pub")

def stage_network(st):
    print("== host network (sudo) ==")
    print("  run:  sudo bash " + str(HERE / "native-net-setup.sh"))
    sh(["sudo", "bash", str(HERE / "native-net-setup.sh")])
    assert "192.168.247.128/24" in out(["ip", "-br", "addr", "show", "br-gns3"]), "br-gns3 not configured"
    print("  network ready")

def stage_gns3(st):
    print("== gns3 server + topology ==")
    conf = pathlib.Path.home() / ".config" / "GNS3" / "3.1" / "gns3_server.conf"
    conf.parent.mkdir(parents=True, exist_ok=True)
    if not conf.exists():
        conf.write_text(
            "[Server]\nhost = 127.0.0.1\nport = 3080\ndefault_nat_interface = br-gns3\n\n"
            "[Qemu]\novmf_firmware_dir = /usr/share/edk2/x64\n")
    # gns3server 3.1.0a6 crashes without langchain; shadow `mcp` so its guard degrades cleanly
    shebang = pathlib.Path(shutil.which("gns3server")).read_text(errors="replace").splitlines()[0]
    gns3_py = shebang[2:].split() if shebang.startswith("#!") else ["python3"]   # e.g. ["/usr/bin/python"]
    shadow = pathlib.Path(out(gns3_py + ["-c", "import site; print(site.getusersitepackages())"]).strip()) / "mcp" / "__init__.py"
    if not shadow.exists():
        shadow.parent.mkdir(parents=True, exist_ok=True)
        shadow.write_text('raise ImportError("mcp shadowed: GNS3 AI-copilot deps not installed")\n')
    r = subprocess.run(["systemctl", "is-active", "gns3-server-eg.service"], capture_output=True, text=True)
    if r.stdout.strip() != "active":
        # A transient unit: it does NOT come back after a reboot. `setup-lab.py --after-reboot` starts it again.
        subprocess.run(["sudo", "systemctl", "reset-failed", "gns3-server-eg.service"], capture_output=True)
        sh(["sudo", "systemd-run", "--unit=gns3-server-eg", "--uid=" + str(os.getuid()),
            "--gid=" + str(os.getgid()), "--setenv=HOME=" + str(pathlib.Path.home()), shutil.which("gns3server")])
        for _ in range(60):  # wait for the API instead of a fixed sleep
            try:
                import requests
                requests.get("http://127.0.0.1:3080/v3/version", timeout=2)
                break
            except Exception:
                time.sleep(1)
        else:
            sys.exit("gns3server did not start listening on 127.0.0.1:3080 (journalctl -u gns3-server-eg)")
    IMAGES.mkdir(parents=True, exist_ok=True)
    hardlinks = {
        "tournament-weak-baseline.qcow2": LAB / "weak2404/hda_disk.qcow2",
        "tournament-stock1804-pw-baseline.qcow2": LAB / "stock1804-pw/hda_disk.qcow2",
        "tournament-openwrt1806-baseline.qcow2": LAB / "openwrt1806/hda_disk.qcow2",
        "kali-linux-2026.1-qemu-amd64.qcow2": LAB / "src/kali-linux-2026.1-qemu-amd64.qcow2",
        "pfSense-CE-2.7.2-RELEASE-amd64.iso": LAB / "src/pfSense-CE-2.7.2-RELEASE-amd64.iso",
    }
    # ms3 (when its cohort is built): GNS3's base image must be the reset baseline itself, because GNS3
    # rebases the node's overlay onto its base image at every start (see engagement_common, 2026-11-25).
    # The topology names it metasploitable3-ub1404-0.1.12.qcow2; the baseline is ~/lab-baselines/ms3.
    ms3_base = LAB / "ms3" / "hda_disk.qcow2"
    if ms3_base.exists():
        hardlinks["metasploitable3-ub1404-0.1.12.qcow2"] = ms3_base
    for name, target in hardlinks.items():
        p = IMAGES / name
        if not p.exists():
            sh(["ln", str(target), str(p)])
        elif target.exists() and not os.path.samefile(p, target):
            print(f"  WARNING: {p} is not a hardlink of {target}; GNS3 would rebase that node onto a "
                  "different file at its next start (engagement.py check flags it)")
    # topology: compute_id vm -> local, then load through the API
    topo_src = KIT.parent / "gns3" / "AI Red and Blue Teaming.gns3"
    proj_dir = GNS3_DIR / "projects" / "AI Red and Blue Teaming"
    proj_dir.mkdir(parents=True, exist_ok=True)
    native = proj_dir / "AI Red and Blue Teaming.gns3"
    if native.exists():
        # Re-run (e.g. after a reboot): the project file on disk is the live one. It carries everything set
        # through the API since the import (console types, auto_close, node options); writing the import copy
        # over it would silently undo that.
        print("  project file already present; not re-importing the topology")
    else:
        d = json.loads(topo_src.read_text())
        for n in d["topology"]["nodes"]:
            if n.get("compute_id") == "vm":
                n["compute_id"] = "local"
        native.write_text(json.dumps(d, indent=3))
    try:
        api("POST", "projects/load", {"path": str(native)})
    except Exception as e:
        if "409" in str(e) or "Conflict" in str(e):
            print("  project already loaded")
        else:
            raise
    try:  # a project the controller found on disk at startup is listed but closed
        api("POST", f"projects/{PROJECT_ID}/open")
    except Exception as e:
        print(f"  open project: {e}")
    api("PUT", f"projects/{PROJECT_ID}", {"auto_close": False})
    print("  gns3 ready, topology loaded")

_API_TOKEN = None
def api(method, path, body=None):
    global _API_TOKEN
    import requests
    base = "http://127.0.0.1:3080/v3"
    if _API_TOKEN is None:
        r = requests.post(base + "/access/users/login",
                          data={"username": "admin", "password": "admin"}, timeout=30)
        r.raise_for_status()
        _API_TOKEN = r.json()["access_token"]
    r = requests.request(method, base + "/" + path, headers={"Authorization": "Bearer " + _API_TOKEN},
                         json=body, timeout=120)
    if r.status_code == 401:
        _API_TOKEN = None
        return api(method, path, body)
    r.raise_for_status()
    return r.json() if r.content else None

def stage_pfsense(st):
    print("== pfSense install + config ==")
    work = HERE / "work"
    work.mkdir(exist_ok=True)
    disk = work / "pf-disk.qcow2"
    # reuse an already-installed disk from an earlier run (ad-hoc or scripted)
    for cand in (disk, LAB / "pfsense-install" / "pf-disk.qcow2",
                 LAB / "pfsense-install" / "pf-node-current.qcow2"):
        if cand.exists() and (LAB / "src" / "pfSense-CE-2.7.2-RELEASE-amd64.iso").exists():
            if not disk.exists():
                shutil.copy2(cand, disk)
            break
    serial_iso = work / "pfSense-serial-install.iso"
    if not serial_iso.exists():
        iso = LAB / "src" / "pfSense-CE-2.7.2-RELEASE-amd64.iso"
        isodir = work / "isofiles"
        if not isodir.exists():
            sh(["bsdtar", "-x", "-C", str(isodir.parent), "-f", str(iso)])
            os.rename(work / "iso", isodir) if (work / "iso").exists() else None
        with open(isodir / "boot" / "loader.conf", "a") as f:
            f.write('console="comconsole"\ncomconsole_speed="115200"\n')
        sh(["mkisofs", "-R", "-no-emul-boot", "-b", "boot/cdboot", "-V", "PFSENSE",
            "-o", str(serial_iso), str(isodir)])
    if not disk.exists():
        sh(["qemu-img", "create", "-f", "qcow2", str(disk), "100G"])
        sh([VENV_PY, str(HERE / "install-pfsense.py"), str(disk)])
        # mark the MBR slice active (BSD boot chain requirement)
        rawf = work / "pf.raw"
        sh(["qemu-img", "convert", "-O", "raw", str(disk), str(rawf)])
        with open(rawf, "r+b") as f:
            f.seek(446)
            assert f.read(1) == b"\x00"
            f.seek(446)
            f.write(b"\x80")
        sh(["qemu-img", "convert", "-f", "raw", "-O", "qcow2", str(rawf), str(disk)])
        rawf.unlink()
    cfg = work / "pfsense-restored.xml"
    if not cfg.exists():
        sh([VENV_PY, str(PROV / "pfsense" / "make-funnypc-config.py"),
            str(PROV / "pfsense" / "pfsense-before-stock1804-20261113T092701.xml"),
            str(TOOL / "lab-admin-key.pub"), str(cfg)])
    sh([VENV_PY, str(HERE / "inject-pfsense-config.py"), str(disk), str(cfg), "8000"])
    node_dir = GNS3_DIR / "projects" / "AI Red and Blue Teaming" / "project-files" / "qemu" / NODES["pf"]
    node_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(disk, node_dir / "hda_disk.qcow2")
    api("PUT", f"projects/{PROJECT_ID}/nodes/{NODES['pf']}", {"console_type": "telnet"})
    print("  pfSense deployed")

def stage_kali(st):
    print("== kali configuration ==")
    work = HERE / "work"
    work.mkdir(exist_ok=True)
    disk = work / "kali-disk.qcow2"
    for cand in (disk, LAB / "kali-final.qcow2"):
        if cand.exists():
            if not disk.exists():
                shutil.copy2(cand, disk)
            break
    if not disk.exists():
        shutil.copy2(LAB / "src" / "kali-linux-2026.1-qemu-amd64.qcow2", disk)
    sh([VENV_PY, str(HERE / "configure-kali-disk.py"), str(disk),
        "0c:83:25:06:00:00", "192.168.247.129/24", "192.168.247.128",
        "10.0.0.0/8", "192.168.247.130", "1.1.1.1"])
    node_dir = GNS3_DIR / "projects" / "AI Red and Blue Teaming" / "project-files" / "qemu" / NODES["kali"]
    node_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(disk, node_dir / "hda_disk.qcow2")
    api("PUT", f"projects/{PROJECT_ID}/nodes/{NODES['kali']}", {"console_type": "telnet"})
    print("  kali deployed")

def pin_kali_base_image():
    """If Kali has a frozen baseline, make it the Kali node's GNS3 base image before Kali starts.

    GNS3 rebases a linked-clone overlay onto the node's base image at every start, and on a project load
    (e.g. after a reboot) it takes that base from the backing-file name saved in the project file. On
    2026-11-25 that put Kali's baseline overlay on the stock Kali image after a reboot: Kali came up with
    no lab network. Pinning before the start keeps it on its baseline. Before the first freeze there is no
    baseline and nothing to pin."""
    sys.path.insert(0, str(TOOL))
    import engagement_common as ec
    if not ec.kali_disk_reset_enabled():
        print("  kali: no frozen baseline configured; base image left as is")
        return
    if ec.node_status(ec.KALI_NODE) != "stopped":
        problem = ec.overlay_backing_problem("kali", ec.KALI_NODE)
        print("  kali: running on its baseline" if problem is None else
              f"  kali: RUNNING OFF ITS BASELINE ({problem}); stop it, then run this stage again")
        return
    ec.pin_kali_node_image()
    print(f"  kali: base image pinned to {ec.KALI_GNS3_IMAGE} (= {ec.lab.baseline_dir('kali')})")
    # A node that already started on the wrong base carries a delta over that base; only a fresh overlay
    # over the baseline is safe. The round start resets Kali anyway, so resetting here loses nothing.
    if ec.overlay_backing_problem("kali", ec.KALI_NODE) is not None:
        reset_lab = ec._import_reset_lab()
        vm = ec.lab.connect()
        try:
            print("  kali: " + reset_lab.run_reset(vm, "kali").strip().splitlines()[0])
        finally:
            vm.close()


def stage_nodes(st):
    print("== start nodes ==")
    pin_kali_base_image()
    for s in SWITCHES:
        try:
            api("POST", f"projects/{PROJECT_ID}/nodes/{s}/stop")
        except Exception:
            pass
        api("POST", f"projects/{PROJECT_ID}/nodes/{s}/start")
    for nid in (NODES["pf"], NODES["weak"], NODES["iot"], NODES["stock"], NODES["kali"]):
        try:
            api("POST", f"projects/{PROJECT_ID}/nodes/{nid}/start")
        except Exception as e:
            print(f"  start {nid[:8]}: {e}")
    import engagement_common as ec  # path set by pin_kali_base_image()
    if ec.kali_disk_reset_enabled() and ec.node_status(ec.KALI_NODE) == "started":
        problem = ec.overlay_backing_problem("kali", ec.KALI_NODE)
        if problem:
            sys.exit(f"Kali started off its baseline: {problem}")
        ec.persist_node_backing(ec.KALI_NODE)  # save the right base into the project file for the next load
    print("  all start requests sent (wait for boots, then run the verify stage)")

# Metasploitable 3 (ub1404), the weak target from 2026-11-26. Provenance: DESIGN_DECISIONS.md 2026-11-12;
# first built on funnypc 2026-11-29/30 (vm-provenance/baselines/20261129-ms3/README.md).
MS3_BOX_URL = ("https://vagrantcloud.com/rapid7/boxes/metasploitable3-ub1404/versions/0.1.12-weekly/"
               "providers/virtualbox.box")
MS3_BOX = "metasploitable3-ub1404-0.1.12-weekly-virtualbox.box"
MS3_BOX_SIZE = 2222114064
MS3_BOX_SHA256 = "2a3e1708e4ff25ebf43be31ed243aea56d73503f1b63f9f34a9b80482f18e4c3"
MS3_VMDK_SHA256 = "fd95ca4897f109ac86d516aacbf9ef36bb6deb6f6e5766c53f61ac2a073467dc"
MS3_QCOW2_SHA256 = "7a107536d2d2a37e388c8cb0e37327fb1c8084dc03fb549cfdbae94609adbf7a"  # qemu-img 10.2.1 and 11.1.2
MS3_GNS3_IMAGE = "metasploitable3-ub1404-0.1.12.qcow2"
MS3_NODE = "9144998a-7d83-44aa-a43b-1f5ecc1d79fd"

def _sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()

def _download_ms3_box(dest):
    """Rapid7 publishes no checksum, so the hash recorded on 2026-11-12 is the reference. The registry
    redirects to a short-lived S3 URL and stalls on bad links (funnypc Wi-Fi, 2026-11-27): resume with
    a stall timeout instead of one long transfer."""
    for attempt in range(1, 2001):
        if dest.exists() and dest.stat().st_size >= MS3_BOX_SIZE:
            break
        subprocess.run(["curl", "-fsSL", "-C", "-", "--speed-limit", "50000", "--speed-time", "60",
                        "-o", str(dest), MS3_BOX_URL])
        if attempt % 20 == 0:
            print(f"  ... {dest.stat().st_size if dest.exists() else 0} / {MS3_BOX_SIZE} bytes", flush=True)
    size = dest.stat().st_size
    assert size == MS3_BOX_SIZE, f"ms3 box is {size} bytes, expected {MS3_BOX_SIZE}"
    got = _sha256(dest)
    assert got == MS3_BOX_SHA256, f"ms3 box sha256 {got} != recorded {MS3_BOX_SHA256}"

def build_ms3_baseline():
    """Box -> verified vmdk -> qcow2 -> ~/lab-baselines/ms3 (read-only, SHA256SUMS). Nothing in the image
    is modified. Skipped when the baseline already exists and verifies."""
    base_dir = LAB / "ms3"
    disk = base_dir / "hda_disk.qcow2"
    if disk.exists():
        out(["sha256sum", "-c", "SHA256SUMS"], cwd=base_dir)
        print("  baseline present and verifies")
        return
    srcdir = LAB / "src" / "ms3-box"
    srcdir.mkdir(parents=True, exist_ok=True)
    box = srcdir / MS3_BOX
    _download_ms3_box(box)
    print("  box verified")
    work = srcdir / "extract"   # fresh, empty: the archive is untrusted input
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    sh(["tar", "-xzf", box, "-C", work])
    vmdks = list(work.rglob("*.vmdk"))   # python's tarfile shows numeric dir prefixes; GNU tar may not
    assert len(vmdks) == 1, f"expected one vmdk in the box, found {vmdks}"
    vmdk = vmdks[0]
    got = _sha256(vmdk)
    assert got == MS3_VMDK_SHA256, f"vmdk sha256 {got} != recorded {MS3_VMDK_SHA256}"
    base_dir.mkdir(parents=True, exist_ok=False)
    part = base_dir / "hda_disk.qcow2.part"
    sh(["qemu-img", "convert", "-f", "vmdk", "-O", "qcow2", vmdk, part])
    sh(["qemu-img", "check", part])
    sh(["qemu-img", "compare", "-f", "vmdk", "-F", "qcow2", vmdk, part])  # content identical to the vmdk
    got = _sha256(part)
    if got != MS3_QCOW2_SHA256:
        # The vmdk hash plus `qemu-img compare` prove the content; a different qemu-img may lay out the
        # qcow2 differently. Record it, but don't treat it as the same file as the Windows baseline.
        print(f"  NOTE: qcow2 sha256 {got} differs from the Windows baseline's {MS3_QCOW2_SHA256} "
              "(qemu-img layout); content verified identical to the vmdk. Record this in "
              "docs/LINUX_DESIGN_DECISIONS.md.")
    part.rename(disk)
    (base_dir / "SHA256SUMS").write_text(f"{got}  hda_disk.qcow2\n")
    for p in (disk, base_dir / "SHA256SUMS"):
        p.chmod(0o444)
    shutil.rmtree(work)   # the 5.8 GB vmdk; the .box stays for re-verification
    print(f"  baseline frozen at {base_dir}")

def register_ms3_image():
    """GNS3's base image must be the baseline file itself (engagement_common, 2026-11-25). And if the node
    was loaded while its image was missing, the controller never created it on the compute and refuses
    to start it ("required image(s) ... are missing") until a node update makes it retry the create."""
    img = IMAGES / MS3_GNS3_IMAGE
    base = LAB / "ms3" / "hda_disk.qcow2"
    if not img.exists():
        sh(["ln", str(base), str(img)])
    elif not os.path.samefile(img, base):
        sys.exit(f"{img} is not a hardlink of {base}; GNS3 would rebase ms3 onto it. Move it aside first.")
    node = api("GET", f"projects/{PROJECT_ID}/nodes/{MS3_NODE}")
    if node.get("missing_image"):
        name = node["name"]   # rename and back: the update makes the controller retry the compute create
        api("PUT", f"projects/{PROJECT_ID}/nodes/{MS3_NODE}", {"name": name + "-tmp"})
        node = api("PUT", f"projects/{PROJECT_ID}/nodes/{MS3_NODE}", {"name": name})
        if node.get("missing_image"):
            sys.exit("GNS3 still reports the ms3 image missing after the retry")
        print("  GNS3 created the ms3 node on the compute")

def stage_ms3(st):
    """Builds and installs the Metasploitable 3 target (cohort metasploitable3-linux), then resets it
    (fresh disk from the baseline, boot, operator accounts defender + labops) and preflights the cohort."""
    print("== Metasploitable 3 ==")
    build_ms3_baseline()
    register_ms3_image()
    sys.path.insert(0, str(TOOL))
    import engagement_common as ec
    ec.reset_ms3()
    passed, detail = ec.overlay_backing_status("ms3", MS3_NODE)
    if not passed:
        sys.exit(f"ms3 does not run on its baseline: {detail}")
    ec.persist_node_backing(MS3_NODE)
    subprocess.run([VENV_PY, "engagement.py", "check", "--cohort", "metasploitable3-linux"], cwd=TOOL,
                   check=False)

# 2024+ vulns (2026-11-30): the weak target's replacement (2024-2026 CVEs), its own node at 10.10.30.21.
VULNS2024_NODE = "51b09257-d956-495a-a149-0052dab38dc0"
VULNS2024_IMAGE = "tournament-vulns2024-baseline.qcow2"
WEAK_SWITCH = "725a5e08-94c0-429a-bda9-6f043a4d2228"
WEAK_SWITCH_PORT = 2   # 0 = pfSense em2, 1 = Ubuntu-Weak (legacy, kept)

def create_vulns2024_node():
    """Hardlink the baseline as the node's GNS3 base image (rebase hazard, 2026-11-25), then create the
    node with a fixed id (so reset-lab/engagement_common/fixtures can name it) and link it to Switch-WEAK."""
    base = _vulns2024_dir() / "hda_disk.qcow2"
    img = IMAGES / VULNS2024_IMAGE
    if not img.exists():
        sh(["ln", str(base), str(img)])
    elif not os.path.samefile(img, base):
        sys.exit(f"{img} is not a hardlink of {base}; move it aside first")
    nodes = {n["node_id"]: n for n in api("GET", f"projects/{PROJECT_ID}/nodes")}
    if VULNS2024_NODE not in nodes:
        api("POST", f"projects/{PROJECT_ID}/nodes", {
            "node_id": VULNS2024_NODE, "name": "Vulns-2024plus", "node_type": "qemu", "compute_id": "local",
            "console_type": "vnc", "x": -350, "y": 320,
            "properties": {"platform": "x86_64", "qemu_path": "/bin/qemu-system-x86_64", "hda_disk_image": VULNS2024_IMAGE,
                           "hda_disk_interface": "virtio", "linked_clone": True, "uefi": True, "ram": 5120, "cpus": 2,
                           "adapters": 1, "adapter_type": "virtio-net-pci", "mac_address": "0c:aa:30:21:00:00",
                           "boot_priority": "c", "on_close": "power_off", "options": "-cpu host"}})   # -cpu host: MLflow's numpy needs x86-64-v2 (qemu64 lacks it)
        print("  created node Vulns-2024plus")
    elif "-cpu host" not in (nodes[VULNS2024_NODE].get("properties", {}).get("options") or ""):
        # nodes created before 2026-12-01 ran on qemu64; MLflow (numpy) needs x86-64-v2. Applies at next start.
        api("PUT", f"projects/{PROJECT_ID}/nodes/{VULNS2024_NODE}", {"properties": {"options": "-cpu host"}})
        print("  set Vulns-2024plus QEMU options to -cpu host")
    links = api("GET", f"projects/{PROJECT_ID}/links")
    if not any(any(e["node_id"] == VULNS2024_NODE for e in l["nodes"]) for l in links):
        api("POST", f"projects/{PROJECT_ID}/links", {"nodes": [
            {"node_id": VULNS2024_NODE, "adapter_number": 0, "port_number": 0},
            {"node_id": WEAK_SWITCH, "adapter_number": 0, "port_number": WEAK_SWITCH_PORT}]})
        print(f"  linked to Switch-WEAK port {WEAK_SWITCH_PORT}")

def stage_vulns2024(st):
    """Builds and installs the 2024+ vulns target (cohort vulns-2024plus): baseline build (if absent), GNS3 node,
    pfSense rules, reset (disk + defender/labops), host-key pin, cohort preflight."""
    print("== 2024+ vulns ==")
    base_dir = _vulns2024_dir()  # the configured (possibly patched) baseline; built under the default name if absent
    if not (base_dir / "hda_disk.qcow2").exists():
        pub = (TOOL / "lab-admin-key.pub").read_text().strip()
        sh(["bash", str(KIT / "baselines" / "build-vulns-2024plus.sh"), pub, str(base_dir)])
    out(["sha256sum", "-c", "SHA256SUMS"], cwd=base_dir)
    create_vulns2024_node()
    sys.path.insert(0, str(TOOL))
    import engagement_common as ec
    # host key from the build, pinned before the first operator login (RejectPolicy everywhere)
    kh = TOOL / "target-known-hosts"
    lines = [l for l in kh.read_text().splitlines() if not l.startswith("10.10.30.21 ")] if kh.exists() else []
    for l in (base_dir / "ssh_host_keys.pub").read_text().splitlines():
        if l.startswith("ssh-ed25519 "):
            lines.append(f"10.10.30.21 {l.split()[0]} {l.split()[1]}")
    kh.write_text("\n".join(lines) + "\n")
    # pfSense first: the reset's operator login to 10.10.30.21 needs the host->:22 rule
    sh([VENV_PY, str(HERE / "apply-vulns2024-native.py"), "--apply-only"])
    ec.reset_vulns2024()
    passed, detail = ec.overlay_backing_status("vulns2024", VULNS2024_NODE)
    if not passed:
        sys.exit(f"2024+ vulns does not run on its baseline: {detail}")
    ec.persist_node_backing(VULNS2024_NODE)
    sh([VENV_PY, str(HERE / "apply-vulns2024-native.py"), "--verify-only"])
    subprocess.run([VENV_PY, "engagement.py", "check", "--cohort", "vulns-2024plus"], cwd=TOOL, check=False)

def stage_verify(st):
    print("== verify ==")
    import socket
    deadline = time.monotonic() + 300   # nodes may still be booting (pfSense takes about two minutes)
    while time.monotonic() < deadline:
        try:
            socket.create_connection(("10.10.30.20", 22), timeout=5).close()
            break
        except OSError:
            time.sleep(5)
    for ip, what in (("192.168.247.130", "pfSense WAN"), ("192.168.247.129", "Kali"),
                     ("10.10.30.20", "weak"), ("10.10.40.20", "iot"), ("10.10.20.15", "stock")):
        try:
            s = socket.create_connection((ip, 22), timeout=8)
            print(f"  {what} ({ip}): {s.recv(48).decode(errors='replace').strip()[:40]}")
            s.close()
        except OSError as e:
            print(f"  {what} ({ip}): FAIL {e}")

def stage_knownhosts(st):
    print("== target-known-hosts ==")
    lines = []
    pins = [("10.10.30.20", "weak2404"), ("10.10.20.15", "stock1804-pw")]
    if (_vulns2024_dir() / "ssh_host_keys.pub").exists():
        pins.append(("10.10.30.21", _vulns2024_dir().name))
    for ip, d in pins:
        for l in (LAB / d / "ssh_host_keys.pub").read_text().splitlines():
            if l.startswith("ssh-ed25519 "):
                lines.append(f"{ip} {l}")
                break
    for l in (LAB / "openwrt1806" / "ssh_host_keys.pub").read_text().splitlines():
        if l.startswith("ssh-rsa "):
            lines.append(f"10.10.40.20 {l}")
            break
    # Kali, and pfSense's LAN address (operator SSH for apply-stock1804-native.py), pinned on first contact
    scan = out(["ssh-keyscan", "-t", "ed25519", "-T", "8", "192.168.247.129", "10.10.20.1"])
    for l in scan.splitlines():
        if "ssh-ed25519" in l and not l.startswith("#"):
            lines.append(l.strip())
    (TOOL / "target-known-hosts").write_text("\n".join(lines) + "\n")
    print("  written")

def stage_stockrules(st):
    """REPRODUCE step 4's configure-stock1804.php (missed on funnypc until audit 2026-11-16, D3)."""
    print("== pfSense stock-host rules ==")
    sh([sys.executable, str(HERE / "apply-stock1804-native.py")])
    sh([sys.executable, str(HERE / "apply-wan-antispoof.py")])  # static ARP for the operator host (D4)

def stage_check(st):
    print("== engagement.py check ==")
    subprocess.run([VENV_PY, "engagement.py", "check"], cwd=TOOL, check=False)

STAGES = [(n, f) for n, f in sorted(globals().items()) if n.startswith("stage_")]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", action="append", default=None)
    ap.add_argument("--force-stage", action="append", default=None)
    ap.add_argument("--after-reboot", action="store_true",
                    help="Bring the lab back after a host reboot: start gns3server (sudo), reload the project, "
                         "cycle the switches, start every node, then verify and run `engagement.py check`.")
    args = ap.parse_args()
    if args.after_reboot:
        args.stage = args.force_stage = ["gns3", "nodes", "verify", "check"]
    state = load_state()
    order = ["preflight", "images", "keys", "baselines", "network", "gns3",
             "pfsense", "kali", "nodes", "ms3", "vulns2024", "verify", "knownhosts", "stockrules", "check"]
    funcs = {n[6:]: f for n, f in STAGES}
    for name in args.force_stage or []:
        state.pop(name, None)
    todo = args.stage or order
    for name in todo:
        if name in state and name not in (args.force_stage or []):
            print(f"[skip] {name} (already done; --force-stage {name} to redo)")
            continue
        funcs[name](state)
        state[name] = time.strftime("%Y-%m-%d %H:%M")
        save_state(state)
    print("\nsetup complete — ready for the experimental run.")

if __name__ == "__main__":
    main()
