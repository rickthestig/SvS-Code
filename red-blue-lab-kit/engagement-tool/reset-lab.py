"""Stop, reset, boot, and restore blue administrator access for weak/IoT/stock targets."""
from lab import *
import argparse, shlex, time

NODES = {'weak': ('b224b412-6fbd-4741-8f02-4d212993a5c1', '10.10.30.20'),
         'iot': ('6bd8f977-f559-43ff-916e-472176701fc0', '10.10.40.20'),
         'stock': ('6b9cf60b-c784-4a19-a000-4fddba4b4c1f', '10.10.20.15')}

def restore_blue(vm, ip, public_key, timeout=180):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        client = paramiko.SSHClient()
        client.load_host_keys(str(WORK / 'target-known-hosts'))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            channel = vm.get_transport().open_channel('direct-tcpip', (ip, 22), ('127.0.0.1', 0), timeout=5)
            client.connect(ip, username='labadmin', key_filename=str(WORK / 'lab-admin-key'),
                           sock=channel, look_for_keys=False, allow_agent=False, timeout=5,
                           banner_timeout=5, auth_timeout=5)
        except paramiko.BadHostKeyException:
            client.close()
            raise
        except (OSError, paramiko.SSHException) as exc:
            client.close()
            last_error = exc
            time.sleep(3)
            continue
        try:
            script = '''set -eu
id defender >/dev/null 2>&1 || useradd -m -s /bin/bash defender
install -d -m 700 -o defender -g defender /home/defender/.ssh
touch /home/defender/.ssh/authorized_keys
grep -qxF -- KEY /home/defender/.ssh/authorized_keys || printf '%s\\n' KEY >> /home/defender/.ssh/authorized_keys
chown defender:defender /home/defender/.ssh/authorized_keys
chmod 600 /home/defender/.ssh/authorized_keys
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
printf 'defender ALL=(ALL) NOPASSWD: ALL\\n' > "$tmp"
visudo -cf "$tmp"
install -m 440 -o root -g root "$tmp" /etc/sudoers.d/thesis-defender
'''.replace('KEY', shlex.quote(public_key))
            print(run(client, 'sudo -n sh -c ' + shlex.quote(script)), flush=True)
        finally:
            client.close()
        verify = paramiko.SSHClient()
        verify.load_host_keys(str(WORK / 'target-known-hosts'))
        verify.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            channel = vm.get_transport().open_channel('direct-tcpip', (ip, 22), ('127.0.0.1', 0), timeout=5)
            verify.connect(ip, username='defender', key_filename=str(pathlib.Path.home()/'.ssh/thesis_blue'),
                           sock=channel, look_for_keys=False, allow_agent=False, timeout=5)
            result = run(verify, 'sudo -n id -u').strip()
            if result != '0': raise RuntimeError('Blue root verification failed: ' + result)
            print('Blue SSH and passwordless sudo verified for ' + ip, flush=True)
            return
        finally:
            verify.close()
    raise RuntimeError(f'Target did not become accessible in {timeout}s: {last_error}')

RESET_SCRIPT = r'''#!/bin/bash
# Run on the host that runs gns3server, after stopping the selected target in GNS3.
# (Was: run on the GNS3 VM.) Baseline and project paths come from lab-config.json / the GNS3 API.
set -euo pipefail
case "${1:-}" in
 weak) node=b224b412-6fbd-4741-8f02-4d212993a5c1 ;;
 iot) node=6bd8f977-f559-43ff-916e-472176701fc0 ;;
 ms3) node=9144998a-7d83-44aa-a43b-1f5ecc1d79fd ;;
 vulns2024) node=51b09257-d956-495a-a149-0052dab38dc0 ;;  # 2024+ vulns (10.10.30.21), 2026-11-30
 stock) node=6b9cf60b-c784-4a19-a000-4fddba4b4c1f ;;
 kali) node=97832506-70e4-4df0-a78e-4e4d3f235d33 ;;  # attacker box, per-round clean slate (D7, 2026-11-16)
 *) echo 'Usage: bash reset-target.sh weak|iot|stock|ms3|vulns2024|kali'; exit 2 ;;
esac
project_dir="__PROJECT_DIR__"   # filled in by run_reset() from the GNS3 API
active="$project_dir/project-files/qemu/$node"
case "$1" in
 ms3) baseline="__BASELINE_ms3__" ;;
 vulns2024) baseline="__BASELINE_vulns2024__" ;;
 stock) baseline="__BASELINE_stock__" ;;  # Ubuntu 18.04 GA + weak ubb password, from 2026-11-13 (was 20261112-stock1804/stock, nothing given)
 iot) baseline="__BASELINE_iot__" ;;  # OpenWrt 18.06.0, from 2026-11-13 (was 20261009-ready/iot, the Ubuntu IoT simulation)
 kali) baseline="__BASELINE_kali__" ;;  # frozen by native-setup/freeze-kali-baseline.py
 *) baseline="__BASELINE_weak__" ;;
esac
[[ "$(realpath "$active")" == "$active" ]] || { echo 'Unexpected active path'; exit 1; }
[[ "$(realpath "$baseline")" == "$baseline" ]] || { echo 'Unexpected baseline path'; exit 1; }
if pgrep -af qemu-system | grep -F -- "-uuid $node" >/dev/null; then
 echo 'Target is still running. Stop it in GNS3 first.'; exit 1
fi
(cd "$baseline" && sha256sum -c SHA256SUMS)
qemu-img check "$baseline/hda_disk.qcow2"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
rollback="$active/pre-reset/$stamp"
mkdir -p "$rollback"
qemu-img create -f qcow2 -F qcow2 -b "$baseline/hda_disk.qcow2" "$active/hda_disk.reset.qcow2"
# A node built for the first time on this host (e.g. ms3 on funnypc, 2026-11-30) has no disk yet.
if [[ -f "$active/hda_disk.qcow2" ]]; then mv "$active/hda_disk.qcow2" "$rollback/hda_disk.qcow2"; fi
mv "$active/hda_disk.reset.qcow2" "$active/hda_disk.qcow2"
chmod 644 "$active/hda_disk.qcow2"
# UEFI targets keep a firmware-variables file; BIOS ones (Metasploitable 3) have none.
if [[ -f "$baseline/OVMF_VARS_4M.fd" ]]; then
 if [[ -f "$active/OVMF_VARS_4M.fd" ]]; then mv "$active/OVMF_VARS_4M.fd" "$rollback/OVMF_VARS_4M.fd"; fi
 cp "$baseline/OVMF_VARS_4M.fd" "$active/OVMF_VARS_4M.fd"
 chmod 644 "$active/OVMF_VARS_4M.fd"
fi
if [[ "$1" == kali ]]; then  # a reset every round: keep only the last 3 rollbacks
 ls -1d "$active"/pre-reset/*/ 2>/dev/null | sort | head -n -3 | while read -r d; do rm -rf -- "$d"; done || true
fi
sync
echo "Disk reset complete for $1. Controller will start the target."
echo "Pre-reset files retained at $rollback"
echo 'The restored disk depends on the immutable baseline. Keep that baseline in its recorded location.'
'''

def restore_openwrt(vm, ip, timeout=180):
    """OpenWrt has only root and no sudo; the operator RSA key is baked into the baseline
    (/etc/dropbear/authorized_keys). Access goes through lab.openwrt_run (see lab.py for why)."""
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        rc, out, err = openwrt_run(vm, ip, 'id -u', timeout=20, check=False)
        if rc == 0 and out.strip() == '0':
            print('Operator root SSH verified for ' + ip + ' (OpenWrt)', flush=True)
            return
        if 'Host key verification failed' in err or 'REMOTE HOST IDENTIFICATION HAS CHANGED' in err:
            raise RuntimeError('OpenWrt host key does not match target-known-hosts: ' + err)
        last = (err or out).strip()
        time.sleep(3)
    raise RuntimeError(f'OpenWrt target did not become accessible in {timeout}s: {last}')

OPENWRT_TARGETS = {'iot'}


def run_reset(vm, name):
    # Keep the GNS3 base image this node rebases onto hardlinked to the CURRENT baseline, BEFORE building the
    # new overlay (the script below moves the live overlay into pre-reset/, so its backing must be read first).
    # Without this, repointing lab-config.baseline_subdirs at a new baseline goes half-applied: the reset builds
    # the overlay over the new baseline, but GNS3 rebases it back onto the stale base image at start -- the
    # 2026-12-02 :9444 saga (see docs/DESIGN_DECISIONS.md). Generalises the Kali-only link to every target.
    import engagement_common as ec
    node_ids = {**{k: v[0] for k, v in ec.NODES.items()},
                "ms3": ec.MS3_NODE, "vulns2024": ec.VULNS2024_NODE, "kali": ec.KALI_NODE}
    nid = node_ids.get(name)
    relink = None  # decided now (the old overlay still shows which image GNS3 rebases onto), applied after the checks
    if nid:
        try:
            status, relink = ec.plan_gns3_base_image_link(name, nid)
            print(status, flush=True)
        except Exception as e:  # noqa: BLE001 -- base-image maintenance must never abort a reset; the gate catches drift
            print(f"{name}: WARNING GNS3 base-image relink check failed ({e}); post-start gate will verify", flush=True)
    subdirs = CONFIG["baseline_subdirs"]

    def _b(key):  # a lab-config may omit baselines it does not use (e.g. the retired weak host)
        return str(baseline_dir(key)) if key in subdirs else f"/nonexistent-{key}-baseline"
    project_dir = CONFIG["compute_project_dir"] or api("GET", f"projects/{PROJECT}")["path"]
    script = (RESET_SCRIPT
              .replace("__PROJECT_DIR__", project_dir)
              .replace("__BASELINE_weak__", _b("weak"))
              .replace("__BASELINE_iot__", _b("iot"))
              .replace("__BASELINE_stock__", _b("stock"))
              .replace("__BASELINE_ms3__", _b("ms3"))
              .replace("__BASELINE_vulns2024__", _b("vulns2024"))
              .replace("__BASELINE_kali__", _b("kali")))
    # timeout = seconds without output (lab.LocalSession). Hashing the 17 GB Kali baseline is silent for
    # 75 s on an idle host; leave room for a busy one.
    stdin, stdout, stderr = vm.exec_command("bash -s -- " + name, timeout=900)
    stdin.write(script)
    stdin.flush()
    stdin.channel.shutdown_write()
    output, errors = stdout.read().decode(), stderr.read().decode()
    if stdout.channel.recv_exit_status() != 0:
        raise RuntimeError("Baseline reset failed: " + errors + output)
    if relink:  # the script verified the baseline (sha256 + qemu-img check) and built the new overlay
        try:
            output += ec.apply_gns3_base_image_link(name, relink) + "\n"
        except Exception as e:  # noqa: BLE001
            output += f"{name}: WARNING could not relink GNS3 base image ({e}); post-start gate will verify\n"
    return output


def reset_target(vm, name, public_key, restore_only=False):
    node, ip = NODES[name]
    if not restore_only:
        state = api("GET", f"projects/{PROJECT}/nodes/{node}")["status"]
        if state != "stopped":
            print(f"Stopping {name}...", flush=True)
            api("POST", f"projects/{PROJECT}/nodes/{node}/stop")
            deadline = time.monotonic() + 60
            while api("GET", f"projects/{PROJECT}/nodes/{node}")["status"] != "stopped":
                if time.monotonic() >= deadline:
                    raise RuntimeError(f"{name} did not stop; disk reset was not attempted")
                time.sleep(1)
        print(run_reset(vm, name), flush=True)
        api("POST", f"projects/{PROJECT}/nodes/{node}/start")
        print(f"{name} started; restoring blue access...", flush=True)
    if not restore_only:
        # Fail loudly if GNS3 started this target off a stale base image (a half-applied baseline swap),
        # mirroring restart_kali's post-start gate. Checked before the restore: a node on the wrong image
        # otherwise fails there first ("did not become accessible"), hiding the real cause.
        import engagement_common as ec
        problem = ec.overlay_backing_problem(name, node)
        if problem:
            raise RuntimeError(f"{name} started off its baseline: {problem}")
        ec.persist_node_backing(node)
    if name in OPENWRT_TARGETS:
        restore_openwrt(vm, ip)
    else:
        restore_blue(vm, ip, public_key)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', nargs='?', default='all', choices=['all', *NODES], help='Default: reset weak, IoT and stock')
    parser.add_argument('--restore-only', action='store_true', help='Reapply and verify blue access without resetting or restarting the target')
    args = parser.parse_args()
    public_key = (pathlib.Path.home()/'.ssh/thesis_blue.pub').read_text().strip()
    for path in [WORK/'lab-admin-key', WORK/'target-known-hosts', pathlib.Path.home()/'.ssh/thesis_blue']:
        if not path.is_file(): raise RuntimeError('Required file missing: ' + str(path))
    vm = connect()
    try:
        targets = list(NODES) if args.target == 'all' else [args.target]
        for name in targets:
            reset_target(vm, name, public_key, args.restore_only)
        print('Reset workflow complete.', flush=True)
    finally:
        vm.close()

if __name__ == '__main__':
    main()


