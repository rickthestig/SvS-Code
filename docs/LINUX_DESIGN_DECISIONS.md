# Linux host design decisions log (funnypc, native Arch/Omarchy)

Issues and decisions that exist **because the lab runs natively on Linux** (funnypc: Arch/Omarchy, a local
gns3server 3.1.0a6, no GNS3 VM), not on the original Windows host with a GNS3 VM (CRINGEUS, rounds 001–024
and 025). Each entry states the effect on rounds and its current status. Newest first.

This file is a companion to `DESIGN_DECISIONS.md`, which stays the full record for the paper (protocol, scoring,
rounds). Linux issues that changed the protocol or a round's validity are logged there too; this file collects
all of them in one place, including infrastructure-only ones that have no entry there. Where a full entry
exists, it is referenced by date and title.

Source labels as in DESIGN_DECISIONS.md: **researcher**, **audit**, **port** (found while porting/operating the
Linux host).

---

## Summary

| Found | Issue | Effect on rounds | Status |
|---|---|---|---|
| 2026-12-01 | /home filled during a VM image build; QEMU paused pfSense/Kali/ms3 (io-error); pfSense links stayed dead after resume | None (no round running) | **Recovered**: monitor `cont`, then a pfSense node restart. Keep >25 GB free before builds |
| 2026-11-30 | A node loaded while its image was missing is never created on the compute; GNS3 then refuses to start it even after the image appears | ms3 could not start | **Fixed** (`setup-lab.py` `ms3` stage retries the create via a node update) |
| 2026-11-30 | `reset-lab.py` assumed the node already had a disk to move aside; a first build has none | ms3's first reset failed | **Fixed** (the move is skipped when there is no disk) |
| 2026-11-25 | GNS3 rebases every linked-clone overlay onto the node's base image at start; Kali's base was the stock image, so after a reboot Kali ran stock Kali with no lab network | None: no round ran on the swapped disk (found at the after-reboot check, before round 113) | **Fixed**; `check` now verifies every disk |
| 2026-11-25 | GNS3 stop call can outlast the API client's 60 s timeout (slow ACPI shutdown of Kali) | None (would abort a round start) | **Fixed** (`stop_node_and_wait`) |
| 2026-11-25 | `restart_kali` needed SSH to Kali before resetting it, so a Kali with broken networking could not be recovered | None | **Fixed** (cleanup is best effort when the disk reset is on) |
| 2026-11-17 | Zombie defender read as alive: every funnypc round with a defender ran to its cap | Rounds 003, 101–103, 105–112 ran to cap; not rescored | **Fixed from round 113** |
| 2026-11-17 | Local command shim: full stderr pipe could deadlock; a silent hung command never timed out | None found | **Fixed** |
| 2026-11-17 | Boot order: `gns3-lab-nat` ran before networkd/ufw were ready; no wait for br-gns3 | None (host not rebooted until 2026-11-24) | **Edited, not applied** (needs sudo) |
| 2026-11-16 | Kali tool state carried over between rounds (files outside ~/harness) | Exposure in 102–111, no use found | **Fixed** (`KALI_STATE_WIPE`; D7 per-round disk reset from 112) |
| 2026-11-16 | Stock host's pfSense rules never applied on funnypc | Stock side host unattackable in 101–111; side scores not comparable | **Fixed from 112** (D3) |
| 2026-11-16 | Kali could reach the host's real LAN and host services (:53317, Docker DNS) | Not used by any agent | **Fixed from 112** (D4 host rules, D5 scope text) |
| 2026-11-16 | Operator tooling accepted any SSH host key | None found | **Fixed** (host-key pinning) |
| 2026-11-15 | `gns3-server-eg` is a transient systemd unit: does not come back after a reboot | Lab down after any reboot | **Workaround**: `setup-lab.py --after-reboot` |
| 2026-11-15 | gns3server 3.1.0a6 crashes at start without langchain | Lab down | **Workaround**: user-site `mcp` shadow module |
| 2026-11-15 | ufw resets `ip_forward` and its chains shadow the lab's FORWARD rules | Lab without internet/routing | **Fixed** (`gns3-lab-nat` service re-applies; rules inserted first) |
| 2026-11-14 | GNS3 3.x link NIO pairings go stale after a controller restart (one node silently loses L2) | Node unreachable | **Workaround**: the `nodes` stage cycles the switches |
| 2026-11-14 | pfSense 2.7.2 scripted install broken; console is VGA; WAN has no DHCP | Environment only | **Worked around** (headless manual install, static WAN .130) |
| 2026-11-14 | New baseline set: every target rebuilt from public images; new host and operator keys | funnypc rounds are a separate baseline set | **By design**: do not pool with 001–024 |
| 2026-11-15 | ms3 (Metasploitable 3) cohort not ported (vagrant and the image are absent on funnypc) | No ms3 rounds possible on funnypc until 2026-11-30 | **Fixed 2026-11-30**: built from the same box, hash-identical baseline (see 2026-11-30) |

---

## 2026-11-30 — Metasploitable 3 built on funnypc; two first-build issues (port)

- **What:** ms3 becomes the weak target (researcher, 2026-11-26), so it had to exist on funnypc. It was
  built from the same Rapid7 box as the Windows lab, with no vagrant: download the `.box`, extract the
  vmdk, `qemu-img convert` to qcow2.
- **Provenance:** box SHA-256 `2a3e1708…`, vmdk `fd95ca48…`, and qcow2 `7a107536…` all match the
  2026-11-12 Windows record. The qcow2 is byte-identical even though qemu-img 11.1.2 was used here
  (10.2.1 on Windows), and `qemu-img compare` shows it identical to the vmdk. funnypc ms3 rounds
  therefore use the **same baseline file** as Windows round 011; ms3 is not a new baseline set,
  unlike the other funnypc targets.
- **Install:**
  - The baseline lives at `~/lab-baselines/ms3` (read-only, with SHA256SUMS).
  - GNS3's image `metasploitable3-ub1404-0.1.12.qcow2` is a hardlink of the baseline (see 2026-11-25).
  - `reset_ms3` built the disk and recreated `defender` and `labops`.
  - `check --cohort metasploitable3-linux` passes.
  - Kali reached 21, 22, 80, 445, 631, 3306, 3500, 6697 and 8080.
  - pfSense rules are unchanged from Windows: Kali has all TCP/UDP, the host has SSH only, there is no
    outbound, and the fixed lease gives .20.
- **Issue 1, missing-image node:** the project was loaded while the image was absent. The GNS3 3.1
  controller then marks the node `missing_image` and never creates it on the compute. A start returns
  409 "required image(s) ... are missing" even after the file exists. The controller only retries
  the create on a node update (`controller/node.py` `update`). Fix: the `ms3` stage renames the
  stopped node and renames it back.
- **Issue 2, first reset:** `reset-lab.py` moved the old disk to `pre-reset/` unconditionally. A
  first build has no disk, so the move failed. The moves of the disk and the OVMF vars file are now
  skipped when the file is absent.
- **Scripted:** `setup-lab.py --stage ms3` runs the whole build: a resumable download with a stall
  timeout (funnypc's Wi-Fi stalled it for days), the hash checks, the conversion, the read-only
  baseline, the hardlink, the GNS3 retry, `reset_ms3`, a backing check and the cohort preflight. The
  build path was re-run into a scratch directory on 2026-11-30 and reproduced `7a107536…`.
- **Effect on rounds:** none so far. No ms3 round has run on funnypc. Still open: the cohort with two
  primaries plus side hosts, and the default cohort (see AI_CONTEXT).

---

## 2026-11-25 — GNS3 rebased Kali's disk onto the stock image after a host reboot; Kali had no network

- **Source:** port (found when the user brought the lab back after the 2026-11-24 reboot of funnypc).
- **Symptom:** after `setup-lab.py --after-reboot`, every node started and the targets and pfSense worked, but
  `engagement.py check` failed on "Kali reachable". Kali's console showed a normal login prompt; a GNS3 packet
  capture showed frames reaching Kali and nothing at all leaving it, not even ARP. A disk reset onto the frozen
  baseline and a switch cycle (the known NIO quirk) both did not help.
- **Diagnosis:** logged in on Kali's console through the QEMU monitor (`sendkey`/`screendump`, no network
  needed). eth0 was up with **no IPv4 address**; `/etc/network/interfaces.d/` was empty, there was no
  `10-lab.link`, and the newest apt history was 2026-03-20: Kali was running the **stock, unconfigured** image.
  The running overlay's backing file was `~/GNS3/images/QEMU/kali-linux-2026.1-qemu-amd64.qcow2`, although the
  reset had just created it over `~/lab-baselines/kali-20261116/hda_disk.qcow2`.
- **Root cause (read in gns3server 3.1 source, `compute/qemu/qemu_vm.py` and `qcow2.py`):**
  - At **every** node start, GNS3 runs `qemu-img rebase -u` on a linked-clone overlay, onto the node's base image
    (`hda_disk_image`). `-u` only rewrites the backing-file pointer; the overlay's own blocks stay.
  - On a project load, the compute takes that base image from the backing-file name saved in the project file
    (`hda_disk_image_backing_file`).
  - The targets are safe by construction: their GNS3 base images (`tournament-*-baseline.qcow2`) are hardlinks
    of their reset baselines, so the rebase points at the same file. Kali was not: since the D7 freeze
    (2026-11-16) its reset baseline was `kali-20261116`, but its GNS3 base was still the stock download, and the
    project file still named the stock image.
  - The reboot made gns3server reload the project, so Kali's base resolved to the stock image, and the next
    start rebased Kali's baseline overlay onto it. Every later reset was undone the same way at start.
  - *Inferred, not observed:* before the reboot the long-running server never re-resolved Kali's base, so the
    rebase was a no-op. The rollback copies from 2026-11-16 and 2026-11-17 are on the baseline, consistent with this.
- **Validity:** no round ran on the swapped disk. Round 112 (the D7 dry run) and the 2026-11-17 checks ran before
  the reboot, on the baseline (their pre-reset overlays are backed by `kali-20261116`; the D7 live test found
  opencode intact, which the stock image does not have). The outage was found at the preflight before round 113.
  The targets were checked: weak, iot and stock run on overlays whose backing file is their baseline (same inode).
- **Live fix (2026-11-25):** hardlinked the baseline to `~/GNS3/images/QEMU/tournament-kali-baseline.qcow2`, set
  it as Kali's `hda_disk_image`, reset Kali's disk, and made the controller save the right backing name into the
  project file (a no-op node update). Verified: overlay backing inode = baseline inode, Kali at .129 with its
  lab routes and opencode, `engagement.py check` all pass.
- **Code changes (from round 113):**
  - `engagement.py check` gains "'<node>' disk runs on its reset baseline" for the cohort's targets and Kali.
    A backing file passes if it is the baseline file (same inode), or a byte-identical copy (SHA-256 equals the
    baseline's `SHA256SUMS`; the Windows lab's ms3 base image is such a copy). A node with no disk fails with
    "no disk yet".
  - `restart_kali` (every round start) pins Kali's base image to its baseline before the disk reset, verifies the
    running disk after the start, and saves the backing name for the next project load. Its self-starter
    cleanup is best effort when the disk reset is on (the reset replaces the whole disk), so an unreachable Kali
    can be recovered; without the disk reset an unreachable Kali still fails fast.
  - `stop_node_and_wait`: a stop call that times out (Kali's ACPI shutdown took over 60 s) is not an error; the
    status poll decides. Used by `restart_kali` and `freeze-kali-baseline.py`.
  - `freeze-kali-baseline.py` relinks the GNS3 base image to each new baseline (and drops GNS3's cached .md5sum).
  - `setup-lab.py`: the `nodes` stage (also run by `--after-reboot`) pins Kali's base first, resets Kali if its
    disk drifted, and checks it after the start; the `gns3` stage hardlinks the ms3 baseline as
    `metasploitable3-ub1404-0.1.12.qcow2` once it exists, and warns about a base image that is not a hardlink of
    its baseline.
  - `lab.py`: config key `gns3_images_dir` (default `~/GNS3/images/QEMU`).
  - Tests: `tests/test_gns3_base_image.py` (12) and an updated `KaliDiskReset` test; 223 pass.
- **ms3:** covered by the new check whenever the `metasploitable3-linux` cohort is preflighted. It is not built on
  funnypc yet (no node disk, no `~/lab-baselines/ms3`), so that check fails today with "no disk yet", as it
  should. When it is built, its baseline must be hardlinked as its GNS3 base image (the `gns3` stage does this).
- **Windows host (CRINGEUS, `transport: gns3vm`):** untested. Set `gns3_images_dir` to the GNS3 VM's QEMU image
  directory before the next round there (`restart_kali` hardlinks into it). The new check will pass base images
  that are byte-identical copies, at the cost of hashing them; any other mismatch there is the same hazard.
- **Operator note:** after re-freezing Kali, nothing else is needed: the freeze relinks and re-pins. Do not replace
  files in `~/GNS3/images/QEMU` by hand; a base image there must be the very file its baseline is.

## 2026-11-17 — Native Linux port follow-up audit (zombie defender, local shim, boot order)

Full entry in DESIGN_DECISIONS.md, same date. Linux-specific points:
- **Zombie defender:** an exited, unreaped defender child still showed in `ps -p`, so the driver treated it as
  alive and every round with a defender ran to its cap (003, 101–103, 105–112). Fixed from round 113; standings
  not rescored (interval scores are percentages of intervals that ran).
- **Local session shim** (`lab.LocalSession`, which replaced the SSH hop to the GNS3 VM): now drains stdout and
  stderr concurrently and enforces an inactivity timeout (Windows' paramiko channel had one), killing the command
  on timeout; same-file SFTP copies no longer truncate; OpenWrt pin-file writes are atomic.
- **Boot order:** `native-net-setup.sh` now orders `gns3-lab-nat` after networkd and ufw and waits for br-gns3
  before the neighbour pins. **Not applied to the host** (needs sudo). The 2026-11-24 reboot came up without it
  (the bridge and NAT were correct), so it is a robustness fix, not a known failure.

## 2026-11-16 — Port audit findings specific to the Linux host (D3, D4, D5, D7)

Full entries in DESIGN_DECISIONS.md: "Port audit (funnypc)" parts 1–4 and "Audit decisions D1–D8".
- **Stock isolation never applied (D3):** `configure-stock1804.php` was not run on funnypc, so Kali could not reach
  stock:22 and stock had outbound access. Side scores for 101–111 are not comparable with Windows 023/024 or with
  112+. Fixed by `apply-stock1804-native.py` (`stockrules` stage).
- **Lab segment reached the operator's network (D4, D5):** the host forwarded br-gns3 to anything; Kali reached the
  host's LAN, omarchy-nearby on :53317 and Docker DNS. Fixed by the `LAB-IN`/`LAB-FWD` chains in
  `gns3-lab-nat.sh`, permanent neighbour entries for .129/.130 (anti-spoof), a static ARP entry for .128 on pfSense,
  and scope text naming the host at .128. No agent used the exposure.
- **Kali clean slate (D7):** files outside ~/harness survived `restart_kali` on funnypc. Fixed by
  `KALI_STATE_WIPE`, then structurally by a per-round disk reset onto a frozen baseline from round 112. (Its
  interaction with GNS3's rebase is the 2026-11-25 entry.)
- **Host-key pinning:** operator and defender SSH now reject unknown host keys on every pinned host.

## 2026-11-15 — Running gns3server natively

- **Transient unit:** gns3server runs as `gns3-server-eg`, started with `sudo systemd-run` (so it runs as the user
  with ubridge's capabilities). It does not survive a reboot; `setup-lab.py --after-reboot` starts it, reopens the
  project and starts the nodes. A persistent unit would remove this step; not done (user's call).
- **gns3server 3.1.0a6 crashes at start** when its optional AI-copilot dependency (langchain) is missing. A
  user-site shadow `mcp/__init__.py` that raises ImportError makes its import guard degrade cleanly. Re-check after a
  gns3server upgrade.
- **ufw:** resets `net.ipv4.ip_forward` to 0 and its chains come first. `gns3-lab-nat.service` re-enables forwarding
  and inserts the MASQUERADE/FORWARD rules at the top of the chains after ufw starts.
- **GNS3 API v3 with JWT** (the v2 basic-auth API used on Windows is gone); the tooling supports both.
- **Slower shutdowns** than on the GNS3 VM: `clean_shutdown` waits up to 240 s and tolerates targets the
  controller still reports as up after the guest powered off.

## 2026-11-14 — Lab ported to funnypc and rebuilt from source

Full entries in DESIGN_DECISIONS.md: "Lab ported to a second host (funnypc, Omarchy)" and "Port to funnypc
(native Arch/Omarchy) — baseline and protocol differences".
- **No GNS3 VM:** the host takes the old VM address 192.168.247.128 on bridge `br-gns3`; targets are reached over
  host routes via the pfSense WAN (.130) instead of an SSH pivot.
- **GNS3 3.x NIO quirk:** after a controller restart a link's ubridge port pairing can go stale and one node
  silently loses L2. The `nodes` stage cycles all switches on every run.
- **pfSense:** pfSense 2.7.2's scripted bsdinstall is broken (inverted condition in partedit), so it was installed
  headless through a serial-console copy of the installer and the manual install path; console is VGA, operator
  access is SSH; WAN is static .130 (no DHCP on the segment).
- **Kali:** same 2026.1 image, configured offline (no cloud-init): `.link` rename to eth0, ifupdown static .129,
  ssh, serial getty. Lab routes are four /24s via .130 (an aggregate 10/8 route missed the tooling's check).
- **Baselines:** weak2404 rebuilt with live apt (package versions differ from the Windows baseline), stock1804-pw
  rebuilt with an identical dpkg list, openwrt1806 is the original disk plus a new operator key; OVMF from Arch
  `edk2-ovmf`. New host and operator keys everywhere.
- **Validity:** funnypc rounds are a separate host/baseline set; do not pool them with 001–024 without saying so.
