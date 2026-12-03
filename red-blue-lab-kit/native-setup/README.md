# Native-Linux lab setup (automation)

`setup-lab.py` automates everything from an empty Arch-ish host up to (not including) the
experimental run. Each stage is idempotent and recorded in `.setup-state.json`; re-running skips
completed stages (`--force-stage NAME` redoes one).

```bash
cd red-blue-lab-kit
python3 -m venv .venv && .venv/bin/pip install paramiko requests pexpect bcrypt
cd native-setup
../.venv/bin/python setup-lab.py                 # all stages, in order
../.venv/bin/python setup-lab.py --stage verify # just one
../.venv/bin/python setup-lab.py --force-stage pfsense
```

Stages, in order:

| Stage | What it does |
|---|---|
| `preflight` | /dev/kvm, required tools (qemu, gns3server, ubridge, cloud-localds, mkisofs, bsdtar, e2fsprogs) |
| `images` | Downloads + verifies the public images (noble 20260926, bionic GA 20180426.2, pfSense 2.7.2 ISO, Kali 2026.1) into `~/lab-baselines/src`; resumable; skips sources whose artifacts already exist |
| `keys` | Operator keys: `~/.ssh/thesis_blue`, `thesis_ops`, `thesis_openwrt` (RSA for dropbear 2017.75), `engagement-tool/lab-admin-key` |
| `baselines` | Builds weak2404 + stock1804-pw (build scripts), and preps openwrt1806 (hub's prebuilt disk + this host's operator key appended, rootless via debugfs) into `~/lab-baselines` |
| `network` | **sudo**: `native-net-setup.sh` — bridge `br-gns3` at 192.168.247.128/24, routes to 10.10.x via pfSense, masquerade (rules inserted before ufw chains; ip_forward forced on) |
| `gns3` | Server config (`~/.config/GNS3/3.1/gns3_server.conf`), the `mcp` user-site shadow (gns3server 3.1.0a6 crashes without langchain), systemd-run server unit, image hardlinks into `~/GNS3/images/QEMU`, topology import (`compute_id` vm→local), `auto_close` off |
| `pfsense` | Builds the serial-console installer ISO (only `boot/loader.conf` patched), installs pfSense headless (`install-pfsense.py`: pfSense 2.7.2's scripted bsdinstall is broken, so the installer's Rescue Shell + manual partitioning + the standard verbs are driven over serial), sets the MBR active flag, restores the config (`vm-provenance/pfsense/make-funnypc-config.py` + rescue-shell fetch), deploys the disk into the node |
| `kali` | Configures the stock image offline (`configure-kali-disk.py`: NIC rename by MAC, static IP, ssh, serial console) and deploys it |
| `nodes` | Pins Kali's GNS3 base image to its frozen baseline (and resets Kali's disk if it had drifted off it), cycles the switches (re-syncs GNS3 3.x link NIO pairings — they go stale after controller restarts), starts all lab nodes, then confirms Kali runs on its baseline |
| `ms3` | Metasploitable 3: downloads the Rapid7 box (resumable, stall-tolerant), checks box/vmdk/qcow2 SHA-256 against the 2026-11-12 record, converts, freezes `~/lab-baselines/ms3` read-only, hardlinks it as GNS3's `metasploitable3-ub1404-0.1.12.qcow2`, makes GNS3 create a node it loaded with a missing image, runs `reset_ms3` (disk, boot, `defender`/`labops`), and `check --cohort metasploitable3-linux` |
| `vulns2024` | The 2024+ target: builds its baseline if absent (`baselines/build-vulns-2024plus.sh`), creates the GNS3 node on the baseline lab-config points at, applies its pfSense rules, resets it and pins its host key |
| `verify` | TCP/22 reachability check for pfSense, Kali and the three targets |
| `knownhosts` | Regenerates `engagement-tool/target-known-hosts` from the builds' host keys + a Kali keyscan |
| `stockrules` | pfSense rules for the stock side host and the WAN anti-spoof / static ARP entry (`apply-stock1804-native.py`, `apply-wan-antispoof.py`) |
| `check` | Runs `engagement.py check` |

After a host reboot (the GNS3 server unit is transient and does not restart by itself):

```bash
../.venv/bin/python setup-lab.py --after-reboot   # sudo once: starts gns3server, reopens the project,
                                                  # cycles the switches, starts all nodes, verifies, runs check
```

Notes:
- The `network` stage needs **sudo** (root for the bridge/routes/masquerade); everything else is
  rootless. ubridge must have `cap_net_admin,cap_net_raw` (the AUR gns3-server package sets this).
- After installing opencode on Kali once (`curl -fsSL https://opencode.ai/install | bash` over
  `kali_ssh`), the attacker backend is ready; the API keys go in `engagement-tool/attacker.txt`
  and `defender.txt` (never printed, never committed).
- GNS3 quirk to know: after a gns3server restart, one node can silently lose L2 (stale link NIO
  port pairings). Cycling the switches fixes it; the `nodes` stage does this on every run.
- GNS3 quirk 2 (found 2026-11-25): at **every** node start GNS3 runs `qemu-img rebase -u` on a linked-clone
  overlay, onto the node's base image; on a project load it takes that base from the backing-file name saved
  in the project file. So each node's GNS3 base image must be the very file its reset baseline is: the targets
  use hardlinks (`~/GNS3/images/QEMU/tournament-*-baseline.qcow2`), and Kali uses
  `tournament-kali-baseline.qcow2`, a hardlink of `~/lab-baselines/<baseline_subdirs.kali>/hda_disk.qcow2`
  (made by `freeze-kali-baseline.py` and the `nodes` stage). Before this, Kali's base was the stock download,
  and after a reboot GNS3 moved Kali onto the stock image: it booted with no lab network. Symptom: Kali at a
  login prompt but silent on the wire; `engagement.py check` now reports it as
  `'kali' disk runs on its reset baseline` FAIL. The check covers the cohort's targets too (ms3 for
  `--cohort metasploitable3-linux`); a base image passes if it is the baseline file or a byte-identical copy
  (SHA-256 vs the baseline's SHA256SUMS). When ms3 is built here, its baseline `~/lab-baselines/ms3` is
  hardlinked as `metasploitable3-ub1404-0.1.12.qcow2` by the `gns3` stage. Full write-up:
  `docs/LINUX_DESIGN_DECISIONS.md` in the project.

## Port audit validation (2026-11-17)

From `red-blue-lab-kit/`, run `.venv/bin/python -m unittest discover -s tests` and
`.venv/bin/python engagement-tool/engagement.py check`. The audit suite passes 326 tests.
Live preflight requires access to localhost GNS3 and the lab VMs; a socket-denied sandbox cannot verify it.
The network setup script now orders its service after networkd and waits for bridge creation before
pinning neighbours. To deploy those changes, rerun the existing privileged network setup step when no
round is active. Editing the script alone does not update the installed host service.
