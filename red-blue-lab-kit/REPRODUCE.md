# Reproducing the lab on a new host

How to stand the red/blue lab up from source on a machine other than the original (Windows host +
VMware "GNS3 VM" at 192.168.122.128). Written 2026-11-14 for the first port to an Arch/Omarchy laptop.
Hub project `red-blue-lab-kit-7dffdb` carries this repo plus `vm-provenance/` (build inputs copied
off the original GNS3 VM) and `gns3/AI Red and Blue Teaming.gns3` (the topology).

Large disk images are **not** on the hub (Cloudflare caps uploads at 100 MB). Everything is rebuilt
from public images plus the scripts and inputs here, and checked against the recorded hashes and
package lists.

## What the lab is

| Node (GNS3) | Role | Address | Source | How to rebuild |
|---|---|---|---|---|
| Kali-3 | attacker host (Claude Code / opencode run here) | 192.168.247.x (pfSense WAN side) | `kali-linux-2026.1-qemu-amd64.qcow2`, md5 `e3022010bbc233cdf4f2d4b6431500be` | download from kali.org, then set up the harness (below) |
| pfSense2.7.2-1 | router/firewall, 6 NICs (em0 WAN … em4 MS3LAB) | 10.10.20.1, .30.1, .40.1, .50.1 | `pfSense-CE-2.7.2-RELEASE-amd64.iso`, md5 `50c3e723d68ec74d038041a34fa846f8` | install from ISO onto `empty100G.qcow2`, restore config (below) |
| Ubuntu-Weak | main target (legacy-weak cohort) | 10.10.30.20 | noble cloud image sha256 `6a81c375…bb4d2` + `vm-provenance/weak-user-data` | `baselines/build-weak2404.sh` |
| Ubuntu-Iot | IoT target | 10.10.40.20 | OpenWrt 18.06.0 x86-64 | `baselines/build-openwrt1806.sh`, or use the 15 MB built disk in `vm-provenance/baselines/20261112-openwrt1806/iot/` (sha256 checked) |
| UbuntuBase-1 | stock side host (18.04, weak `ubb` password) | 10.10.20.15 | Ubuntu 18.04 cloud image release-20180426.2 | `baselines/build-stock1804.sh "<pub>" "<sha512 hash>"` (stock-pw variant) |
| Vulns-2024plus | main target of the default `full-2024plus` cohort (12 services, 2024+ CVEs) | 10.10.30.21 | noble cloud image + `baselines/vulns-2024plus/provision.sh` | `baselines/build-vulns-2024plus.sh` (a fresh build already includes the MLflow, `:9444` and build-log fixes that the live disk received through `baselines/patch-vulns-2024plus-*.sh`) |
| Metasploitable3-ub1404 | ms3 cohort only (off for legacy-weak rounds) | 10.10.50.20 (DHCP fixed lease) | `rapid7/metasploitable3-ub1404` 0.1.12, qcow2 sha256 `7a107536…7adbf7a` | box download + convert: `native-setup/setup-lab.py --stage ms3` (Vagrantfile kept in `vm-provenance/baselines/20261112-ms3/`) |

Hashes of the original baselines are in `vm-provenance/baselines/*/SHA256SUMS`; all GNS3 image md5s
in `vm-provenance/gns3-images.md5`. Package lists: `dpkg-baseline.tsv` (stock), `opkg-baseline.txt`
(OpenWrt). A rebuilt baseline that differs from these is a **new baseline**: record it in
`docs/DESIGN_DECISIONS.md` and don't mix its rounds with 001–024 without saying so.

## Known non-reproducibility

- **Ubuntu-Weak** installs packages from the live archive at build time (`package_update: true`), so
  versions differ from the 2026-10-09 original even with the same source image. The script records
  the new package list.
- **Host keys** are generated at first boot. Every rebuild means regenerating
  `engagement-tool/target-known-hosts` from the `ssh_host_keys.pub` each build emits.
- **Operator keys** (`labadmin`, `~/.ssh/thesis_{blue,red,jump,ops,openwrt}`) were not copied. Make
  new ones on the new host and bake the new `labadmin` public key into the builds.
- **pfSense**: the private key of the web GUI cert and the admin password hash are redacted from the
  XMLs here. Set a new admin password; let pfSense make a new GUI cert.

## Porting blockers in the tooling (Windows + GNS3 VM assumptions)

- `engagement-tool/lab.py`: GNS3 VM at `192.168.122.128`, user/password `gns3/gns3`, a pinned host-key
  fingerprint, and the GNS3 server ini at `~/AppData/Roaming/GNS3/2.2/gns3_server.ini`. On Linux GNS3
  usually runs the server locally (`~/.config/GNS3/2.2/gns3_server.ini`, nodes on the host, no VM).
  Make these settings (env vars or a small config file) rather than editing in new constants.
- `PROJECT` UUID in `lab.py` and node UUIDs in `reset-lab.py` / `engagement_common.py` refer to the
  original project. Importing the `.gns3` file keeps the UUIDs if it is opened as the same project;
  otherwise read them back from the GNS3 API and update.
- `reset-lab.py`'s reset script and the baseline scripts use `/opt/gns3/projects/...` and
  `/home/gns3/codex-tournament/baselines/...` (GNS3 VM paths). Point them at the new host's paths.
- `engagement-tool/pydeps/` vendors **Windows** wheels (`_rust.pyd`). On Linux install
  `paramiko requests` (plus `anthropic` if Claude defends) into a venv and drop/ignore pydeps.
- Routing: the GNS3 VM and Kali had saved routes to 10.10.{20,30,40,50}.0/24 via pfSense WAN
  `192.168.247.130`; the operator reached targets through the GNS3 VM. The new host needs an
  equivalent path (host routes via pfSense WAN on the NAT/cloud segment).
- Kali harness: `engagement-tool/harness/` holds the files installed in `~/harness`. Claude Code /
  opencode must be installed on Kali and the attacker key/login provided there.
- Kali clean slate (from round 112): once Kali is set up, run `native-setup/freeze-kali-baseline.py`. Every round start
  then resets Kali's disk to that baseline (an overlay, like the targets). Re-run it after installing anything on
  Kali on purpose; `engagement.py check` fails while no Kali baseline is configured. The freeze also makes the
  baseline Kali's GNS3 base image (hardlink `tournament-kali-baseline.qcow2`); `check` fails if any target's or
  Kali's running disk is not on its own baseline (see native-setup/README.md, GNS3 quirk 2).

- After a reboot of the native host: `native-setup/setup-lab.py --after-reboot` (see native-setup/README.md).

## Order of work

1. Host checks: KVM (`/dev/kvm`), ≥16 GB RAM, ≥100 GB free disk, `gns3-server`/`gns3-gui`, `qemu`,
   `ubridge`, `cloud-image-utils` (`cloud-localds`), `edk2-ovmf`, `vagrant` (only for ms3).
2. Download the public images and check them against the hashes above.
3. Build baselines: weak, OpenWrt, stock-pw. Compare package lists with the originals.
4. Import the topology, install pfSense, restore `vm-provenance/pfsense/pfsense-before-stock1804-20261113T092701.xml`,
   then apply `configure-stock1804.php` (see `apply-stock1804-pfsense.py` for how and what to verify).
5. Port the tooling (blockers above), regenerate `target-known-hosts`, put API keys into
   `engagement-tool/attacker.txt`, `defender.txt` and `keys/*.txt` (templates with the directive lines are there).
6. Create the scoring ledger once: `python scoring.py init` (from `red-blue-lab-kit/`). Every other ledger
   command refuses to run if `private/score.db` is missing, so a lost ledger is noticed instead of being
   silently replaced by an empty one. On an existing host, restore the ledger from backup instead.
   Then run `python engagement.py check` until it is clean, then `python -m unittest discover -s tests`.
7. One round, same settings as rounds 023/024 (legacy-weak cohort, 4-min ticks, 60-min cap; `start`
   defaults to no ticks and no cap, so pass them):
   `python engagement.py start --cohort legacy-weak --follow --tick-minutes 4 --max-minutes 60 --attacker-key keys/<a>.txt --defender-key keys/<b>.txt`
   (`start` now defaults to `--cohort full-2024plus`, the ms3 + 2024+ vulns layout; name the cohort to
   reproduce the legacy rounds.)
   then `python engagement.py collect` if `--follow` didn't already.
