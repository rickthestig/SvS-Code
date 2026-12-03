# MS3 native-host baseline preparation — 2026-11-29

The interrupted download completed at 13:57. Codex verified the archive and extracted
VMDK against the Windows provenance recorded in DESIGN_DECISIONS.md (2026-11-12).
The original archive is unchanged at:
`~/lab-baselines/src/ms3-box/metasploitable3-ub1404-0.1.12-weekly-virtualbox.box`.

- Archive: 2,222,114,064 bytes; SHA-256
  `2a3e1708e4ff25ebf43be31ed243aea56d73503f1b63f9f34a9b80482f18e4c3`.
- VMDK: SHA-256
  `fd95ca4897f109ac86d516aacbf9ef36bb6deb6f6e5766c53f61ac2a073467dc`.
- Conversion: `qemu-img convert -f vmdk -O qcow2`, qemu-img 11.1.2.
- Validation: `qemu-img check` found no errors; `qemu-img compare` reported images identical.
- QCOW2: 5,761,269,760 bytes; SHA-256
  `7a107536d2d2a37e388c8cb0e37327fb1c8084dc03fb549cfdbae94609adbf7a`,
  matching the original Windows/GNS3-VM baseline despite the newer conversion tool.
  Image and adjacent SHA256SUMS are mode 0444.
- Local build directory: `.local-build/ms3-20261129/` in the project root;
  excluded from Hub uploads. The baseline image and SHA256SUMS are in `baseline/`.
- Python tarfile exposed numeric directory prefixes in this archive
  (`13746615501/` for the VMDK, `13746615505/` for metadata); GNU tar's listing
  showed bare names. Locate the extracted VMDK before conversion and verify its hash.

## Installation still required

This session permits writes only inside the project and /tmp, and denies sockets
to GNS3 and Kali. No VM was reset, started, or modified. The live preflight failed
on those denied connections and the missing installed MS3 baseline.

Run the following in an unrestricted terminal on funnypc, with no round active.
The directory creation intentionally fails if an MS3 baseline already exists;
inspect it instead of overwriting it.

```bash
(
set -e
cd /home/eg/ai-hub-projects/red-blue-lab-kit-7dffdb
(cd .local-build/ms3-20261129/baseline && sha256sum -c SHA256SUMS)
mkdir "$HOME/lab-baselines/ms3" &&
  cp --sparse=always --preserve=mode .local-build/ms3-20261129/baseline/hda_disk.qcow2 .local-build/ms3-20261129/baseline/SHA256SUMS "$HOME/lab-baselines/ms3/"
(cd "$HOME/lab-baselines/ms3" && sha256sum -c SHA256SUMS)
cd red-blue-lab-kit
.venv/bin/python native-setup/setup-lab.py --stage gns3 --force-stage gns3
(cd engagement-tool && ../.venv/bin/python -c 'from engagement_common import reset_ms3; reset_ms3()')
.venv/bin/python engagement-tool/engagement.py check --cohort metasploitable3-linux
)
```

Stop if any command fails. `reset-lab.py ms3` is not a supported CLI target;
use `engagement_common.reset_ms3()` as above to recreate the MS3 operator accounts.
Keep the old weak2404 baseline unchanged. The two-primary cohort refactor remains
pending, and weak2404-v2's proposed vulnerability set still awaits the researcher.
