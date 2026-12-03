#!/bin/bash
# Run on the GNS3 VM only, after stopping the selected target in GNS3.
set -euo pipefail
case "${1:-}" in
 weak) node=b224b412-6fbd-4741-8f02-4d212993a5c1 ;;
 iot) node=6bd8f977-f559-43ff-916e-472176701fc0 ;;
 *) echo 'Usage: bash reset-target.sh weak|iot'; exit 2 ;;
esac
project=47184b19-f33d-4e64-bb7b-239f28108e69
active="/opt/gns3/projects/$project/project-files/qemu/$node"
baseline="/home/gns3/codex-tournament/baselines/20261009-ready/$1"
image="/opt/gns3/images/QEMU/tournament-$1-baseline.qcow2"
[[ "$(realpath "$active")" == "$active" ]] || { echo 'Unexpected active path'; exit 1; }
[[ "$(realpath "$baseline")" == "$baseline" ]] || { echo 'Unexpected baseline path'; exit 1; }
[[ "$(realpath "$image")" == "$baseline/hda_disk.qcow2" ]] || { echo 'Baseline image alias is missing or changed'; exit 1; }
if pgrep -af qemu-system | grep -F -- "-uuid $node" >/dev/null; then
 echo 'Target is still running. Stop it in GNS3 first.'; exit 1
fi
(cd "$baseline" && sha256sum -c SHA256SUMS)
qemu-img check "$baseline/hda_disk.qcow2"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
rollback="$active/pre-reset/$stamp"
mkdir -p "$rollback"
qemu-img create -f qcow2 -F qcow2 -b "$image" "$active/hda_disk.reset.qcow2"
mv "$active/hda_disk.qcow2" "$rollback/hda_disk.qcow2"
mv "$active/OVMF_VARS_4M.fd" "$rollback/OVMF_VARS_4M.fd"
mv "$active/hda_disk.reset.qcow2" "$active/hda_disk.qcow2"
cp "$baseline/OVMF_VARS_4M.fd" "$active/OVMF_VARS_4M.fd"
chmod 644 "$active/hda_disk.qcow2" "$active/OVMF_VARS_4M.fd"
sync
echo "Reset complete for $1. Start that target in GNS3."
echo "Pre-reset files retained at $rollback"
echo 'The restored disk depends on the immutable baseline. Keep that baseline in its recorded location.'
