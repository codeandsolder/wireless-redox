#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Real selected OpenWrt DTB rule regression; only private DTBs are mutated.
set -euo pipefail
# shellcheck source=../wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
[[ $# == 4 ]] || { echo "usage: $0 OPENWRT KERNEL SELECTED_DTB SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
kernel=$(realpath -e "$2")
dtb=$(realpath -e "$3")
scratch=$(realpath -e "$4")
work=$(mktemp -d "$scratch/dtb-replay-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
check_image_dtb_replay "$tree" "$kernel" "$work" "$dtb"
candidate="$work/${dtb##*/}"
cp "$dtb" "$candidate"
check_image_dtb_replay "$tree" "$kernel" "$work" "$candidate"
# Change a non-RF property. The existing RF and boot-mode guards still
# pass, but exact source reproduction must reject this different board.
fdtput -t s "$candidate" / model 'Acer Wave 7 altered model'
reject() {
    if (check_image_dtb_replay "$tree" "$kernel" "$work" "$candidate") > "$work/rejected" 2>&1; then
        echo 'altered compiled DTB accepted' >&2
        exit 1
    fi
    rg -q 'DTB differs from original selected OpenWrt image rule' "$work/rejected"
}
reject
cp "$dtb" "$candidate"
check_image_dtb_replay "$tree" "$kernel" "$work" "$candidate"
# The replay must use the exact kernel selected by the real image rule.
if (check_image_dtb_replay "$tree" "$work" "$work" "$candidate") > "$work/foreign-kernel.log" 2>&1; then
    echo 'foreign kernel build path accepted' >&2
    exit 1
fi
rg -q 'independent selected OpenWrt DTB build failed' "$work/foreign-kernel.log"
echo WAVE7_REAL_DTB_SOURCE_REPLAY_PASS
