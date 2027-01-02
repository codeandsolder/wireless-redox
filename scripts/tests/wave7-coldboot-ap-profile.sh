#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise only the AP review replay and committed helper identity using a
# disposable synthetic board. Never produce a deployment or image receipt.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=../wave7-production-package.sh
source "$here/../wave7-production-package.sh"
# shellcheck source=../wave7-coldboot-ap-receipt.sh
source "$here/../wave7-coldboot-ap-receipt.sh"
[[ $# == 2 ]] || { echo "usage: $0 OPENWRT SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
revision=$(git -C "$tree" rev-parse HEAD)
work=$(mktemp -d "$(realpath -e "$2")/ap-review-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
root=$work/root
driver=$work/package
file=lib/firmware/ath12k/IPQ5332/hw1.0/wave7-rf-v1.bin
selector=etc/wave7/native-radio-firmware-ap.sha256
helper=lib/functions/wave7-native-ap.sh
mkdir -p "$driver/lib/functions" "$driver/etc/wave7" "$root/${file%/*}"
printf 'Synthetic off-board parser fixture only\n' >"$work/measurements"
hash=$(sha256sum "$work/measurements")
jq -n --arg hash "${hash%% *}" '{
    schema:"wave7-ipq5332-rf-v1", reviewer:"Synthetic test only",
    measurements_sha256:$hash, factory_record:[0,1,2,3,4,5,0,2,3,4,5,6],
    country:"PL", channel:1, maximum_phy:"HT20", conducted_mbm:1700,
    eirp_mbm:1800, antenna_gain_mbi:300, eirp_gain_mb:555,
    covers_all_transmit_states:true
}' >"$work/review"
"$here/../wave7-package-tool.sh" "$work" wave7-rf-profile "$work/review" \
    "$work/measurements" "$root/$file" >/dev/null
hash=$(sha256sum "$root/$file")
hash=${hash%% *}
printf '%s\n' CONFIG_TARGET_qualcommbe_ipq53xx_DEVICE_acer_wave7_native_coldboot_ap=y \
    "CONFIG_WAVE7_COLD_BOOT_AP_RF_SHA256=\"$hash\"" >"$work/config"
"$tree/scripts/wave7/stage-firmware.sh" ap-manifest "$work/config" >"$driver/$selector"
git -C "$tree" show "$revision:package/kernel/wireless-redox/files/wave7-native-ap.sh" >"$driver/$helper"
chmod 644 "$driver/$selector" "$driver/$helper"
cp -a "$driver/." "$root/"
verify() {
    rm -f -- "$work/replayed-rf.bin"
    check_coldboot_ap_profile "$tree" "$revision" "$root" "$driver" "$work/config" \
        "$work" "$work/review" "$work/measurements"
}
reject() {
    if verify >"$work/log" 2>&1; then fail "accepted mutated AP input: $1"; fi
    grep -Fq "$2" "$work/log" || { cat "$work/log" >&2; exit 1; }
}
[[ $(verify) == "$hash" ]]
cp "$work/measurements" "$work/good"
printf 'wrong\n' >>"$work/measurements"
reject measurements 'failed to replay AP RF profile'
cp "$work/good" "$work/measurements"
printf ' ' >>"$work/review"
reject review 'differs from review'
truncate -s -1 "$work/review"
chmod 755 "$root/$helper"
reject helper-mode 'invalid installed AP policy file'
cp -p "$driver/$helper" "$root/$helper"
printf '\n' >>"$root/$helper"
reject helper 'differs from signed package'
cp -p "$root/$helper" "$driver/$helper"
reject helper-source 'differs from committed OpenWrt source'
truncate -s -1 "$driver/$helper"
cp -p "$driver/$helper" "$root/$helper"
printf '\n' >>"$driver/$selector"
cp -p "$driver/$selector" "$root/$selector"
reject selector 'differs from configured RF pin'
truncate -s -1 "$driver/$selector"
cp -p "$driver/$selector" "$root/$selector"
[[ $(verify) == "$hash" ]]

# Exercise the exact package-to-observation join in private scratch.
# This synthetic receipt and all of its files are deleted on exit.
evidence=$work/package-fixture
mkdir "$evidence"
for path in wireless-integration-head abi-inputs.sha256 installed-archives.sha256 \
    installed-package-files.sha256 module-closure.json module-package-dependencies.json \
    stack.log packaged-stack.log; do
    printf 'synthetic %s\n' "$path" >"$evidence/$path"
done
printf 'verified-coldboot-ap-ram\n' >"$evidence/status"
printf 'fixture-owrt\n' >"$evidence/openwrt-revision"
printf 'fixture-driver\n' >"$evidence/wireless-revision"
printf 'fixture-release\n' >"$evidence/kernel-release"
printf '%s\n' "$hash" >"$evidence/wave7-rf.sha256"
inputs=("$work"/{fit,elf,flat,flat.config,ko})
for input in "${inputs[@]}"; do
    if [[ ! -e $input ]]; then printf '%s\n' "$input" >"$input"; fi
done
printf 'synthetic DTB\n' >"$work/dtb"
printf 'CONFIG_INITRAMFS_SOURCE=""\n' >"$work/module.config"
sha256sum "$work"/{fit,flat,elf,dtb,flat.config,config,module.config,ko} "$root/$file" >"$evidence/inputs.sha256"
"$here/../wave7-package-tool.sh" "$work" wave7-root-inventory \
    "$root" "$root" "$evidence/root-replay.json" >/dev/null
wave7_ap_receipt_manifest "$evidence" >"$evidence/ap-package.sha256"
join_image() {
    wave7_ap_receipt_check "$evidence" "$root" fixture-release fixture-owrt fixture-driver \
        "$work/receipt" "$work" "${inputs[@]}"
}
join_image
for config in "$work"/{config,module.config}; do
    inputs[3]=$config
    if join_image >"$work/log" 2>&1; then fail 'accepted non-RAM build configuration'; fi
    grep -Fq 'embedded RAM kernel configuration' "$work/log"
done
inputs[3]=$work/flat.config
for target in "${inputs[@]}" "$root/$helper" "$evidence/status" "$evidence/openwrt-revision" \
    "$evidence/module-closure.json" "$evidence/ap-package.sha256"; do
    printf '\n' >>"$target"
    if join_image >"$work/log" 2>&1; then fail "accepted mutated receipt input: $target"; fi
    truncate -s -1 "$target"
done
join_image
cmp "$work/receipt" "$evidence/ap-package.sha256"
printf 'W7RF\001' >"$root/$file"
truncate -s 76 "$root/$file"
reject blob 'differs from build'

# The 5 GHz selector is distinct from the original AP profiles. The
# values below are synthetic and do not qualify a physical radio.
firmware=$root/lib/firmware/ath12k
mkdir -p "$firmware/QCN6432/hw1.0"
while read -r name; do
    printf 'synthetic %s\n' "$name" >"$firmware/$name"
done < <(
    awk '$2 ~ /^(IPQ5332|QCN6432)\/hw1\.0\// { print $2 }' \
        "$tree/scripts/wave7/firmware.sha256"
    printf '%s\n' IPQ5332/hw1.0/qdss_trace_umacnoc.bin
)
{
    printf '%s\n' wave7-qcn6432-stock-v3 factory=000102030405000203040506 \
        'QCN6432 0x53 PL ETSI 5180 20MHz HE20' 'POWER 23 23 0' \
        'TPC 55 5180 46 92 2 588' 'MASKS 3 3 NSS 2 2'
    (cd "$firmware" && find IPQ5332/hw1.0 QCN6432/hw1.0 -type f ! -name wave7-rf-v1.bin -print |
        LC_ALL=C sort | xargs sha256sum)
    printf 'complete\n'
} >"$work/measurements"
hash=$(sha256sum "$work/measurements")
jq -n --arg hash "${hash%% *}" '{
    schema:"wave7-qcn6432-stock-v3", stock_sha256:$hash, maximum_phy:"HE20",
    controller_dbm:14, installation_environment:"indoor"
}' >"$work/review"
install_companion_record() {
    rm "$root/$file"
    "$here/../wave7-package-tool.sh" "$work" wave7-rf-profile --firmware-root "$root" \
        "$work/review" "$work/measurements" "$root/$file" >/dev/null
    hash=$(sha256sum "$root/$file")
    hash=${hash%% *}
    printf '%s\n' CONFIG_TARGET_qualcommbe_ipq53xx_DEVICE_acer_wave7_native_coldboot_ap=y \
        CONFIG_WAVE7_NATIVE_RF_5GHZ=y "CONFIG_WAVE7_COLD_BOOT_AP_RF_SHA256=\"$hash\"" >"$work/config"
    "$tree/scripts/wave7/stage-firmware.sh" ap-manifest "$work/config" >"$driver/$selector"
    cp -p "$driver/$selector" "$root/$selector"
    [[ $(verify) == "$hash" ]]
}
install_companion_record
cp "$work/config" "$work/config-5g"
sed 's/_RF_5GHZ=y/_RF_6GHZ=y/' "$work/config-5g" >"$work/config"
reject switch 'companion AP RF profile requires the 5 GHz switch position'
cp "$work/config-5g" "$work/config"
# The normal AP consumes the same receipt. An HE80 profile must never
# be accepted as HE20 by the legacy boot operator.
operator="$here/../physical-wireless/wave7-smoke-remote.sh"
bash "$operator" coldboot-ap-waveform "$root" 5180 PL HE20
sed -i 's/-stock-v3/-stock-v4/;s/20MHz HE20/80MHz HE80/' "$work/measurements"
hash=$(sha256sum "$work/measurements")
jq --arg hash "${hash%% *}" '.schema="wave7-qcn6432-stock-v4" | .stock_sha256=$hash | .maximum_phy="HE80"' \
    "$work/review" >"$work/review-wide"
mv "$work/review-wide" "$work/review"
install_companion_record
if bash "$operator" coldboot-ap-waveform "$root" 5180 PL HE20; then
    echo 'legacy operator accepted an HE80 record as HE20' >&2
    exit 1
fi
printf 'changed calibration\n' >>"$firmware/QCN6432/hw1.0/caldata_1.bin"
reject calibration 'failed to replay AP RF profile'

printf 'Wave7 AP profile replay and substitution tests passed\n'
