#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Offline, exact Wave7 single-copy APPSBLENV inspection and change planning.
# Live capture is read-only. Never runs fw_setenv, modifies a device, or initiates a boot.
set -euo pipefail
export LC_ALL=C
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./lib.sh
source "$here/lib.sh"

usage() {
    cat >&2 <<'HELP'
wave7-bootenv.sh capture CAMPAIGN WORKER LEASE NEW_RECEIPT
wave7-bootenv.sh inspect RAW_ENV PRINTENV
wave7-bootenv.sh plan RAW_ENV PRINTENV REVIEWED_FW_SETENV_SCRIPT NEW_RECEIPT
wave7-bootenv.sh network-plan RAW_ENV PRINTENV NEW_RECEIPT
wave7-bootenv.sh fit-layout VERIFIED_FIT VERIFIED_FLAT_ARM64_IMAGE
wave7-bootenv.sh verify trial|restored RAW_ENV PRINTENV RECEIPT
wave7-bootenv.sh self-test [SCRATCH]

Only the currently observed Wave7 single-copy NAND environment geometry
is supported. A plan records exact original/candidate variables and
the inverse fw_setenv script; it does not authorize or perform writes.
The caller must independently verify bootloader command support, bounded
fallback, memory ranges and physical cold recovery before using a plan.
HELP
    exit 2
}

# Wave7: /dev/mtd13 0x0 0x40000 0x20000 0x2; partition size 0x80000.
# U-Boot stores little-endian IEEE CRC32 over the first copy's payload.
# The other half is erased, not a second configured environment.
decode() (
    local raw=$1 bytes a b c d crc entry key value ended=false
    [[ -f $raw && ! -L $raw && $(stat -c %s "$raw") == 524288 ]] ||
        die 'expected complete 512 KiB APPSBLENV dump'
    read -r a b c d < <(od -An -tu1 -N4 "$raw") || die 'missing environment CRC'
    crc=$(dd if="$raw" bs=65536 iflag=skip_bytes,count_bytes skip=4 count=262140 status=none | cksum -a crc32b --untagged) ||
        die 'cannot checksum environment'
    [[ $crc == "$((a | b << 8 | c << 16 | d << 24)) 262140" ]] ||
        die 'invalid single-copy environment CRC'
    bytes=$(dd if="$raw" bs=262144 skip=1 count=1 status=none | tr -d '\377' | wc -c) ||
        die 'cannot inspect unused environment region'
    [[ $bytes == 0 ]] || die 'unused APPSBLENV half is not erased'
    declare -A seen=()
    while IFS= read -r -d '' entry; do
        if [[ -z $entry ]]; then ended=true; break; fi
        key=${entry%%=*}
        value=${entry#*=}
        [[ $entry == *=* && $key =~ ^[a-zA-Z0-9_]+$ && $value != *[![:print:]]* ]] ||
            die 'unrepresentable environment entry'
        [[ ! ${seen[$key]+present} ]] || die "duplicate environment variable: $key"
        seen[$key]=1
        printf '%s\n' "$entry"
    done < <(dd if="$raw" bs=65536 iflag=skip_bytes,count_bytes skip=4 count=262140 status=none)
    if ! $ended || (( ${#seen[@]} == 0 )); then
        die 'missing environment terminator'
    fi
)

decoded_env() (
    local raw=$1 actual=$2 decoded
    decoded=$(decode "$raw") || die 'raw environment rejected'
    [[ -s $actual && -f $actual && ! -L $actual ]] || die 'complete fw_printenv output required'
    # Never normalize missing/extra values or duplicate keys away.
    diff -u <(printf '%s\n' "$decoded" | sort) <(sort "$actual") >&2 ||
        die 'fw_printenv and raw CRC-qualified environment disagree'
    printf '%s\n' "$decoded" | sort
)

# Confirm the exact installed U-Boot image and configured single-copy
# geometry on which the recovered Hush/network/default-env contract rests.
# The same hash is required for both copies; no fallback to another binary.
bootloader_check() {
    local config=$1 mtd=$2 hashes=$3 health=$4 path
    local expected=dd53893371e7641296a2dc4868ac32074687d4be614835f08691b8be076cc937
    local bootconfig=021ebe92d0e77855b14f11952f3a15e587e66da5e3ba7e41c4b75ba2f1b0024e
    [[ $(awk '{$1=$1;print}' "$config") == '/dev/mtd13 0x0 0x40000 0x20000 0x2' ]] ||
        die 'unexpected configured environment geometry'
    [[ $(rg -c '^mtd13: 00080000 00020000 "0:appsblenv"$' "$mtd") == 1 &&
       $(rg -c '^mtd14: 00180000 00020000 "0:appsbl"$' "$mtd") == 1 &&
       $(rg -c '^mtd15: 00180000 00020000 "0:appsbl_1"$' "$mtd") == 1 ]] ||
        die 'unexpected bootloader partition layout'
    for path in /dev/mtd14 /dev/mtd15; do
        [[ $(awk -v path="$path" '$2==path {n++;h=$1} END{if(n!=1)exit 1;print h}' "$hashes") == "$expected" ]] ||
            die "different U-Boot image: $path"
    done
    for path in /dev/mtd3 /dev/mtd4; do
        [[ $(awk -v path="$path" '$2==path {n++;h=$1} END{if(n!=1)exit 1;print h}' "$hashes") == "$bootconfig" ]] ||
            die "different original bootconfig: $path"
    done
    [[ $(rg -Fxc bad_blocks=0 "$health") == 1 && $(rg -Fxc ecc_failures=0 "$health") == 1 ]] ||
        die 'boot environment NAND health no longer qualifies'
}
capture() (
    local campaign=$1 worker=$2 lease=$3 out=$4 before after
    [[ -f $lease && ! -L $lease ]] || die 'canonical lease required'
    [[ $(rg -Fxc "owner=$worker" "$lease") == 1 && $(rg -Fxc issue=404 "$lease") == 1 ]] ||
        die 'bootloader capture requires a #404 lease'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    run() { "$campaign" hardware-run "$worker" "$lease" ssh wave7-openwrt "$@"; }
    run 'cat /proc/sys/kernel/random/boot_id' >"$out/boot-id.before"
    run 'cat /etc/fw_env.config' >"$out/fw_env.config"
    run 'cat /proc/mtd' >"$out/mtd.txt"
    run 'sha256sum /dev/mtd3 /dev/mtd4 /dev/mtd13 /dev/mtd14 /dev/mtd15' >"$out/mtd.sha256"
    run 'cat /dev/mtd13' >"$out/appsblenv.bin"
    run 'fw_printenv' >"$out/fw_printenv.txt"
    run 'printf bad_blocks=; cat /sys/class/mtd/mtd13/bad_blocks; printf ecc_failures=; cat /sys/class/mtd/mtd13/ecc_failures; printf corrected_bits=; cat /sys/class/mtd/mtd13/corrected_bits' >"$out/health.txt"
    run 'sha256sum /dev/mtd3 /dev/mtd4 /dev/mtd13 /dev/mtd14 /dev/mtd15' >"$out/mtd.after.sha256"
    run 'cat /proc/sys/kernel/random/boot_id' >"$out/boot-id.after"
    cmp -s "$out/boot-id.before" "$out/boot-id.after" || die 'boot changed during environment capture'
    cmp -s "$out/mtd.sha256" "$out/mtd.after.sha256" || die 'NAND changed during environment capture'
    before=$(awk '$2=="/dev/mtd13" {print $1}' "$out/mtd.sha256")
    after=$(sha256sum "$out/appsblenv.bin")
    [[ ${after%% *} == "$before" ]] || die 'raw environment dump differs from live NAND'
    bootloader_check "$out/fw_env.config" "$out/mtd.txt" "$out/mtd.sha256" "$out/health.txt"
    decoded_env "$out/appsblenv.bin" "$out/fw_printenv.txt" >"$out/decoded.env"
    cp "$lease" "$out/lease.txt"
    git -C "$here" rev-parse HEAD >"$out/harness-revision"
    (cd "$out"; sha256sum boot-id.before boot-id.after fw_env.config mtd.txt mtd.sha256 mtd.after.sha256 appsblenv.bin fw_printenv.txt health.txt decoded.env lease.txt harness-revision) >"$out/capture.sha256"
    printf 'captured\n' >"$out/status"
    printf 'EXACT BOOTLOADER CAPTURE: %s\n' "$out"
)

# A plan permits changes only to the trial's network/boot command.
# This is intentionally not a shell interpreter or an env writer.
trial_key() {
    case "$1" in
        bootcmd|ipaddr|serverip|netmask|gatewayip|netretry|ethact|ethprime|bootfile|loadaddr) return 0 ;;
        *) return 1 ;;
    esac
}

plan_seal() (
    cd "$1"
    sha256sum original.bin original.env trial.env trial.setenv restore.setenv
)
verify_seal() {
    local receipt=$1 expected actual
    expected=$(cat "$receipt/plan.sha256") || return 1
    actual=$(plan_seal "$receipt") || return 1
    [[ -n $expected && $expected == "$actual" ]]
}

plan() (
    local raw=$1 actual=$2 updates=$3 out=$4 line key value original
    declare -A before=() after=() changed=()
    original=$(decoded_env "$raw" "$actual") || die 'cannot admit original environment'
    [[ -s $updates && -f $updates && ! -L $updates ]] || die 'reviewed update script required'
    while IFS= read -r line; do
        key=${line%%=*}
        value=${line#*=}
        before[$key]=$value
        after[$key]=$value
    done <<<"$original"
    [[ ${before[bootcmd]-} == bootipq && ${before[bootfail]-} == 0 ]] ||
        die 'expected unchanged stock boot command and bootfail=0'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp -- "$raw" "$out/original.bin"
    printf '%s\n' "$original" >"$out/original.env"
    : >"$out/trial.setenv"
    : >"$out/restore.setenv"
    while IFS= read -r line || [[ -n $line ]]; do
        key=${line%% *}
        trial_key "$key" || die "unapproved trial variable: $key"
        [[ ! ${changed[$key]+present} ]] || die "duplicate update: $key"
        changed[$key]=1
        if [[ $line == "$key" ]]; then
            [[ $key != bootcmd && ${before[$key]+present} ]] || die "invalid deletion: $key"
            unset 'after[$key]'
        else
            value=${line#* }
            [[ -n $value && $value != " "* && $value != *" " && $value != *[![:print:]]* ]] ||
                die "unrepresentable update value: $key"
            [[ ! ${before[$key]+present} || ${before[$key]} != "$value" ]] ||
                die "unchanged trial variable: $key"
            after[$key]=$value
        fi
        printf '%s\n' "$line" >>"$out/trial.setenv"
        if [[ ${before[$key]+present} ]]; then
            value=${before[$key]}
            [[ -n $value && $value != " "* && $value != *" " ]] ||
                die "original value cannot be restored exactly: $key"
            printf '%s %s\n' "$key" "$value" >>"$out/restore.setenv"
        else
            printf '%s\n' "$key" >>"$out/restore.setenv"
        fi
    done <"$updates"
    [[ ${changed[bootcmd]+present} && ${after[bootcmd]-} != bootipq ]] ||
        die 'network trial must explicitly change bootcmd'
    for key in "${!after[@]}"; do printf '%s=%s\n' "$key" "${after[$key]}"; done |
        sort >"$out/trial.env"
    # Bind the original binary after the read/copy and ensure it still
    # decodes to the exact original variable set before sealing.
    [[ $(decoded_env "$out/original.bin" "$out/original.env") == "$original" ]] ||
        die 'original environment changed while planning'
    plan_seal "$out" >"$out/plan.sha256"
    printf 'planned\n' >"$out/status"
    printf 'OFFLINE ENVIRONMENT PLAN: %s\n' "$out"
)

verify() (
    local phase=$1 raw=$2 actual=$3 receipt=$4 expected current
    [[ $(cat "$receipt/status") == planned ]] || die 'complete offline plan required'
    verify_seal "$receipt" || die 'environment plan seal mismatch'
    case "$phase" in
        trial) expected=$receipt/trial.env ;;
        restored) expected=$receipt/original.env ;;
        *) usage ;;
    esac
    current=$(decoded_env "$raw" "$actual") || die 'cannot admit observed environment'
    diff -u "$expected" <(printf '%s\n' "$current") >&2 ||
        die 'observed environment differs from exact planned variable set'
    printf 'ENVIRONMENT %s EXACT MATCH\n' "$phase"
)

# Exact board-specific coldboot candidate. Only bootcmd is persisted;
# all network settings and transfer bookkeeping are volatile. The
# negative control must use an absent file on the dedicated TFTP root.
# Do not serve a positive artifact before fit-layout and #272's full
# verification. This code never writes the environment.
network_command() (
    local original=$1 key line value restore='' command
    declare -A before=()
    while IFS= read -r line; do
        before[${line%%=*}]=${line#*=}
    done <<<"$original"
    for key in ipaddr serverip netmask netretry tftptimeout tftptimeoutcountmax autostart fileaddr filesize bootfile loadaddr ethact; do
        if [[ ${before[$key]+present} ]]; then
            value=${before[$key]}
            token "$value" || die "cannot restore volatile variable literally: $key"
            restore+="setenv $key $value; "
        else
            restore+="setenv $key; "
        fi
    done
    # Conditional chain prevents a transfer when any setting fails,
    # and prevents bootm from consuming stale RAM on TFTP failure.
    # bootipq is reached whenever bootm returns or the chain fails.
    # The exact Hush executor copies the running command string. Restore
    # bootcmd in memory before bootipq's original bootfail save dispatch;
    # the physical negative control must verify this persists.
    command='if setenv ipaddr 192.168.76.1 && setenv serverip 192.168.76.2 && setenv netmask 255.255.255.0 && setenv netretry no && setenv tftptimeout 1000 && setenv tftptimeoutcountmax 1 && setenv autostart no && tftpboot 0x44000000 wave7-native-coldboot-404.itb; then bootm 0x44000000; fi; '
    printf '%s%ssetenv bootcmd bootipq; bootipq\n' "$command" "$restore"
)
network_plan() (
    local raw=$1 actual=$2 out=$3 original command scratch
    original=$(decoded_env "$raw" "$actual") || die 'cannot admit original environment'
    command=$(network_command "$original") || die 'cannot generate literal boot command'
    scratch=$(mktemp)
    trap 'rm -f -- "$scratch"' EXIT
    printf 'bootcmd %s\n' "$command" >"$scratch"
    plan "$raw" "$actual" "$scratch" "$out"
)

# A layout check is not a FIT content verifier. The input pair MUST
# already be tied to the exact emitted #272 FIT by its package verifier.
# 0x44000000..0x48400000 is the conservative exact-board stage window;
# leave margin below fdt_high=0x48500000 and the observed reserved range.
fit_layout() (
    local fit=$1 flat=$2 config kernel fdt load entry image_size file_size fit_size
    [[ -s $fit && -f $fit && ! -L $fit && -s $flat && -f $flat && ! -L $flat ]] ||
        die 'exact verified FIT and flat ARM64 Image required'
    config=$(fdtget -t s "$fit" /configurations default) || die 'missing default FIT config'
    token "$config" || [[ $config =~ ^[a-zA-Z0-9._@+-]+$ ]] || die 'invalid default config'
    kernel=$(fdtget -t s "$fit" "/configurations/$config" kernel) || die 'missing default kernel'
    fdt=$(fdtget -t s "$fit" "/configurations/$config" fdt) || die 'missing default DT'
    [[ $kernel =~ ^[a-zA-Z0-9._@+-]+$ && $fdt =~ ^[a-zA-Z0-9._@+-]+$ ]] ||
        die 'ambiguous FIT image references'
    [[ $(fdtget -t s "$fit" "/images/$kernel" type) == kernel &&
       $(fdtget -t s "$fit" "/images/$kernel" arch) == arm64 &&
       $(fdtget -t s "$fit" "/images/$fdt" type) == flat_dt ]] ||
        die 'wrong FIT image types'
    load=$(fdtget -t x "$fit" "/images/$kernel" load) || die 'missing kernel load address'
    entry=$(fdtget -t x "$fit" "/images/$kernel" entry) || die 'missing kernel entry address'
    [[ $load == 41000000 && $entry == 41000000 ]] || die 'unexpected kernel load/entry'
    [[ $(od -An -tx1 -j56 -N4 "$flat" | tr -d ' \n') == 41524d64 ]] ||
        die 'invalid ARM64 Image magic'
    image_size=$(od --endian=little -An -tu8 -j16 -N8 "$flat" | tr -d ' \n') ||
        die 'cannot read ARM64 Image extent'
    [[ $image_size =~ ^[1-9][0-9]{0,8}$ ]] || die 'invalid ARM64 Image extent'
    file_size=$(stat -c %s "$flat")
    fit_size=$(stat -c %s "$fit")
    (( image_size <= 0x44000000 - 0x41000000 &&
       file_size <= 0x44000000 - 0x41000000 )) ||
        die 'decompressed kernel memory overlaps the FIT stage'
    (( fit_size < 0x48400000 - 0x44000000 )) ||
        die 'complete FIT exceeds the conservative stage window'
    printf 'default_config=%s\nkernel=%s\nfdt=%s\nload=0x%s\nentry=0x%s\nimage_size=%s\nflat_bytes=%s\nfit_bytes=%s\n' \
        "$config" "$kernel" "$fdt" "$load" "$entry" "$image_size" "$file_size" "$fit_size"
    printf 'kernel_end=0x%x\nfit_end=0x%x\n' "$((0x41000000 + (image_size > file_size ? image_size : file_size)))" "$((0x44000000 + fit_size))"
    sha256sum "$fit" "$flat"
    printf 'WAVE7 FIT LAYOUT PASS (not image admission)\n'
)

# Build fixtures with independently known U-Boot CRC32 layout. Tests
# exercise raw bytes and observed variable outcomes, not device writes.
self_test() (
    local temp raw payload crc byte escaped
    temp=$(mktemp -d "$1/wave7-env-test.XXXXXXXX")
    trap 'rm -rf -- "$temp"' EXIT
    raw=$temp/raw.bin
    payload=$temp/payload.bin
    fixture() {
        local crc byte escaped i
        dd if=/dev/zero of="$payload" bs=262140 count=1 status=none
        cat "$1" | dd of="$payload" conv=notrunc status=none
        crc=$(cksum -a crc32b --untagged "$payload")
        crc=${crc%% *}
        : >"$raw"
        for i in 0 8 16 24; do
            byte=$(((crc >> i) & 255))
            printf -v escaped '\\%03o' "$byte"
            printf '%b' "$escaped" >>"$raw"
        done
        cat "$payload" >>"$raw"
        head -c 262144 /dev/zero | tr '\000' '\377' >>"$raw"
    }
    reject() { if ( "$@" ) >"$temp/rejected" 2>&1; then die "accepted invalid environment: $*"; fi; }
    printf '/dev/mtd13 0x0 0x40000 0x20000 0x2\n' >"$temp/env.config"
    cat >"$temp/mtd" <<'MTD'
mtd13: 00080000 00020000 "0:appsblenv"
mtd14: 00180000 00020000 "0:appsbl"
mtd15: 00180000 00020000 "0:appsbl_1"
MTD
    cat >"$temp/hashes" <<'HASHES'
021ebe92d0e77855b14f11952f3a15e587e66da5e3ba7e41c4b75ba2f1b0024e  /dev/mtd3
021ebe92d0e77855b14f11952f3a15e587e66da5e3ba7e41c4b75ba2f1b0024e  /dev/mtd4
dd53893371e7641296a2dc4868ac32074687d4be614835f08691b8be076cc937  /dev/mtd14
dd53893371e7641296a2dc4868ac32074687d4be614835f08691b8be076cc937  /dev/mtd15
HASHES
    printf 'bad_blocks=0\necc_failures=0\ncorrected_bits=7\n' >"$temp/health"
    bootloader_check "$temp/env.config" "$temp/mtd" "$temp/hashes" "$temp/health"
    sed 's/^bad_blocks=0$/bad_blocks=1/' "$temp/health" >"$temp/bad-health"
    reject bootloader_check "$temp/env.config" "$temp/mtd" "$temp/hashes" "$temp/bad-health"
    sed 's/dd538933/aa538933/' "$temp/hashes" >"$temp/bad-hashes"
    reject bootloader_check "$temp/env.config" "$temp/mtd" "$temp/bad-hashes" "$temp/health"
    printf '/dev/mtd13 0x40000 0x40000 0x20000 0x2\n' >>"$temp/env.config"
    reject bootloader_check "$temp/env.config" "$temp/mtd" "$temp/hashes" "$temp/health"
    printf '%s\0' bootcmd=bootipq bootfail=0 ipaddr=192.168.10.10 'other=keep spaces' '' >"$temp/entries"
    fixture "$temp/entries"
    printf '%s\n' bootcmd=bootipq bootfail=0 ipaddr=192.168.10.10 'other=keep spaces' >"$temp/printenv"
    decoded_env "$raw" "$temp/printenv" >"$temp/original"
    cp "$raw" "$temp/original.bin"
    printf '%s\n' 'bootcmd reviewed trial command' 'ipaddr 192.168.76.1' 'serverip 192.168.76.2' >"$temp/updates"
    plan "$raw" "$temp/printenv" "$temp/updates" "$temp/plan"
    printf '%s\n' 'bootcmd bootipq' 'ipaddr 192.168.10.10' 'serverip' >"$temp/inverse"
    cmp -s "$temp/inverse" "$temp/plan/restore.setenv" || die 'incorrect inverse update'
    printf '%s\0' 'bootcmd=reviewed trial command' bootfail=0 ipaddr=192.168.76.1 serverip=192.168.76.2 'other=keep spaces' '' >"$temp/entries"
    fixture "$temp/entries"
    tr '\0' '\n' <"$temp/entries" | sed '/^$/d' >"$temp/printenv"
    verify trial "$raw" "$temp/printenv" "$temp/plan"
    reject verify restored "$raw" "$temp/printenv" "$temp/plan"
    printf 'extra=foreign\n' >>"$temp/printenv"
    reject verify trial "$raw" "$temp/printenv" "$temp/plan"
    cp "$temp/original" "$temp/printenv"
    cp "$temp/original.bin" "$raw"
    verify restored "$raw" "$temp/printenv" "$temp/plan"
    printf 'x' | dd of="$raw" bs=1 seek=12 conv=notrunc status=none
    reject decoded_env "$raw" "$temp/printenv"
    cp "$temp/original.bin" "$raw"
    printf '\0' | dd of="$raw" bs=1 seek=262144 conv=notrunc status=none
    reject decoded_env "$raw" "$temp/printenv"
    printf '%s\0' bootcmd=bootipq bootfail=0 bootfail=1 '' >"$temp/entries"
    fixture "$temp/entries"
    reject decode "$raw"
    cp "$temp/original.bin" "$raw"
    printf '%s\n' 'bootcmd reviewed trial command' 'bootfail 1' >"$temp/updates"
    reject plan "$raw" "$temp/printenv" "$temp/updates" "$temp/bad-plan"
    printf '%s\n' 'bootcmd reviewed trial command' 'bootcmd another' >"$temp/updates"
    reject plan "$raw" "$temp/printenv" "$temp/updates" "$temp/duplicate-plan"
    # The generated command is only executed in a hosted shell fixture:
    # actual Hush and physical network fallback require a board trial.
    local command
    command=$(network_command "$(<"$temp/original")")
    cat >"$temp/command-test" <<'COMMAND_TEST'
#!/usr/bin/env bash
set -u
declare -A vars=([ipaddr]=192.168.10.10 [bootcmd]=trial)
setenv() {
    if [[ $mode == setup-fail && $1 == autostart && ${2-} == no ]]; then
        return 1
    fi
    if [[ $# == 1 ]]; then unset 'vars[$1]'; else vars[$1]=$2; fi
}
tftpboot() {
    [[ ${vars[ipaddr]} == 192.168.76.1 &&
       ${vars[serverip]} == 192.168.76.2 &&
       ${vars[netretry]} == no && ${vars[autostart]} == no &&
       ${vars[tftptimeout]} == 1000 && ${vars[tftptimeoutcountmax]} == 1 &&
       $* == '0x44000000 wave7-native-coldboot-404.itb' ]] || exit 99
    printf 'TFTP\n'
    if [[ $mode == missing ]]; then return 1; fi
    vars[fileaddr]=44000000
    vars[filesize]=200000
    return 0
}
bootm() {
    [[ $1 == 0x44000000 ]] || exit 99
    printf 'BOOTM\n'
    if [[ $mode == transferred ]]; then
        [[ ${vars[bootcmd]} == trial ]] || exit 99
        exit 0
    fi
    return 1
}
bootipq() {
    [[ ${vars[ipaddr]} == 192.168.10.10 && ${vars[bootcmd]} == bootipq && ${#vars[@]} == 2 ]] || exit 99
    printf 'STOCK\n'
}
mode=$1
shift
# Only a generated, literal fixture command from the test is evaluated.
source "$1"
COMMAND_TEST
    printf '%s\n' "$command" >"$temp/command"
    [[ $(bash "$temp/command-test" setup-fail "$temp/command") == STOCK ]] ||
        die 'failed setup attempted a transfer'
    [[ $(bash "$temp/command-test" missing "$temp/command") == $'TFTP\nSTOCK' ]] ||
        die 'missing file did not fall back without bootm'
    [[ $(bash "$temp/command-test" bootm-fail "$temp/command") == $'TFTP\nBOOTM\nSTOCK' ]] ||
        die 'returning bootm did not fall back'
    [[ $(bash "$temp/command-test" transferred "$temp/command") == $'TFTP\nBOOTM' ]] ||
        die 'successful transfer returned to stock'
    network_plan "$temp/original.bin" "$temp/printenv" "$temp/network-plan"
    [[ $(cat "$temp/network-plan/restore.setenv") == 'bootcmd bootipq' ]] ||
        die 'network plan persisted more than bootcmd'

    # FIT layout fixtures only exercise memory admission boundaries;
    # the complete real artifact must separately pass #272 verification.
    cat >"$temp/layout.dts" <<'DTS'
/dts-v1/;
/ {
    images {
        kernel-1 {
            type = "kernel";
            arch = "arm64";
            load = <0x41000000>;
            entry = <0x41000000>;
        };
        fdt-1 {
            type = "flat_dt";
        };
    };
    configurations {
        default = "config-1";
        config-1 {
            kernel = "kernel-1";
            fdt = "fdt-1";
        };
    };
};
DTS
    dtc -I dts -O dtb -o "$temp/layout.itb" "$temp/layout.dts"
    dd if=/dev/zero of="$temp/image" bs=64 count=1 status=none
    # ARM64 header image_size=48 MiB, magic ARMd.
    printf '\000\000\000\003\000\000\000\000' |
        dd of="$temp/image" bs=1 seek=16 conv=notrunc status=none
    printf 'ARMd' | dd of="$temp/image" bs=1 seek=56 conv=notrunc status=none
    truncate -s 50331648 "$temp/image"
    fit_layout "$temp/layout.itb" "$temp/image" >/dev/null
    truncate -s 50331649 "$temp/image"
    reject fit_layout "$temp/layout.itb" "$temp/image"
    truncate -s 64 "$temp/image"
    printf '\001' | dd of="$temp/image" bs=1 seek=16 conv=notrunc status=none
    reject fit_layout "$temp/layout.itb" "$temp/image"
    printf '\000' | dd of="$temp/image" bs=1 seek=16 conv=notrunc status=none
    truncate -s 71303168 "$temp/layout.itb"
    reject fit_layout "$temp/layout.itb" "$temp/image"
    dtc -I dts -O dtb -o "$temp/layout.itb" "$temp/layout.dts"
    fdtput -t x "$temp/layout.itb" /images/kernel-1 entry 41000004
    reject fit_layout "$temp/layout.itb" "$temp/image"
    printf 'changed\n' >>"$temp/plan/restore.setenv"
    reject verify restored "$raw" "$temp/printenv" "$temp/plan"
    printf 'WAVE7 BOOT ENVIRONMENT SELF-TEST PASS\n'
)

case "${1:-}" in
    capture) [[ $# == 5 ]] || usage; capture "$2" "$3" "$4" "$5" ;;
    inspect) [[ $# == 3 ]] || usage; decoded_env "$2" "$3" ;;
    plan) [[ $# == 5 ]] || usage; plan "$2" "$3" "$4" "$5" ;;
    network-plan) [[ $# == 4 ]] || usage; network_plan "$2" "$3" "$4" ;;
    fit-layout) [[ $# == 3 ]] || usage; fit_layout "$2" "$3" ;;
    verify) [[ $# == 5 ]] || usage; verify "$2" "$3" "$4" "$5" ;;
    self-test) [[ $# -le 2 ]] || usage; self_test "${2:-${TMPDIR:-/tmp}}" ;;
    *) usage ;;
esac
