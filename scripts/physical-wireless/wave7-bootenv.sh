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
wave7-bootenv.sh capture CAMPAIGN WORKER LEASE NEW_RECEIPT [ORIGINAL_CONFIG_FOR_DIAGNOSTIC]
wave7-bootenv.sh batch-state RAW_ENV NAND_PLAN COMPLETED_BOOTS
wave7-bootenv.sh inspect RAW_ENV PRINTENV
wave7-bootenv.sh plan RAW_ENV PRINTENV REVIEWED_FW_SETENV_SCRIPT NEW_RECEIPT
wave7-bootenv.sh network-plan RAW_ENV PRINTENV ACTIVE_PORT NEW_RECEIPT
wave7-bootenv.sh nand-plan RAW_ENV PRINTENV VERIFIED_FIT PINS_RECEIPT NEW_RECEIPT [DIAGNOSTIC_BOOTS]
wave7-bootenv.sh fit-layout VERIFIED_FIT VERIFIED_FLAT_ARM64_IMAGE
wave7-bootenv.sh negative-trace CLOSED_PCAP ARMED_AT RESTORED_AT RECEIPT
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
    local campaign=$1 worker=$2 lease=$3 out=$4 before after original_config=${5:-} config status=captured
    [[ -f $lease && ! -L $lease ]] || die 'canonical lease required'
    [[ $(rg -Fxc "owner=$worker" "$lease") == 1 ]] &&
        wave7_cold_trial_issue "$(awk -F= '$1=="issue" {n++; value=$2} END {if(n!=1)exit 1;print value}' "$lease")" ||
        die 'bootloader capture requires a #354 or #404 lease'
    mkdir -- "$out" || die 'cannot create capture receipt'
    printf 'incomplete\n' >"$out/status"
    run() { "$campaign" hardware-run "$worker" "$lease" ssh wave7-openwrt "$@" || die 'read-only bootloader capture failed'; }
    run 'cat /proc/sys/kernel/random/boot_id' >"$out/boot-id.before"
    if [[ -n $original_config ]]; then
        # Diagnostic RAM images do not contain the stock fw_env.config.
        # Use the exact archived geometry, never create a live config or
        # invoke a writable environment utility on the diagnostic image.
        [[ -s $original_config && -f $original_config && ! -L $original_config ]] ||
            die 'original environment geometry required'
        config="expected-fw_env.config"
        cp -- "$original_config" "$out/$config" || die 'cannot retain original geometry'
        status=captured-diagnostic
    else
        config=fw_env.config
        run 'cat /etc/fw_env.config' >"$out/$config"
    fi
    run 'cat /proc/mtd' >"$out/mtd.txt"
    run 'sha256sum /dev/mtd3 /dev/mtd4 /dev/mtd13 /dev/mtd14 /dev/mtd15' >"$out/mtd.sha256"
    run 'cat /dev/mtd13' >"$out/appsblenv.bin"
    if [[ $status == captured ]]; then
        run 'fw_printenv' >"$out/fw_printenv.txt"
    fi
    run 'printf bad_blocks=; cat /sys/class/mtd/mtd13/bad_blocks; printf ecc_failures=; cat /sys/class/mtd/mtd13/ecc_failures; printf corrected_bits=; cat /sys/class/mtd/mtd13/corrected_bits' >"$out/health.txt"
    run 'sha256sum /dev/mtd3 /dev/mtd4 /dev/mtd13 /dev/mtd14 /dev/mtd15' >"$out/mtd.after.sha256"
    run 'cat /proc/sys/kernel/random/boot_id' >"$out/boot-id.after"
    cmp -s "$out/boot-id.before" "$out/boot-id.after" || die 'boot changed during environment capture'
    cmp -s "$out/mtd.sha256" "$out/mtd.after.sha256" || die 'NAND changed during environment capture'
    before=$(awk '$2=="/dev/mtd13" {print $1}' "$out/mtd.sha256")
    after=$(sha256sum "$out/appsblenv.bin")
    [[ ${after%% *} == "$before" ]] || die 'raw environment dump differs from live NAND'
    bootloader_check "$out/$config" "$out/mtd.txt" "$out/mtd.sha256" "$out/health.txt" || die 'bootloader capture rejected'
    local -a printenv=()
    if [[ $status == captured ]]; then
        decoded_env "$out/appsblenv.bin" "$out/fw_printenv.txt" >"$out/decoded.env" || die 'stock environment decode failed'
        printenv=(fw_printenv.txt)
    else
        decode "$out/appsblenv.bin" | sort >"$out/decoded.env" || die 'diagnostic environment decode failed'
    fi
    cp "$lease" "$out/lease.txt" || die 'cannot retain lease'
    git -C "$here" rev-parse HEAD >"$out/harness-revision" || die 'cannot identify harness'
    (cd "$out"; sha256sum boot-id.before boot-id.after "$config" mtd.txt mtd.sha256 mtd.after.sha256 appsblenv.bin "${printenv[@]}" health.txt decoded.env lease.txt harness-revision) >"$out/capture.sha256" || die 'cannot seal environment capture'
    printf '%s\n' "$status" >"$out/status"
    printf 'EXACT BOOTLOADER CAPTURE: %s\n' "$out"
)

# Exact persisted state after an expected number of completed launches.
# The raw decoder checks CRC, duplicate variables and the erased half.
# No live utility, env write or inference of physical power loss is needed.
batch_state() (
    local raw=$1 receipt=$2 completed=$3 count remaining current expected
    [[ $(cat "$receipt/status") == planned ]] || die 'complete NAND plan required'
    verify_seal "$receipt" || die 'environment plan seal mismatch'
    [[ $(nand_plan_seal "$receipt") == "$(cat "$receipt/stage.sha256")" ]] ||
        die 'NAND plan seal mismatch'
    count=$(awk -F= '$1=="diagnostic_boots" {n++; count=$2} END {if(n!=1)exit 1;print count}' "$receipt/stage.txt")
    if ! [[ $count =~ ^[1-8]$ && $completed =~ ^[1-8]$ ]] || ((completed>count)); then
        die 'completed launches outside admitted batch'
    fi
    remaining=$((count-completed))
    if ((remaining==0)); then
        expected=$(cat "$receipt/original.env")
    else
        [[ $(rg -c '^wave7_diag_remaining=' "$receipt/trial.env") == 1 &&
           $(rg '^wave7_diag_remaining=' "$receipt/trial.env") == "wave7_diag_remaining=$count" ]] ||
            die 'invalid planned counter'
        expected=$(sed "s/^wave7_diag_remaining=$count$/wave7_diag_remaining=$remaining/" "$receipt/trial.env")
    fi
    current=$(decode "$raw" | sort) || die 'raw environment rejected'
    diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$current") >&2 ||
        die 'persisted environment differs from the expected batch state'
    printf 'diagnostic_boots=%s\ncompleted_boots=%s\nremaining_boots=%s\n' "$count" "$completed" "$remaining"
    printf 'environment_sha256=%s\n' "$(sha256sum "$raw" | cut -d' ' -f1)"
    printf 'WAVE7 EXACT BATCH ENVIRONMENT PASS\n'
)

# A plan permits changes only to the trial's network/boot command.
# This is intentionally not a shell interpreter or an env writer.
trial_key() {
    case "$1" in
        bootcmd|ipaddr|serverip|netmask|gatewayip|netretry|ethact|ethprime|bootfile|loadaddr) return 0 ;;
        *) return 1 ;;
    esac
}

nand_plan_seal() (
    cd "$1"
    sha256sum plan.sha256 stage.txt
)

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
    local raw=$1 actual=$2 updates=$3 out=$4 batch=${5:-1} line key value original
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
    [[ $batch =~ ^[1-8]$ ]] || die 'invalid diagnostic boot count'
    [[ ! ${before[wave7_diag_remaining]+present} ]] || die 'existing diagnostic boot counter'
    mkdir -- "$out"
    printf 'incomplete\n' >"$out/status"
    cp -- "$raw" "$out/original.bin"
    printf '%s\n' "$original" >"$out/original.env"
    : >"$out/trial.setenv"
    : >"$out/restore.setenv"
    while IFS= read -r line || [[ -n $line ]]; do
        key=${line%% *}
        if [[ $key == wave7_diag_remaining ]]; then
            [[ $batch != 1 && $line == "wave7_diag_remaining $batch" ]] ||
                die 'unapproved diagnostic boot counter'
        else
            trial_key "$key" || die "unapproved trial variable: $key"
        fi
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
        die 'trial must explicitly change bootcmd'
    if [[ $batch != 1 ]]; then
        [[ ${after[wave7_diag_remaining]-} == "$batch" ]] || die 'missing diagnostic boot counter'
    fi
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
    local original=$1 port=$2 key line value restore='' command
    [[ $port == 0 || $port == 1 ]] || die 'active_port must be 0 (switch) or 1 (direct PHY)'
    declare -A before=()
    while IFS= read -r line; do
        before[${line%%=*}]=${line#*=}
    done <<<"$original"
    for key in active_port ipaddr serverip netmask netretry tftptimeout tftptimeoutcountmax autostart fileaddr filesize bootfile loadaddr ethact; do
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
    command="if setenv active_port $port && "'setenv ipaddr 192.168.76.1 && setenv serverip 192.168.76.2 && setenv netmask 255.255.255.0 && setenv netretry no && setenv tftptimeout 1000 && setenv tftptimeoutcountmax 1 && setenv autostart no && tftpboot 0x44000000 wave7-native-coldboot-404.itb; then bootm 0x44000000; fi; '
    printf '%s%ssetenv bootcmd bootipq; bootipq\n' "$command" "$restore"
)
network_plan() (
    local raw=$1 actual=$2 port=$3 out=$4 original command scratch
    original=$(decoded_env "$raw" "$actual") || die 'cannot admit original environment'
    command=$(network_command "$original" "$port") || die 'cannot generate literal boot command'
    scratch=$(mktemp)
    trap 'rm -f -- "$scratch"' EXIT
    printf 'bootcmd %s\n' "$command" >"$scratch"
    plan "$raw" "$actual" "$scratch" "$out"
)

# Exact MI04.1 Wave7 NAND geometry. A diagnostic stage is permitted only
# in the independently verified unused acerdata partition, never either
# OS slot. The caller must qualify the entire live partition as erased,
# unattached and healthy before writing any bytes; this is offline only.
# Common exact read/CRC/launch sequence for every permitted cold boot.
nand_load_command() (
    local size=$1 crc=$2 scratch le
    [[ $size =~ ^[1-9][0-9]{0,8}$ && $crc =~ ^(0|[1-9][0-9]{0,9})$ ]] ||
        die 'invalid FIT size or CRC32'
    (( size % 2048 == 0 && size + 4 < 0x48400000 - 0x44000000 &&
       crc <= 0xffffffff )) || die 'invalid NAND page or RAM layout'
    scratch=$((0x44000000 + size))
    # Original hash wrapper stores CRC32 big-endian; itest.l reads LE.
    le=$(( ((crc & 255) << 24) | ((crc & 0xff00) << 8) | ((crc >> 8) & 0xff00) | (crc >> 24) ))
    printf "nand device 0 && nand read 0x44000000 0x10340000 0x%x && mw.l 0x%x 0x%x 1 && crc32 0x44000000 0x%x 0x%x && itest.l '*0x%x' == 0x%x" \
        "$size" "$scratch" "$((le ^ 0xffffffff))" "$size" "$scratch" "$scratch" "$le"
)
nand_command() (
    local size=$1 crc=$2 count=${3:-1} load i prefix restore
    [[ $count =~ ^[1-8]$ ]] || die 'diagnostic boot count must be 1..8'
    load=$(nand_load_command "$size" "$crc") || return 1
    if [[ $count == 1 ]]; then
        printf 'if setenv bootcmd bootipq && saveenv && %s; then bootm 0x44000000; fi; bootipq\n' "$load"
        return
    fi
    # Enumerate the finite permitted counter states instead of relying on
    # unchecked arithmetic or trusting a malformed environment value.
    # Persist the next state BEFORE launching any kernel. Last launch
    # removes the temporary variable and restores original bootcmd.
    # A returned/failed boot or invalid counter takes the stock fallback.
    restore='setenv bootcmd bootipq && setenv wave7_diag_remaining && saveenv'
    for ((i=count; i>=1; i--)); do
        if ((i==1)); then prefix=$restore; else prefix="setenv wave7_diag_remaining $((i-1)) && saveenv"; fi
        # shellcheck disable=SC2016 # Expanded by U-Boot, not the host.
        printf 'if itest.l ${wave7_diag_remaining} == %d; then if %s && %s; then bootm 0x44000000; fi; else ' "$i" "$prefix" "$load"
    done
    printf 'true; '
    for ((i=1; i<=count; i++)); do printf 'fi; '; done
    printf '%s; bootipq\n' "$restore"
)

nand_plan() (
    local raw=$1 actual=$2 fit=$3 pins=$4 out=$5 count=${6:-1} size crc hash expected command scratch partition_hash tail_hash blocks
    [[ -s $fit && -f $fit && ! -L $fit && $(cat "$pins/status") == observation-pins ]] ||
        die 'exact admitted FIT and sealed pins required'
    expected=$(cd "$pins"; sha256sum pins.txt config kernel.note module.note payload.sha256 inputs.sha256 layout.txt notes/kernel-notes.txt notes/module-notes.txt)
    [[ $expected == "$(<"$pins/pins.sha256")" ]] || die 'pin seal mismatch'
    hash=$(sha256sum "$fit"); hash=${hash%% *}
    [[ $(rg -Fxc "boot_image_sha256=$hash" "$pins/pins.txt") == 1 &&
       $(rg -Fxc "fit_sha256=$hash" "$pins/layout.txt") == 1 &&
       $(rg -Fxc 'mode=diagnostic-ram' "$pins/pins.txt") == 1 ]] || die 'FIT differs from admitted pins'
    size=$(stat -c %s "$fit")
    [[ $(rg -Fxc "fit_bytes=$size" "$pins/layout.txt") == 1 ]] || die 'FIT length differs'
    crc=$(cksum -a crc32b --untagged "$fit"); crc=${crc%% *}
    command=$(nand_command "$size" "$crc" "$count") || die 'cannot generate bounded NAND boot command'
    partition_hash=$({ cat "$fit"; head -c "$((265027584-size))" /dev/zero | tr '\000' '\377'; } | sha256sum)
    partition_hash=${partition_hash%% *}
    blocks=$(((size+131071)/131072))
    tail_hash=$(head -c "$((265027584-blocks*131072))" /dev/zero | tr '\000' '\377' | sha256sum)
    tail_hash=${tail_hash%% *}
    scratch=$(mktemp)
    trap 'rm -f -- "$scratch"' EXIT
    printf 'bootcmd %s\n' "$command" >"$scratch"
    if [[ $count != 1 ]]; then printf 'wave7_diag_remaining %s\n' "$count" >>"$scratch"; fi
    plan "$raw" "$actual" "$scratch" "$out" "$count"
    printf 'diagnostic_boots=%s\n' "$count" >"$out/stage.txt"
    printf 'partition=acerdata\nsize=265027584\noffset=271843328\nerasesize=131072\nwritesize=2048\nfit_sha256=%s\nfit_bytes=%s\nfit_crc32=%08x\nerase_blocks=%s\nstaged_partition_sha256=%s\nerased_tail_sha256=%s\noriginal_partition_sha256=258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6\npins_sha256=%s\n' \
        "$hash" "$size" "$crc" "$blocks" "$partition_hash" "$tail_hash" "$(sha256sum "$pins/pins.sha256" | cut -d' ' -f1)" >>"$out/stage.txt"
    nand_plan_seal "$out" >"$out/stage.sha256"
)

# A layout check is not a FIT content verifier. The input pair MUST
# already be tied to the exact emitted #272 FIT by its package verifier.
# 0x44000000..0x48400000 is the conservative exact-board stage window;
# leave margin below fdt_high=0x48500000 and the observed reserved range.
fit_layout() (
    local fit=$1 flat=$2 config kernel fdt load entry image_size file_size fit_size fit_hash flat_hash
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
    fit_hash=$(sha256sum "$fit")
    flat_hash=$(sha256sum "$flat")
    printf 'fit_sha256=%s\nflat_sha256=%s\n' "${fit_hash%% *}" "${flat_hash%% *}"
    printf 'WAVE7 FIT LAYOUT PASS (not image admission)\n'
)

# Require the actual requested FIT, the same client Ethernet identity
# and UDP port, and a subsequent TFTP file-not-found response. Reject
# all other TFTP exchanges between the endpoints in the trial window.
# Packet evidence is independent of the changed boot ID, original stock
# identity, and restored environment; those checks are still required.
negative_frames() {
    local start=$1 end=$2 mac0=$3 mac1=$4
    awk -F '\t' -v start="$start" -v end="$end" -v mac0="$mac0" -v mac1="$mac1" '
        function fail(reason) {
            print "negative trace rejected: " reason " at frame " $1 > "/dev/stderr"
            failed=1
            exit 1
        }
        $2+0 < start || $2+0 > end {next}
        NF != 14 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+(\.[0-9]+)?$/ {fail("ambiguous frame")}
        $3 != $4 {fail("truncated packet")}
        $9 !~ /^[0-9]+$/ || $10 !~ /^[0-9]+$/ {fail("invalid UDP ports")}
        $7=="192.168.76.1" && $8=="192.168.76.2" {
            if ($5!=mac0 && $5!=mac1) fail("unexpected client MAC")
            if ($10!=69 || $11!=1 || $12!="wave7-native-coldboot-404.itb") fail("unexpected TFTP request")
            key=$5 SUBSEP $9
            outstanding[key]=1
            request_key[$1]=key
            requests++
            print "rrq_frame=" $1 " epoch=" $2 " mac=" $5 " udp_port=" $9
            next
        }
        $7=="192.168.76.2" && $8=="192.168.76.1" {
            key=$6 SUBSEP $10
            if ($11!=5 || $13!=1 || !(key in outstanding)) fail("not a correlated file-not-found reply")
            if ($14!="" && (!($14 in request_key) || request_key[$14]!=key)) fail("different request frame")
            delete outstanding[key]
            errors++
            print "error_frame=" $1 " epoch=" $2 " mac=" $6 " udp_port=" $10 " code=1"
            next
        }
        {fail("unexpected endpoint")}
        END {
            if (failed) exit 1
            if (!requests || !errors || length(outstanding)) {
                print "negative trace rejected: missing complete RRQ/error exchange" > "/dev/stderr"
                exit 1
            }
            print "rrqs=" requests
            print "file_not_found_replies=" errors
        }
    '
}

negative_trace() (
    local pcap=$1 armed_at=$2 restored_at=$3 receipt=$4 start end mac0 mac1 observed before after
    [[ -s $pcap && -f $pcap && ! -L $pcap ]] || die 'closed packet capture required'
    if [[ $(cat "$receipt/status") != planned ]] || ! verify_seal "$receipt"; then
        die 'complete sealed environment plan required'
    fi
    [[ -s $armed_at && -s $restored_at ]] || die 'armed/restored timestamp witnesses required'
    start=$(date -d "$(<"$armed_at")" +%s.%N) || die 'invalid armed timestamp'
    end=$(date -d "$(<"$restored_at")" +%s.%N) || die 'invalid restored timestamp'
    [[ $start =~ ^[0-9]+\.[0-9]+$ && $end =~ ^[0-9]+\.[0-9]+$ && $start < $end ]] ||
        die 'invalid trial interval'
    mac0=$(sed -n 's/^ethaddr=//p' "$receipt/original.env")
    mac1=$(sed -n 's/^eth1addr=//p' "$receipt/original.env")
    [[ $mac0 =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ && $mac1 =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ ]] ||
        die 'missing exact original Ethernet identities'
    before=$(sha256sum "$pcap")
    observed=$(tshark -n -r "$pcap" \
        -Y 'tftp && ip.addr==192.168.76.1 && ip.addr==192.168.76.2' \
        -T fields -E occurrence=a -e frame.number -e frame.time_epoch \
        -e frame.cap_len -e frame.len -e eth.src -e eth.dst -e ip.src -e ip.dst \
        -e udp.srcport -e udp.dstport -e tftp.opcode -e tftp.source_file \
        -e tftp.error.code -e tftp.request_frame |
        negative_frames "$start" "$end" "$mac0" "$mac1") ||
        die 'missing-file TFTP exchange not proved'
    after=$(sha256sum "$pcap")
    [[ $before == "$after" ]] || die 'capture changed during verification'
    printf 'armed_epoch=%s\nrestored_epoch=%s\n%s\n' "$start" "$end" "$observed"
    printf 'capture_sha256=%s\n' "${before%% *}"
    sha256sum "$receipt/plan.sha256" "$armed_at" "$restored_at"
    printf 'WAVE7 NEGATIVE TFTP TRACE PASS (not stock restoration)\n'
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
    printf '%s\0' bootcmd=bootipq bootfail=0 ipaddr=192.168.10.10 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' '' >"$temp/entries"
    fixture "$temp/entries"
    printf '%s\n' bootcmd=bootipq bootfail=0 ipaddr=192.168.10.10 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' >"$temp/printenv"
    decoded_env "$raw" "$temp/printenv" >"$temp/original"
    cp "$raw" "$temp/original.bin"
    printf '%s\n' 'bootcmd reviewed trial command' 'ipaddr 192.168.76.1' 'serverip 192.168.76.2' >"$temp/updates"
    plan "$raw" "$temp/printenv" "$temp/updates" "$temp/plan"
    printf '%s\n' 'bootcmd bootipq' 'ipaddr 192.168.10.10' 'serverip' >"$temp/inverse"
    cmp -s "$temp/inverse" "$temp/plan/restore.setenv" || die 'incorrect inverse update'
    printf '%s\0' 'bootcmd=reviewed trial command' bootfail=0 ipaddr=192.168.76.1 serverip=192.168.76.2 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' '' >"$temp/entries"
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
    command=$(network_command "$(<"$temp/original")" 1)
    reject network_command "$(<"$temp/original")" 2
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
    [[ ${vars[active_port]} == "$expected_port" &&
       ${vars[ipaddr]} == 192.168.76.1 &&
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
expected_port=$2
shift 2
# Only a generated, literal fixture command from the test is evaluated.
source "$1"
COMMAND_TEST
    printf '%s\n' "$command" >"$temp/command"
    [[ $(bash "$temp/command-test" setup-fail 1 "$temp/command") == STOCK ]] ||
        die 'failed setup attempted a transfer'
    [[ $(bash "$temp/command-test" missing 1 "$temp/command") == $'TFTP\nSTOCK' ]] ||
        die 'missing file did not fall back without bootm'
    [[ $(bash "$temp/command-test" bootm-fail 1 "$temp/command") == $'TFTP\nBOOTM\nSTOCK' ]] ||
        die 'returning bootm did not fall back'
    [[ $(bash "$temp/command-test" transferred 1 "$temp/command") == $'TFTP\nBOOTM' ]] ||
        die 'successful transfer returned to stock'
    network_command "$(<"$temp/original")" 0 >"$temp/switch-command"
    [[ $(bash "$temp/command-test" missing 0 "$temp/switch-command") == $'TFTP\nSTOCK' ]] ||
        die 'switch selection did not restore stock environment'
    network_plan "$temp/original.bin" "$temp/printenv" 1 "$temp/network-plan"
    [[ $(cat "$temp/network-plan/restore.setenv") == 'bootcmd bootipq' ]] ||
        die 'network plan persisted more than bootcmd'

    nand_command 2048 305419896 >"$temp/nand-command"
    cat >"$temp/nand-command-test" <<'COMMAND_TEST'
#!/usr/bin/env bash
set -u
mode=$1
shift
saved=0
setenv() { [[ $* == 'bootcmd bootipq' ]] || exit 99; }
saveenv() { printf 'SAVE\n'; [[ $mode != save-fail ]] || return 1; saved=1; }
nand() {
    [[ $saved == 1 ]] || exit 99
    if [[ $* == 'device 0' ]]; then return 0; fi
    [[ $* == 'read 0x44000000 0x10340000 0x800' ]] || exit 99
    printf 'READ\n'
    [[ $mode != read-fail ]]
}
mw.l() { [[ $* == '0x44000800 0x87a9cbed 1' ]] || exit 99; }
crc32() {
    [[ $* == '0x44000000 0x800 0x44000800' ]] || exit 99
    printf 'CRC\n'
    [[ $mode != crc-fail ]]
}
itest.l() { [[ $* == '*0x44000800 == 0x78563412' ]] || exit 99; [[ $mode != mismatch ]]; }
bootm() { [[ $saved == 1 && $* == 0x44000000 ]] || exit 99; printf 'BOOTM\n'; [[ $mode != transferred ]] || exit 0; return 1; }
bootipq() { printf 'STOCK\n'; }
source "$1"
COMMAND_TEST
    [[ $(bash "$temp/nand-command-test" save-fail "$temp/nand-command") == $'SAVE\nSTOCK' ]] || die 'failed save could launch diagnostic'
    [[ $(bash "$temp/nand-command-test" read-fail "$temp/nand-command") == $'SAVE\nREAD\nSTOCK' ]] || die 'failed read could launch diagnostic'
    [[ $(bash "$temp/nand-command-test" crc-fail "$temp/nand-command") == $'SAVE\nREAD\nCRC\nSTOCK' ]] || die 'failed checksum could launch diagnostic'
    [[ $(bash "$temp/nand-command-test" mismatch "$temp/nand-command") == $'SAVE\nREAD\nCRC\nSTOCK' ]] || die 'wrong FIT could launch diagnostic'
    [[ $(bash "$temp/nand-command-test" transferred "$temp/nand-command") == $'SAVE\nREAD\nCRC\nBOOTM' ]] || die 'valid FIT did not launch after save'
    [[ $(bash "$temp/nand-command-test" bootm-fail "$temp/nand-command") == $'SAVE\nREAD\nCRC\nBOOTM\nSTOCK' ]] || die 'returning bootm did not fall back'
    nand_command 2048 305419896 3 >"$temp/batch-command"
    cat >"$temp/batch-command-test" <<'BATCH_TEST'
#!/usr/bin/env bash
set -u
mode=$1 state=$2 command=$3
wave7_diag_remaining=$(cat "$state/remaining")
bootcmd=batch
saved=0
setenv() {
    case "$1" in
        bootcmd) [[ $2 == bootipq ]] || exit 99; bootcmd=$2 ;;
        wave7_diag_remaining) wave7_diag_remaining=${2:-} ;;
        *) exit 99 ;;
    esac
}
saveenv() {
    printf 'SAVE %s %s\n' "$bootcmd" "$wave7_diag_remaining"
    [[ $mode != save-fail ]] || return 1
    printf '%s' "$wave7_diag_remaining" >"$state/remaining"
    printf '%s' "$bootcmd" >"$state/bootcmd"
    saved=1
}
nand() {
    [[ $saved == 1 ]] || exit 99
    if [[ $* == 'device 0' ]]; then return 0; fi
    [[ $* == 'read 0x44000000 0x10340000 0x800' ]] || exit 99
    printf 'READ\n'; [[ $mode != read-fail ]]
}
mw.l() { [[ $* == '0x44000800 0x87a9cbed 1' ]] || exit 99; }
crc32() { printf 'CRC\n'; [[ $mode != crc-fail ]]; }
itest.l() {
    if [[ $# == 3 && $1 == '*0x44000800' ]]; then [[ $3 == 0x78563412 && $mode != mismatch ]];
    else [[ $# == 3 && $2 == == && $1 == "$3" ]]; fi
}
bootm() { [[ $saved == 1 && $* == 0x44000000 ]] || exit 99; printf 'BOOTM\n'; [[ $mode != transferred ]] || exit 0; return 1; }
bootipq() { [[ $bootcmd == bootipq && -z $wave7_diag_remaining ]] || exit 99; printf 'STOCK\n'; }
source "$command"
BATCH_TEST
    mkdir "$temp/batch-state"
    printf 3 >"$temp/batch-state/remaining"
    for remaining in 2 1; do
        [[ $(bash "$temp/batch-command-test" transferred "$temp/batch-state" "$temp/batch-command") == "SAVE batch $remaining"$'\nREAD\nCRC\nBOOTM' ]] || die 'batch did not launch after exact decrement'
        [[ $(cat "$temp/batch-state/remaining") == "$remaining" && $(cat "$temp/batch-state/bootcmd") == batch ]] || die 'batch did not persist remaining boots'
    done
    [[ $(bash "$temp/batch-command-test" transferred "$temp/batch-state" "$temp/batch-command") == $'SAVE bootipq \nREAD\nCRC\nBOOTM' ]] || die 'last diagnostic did not restore stock before launch'
    [[ ! -s $temp/batch-state/remaining && $(cat "$temp/batch-state/bootcmd") == bootipq ]] || die 'last diagnostic left a persistent trial'
    for mode in read-fail crc-fail mismatch bootm-fail save-fail; do
        printf 3 >"$temp/batch-state/remaining"
        output=$(bash "$temp/batch-command-test" "$mode" "$temp/batch-state" "$temp/batch-command")
        [[ $output == *STOCK ]] || die 'batch failure did not fall back'
        if [[ $mode != bootm-fail && $output == *BOOTM* ]]; then die 'failed batch read/save launched'; fi
        if [[ $mode != save-fail ]]; then
            [[ ! -s $temp/batch-state/remaining && $(cat "$temp/batch-state/bootcmd") == bootipq ]] || die 'batch failure left a persistent trial'
        fi
    done
    for invalid in 0 4 9 invalid ''; do
        printf '%s' "$invalid" >"$temp/batch-state/remaining"
        [[ $(bash "$temp/batch-command-test" transferred "$temp/batch-state" "$temp/batch-command") == $'SAVE bootipq \nSTOCK' ]] || die 'invalid counter launched diagnostic'
    done
    # Independently construct a three-launch persisted variable set.
    # The first and middle launches retain the exact trial command and
    # change only the counter; the final launch restores every variable.
    cp "$temp/original.bin" "$raw"
    printf '%s\n' 'bootcmd reviewed batch command' 'wave7_diag_remaining 3' >"$temp/batch-updates"
    plan "$raw" "$temp/original" "$temp/batch-updates" "$temp/batch-plan" 3
    printf 'diagnostic_boots=3\n' >"$temp/batch-plan/stage.txt"
    (cd "$temp/batch-plan"; sha256sum plan.sha256 stage.txt) >"$temp/batch-plan/stage.sha256"
    for completed in 1 2; do
        printf '%s\0' 'bootcmd=reviewed batch command' bootfail=0 ipaddr=192.168.10.10 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' "wave7_diag_remaining=$((3-completed))" '' >"$temp/entries"
        fixture "$temp/entries"
        batch_state "$raw" "$temp/batch-plan" "$completed" >"$temp/batch-state-result"
        rg -Fx "remaining_boots=$((3-completed))" "$temp/batch-state-result"
        reject batch_state "$raw" "$temp/batch-plan" "$((completed+1))"
    done
    reject batch_state "$raw" "$temp/batch-plan" 0
    reject batch_state "$raw" "$temp/batch-plan" 4
    printf '%s\0' bootcmd=bootipq bootfail=0 ipaddr=192.168.10.10 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' wave7_diag_remaining=1 '' >"$temp/entries"
    fixture "$temp/entries"
    reject batch_state "$raw" "$temp/batch-plan" 2
    reject batch_state "$raw" "$temp/batch-plan" 3
    printf '%s\0' bootcmd=bootipq bootfail=1 ipaddr=192.168.10.10 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' '' >"$temp/entries"
    fixture "$temp/entries"
    reject batch_state "$raw" "$temp/batch-plan" 3
    # Different entry order, same values: final diagnostic need not
    # have stock's byte representation until the stock success commit.
    printf '%s\0' bootfail=0 bootcmd=bootipq ipaddr=192.168.10.10 ethaddr=70:5a:6f:5a:bb:14 eth1addr=70:5a:6f:5a:bb:15 'other=keep spaces' '' >"$temp/entries"
    fixture "$temp/entries"
    ! cmp -s "$raw" "$temp/original.bin" || die 'fixture must reorder entries'
    batch_state "$raw" "$temp/batch-plan" 3 >"$temp/batch-state-result"
    rg -Fx 'remaining_boots=0' "$temp/batch-state-result"
    printf 'x' | dd of="$raw" bs=1 seek=12 conv=notrunc status=none
    reject batch_state "$raw" "$temp/batch-plan" 3
    cp "$temp/original.bin" "$raw"
    printf 'changed\n' >>"$temp/batch-plan/stage.txt"
    reject batch_state "$raw" "$temp/batch-plan" 3
    # Exercise the actual capture transport with an ordinary-file fixture.
    # The diagnostic image lacks both the stock config and printenv output;
    # the mock rejects any command beyond the bounded read-only inventory.
    local capture_root="$temp/capture-fixture"
    mkdir "$capture_root"
    printf 'owner=fixture\nissue=404\n' >"$capture_root/lease"
    printf '12345678-1234-1234-1234-123456789abc\n' >"$capture_root/boot"
    printf '/dev/mtd13 0x0 0x40000 0x20000 0x2\n' >"$capture_root/original-config"
    cp "$temp/mtd" "$capture_root/mtd"
    cp "$temp/health" "$capture_root/health"
    cp "$temp/original.bin" "$capture_root/raw"
    cat "$temp/hashes" >"$capture_root/hashes"
    printf '%s  /dev/mtd13\n' "$(sha256sum "$capture_root/raw" | cut -d' ' -f1)" >>"$capture_root/hashes"
    cat >"$capture_root/campaign" <<'CAPTURE_FIXTURE'
#!/bin/bash
set -euo pipefail
[[ $# == 6 && $1 == hardware-run && $2 == fixture && $4 == ssh && $5 == wave7-openwrt ]] || exit 99
here=$(dirname -- "$0")
case "$6" in
    'cat /proc/sys/kernel/random/boot_id') cat "$here/boot" ;;
    'cat /proc/mtd') cat "$here/mtd" ;;
    'sha256sum /dev/mtd3 /dev/mtd4 /dev/mtd13 /dev/mtd14 /dev/mtd15') cat "$here/hashes" ;;
    'cat /dev/mtd13') cat "$here/raw" ;;
    'printf bad_blocks=; cat /sys/class/mtd/mtd13/bad_blocks; printf ecc_failures=; cat /sys/class/mtd/mtd13/ecc_failures; printf corrected_bits=; cat /sys/class/mtd/mtd13/corrected_bits') cat "$here/health" ;;
    'cat /etc/fw_env.config') cat "$here/live-config" ;;
    'fw_printenv') cat "$here/live-printenv" ;;
    *) exit 99 ;;
esac
CAPTURE_FIXTURE
    chmod +x "$capture_root/campaign"
    capture "$capture_root/campaign" fixture "$capture_root/lease" "$temp/diagnostic-capture" "$capture_root/original-config"
    [[ $(cat "$temp/diagnostic-capture/status") == captured-diagnostic &&
       ! -e $temp/diagnostic-capture/fw_printenv.txt ]] || die 'diagnostic capture relied on stock utility'
    cmp -s "$temp/original" "$temp/diagnostic-capture/decoded.env" || die 'diagnostic raw decode differs'
    (cd "$temp/diagnostic-capture"; sha256sum -c --status capture.sha256)
    cp "$capture_root/original-config" "$capture_root/live-config"
    cp "$temp/original" "$capture_root/live-printenv"
    capture "$capture_root/campaign" fixture "$capture_root/lease" "$temp/stock-capture"
    [[ $(cat "$temp/stock-capture/status") == captured ]] || die 'stock capture status differs'
    (cd "$temp/stock-capture"; sha256sum -c --status capture.sha256)
    printf 'changed=value\n' >>"$capture_root/live-printenv"
    reject capture "$capture_root/campaign" fixture "$capture_root/lease" "$temp/wrong-printenv"
    printf 'x' | dd of="$capture_root/raw" bs=1 seek=12 conv=notrunc status=none
    reject capture "$capture_root/campaign" fixture "$capture_root/lease" "$temp/wrong-raw" "$capture_root/original-config"
    cp "$temp/original.bin" "$capture_root/raw"
    printf 'bad_blocks=1\necc_failures=0\ncorrected_bits=0\n' >"$capture_root/health"
    reject capture "$capture_root/campaign" fixture "$capture_root/lease" "$temp/wrong-health" "$capture_root/original-config"
    reject nand_command 2048 0 0
    reject nand_command 2048 0 9
    reject nand_command 2049 0
    reject nand_command 71303168 0
    reject nand_command 2048 4294967296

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
    # Independent negative-control packet records: preserve empty TSV
    # fields, reject unrelated sessions, payload transfers and incomplete
    # or truncated captures. The same parser consumes tshark output.
    local mac0=70:5a:6f:5a:bb:14 mac1=70:5a:6f:5a:bb:15 server=9e:a3:a7:e5:c4:96
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        3 102.1 90 90 "$mac0" "$server" 192.168.76.1 192.168.76.2 1234 69 1 wave7-native-coldboot-404.itb '' '' \
        4 102.2 64 64 "$server" "$mac0" 192.168.76.2 192.168.76.1 9876 1234 5 '' 1 3 >"$temp/frames"
    negative_frames 101 103 "$mac0" "$mac1" <"$temp/frames" >"$temp/trace"
    rg -Fx 'rrqs=1' "$temp/trace"
    rg -Fx 'file_not_found_replies=1' "$temp/trace"
    reject negative_frames 103 104 "$mac0" "$mac1" <"$temp/frames"
    head -n1 "$temp/frames" >"$temp/incomplete"
    reject negative_frames 101 103 "$mac0" "$mac1" <"$temp/incomplete"
    sed 's/404.itb/405.itb/' "$temp/frames" >"$temp/wrong"
    reject negative_frames 101 103 "$mac0" "$mac1" <"$temp/wrong"
    sed 's/9876\t1234/9876\t1235/' "$temp/frames" >"$temp/wrong"
    reject negative_frames 101 103 "$mac0" "$mac1" <"$temp/wrong"
    sed 's/\t64\t64\t/\t60\t64\t/' "$temp/frames" >"$temp/wrong"
    reject negative_frames 101 103 "$mac0" "$mac1" <"$temp/wrong"
    sed 's/\t5\t\t1\t3/\t3\t\t\t3/' "$temp/frames" >"$temp/wrong"
    reject negative_frames 101 103 "$mac0" "$mac1" <"$temp/wrong"
    # Exercise the actual pcap decoder, not only the normalized rows.
    # These are generated test packets, not physical measurements.
    cat >"$temp/tftp.hex" <<'PACKETS'
0000 9e a3 a7 e5 c4 96 70 5a 6f 5a bb 14 08 00 45 00
0010 00 42 00 00 00 00 40 11 00 00 c0 a8 4c 01 c0 a8
0020 4c 02 04 d2 00 45 00 2e 00 00 00 01 77 61 76 65
0030 37 2d 6e 61 74 69 76 65 2d 63 6f 6c 64 62 6f 6f
0040 74 2d 34 30 34 2e 69 74 62 00 6f 63 74 65 74 00

0000 70 5a 6f 5a bb 14 9e a3 a7 e5 c4 96 08 00 45 00
0010 00 2f 00 00 00 00 40 11 00 00 c0 a8 4c 02 c0 a8
0020 4c 01 26 94 04 d2 00 1b 00 00 00 05 00 01 46 69
0030 6c 65 20 6e 6f 74 20 66 6f 75 6e 64 00
PACKETS
    date -u -d '1 minute ago' --iso-8601=seconds >"$temp/armed-at"
    text2pcap -q -l 1 "$temp/tftp.hex" "$temp/tftp.pcapng"
    date -u -d '1 minute' --iso-8601=seconds >"$temp/restored-at"
    negative_trace "$temp/tftp.pcapng" "$temp/armed-at" "$temp/restored-at" "$temp/network-plan" >"$temp/pcap-result"
    rg -Fx 'WAVE7 NEGATIVE TFTP TRACE PASS (not stock restoration)' "$temp/pcap-result"
    printf 'changed\n' >>"$temp/plan/restore.setenv"
    reject verify restored "$raw" "$temp/printenv" "$temp/plan"
    printf 'WAVE7 BOOT ENVIRONMENT SELF-TEST PASS\n'
)

case "${1:-}" in
    capture) [[ $# == 5 || $# == 6 ]] || usage; shift; capture "$@" ;;
    batch-state) [[ $# == 4 ]] || usage; shift; batch_state "$@" ;;
    inspect) [[ $# == 3 ]] || usage; decoded_env "$2" "$3" ;;
    plan) [[ $# == 5 ]] || usage; plan "$2" "$3" "$4" "$5" ;;
    network-plan) [[ $# == 5 ]] || usage; network_plan "$2" "$3" "$4" "$5" ;;
    nand-plan) [[ $# == 6 || $# == 7 ]] || usage; shift; nand_plan "$@" ;;
    negative-trace) [[ $# == 5 ]] || usage; negative_trace "$2" "$3" "$4" "$5" ;;
    fit-layout) [[ $# == 3 ]] || usage; fit_layout "$2" "$3" ;;
    verify) [[ $# == 5 ]] || usage; verify "$2" "$3" "$4" "$5" ;;
    self-test) [[ $# -le 2 ]] || usage; self_test "${2:-${TMPDIR:-/tmp}}" ;;
    *) usage ;;
esac
