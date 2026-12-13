#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the retained image's actual wireless scripts and wpad parser.
# Offline fixture: no nl80211 radio, RF grant, or physical acceptance.
set -euo pipefail
umask 077
here=$(cd -- "$(dirname -- "$0")" && pwd)
# shellcheck source=./lib.sh
source "$here/lib.sh"

[[ $# == 2 ]] || die 'usage: wave7-ap-userspace.sh VERIFIED_RAM_ROOT NEW_RECEIPT'
root=$(realpath -e "$1")
[[ -d $root && $root != / ]] || die 'retained RAM root required'
qemu=$(command -v qemu-aarch64)
for file in lib/ld-musl-aarch64.so.1 usr/bin/ucode usr/sbin/hostapd; do
    [[ -f $root/$file && $(realpath -e "$root/$file") == "$root/"* ]] ||
        die "missing retained executable: $file"
done
mkdir -- "$2"
out=$(realpath -e "$2")
printf 'incomplete\n' >"$out/status"
printf '%s\n' "$root" >"$out/root.txt"
sha256sum "$here/wave7-ap-userspace.sh" >"$out/harness.sha256"
# Capture the actual inputs, including the target runtime libraries and
# schemas. The caller separately admits the image with the package verifier.
inputs() (
    cd "$root"
    {
        find lib usr/lib -maxdepth 1 -type f -print0
        find usr/lib/ucode usr/share/ucode/wifi usr/share/schema -type f -print0
        printf '%s\0' lib/ld-musl-aarch64.so.1 usr/bin/ucode usr/sbin/hostapd
    } | sort -zu | xargs -0 sha256sum
)
inputs >"$out/inputs.sha256"
cat >"$out/generate.uc" <<'UCODE'
import { validate } from 'wifi.validate';
import * as iface from 'wifi.iface';
import * as ap from 'wifi.ap';
import { dump_config, flush_config } from 'wifi.common';
import * as fs from 'fs';

let [mode, encryption, key_kind] = ARGV;
let keys = {
    passphrase: 'fixture-only-not-live',
    short: 'short',
    raw: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
};
let dev = { phy: 'phy0', band: '2g', channel: 1, htmode: mode, country: 'PL' };
let conf = {
    ifname: 'wave7-diag-ap0', mode: 'ap',
    ssid: 'Wave7-Diagnostic-Fixture', encryption,
    key: keys[key_kind], ieee80211w: 2, network: ['lan'],
};
validate('device', dev);
validate('iface', conf);
iface.prepare(conf);
conf.network_bridge = 'br-lan';
conf.network_ifname = 'br-lan';
conf.idx = 0;
flush_config();
let err = ap.generate('fixture', { config: dev }, conf, {}, {}, {
    cipher_gcmp256: false, ftm_responder: false, radar_background: false,
});
if (err) {
    printf('AP_BSS_RESULT=%s\n', err);
    exit(0);
}
printf('AP_BSS_RESULT=generated\n');
let bss = dump_config();
printf('AP_BSS_CONFIG_BEGIN\n%sAP_BSS_CONFIG_END\n', bss);
// This device prefix is deliberately a fixture, not a fabricated live
// wiphy report. The BSS comes from the unmodified retained generator.
let prefix = 'driver=nl80211\nhw_mode=g\nchannel=1\ncountry_code=PL\nieee80211n=1\n';
if (mode == 'HE20')
    prefix += 'ieee80211ax=1\n';
if (!fs.writefile('/run/wave7-ap-fixture.conf', prefix + bss))
    die('fixture config write failed');
UCODE
cat >"$out/isolated-run.sh" <<'BASH'
#!/usr/bin/env bash
set -euo pipefail
root=$1
qemu=$2
script=$3
mode=$4
encryption=$5
key_kind=$6
"$qemu" "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" \
    "$root/usr/bin/ucode" -L "$root/usr/share/ucode" -L "$root/usr/lib/ucode" \
    "$script" "$mode" "$encryption" "$key_kind"
if [[ -f /run/wave7-ap-fixture.conf ]]; then
    rc=0
    "$qemu" "$root/lib/ld-musl-aarch64.so.1" --library-path "$root/lib:$root/usr/lib" \
        "$root/usr/sbin/hostapd" -dd /run/wave7-ap-fixture.conf || rc=$?
    printf 'hostapd_exit=%s\n' "$rc"
fi
BASH

run_case() {
    local name=$1 mode=$2 encryption=$3 key_kind=$4 result=$5 log="$out/$1.log" expected
    # The host filesystem is read-only, /run is private, and no host
    # radio or bus is visible to the isolated process. Do not substitute
    # a fabricated netlink success path.
    timeout --kill-after=3s 30s bwrap --unshare-all --die-with-parent --new-session \
        --ro-bind / / --tmpfs /run --proc /proc --dev /dev \
        --ro-bind "$root/usr/share" /usr/share --chdir "$out" \
        -- /bin/bash "$out/isolated-run.sh" "$root" "$qemu" "$out/generate.uc" \
        "$mode" "$encryption" "$key_kind" >"$log" 2>&1 ||
        die "isolated userspace fixture failed: $name"
    [[ $(rg -Fxc "AP_BSS_RESULT=$result" "$log") == 1 ]] || die "unexpected BSS result: $name"
    if [[ $result == generated ]]; then
        awk '/^AP_BSS_CONFIG_BEGIN$/{inside=1; next} /^AP_BSS_CONFIG_END$/{inside=0; next} inside' \
            "$log" >"$out/$name.conf"
        for expected in 'interface=wave7-diag-ap0' 'bridge=br-lan' \
            'wpa=2' 'wpa_pairwise=CCMP' 'wpa_key_mgmt=SAE' 'ieee80211w=2' \
            'group_mgmt_cipher=AES-128-CMAC' 'sae_require_mfp=1' 'wmm_enabled=1'; do
            [[ $(rg -Fxc "$expected" "$out/$name.conf") == 1 ]] ||
                die "missing exact generated option: $expected ($name)"
        done
        ! rg -q '^(bss=|mld_ap=1|rsn_override_key_mgmt=|rsn_override_key_mgmt_2=)' "$out/$name.conf" ||
            die "unexpected extra BSS/MLD/security mode: $name"
        [[ $(rg -Fxc 'hostapd_exit=1' "$log") == 1 &&
           $(rg -Fxc "Configuration file: Reading configuration file '/run/wave7-ap-fixture.conf'" "$log") == 1 &&
           $(rg -Fxc 'Failed to initialize driver '\''nl80211'\''' "$log") == 1 ]] ||
            die "retained hostapd did not reach isolated driver initialization: $name"
        ! rg -qi 'AP-ENABLED|errors found in configuration|^Line [0-9]+:' "$log" ||
            die "configuration rejected or unexpected AP start: $name"
    else
        ! rg -q '^AP_BSS_CONFIG_BEGIN$|^hostapd_exit=' "$log" ||
            die "refused BSS reached hostapd: $name"
    fi
    printf '%s: %s\n' "$name" "$result"
}

run_case ht20-sae HT20 sae passphrase generated
run_case ht20-sae-ccmp HT20 sae+ccmp passphrase generated
run_case he20-sae-ccmp HE20 sae+ccmp passphrase generated
run_case short-password HT20 sae+ccmp short INVALID_WPA_PSK
run_case raw-psk HT20 sae+ccmp raw SAE_NO_PASSWORD
run_case missing-password HT20 sae+ccmp missing SAE_NO_PASSWORD
cmp -s "$out/ht20-sae.conf" "$out/ht20-sae-ccmp.conf" ||
    die 'plain SAE default differs from explicit CCMP'
inputs >"$out/inputs.after.sha256"
cmp -s "$out/inputs.sha256" "$out/inputs.after.sha256" ||
    die 'retained userspace changed during fixture'
(
    cd "$out"
    sha256sum root.txt harness.sha256 inputs.sha256 inputs.after.sha256 generate.uc isolated-run.sh \
        ht20-sae.log ht20-sae-ccmp.log he20-sae-ccmp.log \
        short-password.log raw-psk.log missing-password.log \
        ht20-sae.conf ht20-sae-ccmp.conf he20-sae-ccmp.conf
) >"$out/evidence.sha256"
printf 'ap-userspace-fixture-verified\n' >"$out/status"
printf 'WAVE7 RETAINED AP USERSPACE FIXTURE PASS (not RF or live driver qualification): %s\n' "$out"
