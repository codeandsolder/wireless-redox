#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Execute the actual image's ARM64 BusyBox admission and wireless feature
# queries. Synthetic mountinfo/receipt inputs; no device operation.
set -euo pipefail
[[ $# == 2 ]] || { echo "usage: $0 VERIFIED_DIAGNOSTIC_ROOT SCRATCH" >&2; exit 2; }
root=$(realpath -e "$1")
test_scratch=$(realpath -e "$2")
[[ "$root" != / ]]
work=$(mktemp -d "$test_scratch/target-policy-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/sys/class/watchdog"
cp "$root/etc/wave7/native-radio-policy" "$work/marker"
qemu=$(command -v qemu-aarch64)
loader="$root/lib/ld-musl-aarch64.so.1"
target() {
    "$qemu" -L "$root" "$loader" --library-path "$root/lib:$root/usr/lib" "$@"
}
cat > "$work/test.sh" <<'TARGET'
set -eu
# ash uses dynamically scoped locals; the production identity parser
# also declares a local "root". Keep the emulator's image path distinct.
fixture_image_root=$1
work=$2
qemu=$3
applet() {
    "$qemu" -L "$fixture_image_root" "$fixture_image_root/lib/ld-musl-aarch64.so.1" \
        --library-path "$fixture_image_root/lib:$fixture_image_root/usr/lib" "$fixture_image_root/bin/busybox" "$@"
}
# Every external command reached by the original admission predicate uses
# the actually installed target BusyBox, not host GNU utilities.
awk() { applet awk "$@"; }
cmp() { applet cmp "$@"; }
cat() { applet cat "$@"; }
wc() { applet wc "$@"; }
mkdir() { applet mkdir "$@"; }
tr() { applet tr "$@"; }
grep() { applet grep "$@"; }
readlink() { applet readlink "$@"; }
ln() { applet ln "$@"; }
cp() { applet cp "$@"; }
rm() { applet rm "$@"; }
# Exercise the exact installed BusyBox ip grammar without configuring
# the host network. The seal fixture replaces only ip/mount effects.
applet ip -4 -o addr show dev lo scope host >/dev/null
. "$fixture_image_root/lib/functions/wave7-native-radio.sh"
cmdline='root=mtd:ubi_rootfs root=/dev/ram0 rdinit=/init panic=0 wave7.coldboot=1 clk_ignore_unused ubi.no_autoattach=1'
admit() {
    wave7_native_coldboot_admit "$work/marker" "$cmdline" "$work/sys" "$work/panic" \
        "$work/ready" "$work/hard-pid" "$work/mountinfo" "$work/attempt"
}
reject() {
    if "$@"; then printf 'unexpected acceptance: %s\n' "$*" >&2; exit 1; fi
}
wave7_native_coldboot_valid "$work/marker" "$cmdline"
reject wave7_native_coldboot_valid "$work/marker" "$cmdline panic=1"
reject wave7_native_coldboot_valid "$work/marker" "$cmdline wave7.autoprobe=1"
# Build a synthetic, nonconsecutive pair of real DT identity shapes.
# Only the network and mount effects are mocked, never the identity
# parser or installed shell utilities.
sys="$work/sys"
dt="$sys/firmware/devicetree/base/soc@0"
dsp="$dt/remoteproc@d100000"
pd1="$dsp/remoteproc-pd1"
pd2="$dsp/remoteproc-pd2"
mkdir -p "$pd1" "$pd2" "$sys/bus/platform/devices" "$sys/class/remoteproc" "$sys/module"
printf 'qcom,ipq5332-q6-mpd\000' > "$dsp/compatible"
printf 'qcom,ipq5332-wcss-ahb-mpd\000' > "$pd1/compatible"
printf 'qcom,ipq5332-wcss-pcie-mpd\000' > "$pd2/compatible"
printf '\000\000\000\044' > "$pd1/phandle"
printf '\000\000\001\044' > "$pd2/phandle"
for name in ipq qcn; do
    mkdir -p "$dt/$name" "$sys/devices/$name"
    ln -s "$dt/$name" "$sys/devices/$name/of_node"
    ln -s "$sys/devices/$name" "$sys/bus/platform/devices/$name"
done
printf 'qcom,ipq5332-wifi\000' > "$dt/ipq/compatible"
printf 'qcom,qcn6432-wifi\000' > "$dt/qcn/compatible"
cp "$pd1/phandle" "$dt/ipq/qcom,rproc"
cp "$pd2/phandle" "$dt/qcn/qcom,rproc"
make_proc() {
    local id="$1" node="$2"
    mkdir -p "$sys/devices/rproc-$id/remoteproc$id"
    ln -s "$node" "$sys/devices/rproc-$id/of_node"
    ln -s "$sys/devices/rproc-$id" "$sys/devices/rproc-$id/remoteproc$id/device"
    ln -s "$sys/devices/rproc-$id/remoteproc$id" "$sys/class/remoteproc/remoteproc$id"
    printf 'offline\n' > "$sys/class/remoteproc/remoteproc$id/state"
}
make_proc 11 "$pd1"
make_proc 3 "$pd2"
make_proc 17 "$dsp"
rw_mount='12 1 0:4 / /sys rw,nosuid,nodev - sysfs sysfs rw'
ro_mount='12 1 0:4 / /sys ro,nosuid,nodev,noexec - sysfs sysfs ro'
printf '3\n' > "$work/panic"
printf '%s\n' "$rw_mount" > "$work/mountinfo"
: > "$work/ready"
address=''
mount_result=success
ip() {
    [ "$*" = '-4 -o addr show dev br-lan scope global' ] || return 1
    printf '%s' "$address"
}
mount() {
    [ "$#" -eq 3 ] && [ "$1" = -o ] &&
        [ "$2" = remount,ro,nosuid,nodev,noexec ] && [ "$3" = "$sys" ] || return 1
    case "$mount_result" in
        failure) return 1 ;;
        ineffective) return 0 ;;
        success) printf '%s\n' "$ro_mount" > "$work/mountinfo" ;;
        *) return 1 ;;
    esac
}
seal() {
    wave7_native_coldboot_seal "$work/marker" "$cmdline" "$sys" "$work/panic" \
        "$work/ready" "$work/hard-pid" "$work/mountinfo" "$work/attempt"
}
reject seal
mkdir -p "$sys/class/net/lan" "$sys/class/net/br-lan"
reject seal
address='7: br-lan inet 192.0.2.1/24 scope global br-lan'
printf 'running\n' > "$sys/class/remoteproc/remoteproc11/state"
reject seal
printf 'offline\n' > "$sys/class/remoteproc/remoteproc11/state"
: > "$work/hard-pid"
reject seal
rm "$work/hard-pid"
[ "$(cat "$work/panic")" = 3 ]
[ "$(cat "$work/mountinfo")" = "$rw_mount" ]
mount_result=failure
reject seal
mount_result=ineffective
reject seal
[ "$(cat "$work/panic")" = 0 ]
[ "$(cat "$work/mountinfo")" = "$rw_mount" ]
mount_result=success
seal
[ "$(cat "$work/mountinfo")" = "$ro_mount" ]
[ ! -e "$work/attempt" ]
mkdir "$work/attempt"
printf '3\n' > "$work/panic"
reject seal
[ "$(cat "$work/panic")" = 3 ]
rm -r "$work/attempt"
rm "$work/ready"
printf '%s\n' '0' > "$work/panic"
printf '%s\n' "$ro_mount" > "$work/mountinfo"
reject admit
: > "$work/ready"
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs rw' > "$work/mountinfo"
reject admit
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' \
    '13 1 0:4 /devices /alias rw,nosuid shared:2 - sysfs sysfs ro' > "$work/mountinfo"
reject admit
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' \
    '13 12 0:5 / /sys/kernel/debug ro - debugfs debugfs ro' > "$work/mountinfo"
reject admit
printf '%s\n' '12 1 0:4 / /sys ro,nosuid,nodev - sysfs sysfs ro' > "$work/mountinfo"
admit
[ -d "$work/attempt" ]
reject admit
wave7_native_radio_no_autoload "$fixture_image_root/etc"
printf '%s\n' 'WAVE7_ACTUAL_ARM64_BUSYBOX_ADMISSION_PASS'
TARGET
target "$root/bin/busybox" ash "$work/test.sh" "$root" "$work" "$qemu"
hostapd_status=0
target "$root/usr/sbin/hostapd" -v > "$work/hostapd.version" 2>&1 || hostapd_status=$?
test "$hostapd_status" = 1
target "$root/usr/sbin/wpa_supplicant" -v > "$work/supplicant.version"
rg '^hostapd v[0-9]' "$work/hostapd.version"
rg '^wpa_supplicant v[0-9]' "$work/supplicant.version"
for applet in hostapd wpa_supplicant; do
    for feature in 11ac 11ax 11be sae; do
        target "$root/usr/sbin/$applet" "-v$feature"
        printf '%s compiled feature %s PASS\n' "$applet" "$feature"
    done
done
target "$root/usr/sbin/iw" --version | rg '^iw version [0-9]'
# Qualify the actual dynamically loaded wireless extensions as well as
# ordinary applets. Work only on a private copy for the negative cases.
closure="$(dirname "$(realpath "$0")")/../wave7-package-tool.sh"
uv run --offline --no-project python -B - "$closure" "$root" "$work" "$test_scratch" <<'PY'
from pathlib import Path
import re
import json
import shutil
import subprocess
import sys

implementation, image, scratch, tool_scratch = map(Path, sys.argv[1:])
root = image.resolve(strict=True)
packages = [line.removeprefix("P:") for line in
            (root / "lib/apk/db/installed").read_text().splitlines()
            if line.startswith("P:")]
# Exercise the compiled production verifier's independent scopes; Python
# only arranges mutation fixtures and assertions, never decodes bytecode.
def inspect(kind, *args):
    result = subprocess.run(
        [str(implementation), str(tool_scratch), "wave7-userspace-closure",
         "inspect", kind, *map(str, args)], check=True,
        capture_output=True, text=True)
    return json.loads(result.stdout)


def loader_closure(root, owner, plugin=None):
    return inspect("loader", root, owner, *([] if plugin is None else [plugin]))


def runtime_plugins(root, required):
    return inspect("plugins", root, json.dumps(sorted(required)))


def wireless_script_closure(root, scratch):
    return inspect("scripts", root, scratch)


def embedded_ucode_scopes(root, scripts):
    return inspect("embedded", root, json.dumps(scripts))


def ucode_module_exports(root, relative):
    return inspect("exports", root, relative)


required = {name.removeprefix("ucode-mod-") for name in packages
            if name.startswith("ucode-mod-")}
plugins, failures = runtime_plugins(root, required)
assert not failures, failures
for name in ("nl80211", "rtnl", "ubus"):
    record = next(p for p in plugins if p["file"] == f"usr/lib/ucode/{name}.so")
    assert record["initialized"], record
    assert record["owner"] == "usr/bin/ucode", record
candidate = scratch / "plugin-root"
shutil.copytree(root, candidate, symlinks=True)
relative = Path("usr/lib/ucode/nl80211.so")
module = candidate / relative
original = module.read_bytes()


def reject(reason):
    # The unmodified original ucode executable still resolves, so an
    # executable-only verifier cannot detect these extension failures.
    _, ordinary_failures = loader_closure(candidate, Path("usr/bin/ucode"))
    assert not ordinary_failures, ordinary_failures
    _, errors = runtime_plugins(candidate, required)
    assert any(e.get("file") == str(relative) and reason(e) for e in errors), errors


module.unlink()
reject(lambda e: e.get("reason") == "selected ucode extension absent")
# A real AArch64 DSO may link successfully but is not a ucode extension.
shutil.copyfile(candidate / "lib/libustream-ssl.so", module)
record, errors = loader_closure(candidate, Path("usr/bin/ucode"), relative)
assert not errors, errors
reject(lambda e: e.get("reason") == "target ucode initialization failed")
# Modify only a real DT_NEEDED name in the extension's dynamic string
# table, retaining its exact ELF layout, executable and normal runtime.
dynamic = subprocess.check_output(["llvm-readelf", "-d", str(root / relative)], text=True)
needed = re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", dynamic)
name = next(name for name in needed if name.startswith("libnl-tiny.so"))
old = name.encode() + b"\0"
new = b"x" * (len(old) - 1) + b"\0"
assert original.count(old) == 1
module.write_bytes(original.replace(old, new))
reject(lambda e: e.get("status", 0) != 0)
module.write_bytes(original)
# A selected optional extension is also required, even when nl80211,
# rtnl, ubus and every ordinary executable still work.
optional = "digest"
assert optional in required
optional_module = candidate / "usr/lib/ucode" / f"{optional}.so"
optional_bytes = optional_module.read_bytes()
optional_module.unlink()
_, errors = runtime_plugins(candidate, required)
assert any(e.get("file") == "usr/lib/ucode/digest.so" and
           e.get("reason") == "selected ucode extension absent" for e in errors), errors
optional_module.write_bytes(optional_bytes)
_, errors = runtime_plugins(candidate, required)
assert not errors, errors
print("WAVE7_ACTUAL_RUNTIME_EXTENSION_CONTRACT_PASS")
scripts, errors = wireless_script_closure(root, scratch)
assert not errors, errors
entry = "lib/netifd/wireless/mac80211.sh"
record = next(s for s in scripts if s["file"] == entry)
assert "usr/share/ucode/wifi/ap.uc" in record["sources"], record
assert "usr/share/ucode/wifi/hostapd.uc" in record["sources"], record
assert "usr/share/hostap/common.uc" in next(
    s for s in scripts if s["file"] == "usr/share/hostap/hostapd.uc"
)["sources"]
hostap = next(s for s in scripts if s["file"] == "usr/share/hostap/hostapd.uc")
assert {"usr/lib/ucode/fs.so", "usr/lib/ucode/nl80211.so",
        "usr/lib/ucode/rtnl.so"} <= set(hostap["dynamic_modules"]), hostap
assert "usr/lib/ucode/ubus.so" in hostap["runtime_modules"], hostap
assert {"readfile", "open", "access"} <= set(
    hostap["named_native_imports"]["usr/lib/ucode/fs.so"]), hostap
embedded, errors = embedded_ucode_scopes(root, scripts)
assert not errors, errors
assert {scope["file"] for scope in embedded} == {
    "usr/lib/ucode/" + name + ".so"
    for name in ("fs", "nl80211", "rtnl", "ubus", "uloop")
}
assert all(scope["owner"] == "usr/sbin/wpad" and
           {entry["executable"] for entry in scope["entrypoints"]} ==
           {"usr/sbin/hostapd", "usr/sbin/wpa_supplicant"}
           for scope in embedded), embedded
# Simulate a real extension version with a changed exported API, without
# altering its ELF layout, loader dependencies or module initialization.
fs_module = candidate / "usr/lib/ucode/fs.so"
fs_original = fs_module.read_bytes()
assert fs_original.count(b"readfile\0") == 1
fs_module.write_bytes(fs_original.replace(b"readfile\0", b"readfake\0"))
record, errors = loader_closure(candidate, Path("usr/bin/ucode"),
                                       Path("usr/lib/ucode/fs.so"))
assert not errors, errors
exports, errors = ucode_module_exports(candidate, Path("usr/lib/ucode/fs.so"))
assert not errors and "readfake" in exports and "readfile" not in exports, errors
_, errors = wireless_script_closure(candidate, scratch)
assert any(error.get("file") == hostap["file"] and
           error.get("reason") == "missing named native ucode exports" and
           "readfile" in error.get("missing", []) for error in errors), errors
fs_module.write_bytes(fs_original)
# A valid ELF can resolve in its own scope and the extensions can still
# initialize in CLI ucode while the embedded consumer cannot load them.
wpad = candidate / "usr/sbin/wpad"
wpad_original = wpad.read_bytes()
shutil.copyfile(candidate / "bin/busybox", wpad)
_, errors = loader_closure(candidate, Path("usr/sbin/wpad"))
assert not errors, errors
_, errors = runtime_plugins(candidate, required)
assert not errors, errors
_, errors = embedded_ucode_scopes(candidate, scripts)
assert any(error.get("file") == "usr/lib/ucode/fs.so" and
           error.get("status", 0) != 0 for error in errors), errors
wpad.write_bytes(wpad_original)
_, errors = embedded_ucode_scopes(candidate, scripts)
assert not errors, errors
print("WAVE7_EMBEDDED_UCODE_AND_NAMED_EXPORT_CONTRACT_PASS")
# Compile real target bytecode for direct, escaped and nested requires.
# A string/comment or unrelated object property must not create an edge.
source = scratch / "requires.uc"
compiled = scratch / "requires.ucb"


def compile_requirements(text):
    source.write_text(text)
    subprocess.run(["qemu-aarch64", "-L", str(root),
                    str(root / "lib/ld-musl-aarch64.so.1"), "--library-path",
                    f"{root}/lib:{root}/usr/lib", str(root / "usr/bin/ucode"),
                    "-s", "-c,no-interp", "-o", str(compiled), str(source)],
                   check=True)
    result = subprocess.run(
        [str(implementation), str(tool_scratch), "wave7-userspace-closure",
         "inspect", "bytecode", str(compiled)], capture_output=True, text=True)
    if result.returncode:
        raise ValueError(result.stderr)
    (requirements, _), failures = json.loads(result.stdout)
    assert not failures, failures
    return set(requirements)


assert compile_requirements(r'''// require("absent")
let text = 'require("absent")';
let object = { require: function(name) { return name; } };
object.require("absent");
function nested() { return require("nl80211"); }
function capture() { return () => nested(); }
require("\x75bus");
''') == {"nl80211", "ubus"}
for text in ('let name = "ubus"; require(name);', 'let load = require; load("ubus");'):
    try:
        compile_requirements(text)
    except ValueError as error:
        assert "unresolved" in str(error), error
    else:
        raise AssertionError("unresolved runtime require accepted")
# The original hostap script compiles without ubus because require is
# runtime-only. The target compiler still accepts it after removal;
# the bytecode-derived dependency check must reject it.
ubus = candidate / "usr/lib/ucode/ubus.so"
ubus_bytes = ubus.read_bytes()
ubus.unlink()
_, errors = wireless_script_closure(candidate, scratch)
assert any(e.get("file") == hostap["file"] and
           e.get("reason") == "unqualified runtime ucode require" and
           "ubus" in e.get("detail", "") for e in errors), errors
ubus.write_bytes(ubus_bytes)
# A complete native extension closure is not enough when an installed
# ucode module is missing, mismatches its caller exports or imports a
# source file outside the admitted image. Exercise the real compiler.
library = candidate / "usr/share/ucode/wifi/ap.uc"
original_script = library.read_bytes()


def reject_script(reason):
    _, failures = wireless_script_closure(candidate, scratch)
    assert any(e.get("file") == entry and e.get("reason") == reason
               for e in failures), failures


library.unlink()
reject_script("target wireless script compilation failed")
library.write_bytes(original_script)
# Rename the actual export, keeping a valid ucode module whose importer
# expects the original name. Named exports must be resolved at compile time.
common = candidate / "usr/share/ucode/wifi/common.uc"
original_common = common.read_text()
assert "export function log(" in original_common
common.write_text(original_common.replace("export function log(", "export function missing_log("))
reject_script("target wireless script compilation failed")
common.write_text(original_common)
foreign = scratch / "foreign.uc"
foreign.write_text("export function outside() { return 1; }\n")
# Absolute source import accepted by QEMU's fallback, but not by our
# actual-descriptor containment check.
entrypoint = candidate / entry
original_entry = entrypoint.read_text()
shebang, body = original_entry.split("\n", 1)
entrypoint.write_text(shebang + f'\nimport {{ outside }} from "{foreign}";\n' + body)
reject_script("wireless compiler opened unadmitted inputs")
entrypoint.write_text(original_entry)
# Unlike the old forced dynlink list, resolve the native import with
# the actual compiler. An absolute .so outside the root can compile
# without opening a descriptor; its realpath must still be rejected.
foreign_so = scratch / "foreign.so"
shutil.copyfile(candidate / "usr/lib/ucode/fs.so", foreign_so)
entrypoint.write_text(shebang + f'\nimport * as outside from "{foreign_so}";\n' + body)
reject_script("wireless compiler opened unadmitted inputs")
entrypoint.write_text(original_entry)
# The compiler itself, not just the separately selected plugin check,
# rejects a removed imported extension.
fs = candidate / "usr/lib/ucode/fs.so"
fs_bytes = fs.read_bytes()
fs.unlink()
reject_script("target wireless script compilation failed")
fs.write_bytes(fs_bytes)
_, errors = wireless_script_closure(candidate, scratch)
assert not errors, errors
print("WAVE7_ACTUAL_WIRELESS_SCRIPT_CLOSURE_PASS")
PY
echo WAVE7_DIAGNOSTIC_TARGET_USERSPACE_PASS
