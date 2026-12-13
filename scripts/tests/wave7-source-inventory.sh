#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Exercise the exact actual prepared package and original Git archive.
set -euo pipefail
# shellcheck source=../wave7-production-package.sh
source "$(dirname "$(realpath "$0")")/../wave7-production-package.sh"
if [[ ${1:-} == --wireless-scripts && $# == 7 ]]; then
    # Compare real signed script packages against the actual install
    # recipes, then exercise payload rejection using only a private root.
    script_tree=$(realpath -e "$2")
    build_tree=$(realpath -e "$3")
    script_root=$(realpath -e "$4")
    script_repo=$(realpath -e "$5")
    script_keys=$(realpath -e "$6")
    script_scratch=$(realpath -e "$7")
    work=$(mktemp -d "$script_scratch/script-source-contract.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    apk="$build_tree/staging_dir/host/bin/apk"
    check_installed_package_identities "$apk" "$script_root" "$script_repo" "$script_keys" "$work"
    check() {
        check_wireless_script_package_sources "$build_tree" "$script_tree" "$1" \
            "$script_repo" "$script_keys" "$work" "$work/report.json"
    }
    check "$script_root"
    # The signed APK and its installed database are untouched. A changed
    # AP lifecycle owner must fail even if all archive identities remain
    # valid. Also reject an otherwise identical file with a changed mode.
    cp -a --reflink=auto "$script_root" "$work/candidate"
    path="$work/candidate/lib/netifd/wireless-device.uc"
    original="$script_root/lib/netifd/wireless-device.uc"
    printf '\n// stale or substituted lifecycle policy\n' >> "$path"
    if (check "$work/candidate") > "$work/rejected.log" 2>&1; then
        fail 'accepted changed installed wireless lifecycle script'
    fi
    rg -Fq 'installed payload bytes differ: lib/netifd/wireless-device.uc' "$work/rejected.log"
    cp -a "$original" "$path"
    chmod u+x "$path"
    if (check "$work/candidate") > "$work/rejected.log" 2>&1; then
        fail 'accepted changed installed wireless lifecycle script mode'
    fi
    rg -Fq 'installed payload mode differs: lib/netifd/wireless-device.uc' "$work/rejected.log"
    cp -a "$original" "$path"
    rm "$path"
    ln -s "$original" "$path"
    if (check "$work/candidate") > "$work/rejected.log" 2>&1; then
        fail 'accepted substituted wireless lifecycle script symlink'
    fi
    rg -Fq 'installed payload mode differs: lib/netifd/wireless-device.uc' "$work/rejected.log"
    rm "$path"
    cp -a "$original" "$path"
    check "$work/candidate"
    echo WAVE7_REAL_WIRELESS_SCRIPT_SOURCE_CONTRACT_PASS
    exit 0
fi
if [[ ${1:-} == --dfs-vendor-rebuild && $# == 6 ]]; then
    # Reproduce the pinned archive with the actual OpenWrt generator.
    # A different retained toolchain tree is allowed only if its generator
    # is byte-identical to the pin tree's. No existing source is overwritten.
    tools=$(realpath -e "$2")
    pin_tree=$(realpath -e "$3")
    downloads=$(realpath -e "$4")
    scratch=$(realpath -e "$5")
    evidence=$(realpath -m "$6")
    [[ "$evidence" == "$scratch/"* &&
       "$scratch" != "$tools" && "$scratch" != "$tools/"* &&
       "$scratch" != "$pin_tree" && "$scratch" != "$pin_tree/"* ]] ||
        fail 'private external vendor rebuild scratch required'
    test ! -e "$evidence" && test ! -L "$evidence" || fail 'new vendor rebuild receipt required'
    check_clean_tree "$tools"
    check_clean_tree "$pin_tree"
    scripts=$(dirname "$(realpath "$0")")/..
    repo=$(git -C "$scripts" rev-parse --show-toplevel)
    pin="$pin_tree/package/kernel/wireless-redox/source.mk"
    generator="$tools/scripts/gen-cargo-vendor-tarball.sh"
    cmp -s "$generator" "$pin_tree/scripts/gen-cargo-vendor-tarball.sh" ||
        fail 'vendor generators differ'
    revision=$(sed -n 's/^WIRELESS_REDOX_SOURCE_VERSION:=//p' "$pin")
    version=$(sed -n 's/^WIRELESS_REDOX_VERSION:=//p' "$pin")
    source_hash=$(sed -n 's/^WIRELESS_REDOX_SOURCE_HASH:=//p' "$pin")
    vendor_hash=$(sed -n 's/^WIRELESS_REDOX_DFS_VENDOR_HASH:=//p' "$pin")
    [[ "$revision" =~ ^[0-9a-f]{40}$ && "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.+~-]*$ &&
       "$source_hash" =~ ^[0-9a-f]{64}$ && "$vendor_hash" =~ ^[0-9a-f]{64}$ ]] ||
        fail 'invalid shared source pin'
    source_archive="$downloads/wireless-redox-$revision.tar.gz"
    vendor_archive="$downloads/wireless-dfs-store-$version-vendor.tar.zst"
    for input in "$source_archive" "$vendor_archive"; do
        test -f "$input" && test ! -L "$input" || fail "missing pinned archive: $input"
    done
    printf '%s  %s\n' "$source_hash" "$source_archive" "$vendor_hash" "$vendor_archive" |
        sha256sum -c - || fail 'pinned source archive digest differs'
    mkdir -m 700 "$evidence"
    printf '%s\n' incomplete > "$evidence/status"
    work=$(mktemp -d "$scratch/dfs-vendor-rebuild.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    sha256sum "$pin" "$generator" "$pin_tree/scripts/gen-cargo-vendor-tarball.sh" \
        "$tools/staging_dir/host/bin/cargo" "$tools/staging_dir/host/bin/zstd" \
        "$tools/staging_dir/host/bin/mkhash" "$source_archive" "$vendor_archive" > "$evidence/inputs.sha256"
    "$tools/staging_dir/host/bin/cargo" --version > "$evidence/cargo-version"
    git -C "$tools" rev-parse HEAD > "$evidence/toolchain-revision"
    git -C "$pin_tree" rev-parse HEAD > "$evidence/openwrt-revision"
    printf '%s\n' "$revision" > "$evidence/wireless-revision"
    rebuilt="$work/${vendor_archive##*/}"
    "$generator" archive wireless-dfs-store "$version" --cached-source "$source_archive" \
        --output "$rebuilt" --subdir scripts/dfs-store --hash "$vendor_hash" --quiet \
        > "$evidence/generator.log" 2>&1 || { cat "$evidence/generator.log" >&2; fail 'vendor generation failed'; }
    cmp -s "$vendor_archive" "$rebuilt" || fail 'independent vendor archive differs'
    printf '%s\n' "$vendor_hash" > "$evidence/reproduced-vendor-sha256"
    mkdir "$work/pinned" "$work/rebuilt"
    git -C "$repo" archive "$revision" | tar -xf - -C "$work/pinned"
    tar --zstd -xf "$rebuilt" -C "$work/rebuilt"
    archived="$work/rebuilt/wireless-dfs-store-$version"
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$tools/.config")
    cache="$tools/staging_dir/hostpkg/cargo/registry/cache"
    uv run --offline --no-project python -B "$scripts/wave7-source-inventory.py" \
        dfs "$work/pinned" "$archived" "$archived" "$arch" > "$evidence/vendor-source.log"
    uv run --offline --no-project python -B "$scripts/wave7-source-inventory.py" \
        dfs-registry "$archived" "$cache" "$evidence/registry-archives.json" >> "$evidence/vendor-source.log"
    # Show that an internally consistent altered vendor tree is rejected
    # against the original locked .crate, even when both generated copies
    # and their self-reported file checksums agree.
    uv run --offline --no-project python -B - "$scripts/wave7-source-inventory.py" \
        "$work/pinned" "$archived" "$cache" "$work" "$arch" <<'PY'
import hashlib
import json
from pathlib import Path
import runpy
import sys

implementation, pinned, archived, cache, work = map(Path, sys.argv[1:6])
arch = sys.argv[6]
audit = runpy.run_path(str(implementation))
checksum = next((archived / "vendor").glob("*/.cargo-checksum.json"))
original_checksum = checksum.read_bytes()
record = json.loads(original_checksum)
source = checksum.parent / next(name for name in record["files"] if name.endswith(".rs"))
original = source.read_bytes()
try:
    altered = original + b"\n// changed registry source\n"
    source.write_bytes(altered)
    record["files"][str(source.relative_to(checksum.parent))] = hashlib.sha256(altered).hexdigest()
    checksum.write_text(json.dumps(record))
    audit["verify_dfs"](pinned, archived, archived, arch)
    try:
        audit["verify_registry_vendor"](archived, cache, work / "wrong-registry.json")
    except ValueError as error:
        assert "vendor file differs from locked registry archive" in str(error), error
    else:
        raise AssertionError("altered self-consistent vendor accepted")
finally:
    source.write_bytes(original)
    checksum.write_bytes(original_checksum)
print("WAVE7_LOCKED_REGISTRY_PAYLOAD_NEGATIVE_PASS")
PY
    sha256sum -c "$evidence/inputs.sha256"
    check_clean_tree "$tools"
    check_clean_tree "$pin_tree"
    printf '%s\n' verified-rebuilt-dfs-vendor > "$evidence/status"
    (cd "$evidence"; find . -maxdepth 1 -type f ! -name receipt.sha256 -printf '%f\0' |
        sort -z | xargs -0 sha256sum) > "$evidence/receipt.sha256"
    echo WAVE7_DFS_VENDOR_ARCHIVE_REPRODUCTION_PASS
    exit 0
fi
if [[ ${1:-} == --dfs-rebuild && $# == 7 ]]; then
    # Recompile the daemon in private scratch using the actual OpenWrt
    # package recipe and its configured managed cache. Never clean or
    # rebuild the retained image's own package directory.
    dfs_tree=$(realpath -e "$2")
    dfs_kernel=$(realpath -e "$3")
    dfs_scratch=$(realpath -e "$4")
    evidence=$(realpath -m "$5")
    jobs=$6
    budget=$7
    [[ $jobs =~ ^[1-9][0-9]*$ && $budget =~ ^[1-9][0-9]*$ ]]
    [[ "$evidence" == "$dfs_scratch/"* && "$dfs_scratch" != "$dfs_tree" &&
       "$dfs_scratch" != "$dfs_tree/"* ]] || fail 'private external build scratch required'
    test ! -e "$evidence" && test ! -L "$evidence" || fail 'new DFS rebuild receipt required'
    check_clean_tree "$dfs_tree"
    rg -Fxq CONFIG_EXTERNAL_SCCACHE=y "$dfs_tree/.config" || fail 'managed cache required'
    rg -Fxq 'CONFIG_EXTERNAL_SCCACHE_COMMAND="/usr/local/libexec/sccache-client"' "$dfs_tree/.config" ||
        fail 'wrong managed compiler client'
    test -x /usr/local/libexec/sccache-client
    scripts=$(dirname "$(realpath "$0")")/..
    repo=$(git -C "$scripts" rev-parse --show-toplevel)
    pin="$dfs_tree/package/kernel/wireless-redox/source.mk"
    revision=$(sed -n 's/^WIRELESS_REDOX_SOURCE_VERSION:=//p' "$pin")
    [[ $revision =~ ^[0-9a-f]{40}$ ]]
    version=$(inventory_field wireless-dfs-store Version "$dfs_tree/tmp/.packageinfo")
    apk="$dfs_tree/staging_dir/host/bin/apk"
    package="$dfs_tree/staging_dir/packages/qualcommbe/wireless-dfs-store-$version.apk"
    recipe="$dfs_tree/package/utils/wireless-dfs-store"
    vendor=$(dfs_vendor_archive "$dfs_tree")
    mkdir "$evidence"
    printf '%s\n' incomplete > "$evidence/status"
    work=$(mktemp -d "$dfs_scratch/dfs-clean.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    mkdir "$work/pinned" "$work/apk" "$work/keys"
    cp "$dfs_tree/public-key.pem" "$work/keys/"
    sha256sum "$dfs_tree/.config" "$pin" "$vendor" "$recipe/Makefile" "$package" \
        "$dfs_tree/public-key.pem" "$dfs_tree/staging_dir/host/bin/rustc" \
        "$dfs_tree/scripts/rust-target-wrapper.sh" /usr/local/libexec/sccache-client > "$evidence/build-inputs.sha256"
    "$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "$package"
    git -C "$repo" archive "$revision" | tar -xf - -C "$work/pinned"
    "$apk" --allow-untrusted extract --destination "$work/apk" --no-chown "$package"
    binary="$work/apk/usr/sbin/wireless-dfs-store"
    check_dfs_package_source "$dfs_tree" "$dfs_kernel" "$work/pinned" "$work" "$binary"
    cp "$work/dfs-inputs.sha256" "$evidence/original-inputs.sha256"
    cp "$work/dfs-source.log" "$evidence/"
    cp "$work/dfs-cargo-metadata.json" "$evidence/"
    mapfile -t paths < "$work/dfs-build-paths.txt"
    prepared=${paths[0]}
    original="${paths[1]}/bin/wireless-dfs-store"
    archived="$work/dfs-vendor/${prepared##*/}"
    build="$work/${prepared##*/}"
    # This is an independent extraction, not a copy of existing compiled
    # Cargo artifacts or an invocation that cleans the actual image build.
    tar --zstd -xf "$vendor" -C "$work"
    test -d "$build" && test ! -e "$build/target" && test ! -e "$build/ipkg-install"
    cat > "$work/rebuild.mk" <<'MAKE'
.PHONY: wave7-dfs-clean-rebuild
wave7-dfs-clean-rebuild:
	$(Build/Compile)
MAKE
    command=(make -C "$recipe" "TOPDIR=$dfs_tree" -f Makefile -f "$work/rebuild.mk"
        "PKG_BUILD_DIR=$build" "PKG_INSTALL_DIR=$build/ipkg-install" "-j$jobs" V=s wave7-dfs-clean-rebuild)
    # timeout supervises the whole build process group, rather than only
    # killing make and deleting scratch underneath an active Cargo child.
    {
        printf '%q ' "${command[@]}"
        printf '\n'
        timeout --kill-after=30s "${budget}s" "${command[@]}"
    } > "$evidence/compile.log" 2>&1 || {
        rc=$?
        printf '%s\n' "$rc" > "$evidence/compile-exit"
        tail -40 "$evidence/compile.log" >&2
        fail 'independent DFS rebuild failed'
    }
    printf '%s\n' 0 > "$evidence/compile-exit"
    actual="$build/ipkg-install/bin/wireless-dfs-store"
    test -f "$actual" && test -x "$actual" && test ! -L "$actual"
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$dfs_tree/.config")
    uv run --offline --no-project python -B "$scripts/wave7-source-inventory.py" \
        dfs "$work/pinned" "$archived" "$build" "$arch" > "$evidence/rebuilt-source.log"
    # Preserve stable digests, not absolute paths into disposable scratch.
    {
        printf 'original-linked %s\n' "$(sha256sum "$original" | cut -d' ' -f1)"
        printf 'rebuilt-linked %s\n' "$(sha256sum "$actual" | cut -d' ' -f1)"
        printf 'signed-apk-executable %s\n' "$(sha256sum "$binary" | cut -d' ' -f1)"
    } > "$evidence/executable-digests.txt"
    replay_package_stripping "$dfs_tree" "$recipe" "$actual" "$binary" \
        usr/sbin/wireless-dfs-store "$work" "$evidence/rebuild-rstrip.log" ||
        fail 'independently rebuilt DFS executable differs from signed APK'
    sha256sum -c "$evidence/build-inputs.sha256"
    sha256sum -c "$evidence/original-inputs.sha256"
    check_dfs_prepared "$dfs_tree" "$work/pinned" "$work"
    check_clean_tree "$dfs_tree"
    printf '%s\n' "$revision" > "$evidence/wireless-revision"
    git -C "$dfs_tree" rev-parse HEAD > "$evidence/openwrt-revision"
    printf '%s\n' verified-rebuilt-dfs-executable > "$evidence/status"
    (cd "$evidence"; find . -maxdepth 1 -type f ! -name receipt.sha256 -printf '%f\0' |
        sort -z | xargs -0 sha256sum) > "$evidence/receipt.sha256"
    echo WAVE7_CLEAN_DFS_PACKAGED_EXECUTABLE_PASS
    exit 0
fi
if [[ ${1:-} == --dfs && $# == 4 ]]; then
    dfs_tree=$(realpath -e "$2")
    dfs_kernel=$(realpath -e "$3")
    dfs_scratch=$(realpath -e "$4")
    scripts=$(dirname "$(realpath "$0")")/..
    repo=$(git -C "$scripts" rev-parse --show-toplevel)
    pin="$dfs_tree/package/kernel/wireless-redox/source.mk"
    revision=$(sed -n 's/^WIRELESS_REDOX_SOURCE_VERSION:=//p' "$pin")
    [[ $revision =~ ^[0-9a-f]{40}$ ]]
    version=$(inventory_field wireless-dfs-store Version "$dfs_tree/tmp/.packageinfo")
    apk="$dfs_tree/staging_dir/host/bin/apk"
    package="$dfs_tree/staging_dir/packages/qualcommbe/wireless-dfs-store-$version.apk"
    work=$(mktemp -d "$dfs_scratch/dfs-source-contract.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    mkdir "$work/pinned" "$work/apk" "$work/keys"
    cp "$dfs_tree/public-key.pem" "$work/keys/"
    "$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "$package"
    git -C "$repo" archive "$revision" | tar -xf - -C "$work/pinned"
    "$apk" --allow-untrusted extract --destination "$work/apk" --no-chown "$package"
    binary="$work/apk/usr/sbin/wireless-dfs-store"
    check_dfs_package_source "$dfs_tree" "$dfs_kernel" "$work/pinned" "$work" "$binary"
    check_dfs_prepared "$dfs_tree" "$work/pinned" "$work"
    IFS= read -r prepared < "$work/dfs-build-paths.txt"
    archived="$work/dfs-vendor/${prepared##*/}"
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$dfs_tree/.config")
    # Use small exact archive-only copies for mutation cases, never the
    # actual prepared target tree or its regenerable Cargo objects.
    uv run --offline --no-project python -B - "$scripts/wave7-source-inventory.py" \
        "$work/pinned" "$archived" "$work" "$arch" "$dfs_tree/staging_dir/host/bin/cargo" <<'PY'
import json
from pathlib import Path
import runpy
import shutil
import sys

implementation, pinned, archived, work, arch, cargo = sys.argv[1:]
pinned, archived, work, cargo = map(Path, (pinned, archived, work, cargo))
audit = runpy.run_path(implementation)
verify = audit["verify_dfs"]
metadata = audit["verify_cargo_metadata"]
candidate = work / "prepared-copy"
shutil.copytree(archived, candidate, symlinks=True)
verify(pinned, archived, candidate, arch)


def reject(call, expected):
    try:
        call()
    except ValueError as error:
        assert expected in str(error), error
    else:
        raise AssertionError(f"accepted invalid DFS source: {expected}")


def check():
    verify(pinned, archived, candidate, arch)


source = candidate / "scripts/dfs-store/src/main.rs"
original = source.read_bytes()
source.write_bytes(original + b"\n// changed prepared source\n")
reject(check, "prepared source bytes differ")
source.write_bytes(original)
extra = source.with_name("unpinned.rs")
extra.touch()
reject(check, "unexpected prepared source entry")
extra.unlink()

# A vendored archive can no longer replace the pinned workspace even
# if the prepared tree was extracted from those altered archive bytes.
original_lock = (archived / "Cargo.lock").read_bytes()
for root in (archived, candidate):
    (root / "Cargo.lock").write_bytes(original_lock + b"\n# changed lock\n")
reject(check, "prepared source bytes differ: Cargo.lock")
for root in (archived, candidate):
    (root / "Cargo.lock").write_bytes(original_lock)

# A matching archive/prepared pair is not enough when the actual vendor
# file content or package checksum disagrees with Cargo's locked identity.
checksum = next((archived / "vendor").glob("*/.cargo-checksum.json"))
relative = checksum.relative_to(archived)
record = json.loads(checksum.read_text())
file = relative.parent / next(name for name in record["files"] if name.endswith(".rs"))
original = (archived / file).read_bytes()
for root in (archived, candidate):
    (root / file).write_bytes(original + b"\n// changed vendor file\n")
reject(check, "vendored file digest differs")
for root in (archived, candidate):
    (root / file).write_bytes(original)
original = checksum.read_bytes()
record["package"] = "0" * 64
for root in (archived, candidate):
    (root / relative).write_text(json.dumps(record))
reject(check, "vendored crate identities differ")
for root in (archived, candidate):
    (root / relative).write_bytes(original)

config = archived / ".cargo/config.toml"
original = config.read_bytes()
for root in (archived, candidate):
    (root / ".cargo/config.toml").write_text("[net]\noffline = true\n")
reject(check, "vendored cargo configuration does not select the local offline tree")
# If host cargo happens to have the crate cached, merely running offline
# still resolves outside this archive. Either error must be rejected.
try:
    metadata(archived, cargo, work / "bad-metadata.json")
except ValueError as error:
    assert "unadmitted manifest" in str(error) or "locked offline DFS Cargo resolution failed" in str(error), error
else:
    raise AssertionError("accepted host-cache Cargo source resolution")
for root in (archived, candidate):
    (root / ".cargo/config.toml").write_bytes(original)
check()
metadata(archived, cargo, work / "replayed-metadata.json")
assert (work / "dfs-cargo-metadata.json").read_bytes() == (work / "replayed-metadata.json").read_bytes()
print("WAVE7_REAL_DFS_SOURCE_INVENTORY_PASS")
PY
    # The original real Cargo output must reproduce the packaged bytes
    # under the original RSTRIP recipe; the same signed APK's extracted
    # binary with one changed byte must fail that comparison.
    install_dir=$(sed -n '2p' "$work/dfs-build-paths.txt")
    cp "$binary" "$work/modified-dfs"
    printf '\001' | dd of="$work/modified-dfs" bs=1 count=1 conv=notrunc status=none
    if replay_package_stripping "$dfs_tree" "$dfs_tree/package/utils/wireless-dfs-store" \
        "$install_dir/bin/wireless-dfs-store" "$work/modified-dfs" usr/sbin/wireless-dfs-store \
        "$work" "$work/negative-strip.log"; then
        echo 'A different packaged DFS executable was accepted' >&2
        exit 1
    fi
    echo WAVE7_REAL_DFS_PACKAGE_SOURCE_AND_STRIP_PASS
    exit 0
fi
[[ $# == 6 ]] || { echo "usage: $0 OPENWRT PREPARED SOURCE_ARCHIVE SOURCE_REV MODULE SCRATCH" >&2; exit 2; }
tree=$(realpath -e "$1")
prepared=$(realpath -e "$2")
archive=$(realpath -e "$3")
revision=$4
module=$5
scratch=$(realpath -e "$6")
here=$(dirname "$(realpath "$0")")
repo=$(git -C "$here" rev-parse --show-toplevel)
work=$(mktemp -d "$scratch/source-inventory-test.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

# Real remote history: a reachable candidate is admissible only under the
# one explicitly pinned integration ref. Other remote/local history is not.
git init -q -b integration/wave7-source-test "$work/remote"
commit_test() {
    git -C "$1" -c user.name=fixture -c user.email=fixture@example.invalid \
        commit -q --allow-empty -m "$2"
}
commit_test "$work/remote" base
base=$(git -C "$work/remote" rev-parse HEAD)
commit_test "$work/remote" approved
head=$(git -C "$work/remote" rev-parse HEAD)
git -C "$work/remote" switch -q -c integration/wave7-unrelated "$base"
commit_test "$work/remote" unrelated
unrelated=$(git -C "$work/remote" rev-parse HEAD)
git -C "$work/remote" switch -q integration/wave7-source-test
git clone -q --no-local "$work/remote" "$work/client"
pin="$work/diagnostic-source.mk"
ref=refs/heads/integration/wave7-source-test
printf 'WIRELESS_REDOX_SOURCE_REF:=%s\n' "$ref" > "$pin"
test "$(check_diagnostic_source "$work/client" "$base" "$pin")" = "$head"$'\t'"$ref"
test "$(check_diagnostic_source "$work/client" "$head" "$pin")" = "$head"$'\t'"$ref"
commit_test "$work/client" local-only
local_only=$(git -C "$work/client" rev-parse HEAD)
reject_source() {
    if (check_diagnostic_source "$work/client" "$1" "$pin") > "$work/rejected-source" 2>&1; then
        echo "accepted unqualified diagnostic source: $2" >&2
        exit 1
    fi
}
reject_source "$local_only" local-only
reject_source "$unrelated" other-remote-branch
printf 'WIRELESS_REDOX_SOURCE_REF:=%s\n' "$ref" >> "$pin"
reject_source "$head" duplicate-ref
: > "$pin"
reject_source "$head" absent-ref
printf 'WIRELESS_REDOX_SOURCE_REF:=refs/heads/integration/wave7-*\n' > "$pin"
reject_source "$head" wildcard-ref
printf 'WIRELESS_REDOX_SOURCE_REF:=refs/heads/main\n' > "$pin"
reject_source "$head" production-ref
printf 'WIRELESS_REDOX_SOURCE_REF:=refs/heads/integration/wave7-missing\n' > "$pin"
reject_source "$head" missing-remote-ref

check_source_archive "$repo" "$tree" "$archive" "$revision" "$work" "$prepared" "$module"
pinned="$work/pinned/wireless-redox-$revision"
candidate="$work/prepared"
cp -a --reflink=auto "$prepared" "$candidate"
check() {
    check_prepared_source "$tree" "$pinned" "$candidate" "$module"
}
reject() {
    if (check) > "$work/rejected" 2>&1; then
        echo "accepted altered prepared source: $1" >&2
        exit 1
    fi
    rg -Fq "$2" "$work/rejected"
}
check
path=crates/ath12k/src/lib.rs
printf '\n// changed after source verification\n' >> "$candidate/$path"
reject changed-bytes "prepared source bytes differ: $path"
cp -a "$prepared/$path" "$candidate/$path"
chmod u+x "$candidate/$path"
reject changed-mode "prepared source executable bit differs: $path"
chmod --reference="$prepared/$path" "$candidate/$path"
rm "$candidate/$path"
reject missing-source "missing prepared source: $path"
ln -s "$prepared/$path" "$candidate/$path"
reject substituted-symlink "prepared source inode kind differs: $path"
rm "$candidate/$path"
cp -a "$prepared/$path" "$candidate/$path"
: > "$candidate/crates/ath12k/src/unpinned.rs"
reject injected-rust 'unexpected prepared source entry: crates/ath12k/src/unpinned.rs'
rm "$candidate/crates/ath12k/src/unpinned.rs"
: > "$candidate/kernel/production/ath12k/extra.mod.c"
reject injected-modpost 'unexpected prepared source entry: kernel/production/ath12k/extra.mod.c'
rm "$candidate/kernel/production/ath12k/extra.mod.c"
check
echo WAVE7_REAL_PREPARED_SOURCE_INVENTORY_PASS
