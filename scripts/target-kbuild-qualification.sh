#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Qualify native diagnostic composites using the exact ARM64 kernel
# build command supplied by the caller. Never substitutes a compiler, kernel
# configuration, symbol table or host module load.
# Usage: target-kbuild-qualification.sh object|modules|genl-modules KERNEL_OUTPUT SCRATCH
#        MAKE_COMMAND [original target kernel arguments...]
#        wave7-diagnostic-package OPENWRT KERNEL DIAGNOSTIC_APK SCRATCH
#        wave7-package OPENWRT KERNEL DIAGNOSTIC_APK WPAD_APK COMMON_APK SCRATCH
#        wave7-userspace OPENWRT KERNEL WPAD_APK COMMON_APK SCRATCH
#        wave7-production-package OPENWRT KERNEL PRODUCTION_APK WPAD_APK COMMON_APK
#            REBUILD_RECEIPT REGDB_APK DFS_APK NAND_SYSUPGRADE RAM_FIT SOURCE_ARCHIVE SOURCE_REV MODULE LAYOUT NEW_EVIDENCE_DIR
set -eu

# Use the actual Wave7 OpenWrt checkout's authoritative diagnostic APK
# verifier, rather than building a second kernel or duplicating its ABI
# and loader-policy checks. This mode does not build or deploy anything.
wave7_preflight() (
    phase=$1
    shift
    case "$phase:$#" in
        diagnostic:4|complete:6|userspace:5|production:15) ;;
        *) echo "usage: $0 wave7-diagnostic-package OPENWRT KERNEL DIAGNOSTIC_APK SCRATCH" >&2
           echo "       $0 wave7-package OPENWRT KERNEL DIAGNOSTIC_APK WPAD_APK COMMON_APK SCRATCH" >&2
           echo "       $0 wave7-userspace OPENWRT KERNEL WPAD_APK COMMON_APK SCRATCH" >&2
           echo "       $0 wave7-production-package OPENWRT KERNEL PRODUCTION_APK WPAD_APK COMMON_APK REBUILD_RECEIPT REGDB_APK DFS_APK NAND_SYSUPGRADE RAM_FIT SOURCE_ARCHIVE SOURCE_REV MODULE LAYOUT NEW_EVIDENCE_DIR" >&2
           exit 2 ;;
    esac
    scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
    tree=$(realpath "$1")
    kernel=$(realpath "$2")
    shift 2
    if [ "$phase" != userspace ]; then
        wireless_apk=$(realpath "$1")
        shift
    fi
    if [ "$phase" != diagnostic ]; then
        wpad=$(realpath "$1")
        common=$(realpath "$2")
        shift 2
        test -s "$wpad" && test -s "$common" || {
            echo "ordinary wpad and hostapd-common APKs required" >&2; exit 1;
        }
    fi
    if [ "$phase" = production ]; then
        receipt=$(realpath "$1")
        regdb=$(realpath "$2")
        dfs_apk=$(realpath "$3")
        image=$(realpath "$4")
        ram_fit=$(realpath "$5")
        archive=$(realpath "$6")
        source_revision=$7
        module=$8
        layout=$9
        shift 9
    fi
    if [ "$phase" = production ]; then
        mkdir -m 700 -- "$1"
        evidence=$(realpath -e "$1")
        printf '%s\n' incomplete > "$evidence/status"
        scratch=$evidence
        git -C "$scripts" rev-parse HEAD > "$evidence/wireless-verifier-revision"
        (
            cd "$scripts"
            git diff --exit-code HEAD -- target-kbuild-qualification.sh wave7-production-package.sh \
                wave7-package-tool.sh wave7-package-tools/Cargo.toml wave7-package-tools/Cargo.lock \
                wave7-package-tools/src/bin/wave7-root-inventory/*.rs wave7-package-tools/src/bin/wave7-source-inventory/*.rs \
                wave7-package-tools/src/bin/wave7-userspace-closure/*.rs \
                ../kernel/probe/check-stack.sh
            sha256sum target-kbuild-qualification.sh wave7-production-package.sh \
                wave7-package-tool.sh wave7-package-tools/Cargo.toml wave7-package-tools/Cargo.lock \
                wave7-package-tools/src/bin/wave7-root-inventory/*.rs wave7-package-tools/src/bin/wave7-source-inventory/*.rs \
                wave7-package-tools/src/bin/wave7-userspace-closure/*.rs \
                ../kernel/probe/check-stack.sh
        ) > "$evidence/verifier.sha256"
    else
        scratch=$(realpath "$1")
    fi
    cd "$tree"
    config="$tree/.config"
    apk="$tree/staging_dir/host/bin/apk"
    verifier="$tree/scripts/wave7/host/verify-native-wireless-package.sh"
    test -x "$apk"
    if [ "$phase" != userspace ]; then
        test -s "$wireless_apk"
    fi
    work=$(mktemp -d "$scratch/native-wave7-preflight.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    for setting in CONFIG_EXTERNAL_SCCACHE CONFIG_DRIVER_11AC_SUPPORT \
        CONFIG_DRIVER_11AX_SUPPORT CONFIG_DRIVER_11BE_SUPPORT CONFIG_WIFI_SCRIPTS_UCODE; do
        rg -qx "$setting=y" "$config" || {
            echo "missing resolved $setting=y" >&2; exit 1;
        }
    done
    rg -qx 'CONFIG_EXTERNAL_SCCACHE_COMMAND="/usr/local/libexec/sccache-client"' "$config"
    for package in iw wifi-scripts wireless-regdb wpad-basic-mbedtls hostapd-common \
        ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus kmod-qrtr kmod-qrtr-smd \
        kmod-qrtr-mhi kmod-mhi-bus; do
        rg -Fxq "CONFIG_PACKAGE_$package=y" "$config" || {
            echo "missing resolved CONFIG_PACKAGE_$package=y" >&2; exit 1;
        }
    done
    reject_match() {
        if rg -q "$1" "$2"; then
            echo "unexpected matching content in $2: $1" >&2
            return 1
        else
            test "$?" -eq 1
        fi
    }
    reject_match '^CONFIG_PACKAGE_kmod-(ath12k|ath|mac80211|cfg80211|qcom-qmi-helpers)=[ym]$' "$config"
    printf 'OpenWrt revision: '
    revision=$(git rev-parse HEAD)
    printf '%s\n' "$revision"
    sha256sum "$config" "$kernel/.config" "$kernel/Module.symvers" > "$work/inputs.sha256"
    if [ "$phase" != userspace ]; then
        sha256sum "$wireless_apk" >> "$work/inputs.sha256"
    else
        # Use the same exact production-profile predicate as the image gate.
        bash -c 'source "$1"; selected_profile "$2" kmod-wireless-redox-ath12k;
            check_kernel_crypto "$3"; check_kernel_frame_gate "$3"' \
            sh "$scripts/wave7-production-package.sh" "$config" "$kernel/.config"
        "$tree/scripts/wave7/host/check-native-regdb-kernel.sh" "$kernel"
    fi
    if [ "$phase" != diagnostic ]; then
        # The production image gate also compares this key to its installed
        # trust anchor. Standalone preflight authenticates the build inputs.
        test -z "$(git -C "$tree" status --porcelain=v1 --untracked-files=all)"
        test -f "$tree/public-key.pem" && test ! -L "$tree/public-key.pem"
        mkdir "$work/keys"
        cp "$tree/public-key.pem" "$work/keys/"
        sha256sum "$tree/public-key.pem" >> "$work/inputs.sha256"
        "$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "$wpad" "$common"
        if [ "$phase" = complete ]; then
            "$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "$wireless_apk"
        fi
    fi
    if [ "$phase" != diagnostic ]; then
        sha256sum "$wpad" "$common" "$tree/tmp/.packageinfo" >> "$work/inputs.sha256"
    fi
    if [ "$phase" = production ]; then
        # The real NAND FIT uses KDIR/vmlinux (not the subsequently relinked
        # initramfs kernel). Bind the emitted artifact to that normal build.
        band=$("$tree/scripts/wave7/stage-firmware.sh" selected-band "$config")
        normal_kernel="$(dirname "$kernel")/vmlinux"
        normal_debug="$(dirname "$kernel")/vmlinux.debug"
        normal_dtb="$(dirname "$kernel")/image-ipq5332-acer-wave7-native-$band.dtb"
        ram_dtb="$(dirname "$kernel")/image-ipq5332-acer-wave7-native-$band-initramfs.dtb"
        sha256sum "$image" "$normal_kernel" "$normal_debug" "$normal_dtb" >> "$work/inputs.sha256"
        "$tree/scripts/wave7/host/extract-wave7-sysupgrade.sh" \
            "$image" "$tree/staging_dir/host/bin" "$normal_kernel" "$normal_dtb" "$work/nand"
        image_root="$work/nand/root"
        "$tree/scripts/wave7/host/verify-wave7-apk-signatures.sh" "$tree" "$image_root" "$work" \
            "$wireless_apk" "$receipt/first.apk" "$receipt/second.apk" "$wpad" "$common" "$dfs_apk"
        sha256sum "$regdb" "$dfs_apk" >> "$work/inputs.sha256"
        "$tree/scripts/wave7/host/verify-wave7-regdb.sh" "$tree" "$kernel" "$regdb" "$image_root" "$work"
        ram_kernel="$(dirname "$kernel")/vmlinux-initramfs"
        ram_debug="$(dirname "$kernel")/vmlinux-initramfs.debug"
        sha256sum "$ram_fit" "$ram_kernel" "$ram_debug" "$ram_dtb" >> "$work/inputs.sha256"
        "$tree/scripts/wave7/host/verify-wave7-ram-fit.sh" \
            "$ram_fit" "$ram_kernel" "$ram_debug" "$ram_dtb" "$image_root" "$work"
        "$scripts/wave7-production-package.sh" "$tree" "$kernel" "$wireless_apk" "$dfs_apk" \
            "$receipt" "$image_root" "$archive" "$source_revision" "$module" "$layout" "$evidence/package"
    elif [ "$phase" != userspace ]; then
        test -x "$verifier"
        "$verifier" "$config" "$kernel" "$wireless_apk" "$apk" "$work"
    fi
    if [ "$phase" = diagnostic ]; then
        test "$(git rev-parse HEAD)" = "$revision"
        sha256sum -c "$work/inputs.sha256"
        printf '%s\n' 'WAVE7 DIAGNOSTIC PACKAGE PASS (userspace build not qualified)'
        exit 0
    fi

    # Read the actual APK metadata and payload. The board uses one wpad
    # multicall executable, not separately built hostapd and supplicant.
    "$apk" adbdump "$wpad" > "$work/wpad.metadata"
    "$apk" adbdump "$common" > "$work/common.metadata"
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$config")
    test -n "$arch"
    rg -Fxq '  name: wpad-basic-mbedtls' "$work/wpad.metadata"
    rg -Fxq '  name: hostapd-common' "$work/common.metadata"
    rg -Fxq "  arch: $arch" "$work/wpad.metadata"
    rg -Fxq -e "  arch: $arch" -e "  arch: noarch" "$work/common.metadata"
    version=$(sed -n 's/^  version: //p' "$work/wpad.metadata")
    test -n "$version"
    rg -Fxq "  version: $version" "$work/common.metadata"
    # The package version must come from the selected checkout's actual
    # generated package inventory, not merely agree with another stale APK.
    for package in wpad-basic-mbedtls hostapd-common; do
        expected=$(awk -v name="$package" '
            /^Package: / { active=($2==name); next }
            active && /^Version: / { print $2; exit }
        ' "$tree/tmp/.packageinfo")
        # OpenWrt rules.mk version_abbrev uses the full source revision
        # while DUMP is set, and exactly eight characters for real APKs.
        # Do not accept an arbitrary prefix or a different release.
        expected=$(printf '%s\n' "$expected" |
            sed -E 's/~([0-9a-f]{8})[0-9a-f]{32}(-r[0-9]+)$/~\1\2/')
        test "$version" = "$expected"
    done
    # Restrict extraction to the requested top-level info list, never
    # interpret the package's install scripts as metadata or execute them.
    metadata_list() {
        awk -v key="$1:" '
            /^  [^ ]/ { active=($1==key); next }
            active && /^    - / { sub(/^    - /,""); gsub(/\047/,""); print }
        ' "$2"
    }
    metadata_list depends "$work/wpad.metadata" > "$work/depends"
    metadata_list provides "$work/wpad.metadata" > "$work/provides"
    rg -Fxq "hostapd-common=$version" "$work/depends"
    rg -q '^libnl-tiny([0-9._-]*)([=~<>].*)?$' "$work/depends"
    rg -q '^libmbedtls([0-9._-]*)([=~<>].*)?$' "$work/depends"
    for virtual in hostapd wpa-supplicant; do
        rg -q "^$virtual(=.*)?$" "$work/provides"
    done
    reject_match '^kmod-(ath12k|ath|mac80211|cfg80211)([-0-9=~<>]|$)' "$work/depends"
    mkdir "$work/wpad" "$work/common"
    "$apk" --allow-untrusted extract --destination "$work/wpad" --no-chown "$wpad"
    "$apk" --allow-untrusted extract --destination "$work/common" --no-chown "$common"
    binary="$work/wpad/usr/sbin/wpad"
    test -f "$binary" && test -x "$binary" && test ! -L "$binary"
    for applet in hostapd wpa_supplicant; do
        test "$(readlink "$work/wpad/usr/sbin/$applet")" = wpad
        test -s "$work/wpad/usr/share/hostap/$applet.uc"
    done
    test -s "$work/common/etc/init.d/wpad"
    llvm-readelf -h "$binary" > "$work/wpad.elf"
    rg -q 'Machine:.*AArch64' "$work/wpad.elf"
    # Solve the real userspace closure using only this build's APKs.
    # No host packages, installation scripts, network, or target device.
    board=$(sed -n 's/^CONFIG_TARGET_BOARD="\(.*\)"$/\1/p' "$config")
    subtarget=$(sed -n 's/^CONFIG_TARGET_SUBTARGET="\(.*\)"$/\1/p' "$config")
    binroot=$(sed -n 's/^CONFIG_BINARY_FOLDER="\(.*\)"$/\1/p' "$config")
    binroot=$(realpath "${binroot:-$tree/bin}")
    test -n "$board" && test -n "$subtarget"
    mkdir "$work/repo" "$work/root"
    find -L "$binroot/packages/$arch" "$binroot/targets/$board/$subtarget/packages" \
        -type f -name '*.apk' > "$work/package-paths"
    LC_ALL=C sort -u "$work/package-paths" -o "$work/package-paths"
    while IFS= read -r candidate; do
        destination="$work/repo/${candidate##*/}"
        if [ -e "$destination" ]; then
            cmp -s "$candidate" "$destination" || {
                echo "conflicting APKs: $candidate and $(readlink "$destination")" >&2
                exit 1
            }
        else
            ln -s "$(realpath "$candidate")" "$destination"
        fi
    done < "$work/package-paths"
    while IFS= read -r candidate; do
        sha256sum "$candidate"
    done < "$work/package-paths" > "$work/repository.sha256"
    # Match the explicit checked artifacts to those offered to the solver.
    for package in "$wpad" "$common"; do
        cmp -s "$package" "$work/repo/${package##*/}"
    done
    if [ "$phase" = production ]; then
        bash -c 'source "$1"; check_installed_package_identities "$2" "$3" "$4" "$5" "$6" &&
            check_installed_kernel_abi "$6/installed-identities" "$6/installed-identities-index.json" "$7" "$8" &&
            check_installed_kernel_payload "$2" "$3" "$4" "$6" "$7"' \
            sh "$scripts/wave7-production-package.sh" "$apk" "$image_root" "$work/repo" "$work/keys" "$work" \
            "$(cat "$kernel/include/config/kernel.release")" "$(cat "$kernel/.vermagic")"
        # The exact authenticated image gate already executed the target
        # loader, compiler and independent package solves. Do not solve
        # again against a broader repository which may contain other versions.
        cp "$evidence/package/userspace-closure.json" "$work/userspace-elf-closure.json"
        cp "$evidence/package/userspace-package-dependencies.json" \
            "$evidence/package/hostap-standalone-packages.json" "$work/"
        cmp -s "$wireless_apk" "$work/repo/${wireless_apk##*/}"
        cmp -s "$binary" "$image_root/usr/sbin/wpad"
        for applet in hostapd wpa_supplicant; do
            test "$(readlink "$image_root/usr/sbin/$applet")" = wpad
            cmp -s "$work/wpad/usr/share/hostap/$applet.uc" "$image_root/usr/share/hostap/$applet.uc"
        done
        cmp -s "$work/common/etc/init.d/wpad" "$image_root/etc/init.d/wpad"
        for package in wpad-basic-mbedtls hostapd-common; do
            "$apk" --root "$image_root" --arch "$arch" --no-cache --network=no --logfile=no \
                --repositories-file /dev/null info -e "$package=$version" >/dev/null
        done
    fi
    (
        cd "$work/repo"
        "$apk" --allow-untrusted mkndx --output packages.adb ./*.apk
    )
    # The native smoke harness uses the ordinary target iw as well as wpad.
    # Require the selected concrete package/version, not a virtual provider.
    set -- "$wpad" "$common"
    # Select the actual wireless userspace stack and every configured
    # ucode runtime extension at its resolved version. Dependencies alone
    # can omit optional extensions or select stale repository versions.
    runtime_packages=$(bash -c 'source "$1"; selected_package_names "$2" "$3"' \
        sh "$scripts/wave7-production-package.sh" "$config" "$tree/tmp/.packageinfo")
    runtime_packages=$(printf '%s\n' "$runtime_packages" | rg '^(iw|wifi-scripts|ucode|ucode-mod-[a-zA-Z0-9_-]+)$')
    for required in iw wifi-scripts ucode ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus; do
        printf '%s\n' "$runtime_packages" | rg -Fxq "$required"
    done
    printf '%s\n' "$runtime_packages" wpad-basic-mbedtls hostapd-common > "$work/runtime-package-names"
    : > "$work/runtime-packages"
    for package in $runtime_packages; do
        expected=$(bash -c 'source "$1"; inventory_field "$2" Version "$3"' \
            sh "$scripts/wave7-production-package.sh" "$package" "$tree/tmp/.packageinfo")
        test -n "$expected"
        printf '%s=%s\n' "$package" "$expected" >> "$work/runtime-packages"
        set -- "$@" "$package=$expected"
    done
    iw_version=$(sed -n 's/^iw=//p' "$work/runtime-packages")
    wifi_version=$(sed -n 's/^wifi-scripts=//p' "$work/runtime-packages")
    if [ "$phase" != production ]; then
        bash -c 'source "$1"; shift; check_hostap_common_packages "$@"' \
            sh "$scripts/wave7-production-package.sh" "$apk" "$work/repo" "$work/keys" "$arch" \
            "$work/standalone-hostap" "$version" "$wifi_version" "$work/hostap-standalone-packages.json" "$work"
    fi
    "$apk" --allow-untrusted --network=no --root "$work/root" --arch "$arch" \
        --repositories-file /dev/null --repository "file://$work/repo/packages.adb" \
        add --usermode --initdb --no-scripts "$@"
    # The local index is deliberately unsigned, but every package in the
    # solver's actual installed closure must authenticate with this key.
    "$apk" --root "$work/root" --arch "$arch" --no-cache --network=no --logfile=no \
        --repositories-file /dev/null info -v > "$work/installed-packages"
    test -s "$work/installed-packages"
    while IFS= read -r installed; do
        test -f "$work/repo/$installed.apk"
        "$apk" --keys-dir "$work/keys" --network=no --logfile=no verify "$work/repo/$installed.apk"
    done < "$work/installed-packages"
    while IFS= read -r selected; do
        "$apk" --root "$work/root" --no-cache --network=no --logfile=no --repositories-file /dev/null \
            info -e "$selected" >/dev/null
    done < "$work/runtime-packages"
    "$scripts/wave7-package-tool.sh" "$work" wave7-userspace-closure \
        "$work/root" "$work/runtime-package-names" "$work/solved-userspace-closure.json"
    test -f "$work/root/usr/sbin/iw" && test -x "$work/root/usr/sbin/iw" && test ! -L "$work/root/usr/sbin/iw"
    if [ "$phase" = production ]; then
        "$apk" --root "$image_root" --no-cache --network=no --logfile=no --repositories-file /dev/null \
            info -e "iw=$iw_version" >/dev/null
        cmp -s "$image_root/usr/sbin/iw" "$work/root/usr/sbin/iw"
    fi
    cmp -s "$binary" "$work/root/usr/sbin/wpad"
    for applet in hostapd wpa_supplicant; do
        test "$(readlink "$work/root/usr/sbin/$applet")" = wpad
    done
    # The target dynamic loader is supplied by the actual musl APK.
    # Invoke only version and build-feature reporting, never netlink or a physical radio.
    # QEMU -L alone can fall back to host /lib when a target library
    # resides in /usr/lib. Invoke the installed target loader with the
    # exact extracted search paths and check its actual resolution.
    runtime_root="$work/root"
    if [ "$phase" = production ]; then
        runtime_root="$image_root"
    fi
    loader="$runtime_root/lib/ld-musl-aarch64.so.1"
    test -x "$loader"
    target_applet() {
        qemu-aarch64 -L "$runtime_root" "$loader" \
            --library-path "$runtime_root/lib:$runtime_root/usr/lib" \
            "$runtime_root/usr/sbin/$1" "${2:-}"
    }
    qemu-aarch64 -L "$runtime_root" "$loader" --list \
        --library-path "$runtime_root/lib:$runtime_root/usr/lib" \
        "$runtime_root/usr/sbin/wpad" > "$work/loader.list"
    cat "$work/loader.list"
    awk -v root="$runtime_root/" '
        # musl is also libc; the explicitly invoked loader reports
        # itself using the original executable PT_INTERP spelling.
        $1=="libc.so" && $2=="=>" && $3=="/lib/ld-musl-aarch64.so.1" { next }
        /=>/ { if (index($3, root) != 1) exit 1; seen++ }
        END { if (!seen) exit 1 }
    ' "$work/loader.list"
    if [ "$phase" = production ]; then
        # A library with the correct SONAME and ABI can still be stale.
        # Compare actual target-loader resolutions to the authenticated
        # package closure, including the musl interpreter itself.
        cmp -s "$loader" "$work/root/lib/ld-musl-aarch64.so.1"
        awk -v root="$runtime_root/" '/=>/ && index($3, root)==1 {print substr($3,length(root)+1)}' \
            "$work/loader.list" > "$work/runtime-libraries"
        test -s "$work/runtime-libraries"
        while IFS= read -r library; do
            case "$library" in lib/*|usr/lib/*) ;; *) exit 1 ;; esac
            cmp -s "$runtime_root/$library" "$work/root/$library"
        done < "$work/runtime-libraries"
    fi
    # hostapd's own -v path exits 1 after reporting its version; the
    # supplicant returns 0. Check the original applet's explicit output.
    hostapd_status=0
    target_applet hostapd -v > "$work/hostapd.version" 2>&1 ||
        hostapd_status=$?
    cat "$work/hostapd.version"
    test "$hostapd_status" -eq 1
    target_applet wpa_supplicant -v > "$work/supplicant.version" 2>&1
    rg -q '^hostapd v[0-9]' "$work/hostapd.version"
    rg -q '^wpa_supplicant v[0-9]' "$work/supplicant.version"
    cat "$work/supplicant.version"
    # The OpenWrt feature-query patch provides -vFEATURE. This is actual
    # compiled userspace evidence, rather than a Kconfig-only assertion.
    for applet in hostapd wpa_supplicant; do
        for feature in 11ac 11ax 11be sae; do
            target_applet "$applet" "-v$feature"
            printf '%s compiled feature %s PASS\n' "$applet" "$feature"
        done
    done
    target_applet iw --version > "$work/iw.version"
    rg -q '^iw version [0-9]' "$work/iw.version"
    cat "$work/iw.version"
    test -z "$(git -C "$tree" status --porcelain=v1 --untracked-files=all)"
    cat "$work/wpad.metadata" "$work/common.metadata" "$work/wpad.elf"
    sha256sum "$wpad" "$common" "$binary"
    cat "$work/repository.sha256"
    sha256sum -c "$work/repository.sha256" >/dev/null
    test "$(git rev-parse HEAD)" = "$revision"
    sha256sum -c "$work/inputs.sha256"
    if [ "$phase" = production ]; then
        # The complete outer gate includes additional APK queries and
        # target userspace checks after package/root admission. Revalidate
        # the same extracted NAND root and original external inputs now.
        test "$(cat "$evidence/package/status")" = verified-production-package-root
        "$scripts/wave7-package-tool.sh" "$work" wave7-root-inventory \
            --verify-report "$image_root" "$evidence/package/root-replay.json"
        sha256sum -c "$evidence/package/inputs.sha256"
        sha256sum -c "$evidence/package/installed-package-files.sha256"
        sha256sum -c "$evidence/package/dfs-inputs.sha256"
        cp "$work/inputs.sha256" "$work/repository.sha256" "$work/userspace-elf-closure.json" \
            "$work/wpad.metadata" "$work/common.metadata" "$work/wpad.elf" \
            "$work/runtime-packages" "$work/runtime-package-names" "$work/solved-userspace-closure.json" \
            "$work/hostap-standalone-packages.json" "$work/userspace-package-dependencies.json" \
            "$work/hostapd.version" "$work/supplicant.version" "$work/iw.version" \
            "$work/runtime-libraries" "$work/nand/metadata.json" "$work/nand/root.list" \
            "$evidence/"
        test "$(git -C "$scripts" rev-parse HEAD)" = "$(cat "$evidence/wireless-verifier-revision")"
        (cd "$scripts"; sha256sum -c "$evidence/verifier.sha256")
        # Seal every retained receipt, including package-level status,
        # but not the complete-production status written last. Keep the
        # input list outside the retained files and fail on enumeration.
        (
            cd "$evidence"
            find . -maxdepth 2 -type f ! -path ./status \
                ! -path './native-wave7-preflight.*/*' -print0 > "$work/evidence-files"
            LC_ALL=C sort -z "$work/evidence-files" -o "$work/evidence-files"
            xargs -0 sha256sum < "$work/evidence-files" > "$work/evidence.sha256"
            mv "$work/evidence.sha256" evidence.sha256
            sha256sum -c evidence.sha256
        )
        printf '%s\n' verified-production-nand-ram > "$evidence/status"
        printf '%s\n' 'WAVE7 PRODUCTION NAND/RAM PACKAGE AND USERSPACE PASS (no physical RF test)'
    elif [ "$phase" = userspace ]; then
        printf '%s\n' 'WAVE7 PRODUCTION USERSPACE PACKAGE PREFLIGHT PASS (no driver or image qualification)'
    else
        printf '%s\n' 'WAVE7 PACKAGE ARTIFACT PREFLIGHT PASS (diagnostic APK and authenticated wireless userspace; no physical RF test)'
    fi
)

case "${1:-}" in
    wave7-diagnostic-package) shift; wave7_preflight diagnostic "$@"; exit ;;
    wave7-package) shift; wave7_preflight complete "$@"; exit ;;
    wave7-userspace) shift; wave7_preflight userspace "$@"; exit ;;
    wave7-production-package) shift; wave7_preflight production "$@"; exit ;;
esac
mode=${1:?object, modules or genl-modules}
case "$mode" in object|modules|genl-modules) ;; *) exit 2 ;; esac
output=$(realpath "${2:?prepared target output}")
scratch=$(realpath "${3:?scratch directory}")
shift 3
: "${1:?exact managed kernel make command required}"
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
probe="$repo/kernel/probe"
config="$output/.config"
test -f "$config"
for required in CONFIG_ARM64 CONFIG_RUST CONFIG_MODULES; do
    rg -qx "$required=y" "$config" || { echo "missing $required=y" >&2; exit 1; }
done
limit=$(sed -n 's/^CONFIG_FRAME_WARN=//p' "$config")
case "$limit" in ''|*[!0-9]*) echo "invalid target frame threshold" >&2; exit 1;; esac
test "$limit" -gt 0 || { echo "target frame threshold is disabled" >&2; exit 1; }
if [ "$mode" != object ]; then
    # A full symbol table must come from the complete, identically configured
    # patched kernel, not modules_prepare or a constructed stub.
    test -s "$output/Module.symvers" || { echo "complete target Module.symvers required" >&2; exit 1; }
    for symbol in netlink_unicast_cookie genl_sender_cookie genl_register_family genl_unregister_family; do
        awk -v sym="$symbol" '$2==sym { found=1 } END { exit !found }' "$output/Module.symvers" ||
            { echo "target symbol missing: $symbol" >&2; exit 1; }
    done
    sha256sum "$output/Module.symvers"
fi
sha256sum "$config"
work=$(mktemp -d "$scratch/native-target-qualification.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir "$work/genl"
if [ "$mode" != genl-modules ]; then mkdir "$work/drivers"; fi
if [ "$mode" != object ]; then
    "$@" O="$output" M="$probe" MO="$work/genl" WIRELESS_REDOX_GENL_PROBE=1 modules
    if [ "$mode" = modules ]; then
        "$@" O="$output" M="$probe" MO="$work/drivers" WIRELESS_REDOX_GENL_PROBE=0 modules
    fi
    for module in "$work/genl/wireless_genl_probe.ko" "$work/drivers/wireless_redox_probe.ko" "$work/drivers/wireless_mt7925_probe.ko"; do
        if [ "$mode" = genl-modules ] && [ "$module" != "$work/genl/wireless_genl_probe.ko" ]; then
            continue
        fi
        test -s "$module"
        llvm-readelf -h "$module" | rg -q 'Machine:.*AArch64'
        modinfo "$module" | rg '^(name|vermagic):'
    done
else
    "$@" O="$output" M="$probe" MO="$work/genl" WIRELESS_REDOX_GENL_PROBE=1 wireless_genl_probe.o
    "$@" O="$output" M="$probe" MO="$work/drivers" WIRELESS_REDOX_GENL_PROBE=0 wireless_redox_probe.o wireless_mt7925_probe.o
fi
for object in "$work/genl/wireless_genl_probe.o" "$work/drivers/wireless_redox_probe.o" "$work/drivers/wireless_mt7925_probe.o"; do
    if [ "$mode" = genl-modules ] && [ "$object" != "$work/genl/wireless_genl_probe.o" ]; then
        continue
    fi
    test -s "$object"
    llvm-readelf -h "$object" | rg -q 'Machine:.*AArch64'
    llvm-nm --undefined-only "$object" > "$work/undefined"
    if rg '__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4' "$work/undefined"; then
        echo "unsupported wide arithmetic in $object" >&2
        exit 1
    fi
    printf 'qualified ARM64 %s (%s)\n' "${object##*/}" "$mode"
done
# Only objects with deliberately emitted compiler metadata are measured.
# Individual frame maxima are not a full call-chain/interrupt bound.
"$probe/check-stack.sh" "$limit" "$work/genl/genl_probe_main.o" "$work/genl/wireless_mac80211.o"
if [ "$mode" != genl-modules ]; then
    "$probe/check-stack.sh" "$limit" "$work/drivers/mt7925_adapter_check.o" \
        "$work/drivers/wireless_mt7925.o" "$work/drivers/wireless_mac80211.o"
fi
printf 'TARGET QUALIFICATION PASS (%s; target frame limit %s)\n' "$mode" "$limit"
