#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# POSIX shell: the same inventory runs on OpenWrt and Linux stations.
# Installed files are candidates, never proof of which binary was inserted.
wireless_module_inventory() (
    set -eu
    modules=$1
    sys_modules=$2
    installed=$3
    [ -r "$modules" ] && [ -d "$sys_modules" ] || return 1
    names=$(
        {
            awk '{print $1}' "$modules"
            for dir in "$sys_modules"/*; do
                [ ! -d "$dir" ] || printf '%s\n' "${dir##*/}"
            done
        } | sort -u
    )
    installed_available=false
    if [ -d "$installed" ] &&
        installed_root=$(readlink -f "$installed") &&
        installed_paths=$(find "$installed_root" \( -type f -o -type l \) \( -name '*.ko' -o \
            -name '*.ko.gz' -o -name '*.ko.xz' -o -name '*.ko.zst' \) -print); then
        installed_available=true
    fi
    observed=false
    for module in $names; do
        case "$module" in
            ath12k*|mt76*|mt792*|mac80211|cfg80211|wireless_*_native) ;;
            *) continue ;;
        esac
        observed=true
        if awk -v name="$module" '$1 == name {seen=1} END {exit !seen}' "$modules"; then
            presence=loaded
        else
            # Built-in modules and modules omitted from /proc/modules can
            # still have a sysfs entry. Do not equate this with a loaded .ko.
            presence=sysfs-only
        fi
        printf 'module=%s presence=%s\n' "$module" "$presence"
        for attr in version srcversion initstate taint; do
            if value=$(cat "$sys_modules/$module/$attr" 2>/dev/null); then
                printf 'runtime_%s=%s\n' "$attr" "$value"
            else
                printf 'runtime_%s=unavailable\n' "$attr"
            fi
        done
        note="$sys_modules/$module/notes/.note.gnu.build-id"
        if digest=$(sha256sum "$note" 2>/dev/null); then
            printf 'runtime_build_id_note_sha256=%s\n' "${digest%% *}"
        else
            printf 'runtime_build_id_note_sha256=unavailable\n'
        fi
        # Discover all candidate files rather than guessing which file modprobe
        # selected, or assuming that a manually inserted module is installed.
        # Linux normalizes hyphens in module filenames to underscores.
        if [ "$installed_available" != true ]; then
            printf 'installed_candidates=unavailable\n'
            continue
        fi
        candidates=$(printf '%s\n' "$installed_paths" | awk -v name="$module" '
            {
                basename=$0
                sub(/^.*\//, "", basename)
                sub(/\.ko(\.(gz|xz|zst))?$/, "", basename)
                gsub(/-/, "_", basename)
                if (basename == name) print
            }
        ' | sort -u)
        if [ -z "$candidates" ]; then
            printf 'installed_candidates=none\n'
            continue
        fi
        printf '%s\n' "$candidates" | while IFS= read -r candidate; do
            if digest=$(sha256sum "$candidate" 2>/dev/null); then
                printf 'installed_candidate_sha256=%s\n' "$digest"
            else
                printf 'installed_candidate_sha256=unavailable %s\n' "$candidate"
            fi
            if command -v modinfo >/dev/null 2>&1 &&
                info=$(modinfo "$candidate" 2>/dev/null); then
                printf 'installed_candidate_modinfo_begin=%s\n%s\ninstalled_candidate_modinfo_end\n' "$candidate" "$info"
            else
                printf 'installed_candidate_modinfo=unavailable %s\n' "$candidate"
            fi
        done
    done
    [ "$observed" = true ] || printf 'wireless_modules=none-observed\n'
)
