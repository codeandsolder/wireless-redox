# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=sh disable=SC3043
# Shared identity functions for the host, BusyBox ash and Bash targets.
# The including script supplies die(). No legacy phy80211 link required.

native_iface_valid() {
    case "$1" in
        ''|[!a-zA-Z0-9]*|*[!a-zA-Z0-9_.-]*) return 1 ;;
    esac
    [ "${#1}" -le 15 ]
}

native_iw_identity() {
    awk -v iface="$1" -v role="$2" '
        $1=="Interface" { if ($2!=iface || NF!=2) exit 1; ni++ }
        $1=="ifindex" { if ($2 !~ /^[1-9][0-9]*$/ || NF!=2) exit 1; i=$2; nx++ }
        $1=="wiphy" { if ($2 !~ /^(0|[1-9][0-9]*)$/ || NF!=2) exit 1; p=$2; np++ }
        $1=="addr" {
            if (NF!=2 || split(tolower($2),octets,":")!=6) exit 1;
            for (j=1;j<=6;j++) if (octets[j] !~ /^[0-9a-f][0-9a-f]$/) exit 1;
            a=tolower($2); na++
        }
        $1=="wdev" { if ($2 !~ /^0x[0-9a-fA-F]+$/ || NF!=2) exit 1; w=tolower($2); nw++ }
        $1=="type" { if ($2!=role || NF!=2) exit 1; nt++ }
        END {
            if (ni!=1 || nx!=1 || np!=1 || na!=1 || nw!=1 || nt!=1) exit 1;
            print i, p, a, w
        }'
}

# Require both class devices to resolve to the same original physical owner.
# All arguments after iw_info are the admissible physical device paths.
native_interface_snapshot() (
    local sys="$1" iface="$2" role="$3" iw_info="$4"
    local parsed ifindex index mac wdev net parent expected canonical matches=0
    local phy='' candidate candidate_index count=0
    shift 4
    native_iface_valid "$iface" || die 'invalid wireless interface'
    [ "$#" -gt 0 ] || die 'no original physical parents'
    case "$role" in managed|AP) ;; *) die 'invalid wireless interface role' ;; esac
    parsed=$(printf '%s\n' "$iw_info" | native_iw_identity "$iface" "$role") ||
        die 'ambiguous or invalid iw interface identity'
    IFS=' ' read -r ifindex index mac wdev <<EOF
$parsed
EOF
    net="$sys/class/net/$iface"
    [ -d "$net" ] && [ -L "$net/device" ] || die 'wireless netdev has no physical parent'
    parent=$(readlink -f "$net/device") || die 'unresolved netdev parent'
    [ -d "$parent" ] || die 'wireless netdev parent is absent'
    for expected in "$@"; do
        [ -d "$expected" ] || die 'original physical device absent'
        canonical=$(readlink -f "$expected") || die 'unresolved original physical parent'
        if [ "$canonical" = "$parent" ]; then matches=$((matches+1)); fi
    done
    [ "$matches" -eq 1 ] || die 'netdev not uniquely parented to an original physical device'
    [ "$(cat "$net/ifindex")" = "$ifindex" ] && [ "$(cat "$net/address")" = "$mac" ] ||
        die 'iw and sysfs netdev identity disagree'

    for candidate in "$sys/class/ieee80211/"*; do
        [ -d "$candidate" ] || continue
        candidate_index=$(cat "$candidate/index") || die 'unreadable wiphy index'
        case "$candidate_index" in
            0|[1-9]*) case "$candidate_index" in *[!0-9]*) die 'invalid wiphy index' ;; esac ;;
            *) die 'invalid wiphy index' ;;
        esac
        [ "$candidate_index" = "$index" ] || continue
        phy=$candidate
        count=$((count+1))
    done
    [ "$count" -eq 1 ] && [ -L "$phy/device" ] &&
        [ "$(readlink -f "$phy/device")" = "$parent" ] ||
        die 'iw wiphy not uniquely parented to the netdev physical device'
    [ "$(cat "$phy/name")" = "${phy##*/}" ] || die 'invalid wiphy class identity'
    printf 'interface=%s\nrole=%s\nifindex=%s\nwiphy_index=%s\nwiphy_name=%s\nwdev=%s\nmac=%s\nphysical_parent=%s\n' \
        "$iface" "$role" "$ifindex" "$index" "${phy##*/}" "$wdev" "$mac" "$parent"
)

# Require one completed receipt of the requested kind; a missing glob,
# another run or an incomplete inner proof cannot authorize acceptance.
native_find_receipt() (
    local root="$1" prefix="$2" expected="$3"
    set -- "$root/$prefix-"*
    [ "$#" -eq 1 ] && [ -d "$1" ] &&
        [ "$(cat "$1/status")" = "$expected" ] || die 'missing or ambiguous completed measurement receipt'
    printf '%s\n' "$1"
)

# Join every actual measurement sample to the original native interface.
# Both AP and station proofs use precisely the same parser and join.
native_measurement_identity() (
    local receipt="$1" mode="$2" iface="$3" role="$4" snapshot_file="$5" repeats="$6"
    local expected expected_status rep direction phase sample
    case "$role" in managed) sample=sta-info ;; AP) sample=ap-info ;; *) die 'invalid role' ;; esac
    expected=$(awk -F= -v iface="$iface" -v role="$role" '
        $1=="interface" {if ($2!=iface || NF!=2) exit 1; nf++}
        $1=="role" {if ($2!=role || NF!=2) exit 1; nr++}
        $1=="ifindex" {i=$2; ni++}
        $1=="wiphy_index" {p=$2; np++}
        $1=="mac" {a=$2; na++}
        $1=="wdev" {w=$2; nw++}
        END {
            if (nf!=1 || nr!=1 || ni!=1 || np!=1 || na!=1 || nw!=1) exit 1;
            print i, p, a, w
        }' "$snapshot_file") || die 'missing or mismatched native identity envelope'
    case "$mode" in
        check) expected_status=checked ;;
        run)
            expected_status=measured
            case "$repeats" in [1-9]|1[0-9]|20) ;; *) die 'invalid measurement repeat count' ;; esac
            ;;
        *) die 'invalid measurement mode' ;;
    esac
    [ "$(cat "$receipt/status")" = "$expected_status" ] || die 'incomplete measurement receipt'
    check_sample() {
        local file="$1" actual
        [ -s "$file" ] || die "missing measured interface observation: $file"
        actual=$(native_iw_identity "$iface" "$role" <"$file") ||
            die "invalid measured interface identity: $file"
        [ "$actual" = "$expected" ] || die "measured interface differs from native owner: $file"
    }
    if [ "$mode" = check ]; then
        check_sample "$receipt/observation/$sample"
    else
        rep=1
        while [ "$rep" -le "$repeats" ]; do
            for direction in upload download; do
                for phase in before after; do
                    check_sample "$receipt/$rep-$direction/$phase/$sample"
                done
            done
            rep=$((rep+1))
        done
    fi
)
