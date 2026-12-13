#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Run only on the reserved Wyse stock peer. No live secret is read.
# The caller holds the lease and owns the finally/restore operation.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }
source_uuid=a9542556-7900-4532-8830-96f9599a6a7e
sta=wlp2s0
wired=eno1

[[ $# -ge 2 ]] || die 'usage: wyse-lab-peer.sh preflight|restore NAME; prepare NAME BSSID FREQ MODE [STA_IP]'
action=$1
profile=$2
[[ $profile =~ ^redox-lab-peer-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
    die 'unique lab peer name required'
uuid_valid() { [[ $1 =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; }

# A transport failure must not look like the absence of a connection.
profile_uuid() {
    local list
    list=$(nmcli -t -e no -f NAME,UUID connection show) || return 1
    awk -F: -v name="$profile" '
        $1==name {if(NF!=2) bad=1; id=$2; n++}
        END {if(bad || n>1) exit 1; if(n==1) print id}
    ' <<<"$list"
}
active_uuid() {
    local list
    list=$(nmcli -t -e no -f UUID,DEVICE connection show --active) || return 1
    awk -F: -v dev="$sta" '
        $2==dev {if(NF!=2) bad=1; id=$1; n++}
        END {if(bad || n>1) exit 1; if(n==1) print id}
    ' <<<"$list"
}
wired_snapshot() {
    local state address
    state=$(nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status) || return 1
    awk -F: -v dev="$wired" '$1==dev && $2=="ethernet" && $3=="connected" {n++} END{exit(n!=1)}' <<<"$state" ||
        return 1
    address=$(ip -o -4 address show dev "$wired" scope global) || return 1
    # Ignore lease countdowns but retain the original interface index,
    # name and every global address/prefix. No peer-side jq dependency.
    awk -v dev="$wired" '
        NF {if($2!=dev || $3!="inet" || $4!~/^[0-9.]+\/[0-9]+$/) bad=1; n++; print $1,$2,$4}
        END {if(bad || n==0) exit 1}' <<<"$address" | sort
}
idle() {
    local state link active addresses4 addresses6
    state=$(nmcli -t -f DEVICE,TYPE,STATE,CONNECTION device status) || return 1
    awk -F: -v dev="$sta" '$1==dev && $2=="wifi" && $3=="disconnected" {n++} END{exit(n!=1)}' <<<"$state" ||
        return 1
    active=$(active_uuid) || return 1
    [[ -z $active ]] || return 1
    link=$(iw dev "$sta" link) || return 1
    [[ $link == 'Not connected.' ]] || return 1
    addresses4=$(ip -o -4 address show dev "$sta") || return 1
    addresses6=$(ip -o -6 address show dev "$sta") || return 1
    [[ -z $addresses4 && -z $addresses6 ]]
}
preflight() {
    local id source management
    id=$(profile_uuid) || die 'cannot inspect existing peer profiles'
    [[ -z $id ]] || die 'trial profile already exists'
    source=$(nmcli -g connection.autoconnect,802-11-wireless-security.key-mgmt connection show uuid "$source_uuid") ||
        die 'original lab profile unavailable'
    [[ $source == $'no\nsae' ]] || die 'original lab profile is not idle SAE'
    idle || die 'stock peer is not disconnected'
    management=$(wired_snapshot) || die 'wired peer management unavailable'
    printf 'wired=%s\nsource=%s\n' "$(printf '%s' "$management" | tr '\n' ';')" "$source_uuid"
}
# The target is pinned by BSSID. Validate the actual association, not
# scan-cache presence or nmcli's success text.
expected_link() {
    local link
    link=$(iw dev "$sta" link) || return 1
    awk -v bssid="$bssid" -v freq="$freq" '
        /^Connected to / {n++; if(tolower($3)!=bssid) bad=1}
        $1=="freq:" {nf++; if($2!~/^[0-9]+([.]0+)?$/ || $2+0!=freq+0) bad=1}
        /MLD with links:|[[:space:]]link ID[[:space:]]/ {bad=1}
        END {exit(bad || n!=1 || nf!=1)}' <<<"$link" || return 1
    printf '%s\n' "$link"
}
prepare() {
    [[ $# == 3 || $# == 4 ]] || die 'prepare requires BSSID FREQ MODE [STA_IP]'
    local bssid=$1 freq=$2 mode=$3 client="" id before after active attempt connected=0 ipv4 ipv6
    [[ $bssid =~ ^([0-9a-f]{2}:){5}[0-9a-f]{2}$ &&
       $freq =~ ^[1-9][0-9]{3,4}$ ]] || die 'invalid peer BSSID/frequency'
    case "$mode" in
        check) [[ $# == 3 ]] || die 'check has no traffic address' ;;
        run)
            [[ $# == 4 && $4 =~ ^192\.168\.76\.([1-9][0-9]{0,2})$ ]] || die 'explicit unused test IPv4 required'
            ((BASH_REMATCH[1]<=254 && BASH_REMATCH[1]!=1 && BASH_REMATCH[1]!=2 && BASH_REMATCH[1]!=250)) ||
                die 'reserved or invalid test address'
            client=$4
            ;;
        *) die 'invalid measurement mode' ;;
    esac
    preflight
    before=$(wired_snapshot) || die 'wired management unavailable'
    sudo -n nmcli connection clone --temporary uuid "$source_uuid" "$profile" ||
        die 'temporary profile clone failed'
    id=$(profile_uuid) || die 'cannot identify temporary clone'
    uuid_valid "$id" && [[ $id != "$source_uuid" ]] || die 'temporary clone identity invalid'
    sudo -n nmcli connection modify --temporary uuid "$id" \
        connection.autoconnect no 802-11-wireless.bssid "$bssid" \
        802-11-wireless.cloned-mac-address permanent 802-11-wireless.band "" \
        802-11-wireless.channel "" 802-11-wireless-security.pmf 3 \
        ipv4.gateway "" ipv4.dns "" ipv4.routes "" ipv4.routing-rules "" \
        ipv4.never-default yes ipv4.ignore-auto-routes yes ipv4.ignore-auto-dns yes \
        ipv6.method disabled ipv6.addresses "" ipv6.gateway "" ipv6.dns "" \
        ipv6.routes "" ipv6.routing-rules "" ||
        die 'temporary profile isolation failed'
    if [[ $mode == run ]]; then
        sudo -n nmcli connection modify --temporary uuid "$id" \
            ipv4.method manual ipv4.addresses "$client/24" || die 'test IPv4 setup failed'
    else
        sudo -n nmcli connection modify --temporary uuid "$id" \
            ipv4.method disabled ipv4.addresses "" || die 'check-only address setup failed'
    fi
    for attempt in 1 2 3 4; do
        active=$(active_uuid) || die 'cannot inspect active peer'
        [[ -z $active || $active == "$id" ]] || die 'another peer connection became active'
        if [[ $active == "$id" ]]; then
            connected=1
            break
        fi
        # A scan-cache miss is not a terminal result: NM can scan while
        # activating a BSSID-pinned connection.
        sudo -n nmcli -t -e no -f BSSID,FREQ device wifi list ifname "$sta" --rescan yes |
            awk -v target="$bssid:$freq" 'tolower($0)==target {print}' || true
        if sudo -n nmcli --wait 30 connection up uuid "$id" ifname "$sta"; then
            connected=1
            break
        fi
        printf 'activation attempt %s failed\n' "$attempt"
        sleep 2
    done
    active=$(active_uuid) || die 'cannot identify active connection'
    [[ $connected == 1 && $active == "$id" ]] || die 'temporary peer activation failed'
    expected_link || die 'peer joined wrong BSSID, frequency or link mode'
    ipv6=$(ip -o -6 address show dev "$sta") || die 'cannot inspect peer IPv6'
    if [[ $mode == check ]]; then
        ipv4=$(ip -o -4 address show dev "$sta") || die 'cannot inspect peer IPv4'
        [[ -z $ipv4 && -z $ipv6 ]] ||
            die 'check-only peer acquired an IP address'
    else
        ip -o -4 address show dev "$sta" | awk -v dev="$sta" -v address="$client/24" '
            NF {n++; if($2!=dev || $3!="inet" || $4!=address) bad=1}
            END {exit(bad || n!=1)}' || die 'unexpected test IPv4 addresses'
        [[ -z $ipv6 ]] || die 'unexpected IPv6 address'
    fi
    after=$(wired_snapshot) || die 'wired management unavailable after activation'
    [[ $after == "$before" ]] || die 'wired management identity changed'
    printf 'temporary_uuid=%s\nwired=%s\n' "$id" "$(printf '%s' "$after" | tr '\n' ';')"
    ip -j address show dev "$sta"
    ip -j -4 route show
    printf 'WYSE LAB PEER PREPARED\n'
}
restore() {
    local id active management
    id=$(profile_uuid) || die 'cannot inspect temporary clone for cleanup'
    if [[ -n $id ]]; then
        uuid_valid "$id" && [[ $id != "$source_uuid" ]] || die 'refusing non-temporary identity'
        active=$(active_uuid) || die 'cannot inspect active peer'
        [[ -z $active || $active == "$id" ]] || die 'another peer connection active; not touching it'
        sudo -n nmcli connection delete uuid "$id" || die 'temporary clone deletion failed'
    fi
    id=$(profile_uuid) || die 'cannot verify temporary clone removal'
    [[ -z $id ]] || die 'temporary profile remains'
    idle || die 'peer did not return to disconnected state'
    management=$(wired_snapshot) || die 'wired peer management unavailable'
    printf 'wired=%s\n' "$(printf '%s' "$management" | tr '\n' ';')"
    printf 'WYSE LAB PEER RESTORED\n'
}

case "$action" in
    preflight) [[ $# == 2 ]] || die 'invalid preflight arguments'; preflight ;;
    prepare) shift 2; prepare "$@" ;;
    restore) [[ $# == 2 ]] || die 'invalid restore arguments'; restore ;;
    *) die 'invalid peer action' ;;
esac
