#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# The exact negotiated RSN security is an input to a matched throughput test.
# Configuration and advertised BSS capabilities do not prove negotiation.
security_expectation() {
    local akm=$1 pairwise=$2 group=$3 pmf=$4
    token "$akm" || return 1
    case "$akm" in NONE|WPA-NONE|IEEE8021X) return 1 ;; esac
    local cipher
    for cipher in "$pairwise" "$group"; do
        case "$cipher" in CCMP|CCMP-256|GCMP|GCMP-256) ;; *) return 1 ;; esac
    done
    [[ $pmf == yes || $pmf == no ]]
}

# iw station get must return exactly the requested peer and interface. Each
# flag must be present, unambiguous and true (MFP must match the expectation).
station_security_matches() {
    local file=$1 peer=$2 iface=$3 pmf=$4
    awk -v peer="$peer" -v iface="$iface" -v pmf="$pmf" '
        /^Station / {
            headers++
            current = (tolower($2) == tolower(peer) &&
                       $3 == "(on" && $4 == iface ")" && NF == 4)
            if (current) matches++
        }
        current && ($1 == "authorized:" || $1 == "authenticated:" ||
                    $1 == "associated:" || $1 == "MFP:") {
            count[$1]++
            expected = ($1 == "MFP:" ? pmf : "yes")
            if (NF != 2 || $2 != expected) bad=1
        }
        END {
            if (bad || headers != 1 || matches != 1 ||
                count["authorized:"] != 1 || count["authenticated:"] != 1 ||
                count["associated:"] != 1 || count["MFP:"] != 1)
                exit 1
        }
    ' "$file"
}

# Accept only one copy of each required field. The caller collects a
# whitelisted wpa_cli status (no credentials or network configuration).
# COMPLETED is the supplicant handshake state, not just 802.11 association.
supplicant_security_matches() {
    local file=$1 bssid=$2 station=$3 freq=$4 akm=$5 pairwise=$6 group=$7
    awk -F= -v bssid="$bssid" -v station="$station" -v freq="$freq" \
        -v akm="$akm" -v pairwise="$pairwise" -v group="$group" '
        BEGIN {
            expected["bssid"]=tolower(bssid)
            expected["address"]=tolower(station)
            expected["freq"]=freq
            expected["wpa_state"]="COMPLETED"
            expected["key_mgmt"]=akm
            expected["pairwise_cipher"]=pairwise
            expected["group_cipher"]=group
        }
        $1 in expected {
            count[$1]++
            value=$2
            if ($1 == "bssid" || $1 == "address") value=tolower(value)
            if (NF != 2 || ("x" value) != ("x" expected[$1])) bad=1
        }
        END {
            for (key in expected) if (count[key] != 1) bad=1
            if (bad) exit 1
        }
    ' "$file"
}

# A boot-relative association timestamp, if the original peer owner exposes
# one. Retain the decimal string exactly: no rounding or wall-clock inference.
# Missing evidence is explicitly represented as null in the receipt.
station_association_timestamp() {
    awk '
        $1 == "associated" && $2 == "at" && $3 == "[boottime]:" {
            count++
            if (NF != 4 || $4 !~ /^[0-9]+(\.[0-9]+)?s$/) bad=1
            timestamp=$4
        }
        END {
            if (bad || count > 1) exit 1
            if (count == 1) print timestamp
        }
    ' "$1"
}
