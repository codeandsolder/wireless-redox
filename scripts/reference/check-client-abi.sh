#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
mode=${1:?native or reference mode}
console=${2:?guest console}
case "$mode" in native|reference) ;; *) exit 2 ;; esac
tr -d '\r' < "$console" | awk -v mode="$mode" '
BEGIN {
    expected["iw-version"]=0; expected["supplicant-version"]=0; expected["hostapd-version"]=1;
    expected["empty-phy"]=0; expected["empty-dev"]=0; expected["loopback-info"]=237;
    expected["missing-phy"]=0; expected["supplicant"]=255; expected["hostapd"]=1;
    if (mode=="native") {
        expected["fixture-phy"]=0; expected["fixture-selected"]=0; expected["fixture-dev"]=0;
    }
}
function fail(msg) { print msg > "/dev/stderr"; failed=1; exit 1 }
$0=="KERNEL LOG BEGIN" {
    if (stage!="" || trace!="" || ring_seen++ || passed) fail("misplaced kernel log");
    ring=1; next
}
$0=="KERNEL LOG END" {
    if (!ring) fail("unexpected kernel log end");
    ring=0; ring_done=1; next
}
ring { next }
$1=="CLIENT" && $2=="MODE" { if ($3!=mode || mode_seen++) fail("wrong mode"); next }
$1=="CLIENT" && $2=="BEGIN" {
    if (stage!="" || ring_seen || !($3 in expected) || seen[$3]++) fail("unexpected client: " $3);
    stage=$3; n=0; next
}
$1=="CLIENT" && $2=="END" {
    if (stage!=$3 || $4!=expected[stage]) fail("wrong result: " $0);
    if (stage=="fixture-phy" && n!=96) fail("wrong inventory count");
    if (stage=="fixture-selected" && n!=1) fail("wrong filtered count");
    if (stage!="fixture-phy" && stage!="fixture-selected" && n!=0) fail("unexpected wiphy");
    stage=""; next
}
$1=="Wiphy" {
    if (stage=="fixture-phy") name=sprintf("redox-fixture-%03d",n);
    else if (stage=="fixture-selected") name="redox-fixture-007";
    else fail("unexpected PHY: " $0);
    if ($2!=name) fail("incorrect PHY: " $0);
    n++; total++; next
}
$1=="TRACE" && $2=="BEGIN" {
    if (trace!="" || stage!="" || ring_seen || !seen[$3]) fail("unexpected trace: " $3);
    trace=$3; next
}
$1=="TRACE" && $2=="END" {
    if (trace!=$3 || traces[$3]++) fail("invalid trace for " $3);
    trace=""; next
}
$0=="CLIENT PROBE PASS" { if (!ring_done || passed++) fail("pass without complete kernel log"); next }
END {
    if (failed || stage!="" || trace!="" || ring || !ring_done || !passed || mode_seen!=1) exit 1;
    for (name in expected) if (!seen[name]) fail("missing test " name);
    for (name in expected)
        if (name ~ /^(empty-|loopback-|missing-|supplicant$|hostapd$)/ && !traces[name])
            fail("missing trace " name);
    printf "%s real clients: %d exact PHY records; all expected exits and trace sections\n",mode,total > "/dev/stderr";
}'

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tr -d '\r' < "$console" | awk -f "$here/client-abi-wire.awk"
