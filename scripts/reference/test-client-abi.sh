#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Qualify the observer against a real successful guest capture. Mutate actual
# observable netlink outcomes, not a second implementation's transcript.
set -eu
console=${1:?successful native guest console}
scratch=$(realpath "${2:?qualification scratch directory}")
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d "$scratch/client-observer.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
check="$here/check-client-abi.sh"
tr -d '\r' <"$console" >"$work/original"
"$check" "$work/original" >"$work/result" 2>&1 || { cat "$work/result"; exit 1; }

# Select actual consumed messages in the captured trace; no fixed family IDs,
# process IDs, sequence numbers, absolute line numbers, or order of clients.
mutate() {
    awk -v mode="$1" '
    $1=="TRACE" && $2=="BEGIN" {trace=$3}
    $1=="TRACE" && $2=="END" {trace=""; chosen=0}
    $1~/^[0-9]+$/ {
        chosen=0
        if (!changed && $0~/ recvmsg\(/ && $0!~/MSG_PEEK/) {
            if (trace=="empty-phy" && $0~/nlmsg_type=NLMSG_DONE/) {
                if (mode=="interrupted" || mode=="no-multi" || mode=="dump-error") chosen=1
            } else if (trace=="loopback-info" && $0~/error=-ENODEV, msg=/) {
                if (mode=="echo-header" || mode=="echo-payload" || mode=="positive-error") chosen=1
            } else if (trace=="empty-phy" && $0~/nlmsg_type=NLMSG_ERROR/ && $0~/error=0, msg=/ &&
                       $0!~/nlmsg_type=0x10 / && mode=="no-feature-ack") {
                chosen=1; changed=1
            }
        }
        if(chosen && mode=="no-feature-ack") next
    }
    chosen && mode=="no-feature-ack" && ($1=="*" || $1=="|") {next}
    chosen && $1=="|" {
        if ($2=="00000" && mode=="interrupted") {$9="12"; changed=1}
        if ($2=="00000" && mode=="no-multi") {$9="00"; changed=1}
        if ($2=="00010" && mode=="dump-error") {$3="fc";$4=$5=$6="ff";changed=1}
        if ($2=="00010" && mode=="echo-header") {$7="00";changed=1}
        if ($2=="00020" && mode=="echo-payload") {$7="06";changed=1}
        if ($2=="00010" && mode=="positive-error") {$3="13";$4=$5=$6="00";changed=1}
    }
    {print}
    END {if(!changed) exit 2}
    ' "$work/original" >"$work/candidate"
}

reject() {
    mutate "$1"
    if "$check" "$work/candidate" >"$work/result" 2>&1; then
        printf 'Observer accepted invalid %s\n' "$1" >&2
        exit 1
    fi
    if ! awk -v expected="$2" 'index($0,expected){ok=1} END{exit !ok}' "$work/result"; then
        cat "$work/result" >&2
        exit 1
    fi
    printf 'Rejected %s\n' "$1"
}
reject interrupted 'interrupted dump completion'
reject no-multi 'dump completion'
reject dump-error 'empty wiphy dump leaked a record or failed'
reject echo-header 'invalid ACK echo'
reject echo-payload 'invalid uncapped ACK payload echo'
reject positive-error 'positive netlink error'

# A client may stop consuming the socket after receiving its valid data reply.
mutate no-feature-ack
"$check" "$work/candidate" >"$work/result" 2>&1 || { cat "$work/result"; exit 1; }
awk '$1=="empty-phy" && $4=="request=5f000000" && $6=="terminal=" {found=1} END{exit !found}' "$work/result"
printf 'Accepted feature reply without a consumed ACK\n'

# Inventory order is not a contract; reverse whole records with their details.
awk '
$0=="CLIENT BEGIN fixture-phy" {inventory=1;print;next}
$0=="CLIENT END fixture-phy 0" {
    for(i=count;i>0;i--) printf "%s",record[i]
    inventory=0;print;next
}
inventory && $1=="Wiphy" {count++}
inventory && count {record[count]=record[count] $0 "\n";next}
{print}
END {if(count!=96) exit 2}
' "$work/original" >"$work/candidate"
"$check" "$work/candidate" >"$work/result" 2>&1 || { cat "$work/result"; exit 1; }
printf 'Accepted reordered complete inventory\n'

# Duplicates cannot substitute for a missing object.
awk '
$0=="CLIENT BEGIN fixture-phy" {inventory=1}
$0=="CLIENT END fixture-phy 0" {inventory=0}
inventory && $1=="Wiphy" {
    if(!first) first=$2
    else if(!changed) {$2=first;changed=1}
}
{print}
END {if(!changed) exit 2}
' "$work/original" >"$work/candidate"
if "$check" "$work/candidate" >"$work/result" 2>&1; then
    echo 'Observer accepted duplicate inventory record' >&2
    exit 1
fi
printf 'Rejected duplicate inventory record\n'
