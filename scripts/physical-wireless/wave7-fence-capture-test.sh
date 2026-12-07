#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
# shellcheck source=scripts/physical-wireless/lib.sh
source "$(dirname "$0")/lib.sh"
[[ $# == 1 ]] || die "Usage: $0 EXISTING_SCRATCH"
capture=$(realpath "$(dirname "$0")/wave7-fence-capture.sh")
scratch=$(mktemp -d "$1/wave7-fence-capture-test.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
mkdir bin
# No network or physical devices in this test. Simulate the transport
# boundary, not the contents of the physical register observation.
cat >bin/ssh <<'MOCK'
#!/bin/sh
set -eu
cat >/dev/null
touch ssh-called
case "$(cat mode)" in
    fail) exit 1 ;;
    release) printf 'released=now\n' >> active ;;
    ok) ;;
    *) exit 99 ;;
esac
MOCK
chmod +x bin/ssh
start=$(date -u -d '5 minutes ago' +%FT%TZ)
expiry=$(date -u -d '5 minutes' +%FT%TZ)
cat >valid <<LEASE
owner=worker-354
issue=354
devices=Wave7,Wyse
start=$start
expiry=$expiry
scope=read-only GCC capture during explicitly coordinated shutdown
LEASE
run_sample() {
    PATH="$scratch/bin:$PATH" "$capture" sample "$1" "$2" gcc before-stop
}
reject_without_transport() {
    rm -f ssh-called
    if run_sample "$1" "$2" >"$1.log" 2>&1; then
        die "Accepted invalid lease: $2"
    fi
    [[ ! -e ssh-called && ! -e $1 ]] || die "Invalid lease reached transport"
}
printf 'ok\n' >mode
sed '/^expiry=/d' valid >missing
reject_without_transport out-missing missing
{ cat valid; printf 'expiry=%s\n' "$expiry"; } >duplicate
reject_without_transport out-duplicate duplicate
sed 's/^devices=.*/devices=Wyse/' valid >wrong-device
reject_without_transport out-wrong-device wrong-device
sed 's/^expiry=.*/expiry=2026-01-01T00:00:00Z/' valid >expired
reject_without_transport out-expired expired
sed 's/^start=.*/start=2099-01-01T00:00:00Z/' valid >future
reject_without_transport out-future future
{ cat valid; printf 'released=%s\n' "$start"; } >released
reject_without_transport out-released released
sed 's/^expiry=.*/expiry=tomorrow/' valid >malformed
reject_without_transport out-malformed malformed
run_sample out-ok valid >/dev/null
[[ -f ssh-called && $(cat out-ok/status) == observation-not-fenced ]]
cmp valid out-ok/lease.txt
printf 'fail\n' >mode
if run_sample out-fail valid >/dev/null 2>&1; then die "Transport failure accepted"; fi
[[ $(cat out-fail/status) == incomplete ]]
cp valid active
printf 'release\n' >mode
if run_sample out-release active >/dev/null 2>&1; then die "Revoked lease accepted"; fi
[[ $(cat out-release/status) == incomplete ]]
printf 'PASS: lease admission, transport failure, and mid-observation revocation\n'
