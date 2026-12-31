#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build once in the managed runtime; execute against actual host inputs.
# The caller owns and removes the private artifact bundle with its scratch.
set -eu
scratch=$(realpath -e "$1")
tool=$2
shift 2
caller=$(pwd -P)
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
bundle="$scratch/wave7-tools"
if [ ! -e "$bundle" ]; then
    (cd "$scripts/wave7-package-tools"; cargo --destination-artifacts "$bundle" build --locked --offline --bins)
fi
if [ "$tool" = --prepare ]; then
    test "$#" -eq 0 && test -s "$bundle/manifest.json"
    exit
fi
index=$(jq -er --arg name "$tool" '
    .artifacts | to_entries | map(select(.value.name == $name and (.value.kind | index("bin")) and (.value.test | not))) |
    if length == 1 then .[0].key else error("expected one host verifier artifact") end
' "$bundle/manifest.json")
exec sccache --native-destination-exec "$bundle" "$index" --host --cwd "$caller" -- "$@"
