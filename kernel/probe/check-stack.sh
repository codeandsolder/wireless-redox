#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Inspect LLVM-emitted per-function frame sizes, not an instruction heuristic.
set -eu

if [ "$#" -lt 2 ]; then
    echo "usage: $0 FRAME_LIMIT_BYTES OBJECT..." >&2
    exit 2
fi
limit=$1
shift
case $limit in
    ''|*[!0-9]*) echo "invalid frame limit: $limit" >&2; exit 2 ;;
esac
for object do
    report=$(llvm-readelf --stack-sizes --demangle "$object")
    printf '%s\n' "$report" | awk -v limit="$limit" -v object="$object" '
        $1 ~ /^[0-9]+$/ {
            ++seen
            if ($1 > max) max = $1
            if ($1 > limit) {
                print object ": " $0
                failed = 1
            }
        }
        END {
            if (!seen) {
                print object ": missing compiler stack-size metadata"
                exit 1
            }
            printf "%s: %d functions, maximum frame %d bytes (limit %d)\n", object, seen, max, limit
            exit failed
        }
    '
done
