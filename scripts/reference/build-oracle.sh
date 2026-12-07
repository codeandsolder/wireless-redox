#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Preserve the source basename and generated includes, but compile and link
# in the private work directory. Random scratch and checkout paths must not
# enter the compiler's observable source names or the cache fingerprint.
compile_oracle() (
    oracle_work=$1 oracle_source=$2 oracle_output=$3
    shift 3
    oracle_name=${oracle_source##*/}
    if [ "$oracle_source" != "$oracle_work/$oracle_name" ]; then
        cp -- "$oracle_source" "$oracle_work/$oracle_name" || exit
    fi
    cd "$oracle_work" || exit
    "$@" -c "$oracle_name" -o "$oracle_output.o"
)

link_oracle() (
    oracle_work=$1 oracle_output=$2
    shift 2
    cd "$oracle_work" || exit
    "$@" "$oracle_output.o" -o "$oracle_output"
)

# A byte-for-byte match is evidence only when the oracle actually emitted
# observations. In particular, a shared empty input can make both outputs empty.
require_oracle_evidence() {
    if [ "$#" -eq 0 ]; then
        printf "No oracle evidence paths supplied\n" >&2
        return 1
    fi
    for evidence do
        if [ ! -f "$evidence" ] || [ ! -s "$evidence" ]; then
            printf 'Missing or empty oracle evidence: %s\n' "$evidence" >&2
            return 1
        fi
    done
}

# Compare complete, nonempty transcripts without suppressing cmp diagnostics.
compare_oracle_evidence() {
    if [ "$#" -ne 2 ]; then
        printf "Exactly two oracle transcripts required\n" >&2
        return 1
    fi
    require_oracle_evidence "$@" && cmp "$@"
}
