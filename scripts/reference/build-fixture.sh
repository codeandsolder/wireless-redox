#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Preserve the source basename and generated includes, but compile and link
# in the private work directory. Random scratch and checkout paths must not
# enter the compiler's observable source names or the cache fingerprint.
compile_fixture() (
    fixture_work=$1 fixture_source=$2 fixture_output=$3
    shift 3
    fixture_name=${fixture_source##*/}
    if [ "$fixture_source" != "$fixture_work/$fixture_name" ]; then
        cp -- "$fixture_source" "$fixture_work/$fixture_name" || exit
    fi
    cd "$fixture_work" || exit
    "$@" -c "$fixture_name" -o "$fixture_output.o"
)

link_fixture() (
    fixture_work=$1 fixture_output=$2
    shift 2
    cd "$fixture_work" || exit
    "$@" "$fixture_output.o" -o "$fixture_output"
)
