#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail

[[ $# == 1 && -d $1 ]] || {
    printf 'Usage: %s EXISTING_SCRATCH\n' "$0" >&2
    exit 2
}
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
scratch=$(mktemp -d "$1/ppe-shared-pages.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT

# Compile the same C implementation included by probe_helper.c, rather
# than a copy or a textual extraction. DMA primitives are fixture stubs.
sccache gcc -std=gnu11 -O2 -Wall -Wextra -Werror \
    -c "$root/scripts/reference/ppe-shared-pages-fixture.c" -o "$scratch/fixture.o"
gcc "$scratch/fixture.o" -o "$scratch/fixture"
"$scratch/fixture"
