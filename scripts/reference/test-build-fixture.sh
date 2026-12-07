#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
shift
: "${1:?configured compiler command required}"
reference=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$reference/build-fixture.sh"
fixture=$(mktemp -d "$scratch/fixture-coordinates.XXXXXXXX")
trap 'rm -rf -- "$fixture"' EXIT HUP INT TERM
mkdir -p "$fixture/source tree" "$fixture/first" "$fixture/second/deeper"
cat > "$fixture/source tree/source.c" <<'C'
#include <stdio.h>
#include "value.h"
int main(void) { return printf("%s:%d\n", __FILE__, VALUE) < 0; }
C
for directory in "$fixture/first" "$fixture/second/deeper"; do
    printf '#define VALUE 742805\n' > "$directory/value.h"
    compile_fixture "$directory" "$fixture/source tree/source.c" fixture-bin "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
    link_fixture "$directory" fixture-bin "$@"
    test "$("$directory/fixture-bin")" = 'source.c:742805'
done
cmp "$fixture/first/fixture-bin.o" "$fixture/second/deeper/fixture-bin.o"
printf 'Stable fixture source coordinates and byte-identical objects verified.\n'
