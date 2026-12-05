#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: scratch-dir compiler [args...]
set -eu
scratch=$(realpath "${1:?scratch directory required}")
shift
: "${1:?configured compiler command required}"
reference=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
. "$reference/build-oracle.sh"
fixture=$(mktemp -d "$scratch/oracle-coordinates.XXXXXXXX")
trap 'rm -rf -- "$fixture"' EXIT HUP INT TERM
mkdir -p "$fixture/source tree" "$fixture/first" "$fixture/second/deeper"
cat > "$fixture/source tree/source.c" <<'C'
#include <stdio.h>
#include "value.h"
int main(void) { return printf("%s:%d\n", __FILE__, VALUE) < 0; }
C
for directory in "$fixture/first" "$fixture/second/deeper"; do
    printf '#define VALUE 742805\n' > "$directory/value.h"
    compile_oracle "$directory" "$fixture/source tree/source.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -I.
    link_oracle "$directory" oracle "$@"
    test "$("$directory/oracle")" = 'source.c:742805'
done
cmp "$fixture/first/oracle.o" "$fixture/second/deeper/oracle.o"
printf 'Stable oracle source coordinates and byte-identical objects verified.\n'
