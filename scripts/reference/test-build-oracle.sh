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

# Parity cannot pass with no observations, even if both files compare equal.
: > "$fixture/empty"
printf '%s\n' 'observation' > "$fixture/evidence"
require_oracle_evidence "$fixture/evidence"
require_oracle_evidence "$fixture/evidence" "$fixture/evidence"
for invalid in "$fixture/empty" "$fixture/missing" "$fixture/first"; do
    if require_oracle_evidence "$invalid" 2>/dev/null; then
        printf 'Accepted absent evidence: %s\n' "$invalid" >&2
        exit 1
    fi
    if require_oracle_evidence "$fixture/evidence" "$invalid" 2>/dev/null ||
        require_oracle_evidence "$invalid" "$fixture/evidence" 2>/dev/null; then
        printf 'Accepted incomplete comparison: %s\n' "$invalid" >&2
        exit 1
    fi
done
if require_oracle_evidence "$fixture/empty" "$fixture/empty" 2>/dev/null; then
    printf 'Accepted vacuous comparison\n' >&2
    exit 1
fi
printf 'Nonempty oracle evidence contract verified.\n'
if require_oracle_evidence 2>/dev/null; then
    printf 'Accepted absent evidence paths\n' >&2
    exit 1
fi
printf '%s\n' 'different observation' > "$fixture/different"
cp "$fixture/evidence" "$fixture/match"
compare_oracle_evidence "$fixture/evidence" "$fixture/match"
for invalid in "$fixture/empty" "$fixture/missing" "$fixture/different"; do
    if compare_oracle_evidence "$fixture/evidence" "$invalid" >/dev/null 2>&1 ||
        compare_oracle_evidence "$invalid" "$fixture/evidence" >/dev/null 2>&1; then
        printf 'Accepted invalid comparison: %s\n' "$invalid" >&2
        exit 1
    fi
done
if compare_oracle_evidence "$fixture/empty" "$fixture/empty" 2>/dev/null; then
    printf 'Accepted two empty transcripts\n' >&2
    exit 1
fi
printf 'Nonempty matching observations accepted; missing, empty and mismatched observations rejected.\n'
if compare_oracle_evidence "$fixture/evidence" </dev/null >/dev/null 2>&1 ||
    compare_oracle_evidence "$fixture/evidence" "$fixture/evidence" "$fixture/evidence" >/dev/null 2>&1; then
    printf 'Accepted incorrect comparison arity\n' >&2
    exit 1
fi
