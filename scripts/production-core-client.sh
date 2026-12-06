#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Isolated actual iw frontend lifecycle exercise. No physical devices or host load.
# Usage: IMAGE MODULE GEN_INIT_CPIO SCRATCH IW CACHE_WRAPPER CC [args...]
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/reference/iw-guest.sh" "$here/reference/production_core_init.c"     'PRODUCTION CORE PASS' 'wireless-redox production test drained' none "$@"
