#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Usage: IMAGE MODULE GEN_INIT_CPIO SCRATCH IW IP CACHE_WRAPPER CC [args...]
set -eu
image=${1:?kernel image}
module=${2:?native netdev module}
gen_cpio=${3:?gen_init_cpio}
scratch=${4:?scratch}
iw=${5:?iw executable}
ip=${6:?ip executable}
shift 6
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec "$here/reference/iw-guest.sh" "$here/reference/native_netdev_init.c" \
    'NATIVE NETDEV CLIENT PASS' 'wireless-redox native netdev test drained' "$ip" \
    "$image" "$module" "$gen_cpio" "$scratch" "$iw" "$@"
