#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Host verifier builds stay in the caller's private, disposable scratch.
set -eu
scratch=$(realpath -e "$1")
tool=$2
shift 2
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
cd "$scripts/wave7-package-tools"
exec cargo run --locked --quiet --target-dir "$scratch/wave7-tools" --bin "$tool" -- "$@"
