#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/ranging-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
# Keep the original management header and FTM member; omit unrelated union
# alternatives that require the rest of the kernel's type graph.
awk '
  /^struct ieee80211_mgmt \{/ { header=1 }
  header { print; if (/^\tunion \{/) header=0 }
  /^\t\t\tu8 category;/ { print "\t\tstruct {"; print; getline; print; getline; print }
  /^\t\t\t\t\tu8 follow_up;/ && previous ~ /u8 dialog_token;/ && !ftm_done {
      print "\t\t\t\tstruct {"; print previous; print; member=1; next
  }
  member { print; if (/} __packed ftm;/) {member=0; ftm_done=1; print "\t\t\t};\n\t\t} __packed action;\n\t} u;\n} __packed __aligned(2);"} }
  { previous=$0 }
' "$work/ieee80211.h" > "$work/mgmt.inc"
sed -n '/^struct ieee80211_hdr {/,/^} __packed __aligned(2);/p; /^#define IEEE80211_FCTL_FTYPE[[:space:]]/p; /^#define IEEE80211_FCTL_STYPE[[:space:]]/p; /^#define IEEE80211_FTYPE_MGMT[[:space:]]/p; /^#define IEEE80211_STYPE_ACTION[[:space:]]/p; /^#define IEEE80211_MIN_ACTION_SIZE(/p; /^enum ieee80211_category {/,/^};/p; /^enum ieee80211_pub_actioncode {/,/^};/p; /^static inline bool ieee80211_is_action(/,/^}/p' "$work/ieee80211.h" > "$work/definitions.inc"
sed -n '/^static inline bool ieee80211_is_public_action(/,/^}/p; /^static inline bool ieee80211_is_ftm(/,/^}/p' "$work/ieee80211.h" > "$work/predicates.inc"
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$repo/scripts/reference/ranging_oracle.c" oracle "$@" -std=gnu17 -O2 -Wall -Wextra -Werror -I.
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example ranging_reference < "$work/c-values"
