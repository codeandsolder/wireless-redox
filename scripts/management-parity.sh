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
work=$(mktemp -d "$scratch/management-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
cat > "$work/oracle.c" <<'C'
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
typedef uint8_t u8;
typedef uint16_t u16;
struct ieee80211_hdr { u16 frame_control,duration; u8 addr1[6],addr2[6],addr3[6]; u16 seq; };
struct ieee80211_mgmt {
    u16 frame_control,duration; u8 da[6],sa[6],bssid[6]; u16 seq;
    union { struct { u8 category,action_code; } action; } u;
};
struct sk_buff { u8 *data; size_t len; };
#define IEEE80211_MIN_ACTION_SIZE(member) (offsetof(struct ieee80211_mgmt,u.action.member)+1)
static bool ieee80211_is_action(u16 fc) { return (fc & 0xfc)==0xd0; }
static bool ieee80211_is_disassoc(u16 fc) { return (fc & 0xfc)==0xa0; }
static bool ieee80211_is_deauth(u16 fc) { return (fc & 0xfc)==0xc0; }
static bool ieee80211_has_protected(u16 fc) { return (fc & 0x4000)!=0; }
static bool is_multicast_ether_addr(const u8 *addr) { return (addr[0]&1)!=0; }
C
sed -n '/^enum ieee80211_category {/,/^};/p; /^enum ieee80211_pub_actioncode {/,/^};/p; /^static inline bool _ieee80211_is_robust_mgmt_frame(/,/^}/p; /^static inline bool ieee80211_is_public_action(/,/^}/p; /^static inline bool _ieee80211_is_group_privacy_action(/,/^}/p' "$work/ieee80211.h" >> "$work/oracle.c"
printf 'static inline bool\n' >> "$work/oracle.c"
sed -n '/^ieee80211_is_protected_dual_of_public_action(/,/^}/p' "$work/ieee80211.h" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
int main(void) {
    for(unsigned int cat=0;cat<256;cat++){
        for(unsigned int code=0;code<256;code++){
            struct ieee80211_mgmt mgmt={.frame_control=0xd0,.da={255,255,255,255,255,255},.u.action={cat,code}};
            struct sk_buff skb={.data=(u8 *)&mgmt,.len=26};
            u8 result[3]={
                _ieee80211_is_robust_mgmt_frame((struct ieee80211_hdr *)&mgmt),
                _ieee80211_is_group_privacy_action((struct ieee80211_hdr *)&mgmt),
                ieee80211_is_protected_dual_of_public_action(&skb)
            };
            if(fwrite(result,1,sizeof(result),stdout)!=sizeof(result))return 1;
        }
    }
    return fflush(stdout)==EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror -fno-strict-aliasing
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example management_reference > "$work/rust-values"
"$work/oracle" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 65,536 original C management action classifications (three predicates each)."
