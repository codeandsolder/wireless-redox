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
work=$(mktemp -d "$scratch/michael-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/michael-mic.c > "$work/michael.c"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
cat > "$work/oracle.c" <<'C'
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
struct ieee80211_hdr {
    u16 frame_control, duration;
    u8 addr1[6], addr2[6], addr3[6];
    u16 seq_ctrl;
    u8 addr4[6];
};
static bool ieee80211_has_a4(u16 fc) { return (fc & 0x300) == 0x300; }
static bool ieee80211_has_tods(u16 fc) { return (fc & 0x100) != 0; }
static bool ieee80211_has_fromds(u16 fc) { return (fc & 0x200) != 0; }
static bool ieee80211_is_data_qos(u16 fc) { return (fc & 0x8c) == 0x88; }
static u8 ieee80211_get_tid(struct ieee80211_hdr *hdr) {
    return ((u8 *)hdr)[ieee80211_has_a4(hdr->frame_control) ? 30 : 24] & 15;
}
static u32 rol32(u32 x, unsigned n) { return (x << n) | (x >> (32-n)); }
static u32 ror32(u32 x, unsigned n) { return (x >> n) | (x << (32-n)); }
static u32 get_unaligned_le16(const u8 *p) { return p[0] | ((u32)p[1]<<8); }
static u32 get_unaligned_le32(const u8 *p) { return get_unaligned_le16(p) | (get_unaligned_le16(p+2)<<16); }
static void put_unaligned_le32(u32 x, u8 *p) { for(unsigned i=0;i<4;i++) p[i]=x>>(8*i); }
C
sed -n '/^static inline u8 \*ieee80211_get_SA(/,/^}/p; /^static inline u8 \*ieee80211_get_DA(/,/^}/p' "$work/ieee80211.h" >> "$work/oracle.c"
sed -n '/^struct michael_mic_ctx {/,/^EXPORT_SYMBOL_GPL(michael_mic);/{ /^EXPORT_SYMBOL_GPL/d; p; }' "$work/michael.c" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
int main(void) {
    union { struct ieee80211_hdr hdr; u8 bytes[36]; } header;
    u8 key[8], length[2], payload[2048], mic[8];
    size_t read;
    while ((read=fread(key,1,8,stdin))!=0) {
        if (read!=8 || fread(header.bytes,1,36,stdin)!=36 || fread(length,1,2,stdin)!=2) return 1;
        size_t count=get_unaligned_le16(length);
        if (count>sizeof(payload) || fread(payload,1,count,stdin)!=count) return 1;
        michael_mic(key,&header.hdr,payload,count,mic);
        if (fwrite(mic,1,8,stdout)!=8) return 1;
    }
    return ferror(stdin) || fflush(stdout)==EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example michael_reference -- "$work/input" > "$work/rust-values"
"$work/oracle" < "$work/input" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 16,384 original C Michael MIC calculations."
