#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Compare native framing and TKIP mixing with the original pinned C functions.
set -eu
archive=$(realpath "${1:?backports archive required}")
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?C compiler required}"
repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
printf '%s  %s\n' 6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454 "$archive" | sha256sum --check --status
work=$(mktemp -d "$scratch/crypto.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/wpa.c > "$work/wpa.c"
tar --zstd -xOf "$archive" backports-7.2/net/mac80211/tkip.c > "$work/tkip.c"
cat > "$work/oracle.c" <<'C'
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __le16;
#define ETH_ALEN 6
#define IEEE80211_FCTL_RETRY 0x0800
#define IEEE80211_FCTL_PM 0x1000
#define IEEE80211_FCTL_MOREDATA 0x2000
#define IEEE80211_FCTL_PROTECTED 0x4000
#define IEEE80211_FCTL_ORDER 0x8000
#define IEEE80211_QOS_CTL_TID_MASK 0x0f
#define IEEE80211_QOS_CTL_A_MSDU_PRESENT 0x80
#define IEEE80211_QOS_CTL_LEN 2
#define IEEE80211_CCMP_PN_LEN 6
#define IEEE80211_GCMP_PN_LEN 6
#define PHASE1_LOOP_COUNT 8
#define TKIP_STATE_PHASE1_DONE 1
#define cpu_to_le16(x) (x)
#define put_unaligned(x, p) memcpy((p), &(x), sizeof(x))
struct ieee80211_hdr {
    __le16 frame_control, duration;
    union { struct { u8 addr1[6], addr2[6], addr3[6]; }; u8 addrs[18]; };
    __le16 seq_ctrl;
    u8 addr4[6];
};
struct sk_buff { u8 *data; };
struct tkip_ctx { u16 p1k[5]; u32 p1k_iv32; int state; };
static bool ieee80211_is_mgmt(u16 fc) { return !(fc & 12); }
static bool ieee80211_has_a4(u16 fc) { return (fc & 0x300) == 0x300; }
static bool ieee80211_is_data_qos(u16 fc) { return (fc & 0x8c) == 0x88; }
static u8 *ieee80211_get_qos_ctl(struct ieee80211_hdr *h) {
    return (u8 *)h + (ieee80211_has_a4(h->frame_control) ? 30 : 24);
}
static void put_unaligned_be16(u16 v, u8 *p) { p[0] = v >> 8; p[1] = v; }
static u16 get_unaligned_le16(const u8 *p) { return p[0] | p[1] << 8; }
static void put_unaligned_le16(u16 v, u8 *p) { p[0] = v; p[1] = v >> 8; }
static u16 swab16(u16 v) { return v >> 8 | v << 8; }
static u16 ror16(u16 v, unsigned int n) { return (v >> n) | (v << (16 - n)); }
C
# Copy exact bodies, including the original Linux table, rather than porting
# reference logic again in a separate implementation.
sed -n '/^static u8 ccmp_gcmp_aad(/,/^}/p; /^static void ccmp_special_blocks(/,/^}/p; /^static void gcmp_special_blocks(/,/^}/p' "$work/wpa.c" >> "$work/oracle.c"
sed -n '/^static const u16 tkip_sbox\[/,/^};/p; /^static u16 tkipS(/,/^}/p; /^static u8 \*write_tkip_iv(/,/^}/p; /^static void tkip_mixing_phase1(/,/^}/p; /^static void tkip_mixing_phase2(/,/^}/p' "$work/tkip.c" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
static int emit(const u8 *aad, const u8 *nonce, size_t nonce_len) {
    u8 len = aad[1];
    if (fwrite(&len, 1, 1, stdout) != 1 ||
        fwrite(aad + 2, 1, len, stdout) != len ||
        fwrite(nonce, 1, nonce_len, stdout) != nonce_len) return 1;
    return 0;
}
int main(void) {
    u8 record[2 + 6 + 16 + 18 + 36];
    while (fread(record, 1, sizeof(record), stdin) == sizeof(record)) {
        bool spp = record[0], translated = record[1];
        u8 *pn = record + 2, *key = pn + 6, *link = key + 16;
        u8 header[36] __attribute__((aligned(2)));
        memcpy(header, link + 18, sizeof(header));
        struct sk_buff skb = { .data = header };
        u8 aad[32] = {0}, ccm[16] = {0}, gcm[16] = {0};
        if (translated) {
            memcpy(aad + 4, link, 18);
            memcpy(ccm + 2, link + 6, 6);
            memcpy(gcm, link + 6, 6);
        }
        ccmp_special_blocks(&skb, pn, ccm, aad, spp, translated);
        if (emit(aad, ccm, sizeof(ccm))) return 1;
        gcmp_special_blocks(&skb, pn, gcm, aad, spp, translated);
        if (emit(aad, gcm, 12)) return 1;
        struct tkip_ctx ctx = {0};
        u32 iv32 = (u32)pn[0] << 24 | (u32)pn[1] << 16 | (u32)pn[2] << 8 | pn[3];
        u16 iv16 = pn[4] << 8 | pn[5];
        u8 seed[16];
        tkip_mixing_phase1(key, &ctx, header + 10, iv32);
        tkip_mixing_phase2(key, &ctx, iv16, seed);
        if (fwrite(seed, 1, sizeof(seed), stdout) != sizeof(seed)) return 1;
    }
    return ferror(stdin) || ferror(stdout) || !feof(stdin);
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=gnu11 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cargo run --locked --offline --quiet --target-dir "$target" -p wireless-mac80211 --example crypto_reference -- "$work/input" > "$work/rust-output"
"$work/oracle" < "$work/input" > "$work/c-output"
require_oracle_evidence "$work/c-output" "$work/rust-output"
cmp "$work/c-output" "$work/rust-output"
echo "Matched 32768 CCMP inputs, 32768 GCMP inputs, and 32768 TKIP key-mixing vectors."
