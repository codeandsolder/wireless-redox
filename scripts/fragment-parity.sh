#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Compare original ath12k PN extraction and consecutive-PN fragment admission.
set -eu
archive=$(realpath "${1:?backports archive required}")
printf '%s  %s\n' '6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454' "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/fragment-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
root=backports-7.2/drivers/net/wireless/ath/ath12k
for path in dp_rx.c wifi7/dp_rx.c hal.h; do
    tar --zstd -xOf "$archive" "$root/$path" > "$work/$(printf '%s' "$path" | tr / _)"
done
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
cat > "$work/oracle.c" <<'C'
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <inttypes.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __le16;
typedef uint32_t u32;
typedef uint64_t u64;
#ifndef __attribute_const__
#define __attribute_const__
#endif
#define cpu_to_le16(x) (x)
#define IEEE80211_QOS_CTL_LEN 2
#define IEEE80211_HT_CTL_LEN 4
static bool ieee80211_is_ext(__le16 fc) { return (fc & 0x000c) == 0x000c; }
static bool ieee80211_is_data(__le16 fc) { return (fc & 0x000c) == 0x0008; }
static bool ieee80211_is_mgmt(__le16 fc) { return (fc & 0x000c) == 0x0000; }
static bool ieee80211_is_ctl(__le16 fc) { return (fc & 0x000c) == 0x0004; }
static bool ieee80211_has_a4(__le16 fc) { return (fc & 0x0300) == 0x0300; }
static bool ieee80211_has_order(__le16 fc) { return (fc & 0x8000) != 0; }
static bool ieee80211_is_data_qos(__le16 fc) { return (fc & 0x008c) == 0x0088; }
struct ieee80211_hdr { __le16 frame_control; };
struct ath12k_hal { u32 hal_desc_sz; };
struct ath12k_base { struct ath12k_hal hal; };
struct ath12k_dp { struct ath12k_base *ab; };
struct ath12k_pdev_dp { struct ath12k_dp *dp; };
struct sk_buff { u8 *data; struct sk_buff *next; };
struct sk_buff_head { struct sk_buff *first; };
struct ath12k_dp_rx_tid { struct sk_buff_head rx_frags; };
#define skb_peek(q) ((q)->first)
#define skb_queue_walk(q, skb) for ((skb)=(q)->first; (skb); (skb)=(skb)->next)
C
sed -n '/^unsigned int __attribute_const__ ieee80211_hdrlen(/,/^}/p' "$work/util.c" >> "$work/oracle.c"
sed -n '/^enum hal_encrypt_type {/,/^};/p' "$work/hal.h" >> "$work/oracle.c"
sed -n '/^u64 ath12k_dp_rx_h_get_pn(/,/^}/p' "$work/dp_rx.c" >> "$work/oracle.c"
printf 'static bool\n' >> "$work/oracle.c"
sed -n '/^ath12k_wifi7_dp_rx_h_defrag_validate_incr_pn(/,/^}/p' "$work/wifi7_dp_rx.c" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
static void make_frame(u8 *data, u16 fc, u64 pn) {
    memcpy(data + 128, &fc, sizeof(fc));
    u8 *iv = data + 128 + ieee80211_hdrlen(fc);
    iv[0] = pn; iv[1] = pn >> 8; iv[2] = 0; iv[3] = 0x20;
    iv[4] = pn >> 16; iv[5] = pn >> 24; iv[6] = pn >> 32; iv[7] = pn >> 40;
}
int main(void) {
    struct ath12k_base base = { .hal = { .hal_desc_sz = 128 } };
    struct ath12k_dp dp = { .ab = &base };
    struct ath12k_pdev_dp pdev = { .dp = &dp };
    unsigned shape, count, cipher;
    uint64_t pn;
    while (scanf("%u %u %u", &shape, &count, &cipher) == 3) {
        if (count < 2 || count > 16 || cipher > 3) return 1;
        u8 data[16][180] = {{0}};
        struct sk_buff skb[16] = {{0}};
        for (unsigned i = 0; i < count; ++i) {
            if (scanf("%" SCNu64, &pn) != 1) return 1;
            make_frame(data[i], (u16)(0x4088 | shape), pn);
            skb[i].data = data[i];
            skb[i].next = i + 1 == count ? NULL : &skb[i + 1];
            printf("%" PRIu64 " ", ath12k_dp_rx_h_get_pn(&dp, &skb[i]));
        }
        const enum hal_encrypt_type ciphers[] = {
            HAL_ENCRYPT_TYPE_CCMP_128, HAL_ENCRYPT_TYPE_CCMP_256,
            HAL_ENCRYPT_TYPE_GCMP_128, HAL_ENCRYPT_TYPE_AES_GCMP_256
        };
        struct ath12k_dp_rx_tid tid = { .rx_frags = { .first = skb } };
        printf("%d\n", ath12k_wifi7_dp_rx_h_defrag_validate_incr_pn(&pdev, &tid, ciphers[cipher]));
    }
    return ferror(stdin) || fflush(stdout) == EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-mac80211 --example fragment_reference -- "$work/input" > "$work/rust-values"
"$work/oracle" < "$work/input" > "$work/c-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 65,536 fragment sequences against original ath12k PN extraction and replay admission."
