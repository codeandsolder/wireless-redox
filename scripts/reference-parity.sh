#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Compare the native Rust implementation to functions extracted verbatim from
# the pinned backports archive. Usage: archive scratch-dir target-dir compiler [args...].
set -eu
archive=$(realpath "${1:?backports-7.2.tar.zst required}")
printf "%s  %s\n" "6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454" "$archive" | sha256sum --check --status
scratch=$(realpath "${2:?scratch directory required}")
target=$(realpath -m "${3:?Cargo target directory required}")
shift 3
: "${1:?configured compiler command required}"
repo=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "$scratch/reference-parity.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
tar --zstd -xOf "$archive" backports-7.2/net/wireless/util.c > "$work/util.c"
tar --zstd -xOf "$archive" backports-7.2/include/linux/ieee80211.h > "$work/ieee80211.h"
cat > "$work/oracle.c" <<'C'
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
typedef uint16_t u16;
typedef uint16_t __le16;
typedef uint32_t u32;
#ifndef __attribute_const__
#define __attribute_const__
#endif
#define cpu_to_le16(x) (x)
#define IEEE80211_SN_MASK 0x0fff
#define IEEE80211_SN_MODULO 4096
#define IEEE80211_QOS_CTL_LEN 2
#define IEEE80211_HT_CTL_LEN 4
#define MHZ_TO_KHZ(x) ((x) * 1000)
enum nl80211_band {
    NL80211_BAND_2GHZ, NL80211_BAND_5GHZ, NL80211_BAND_6GHZ,
    NL80211_BAND_60GHZ, NL80211_BAND_S1GHZ, NL80211_BAND_LC
};
static bool ieee80211_is_ext(__le16 fc) { return (fc & 0x000c) == 0x000c; }
static bool ieee80211_is_data(__le16 fc) { return (fc & 0x000c) == 0x0008; }
static bool ieee80211_is_mgmt(__le16 fc) { return (fc & 0x000c) == 0; }
static bool ieee80211_is_ctl(__le16 fc) { return (fc & 0x000c) == 4; }
static bool ieee80211_has_a4(__le16 fc) { return (fc & 0x0300) == 0x0300; }
static bool ieee80211_has_order(__le16 fc) { return (fc & 0x8000) != 0; }
static bool ieee80211_is_data_qos(__le16 fc) { return (fc & 0x008c) == 0x0088; }
C
# Extract exact function bodies, excluding the kernel's EXPORT_SYMBOL lines.
sed -n '/^unsigned int __attribute_const__ ieee80211_hdrlen(/,/^}/p' "$work/util.c" >> "$work/oracle.c"
sed -n '/^u32 ieee80211_channel_to_freq_khz(/,/^}/p' "$work/util.c" >> "$work/oracle.c"
sed -n '/^static inline bool ieee80211_sn_less(/,/^}/p; /^static inline bool ieee80211_sn_less_eq(/,/^}/p' "$work/ieee80211.h" >> "$work/oracle.c"
cat >> "$work/oracle.c" <<'C'
int main(void) {
    for (unsigned raw = 0; raw <= UINT16_MAX; ++raw)
        printf("%u\n", ieee80211_hdrlen((u16)raw));
    for (unsigned band = 0; band < 6; ++band)
        for (unsigned n = 0; n <= UINT16_MAX; ++n)
            printf("%u\n", ieee80211_channel_to_freq_khz((int)n, (enum nl80211_band)band));
    for (unsigned a = 0; a < 4096; ++a)
        for (unsigned b = 0; b < 4096; ++b)
            if (putchar(ieee80211_sn_less((u16)a, (u16)b) |
                        (ieee80211_sn_less_eq((u16)a, (u16)b) << 1)) == EOF)
                return 1;
    return fflush(stdout) == EOF;
}
C
. "$repo/scripts/reference/build-oracle.sh"
compile_oracle "$work" "$work/oracle.c" oracle "$@" -std=c17 -O2 -Wall -Wextra -Werror
link_oracle "$work" oracle "$@"
"$work/oracle" > "$work/c-values"
cd "$repo"
cargo run --quiet --locked --offline --target-dir "$target" -p wireless-ieee80211 --example reference_values > "$work/rust-values"
require_oracle_evidence "$work/c-values" "$work/rust-values"
cmp "$work/c-values" "$work/rust-values"
echo "Matched 65,536 header lengths, 393,216 channel mappings, and 16,777,216 sequence comparison pairs (two predicates each)."
