/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile the original backports helpers, not a second implementation. */
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint16_t __be16;
typedef uint16_t __le16;
#define ETH_ALEN 6
#define ETH_P_AARP 0x80f3
#define ETH_P_IPX 0x8137
#define MESH_FLAGS_AE 3
#define MESH_FLAGS_AE_A4 1
#define MESH_FLAGS_AE_A5_A6 2
#define le16_to_cpu(x) le16toh(x)
#define be16_to_cpu(x) be16toh(x)

static const u8 rfc1042_header[6] = {0xaa,0xaa,3,0,0,0};
static const u8 bridge_tunnel_header[6] = {0xaa,0xaa,3,0,0,0xf8};
static bool ether_addr_equal(const void *left, const void *right)
{
    return memcmp(left, right, ETH_ALEN) == 0;
}

#include "msdu_helpers.inc"

int main(void)
{
    const u8 bad_header[6] = {0xaa,0xaa,3,0,0,1};
    const u8 *const prefixes[] = {rfc1042_header, bridge_tunnel_header, bad_header};
    for (unsigned int p = 0; p < 3; p++) {
        for (unsigned int proto = 0; proto <= UINT16_MAX; proto++) {
            _Alignas(2) u8 bytes[8];
            __be16 output = 0;
            memcpy(bytes, prefixes[p], ETH_ALEN);
            bytes[6] = (u8)(proto >> 8);
            bytes[7] = (u8)proto;
            bool matched = ieee80211_get_8023_tunnel_proto(bytes, &output);
            printf("%u %u\n", matched ? 1u : 0u, (unsigned int)ntohs(output));
        }
    }

    /* Mode 3 is reserved and deliberately rejected by the Rust parser. */
    for (unsigned int flags = 0; flags <= UINT8_MAX; flags++) {
        if ((flags & MESH_FLAGS_AE) != 3)
            printf("%u\n", __ieee80211_get_mesh_hdrlen((u8)flags));
    }

    /* The original helper returns u16. Exclude its overflow domain and
     * malformed included-length mesh headers from the parity comparison;
     * Rust tests the overflow domain separately with checked usize geometry.
     */
    for (unsigned int layout = 0; layout <= 2; layout++) {
        for (unsigned int flags = 0; flags < 3; flags++) {
            unsigned int mesh = __ieee80211_get_mesh_hdrlen((u8)flags);
            unsigned int start = layout == 0 ? mesh : 0;
            unsigned int end = layout == 0 ? UINT16_MAX : UINT16_MAX - mesh;
            for (unsigned int raw = start; raw <= end; raw++) {
                u16 field = layout == 2 ? htole16((u16)raw) : htons((u16)raw);
                printf("%u\n", (unsigned int)ieee80211_amsdu_subframe_length(&field, (u8)flags, (u8)layout));
            }
        }
    }
    return ferror(stdout) ? 1 : 0;
}
