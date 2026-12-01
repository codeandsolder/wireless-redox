/* SPDX-License-Identifier: GPL-2.0-only */
/* Compile the original SRNG cursor and Wi-Fi7 REO constructor bodies. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef u32 __le32;
typedef u64 __le64;
#define __packed __attribute__((packed))
#define BIT(x) (UINT32_C(1) << (x))
#define GENMASK(high, low) ((UINT32_MAX >> (31 - (high))) & (UINT32_MAX << (low)))
#define le32_encode_bits(v, m) htole32(((u32)(v) << __builtin_ctz(m)) & (m))
#define le64_encode_bits(v, m) htole64(((u64)(v) << __builtin_ctzll(m)) & (m))
#define le32_get_bits(v, m) ((le32toh(v) & (m)) >> __builtin_ctz(m))
#define u32_get_bits(v, m) (((v) & (m)) >> __builtin_ctz(m))
#define cpu_to_le32(v) htole32(v)
#define ffz(v) __builtin_ctz(~(unsigned int)(v))
#define memset_startat(obj, val, field) memset((u8 *)(obj) + offsetof(__typeof__(*(obj)), field), (val), sizeof(*(obj)) - offsetof(__typeof__(*(obj)), field))
#define lockdep_assert_held(x) ((void)(x))
#define EXPORT_SYMBOL(x)

#include "srng_reo_definitions.inc"

struct ath12k_base { int unused; };
struct hal_srng {
    u32 *ring_base_vaddr, ring_size, entry_size;
    int lock;
    union {
        struct { u32 hp, cached_tp, reap_hp, *tp_addr; } src_ring;
        struct { u32 tp, cached_hp, *hp_addr; } dst_ring;
    } u;
};
struct hal_ops { void *(*reo_cmd_enc_tlv_hdr)(void *, u64, u64); };
struct ath12k_hal {
    struct hal_ops *ops;
    unsigned int avail_blk_resource;
    unsigned int current_blk_index;
};

/* Only the queue address is consumed by the original setup helper. */
struct ath12k_dp_rx_tid { struct { u64 paddr_aligned; } qbuf; };
enum set_key_cmd { SET_KEY, DISABLE_KEY };
#define WLAN_CIPHER_SUITE_TKIP 0x000fac02
#define WLAN_CIPHER_SUITE_CCMP 0x000fac04
#define WLAN_CIPHER_SUITE_CCMP_256 0x000fac0a
#define WLAN_CIPHER_SUITE_GCMP 0x000fac08
#define WLAN_CIPHER_SUITE_GCMP_256 0x000fac09
#define lower_32_bits(v) ((u32)(v))
#define upper_32_bits(v) ((u32)((u64)(v)>>32))
#include "srng_reo_helpers.inc"

static u32 random_word(u32 *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    return *state;
}
static u32 distance(u32 from, u32 to, u32 size)
{
    return (to + size - from) % size;
}
static u32 slot(void *desc, u32 *base, u32 stride)
{
    return desc ? (u32)((u32 *)desc - base) / stride : UINT32_MAX;
}
static int ring_trace(u32 entries, u32 stride)
{
    u32 storage[256 * 16] = {0};
    u32 source_remote = 0, dest_remote = 0;
    struct ath12k_base ab = {0};
    struct hal_srng src = {
        .ring_base_vaddr = storage, .ring_size = entries * stride, .entry_size = stride,
        .u.src_ring.tp_addr = &source_remote,
    };
    struct hal_srng dst = {
        .ring_base_vaddr = storage, .ring_size = entries * stride, .entry_size = stride,
        .u.dst_ring.hp_addr = &dest_remote,
    };
    u32 random = UINT32_C(0xa41f6c2b) ^ entries ^ (stride << 16);
    for (unsigned int step = 0; step < 128; step++) {
        u32 occupied = distance(source_remote / stride, src.u.src_ring.hp / stride, entries);
        u32 consumed = random_word(&random) % (occupied + 1);
        source_remote = (source_remote + consumed * stride) % src.ring_size;
        int free = ath12k_hal_srng_src_num_free(&ab, &src, true);
        u32 peek = slot(ath12k_hal_srng_src_peek(&ab, &src), storage, stride);
        u32 requested = random_word(&random) % 8;
        u32 staged = 0;
        for (; staged < requested; staged++)
            if (!ath12k_hal_srng_src_get_next_entry(&ab, &src))
                break;
        u32 available = distance(dst.u.dst_ring.tp / stride, dest_remote / stride, entries);
        u32 produced = random_word(&random) % (entries - available);
        dest_remote = (dest_remote + produced * stride) % dst.ring_size;
        int ready = ath12k_hal_srng_dst_num_free(&ab, &dst, true);
        u32 next = slot(ath12k_hal_srng_dst_peek(&ab, &dst), storage, stride);
        requested = random_word(&random) % 8;
        u32 read = 0;
        for (; read < requested; read++)
            if (!ath12k_hal_srng_dst_get_next_entry(&ab, &dst))
                break;
        if (printf("%d %u %u %u %d %u %u %u\n", free, peek, staged, src.u.src_ring.hp,
                   ready, next, read, dst.u.dst_ring.tp) < 0)
            return 1;
    }
    return 0;
}

static int command_trace(void)
{
    struct hal_ops ops = {.reo_cmd_enc_tlv_hdr = ath12k_hal_encode_tlv64_hdr};
    struct ath12k_hal hal = {.ops = &ops};
    for (u32 number = 1; number <= 256; number++)
        for (u32 high = 0; high < 256; high++)
            for (unsigned int test = 0; test < 10; test++) {
                _Alignas(8) u8 entry[48] = {0};
                struct hal_tlv_64_hdr *tlv = (struct hal_tlv_64_hdr *)entry;
                struct hal_reo_cmd_hdr *header = (struct hal_reo_cmd_hdr *)tlv->value;
                struct ath12k_hal_reo_cmd command = {
                    .addr_lo = UINT32_C(0x12340000) | (number << 7),
                    .addr_hi = (u8)high,
                };
                header->info0 = le32_encode_bits(number, HAL_REO_CMD_HDR_INFO0_CMD_NUMBER);
                int result;
                if (test < 4) {
                    if (test & 1) command.flag |= HAL_REO_CMD_FLG_NEED_STATUS;
                    if (test & 2) command.flag |= HAL_REO_CMD_FLG_STATS_CLEAR;
                    result = ath12k_wifi7_hal_reo_cmd_queue_stats(&hal, entry, &command);
                } else if (test == 4) {
                    /* Wave 7 patch 746's delete valid-bit workaround. */
                    command.flag = HAL_REO_CMD_FLG_NEED_STATUS;
                    command.upd0 = HAL_REO_CMD_UPD0_VLD;
                    command.upd1 = HAL_REO_CMD_UPD1_VLD;
                    result = ath12k_wifi7_hal_reo_cmd_update_rx_queue(&hal, entry, &command);
                } else if (test < 8) {
                    /* Patch 748: extension line, non-QoS base, QoS base. */
                    command.flag = HAL_REO_CMD_FLG_NEED_STATUS;
                    if (test >= 6) command.flag |= HAL_REO_CMD_FLG_FLUSH_FWD_ALL_MPDUS;
                    if (test == 7) command.flag |= HAL_REO_CMD_FLG_FLUSH_QUEUE_1K_DESC;
                    result = ath12k_wifi7_hal_reo_cmd_flush_cache(&hal, entry, &command);
                } else {
                    struct ath12k_dp_rx_tid tid = {.qbuf.paddr_aligned = ((u64)high<<32)|command.addr_lo};
                    const u32 ciphers[] = {WLAN_CIPHER_SUITE_TKIP,WLAN_CIPHER_SUITE_CCMP,WLAN_CIPHER_SUITE_CCMP_256,WLAN_CIPHER_SUITE_GCMP,WLAN_CIPHER_SUITE_GCMP_256};
                    ath12k_wifi7_dp_setup_pn_check_reo_cmd(&command,&tid,ciphers[number%5],test==8?SET_KEY:DISABLE_KEY);
                    result = ath12k_wifi7_hal_reo_cmd_update_rx_queue(&hal,entry,&command);
                }
                if (result != (int)number || fwrite(entry, 1, sizeof(entry), stdout) != sizeof(entry))
                    return 1;
            }
    return 0;
}
int main(int argc, char **argv)
{
    if (argc != 2) return 1;
    if (!strcmp(argv[1], "commands"))
        return command_trace();
    if (strcmp(argv[1], "rings")) return 1;
    for (u32 entries = 2; entries <= 64; entries++)
        for (u32 stride = 1; stride <= 16; stride++)
            if (ring_trace(entries, stride)) return 1;
    const u32 larger[] = {127, 128, 255, 256};
    for (size_t i = 0; i < sizeof(larger)/sizeof(larger[0]); i++)
        for (u32 stride = 1; stride <= 16; stride++)
            if (ring_trace(larger[i], stride)) return 1;
    return ferror(stdout) ? 1 : 0;
}
