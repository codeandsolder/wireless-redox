// SPDX-License-Identifier: GPL-2.0-only
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint32_t __le32;
#define le32_to_cpu(x) (x)
#define le32_to_cpup(x) (*(x))
#define ALIGN(x, n) (((x) + (n) - 1) & ~((n) - 1))
#define ATH12K_QMI_BDF_EXT_STR_LENGTH 32
#define ATH12K_BOARD_ID_DEFAULT 0xff
#define ATH12K_BDF_SEARCH_BUS_AND_BOARD 1
#define ATH12K_DBG_BOOT 0
#define scnprintf snprintf
#define IS_ERR(x) ((x) == NULL)
#define PTR_ERR(x) (-ENOENT)
#define __set_bit(bit, bitmap) ((bitmap)[0] |= 1ul << (bit))
#include "firmware_types.inc"

struct firmware {
    size_t size;
    const u8 *data;
};
struct ath12k_base {
    struct {
        struct {
            unsigned chip_id, board_id;
            char bdf_ext[32];
        } target;
    } qmi;
    struct {
        unsigned bdf_search, vendor, device, subsystem_vendor, subsystem_device;
    } id;
    struct { unsigned bus; } hif;
    struct {
        const struct firmware *fw;
        unsigned long fw_features[1];
        bool fw_features_valid;
        const u8 *amss_data, *m3_data, *amss_dualmac_data, *aux_uc_data;
        size_t amss_len, m3_len, amss_dualmac_len, aux_uc_len;
    } fw;
};
struct ath12k_board_data {
    const struct firmware *fw;
    const void *data;
    size_t len;
};
static struct firmware fixture;
static const char *ath12k_bus_str(unsigned bus)
{
    (void)bus;
    return "ahb";
}
static const struct firmware *ath12k_core_firmware_request(struct ath12k_base *ab, const char *file)
{
    (void)ab;
    (void)file;
    return &fixture;
}
static void ath12k_core_free_bdf(struct ath12k_base *ab, struct ath12k_board_data *bd)
{
    (void)ab;
    memset(bd, 0, sizeof(*bd));
}
static void ath12k_core_create_firmware_path(struct ath12k_base *ab, const char *name, void *path, size_t length)
{
    (void)ab;
    snprintf(path, length, "%s", name);
}
static void release_firmware(const struct firmware *fw) { (void)fw; }
#define ath12k_dbg(ab, level, ...) do { (void)(ab); (void)(level); if (0) fprintf(stderr, __VA_ARGS__); } while (0)
#define ath12k_err(ab, ...) do { (void)(ab); if (0) fprintf(stderr, __VA_ARGS__); } while (0)
#define ath12k_warn ath12k_err
#define ath12k_dbg_dump(ab, level, title, prefix, data, len) do { (void)(ab); (void)(level); (void)(title); (void)(prefix); (void)(data); (void)(len); } while (0)
#include "board_helpers.inc"
#include "manifest_helpers.inc"

struct buffer {
    u8 bytes[2048];
    size_t len;
};

static void append(struct buffer *buf, const void *data, size_t length)
{
    assert(length <= sizeof(buf->bytes) - buf->len);
    memcpy(buf->bytes + buf->len, data, length);
    buf->len += length;
}
static void align_buffer(struct buffer *buf)
{
    const u8 padding[4] = {0, 0, 0, 0};
    append(buf, padding, ALIGN(buf->len, 4) - buf->len);
}
static void element(struct buffer *buf, u32 id, const void *data, size_t length)
{
    u32 header[2] = {id, (u32)length};
    append(buf, header, sizeof(header));
    append(buf, data, length);
    align_buffer(buf);
}
static void begin(struct buffer *buf, const char *magic)
{
    buf->len = 0;
    append(buf, magic, strlen(magic) + 1);
    align_buffer(buf);
}
static void record(struct buffer *buf, u32 namespace, const char *name, unsigned sample)
{
    struct buffer nested = {0};
    u8 payload[37];
    size_t count = 1 + sample % sizeof(payload);
    for (size_t i = 0; i < count; ++i)
        payload[i] = (u8)(i + sample);
    element(&nested, 0, "alias", 5);
    element(&nested, 0, name, strlen(name));
    element(&nested, 9, "unknown", 7);
    element(&nested, 1, payload, count);
    element(buf, namespace, nested.bytes, nested.len);
}
static void put32(FILE *file, u32 value)
{
    assert(fwrite(&value, sizeof(value), 1, file) == 1);
}
static void put(FILE *file, const void *data, size_t length)
{
    assert(fwrite(data, 1, length, file) == length);
}

static void board_case(FILE *input, unsigned sample)
{
    struct ath12k_base ab = {0};
    struct ath12k_board_data bd = {0};
    struct buffer buf;
    char exact[200], fallback[200];
    unsigned ns = sample % 2;
    ab.qmi.target.chip_id = sample * 0x1010101u;
    ab.qmi.target.board_id = 1 + sample % 254;
    if (sample & 4)
        snprintf(ab.qmi.target.bdf_ext, sizeof(ab.qmi.target.bdf_ext), "wave-%u", sample);
    __ath12k_core_create_board_name(&ab, exact, sizeof(exact), true, false, false);
    __ath12k_core_create_board_name(&ab, fallback, sizeof(fallback), false, ns == 1, true);
    begin(&buf, ATH12K_BOARD_MAGIC);
    element(&buf, 42, "unknown", 7);
    record(&buf, ns ^ 1, exact, sample + 1);
    if (sample & 2)
        record(&buf, ns, fallback, sample + 2);
    record(&buf, ns, "not-a-match", sample + 3);
    if (sample & 8)
        record(&buf, ns, exact, sample + 4);
    fixture = (struct firmware){buf.len, buf.bytes};
    unsigned match = 1;
    int ret = ath12k_core_fetch_board_data_api_n(&ab, &bd, exact, ns, 0, 1);
    if (ret) {
        match = 2;
        ret = ath12k_core_fetch_board_data_api_n(&ab, &bd, fallback, ns, 0, 1);
    }
    if (ret)
        match = 0;
    printf("%s|%s|%u %zu %zu\n", exact, fallback, match,
           match ? (size_t)((const u8 *)bd.data - buf.bytes) : 0,
           match ? bd.len : 0);
    put32(input, ab.qmi.target.chip_id);
    put32(input, ab.qmi.target.board_id);
    put32(input, ns);
    put32(input, (u32)strlen(ab.qmi.target.bdf_ext));
    put(input, ab.qmi.target.bdf_ext, strlen(ab.qmi.target.bdf_ext));
    put32(input, (u32)buf.len);
    put(input, buf.bytes, buf.len);
}
static void image(const struct buffer *buf, const u8 *ptr, size_t len)
{
    printf(" %zu %zu", ptr ? (size_t)(ptr - buf->bytes) : 0, len);
}
static void manifest_case(FILE *input, unsigned sample)
{
    struct ath12k_base ab = {0};
    struct buffer buf;
    begin(&buf, ATH12K_FIRMWARE_MAGIC);
    u32 timestamp = sample;
    element(&buf, 0, &timestamp, sizeof(timestamp));
    if (sample & 1) {
        u8 flags[2] = {(u8)(sample >> 1), 0x55};
        element(&buf, 1, flags, sizeof(flags));
    }
    if (sample & 8) {
        u8 flags = (u8)(sample >> 4);
        element(&buf, 1, &flags, sizeof(flags));
    }
    for (u32 id = 2; id <= 5; ++id) {
        u8 data[13];
        if (sample & (1u << (id + 3))) {
            memset(data, (int)id, sizeof(data));
            element(&buf, id, data, 1 + sample % sizeof(data));
        }
    }
    element(&buf, 42, "unknown", 7);
    fixture = (struct firmware){buf.len, buf.bytes};
    assert(ath12k_fw_request_firmware_api_n(&ab, "firmware-2.bin") == 0);
    printf("%u %lu", (unsigned)ab.fw.fw_features_valid, ab.fw.fw_features[0]);
    image(&buf, ab.fw.amss_data, ab.fw.amss_len);
    image(&buf, ab.fw.m3_data, ab.fw.m3_len);
    image(&buf, ab.fw.amss_dualmac_data, ab.fw.amss_dualmac_len);
    image(&buf, ab.fw.aux_uc_data, ab.fw.aux_uc_len);
    putchar('\n');
    put32(input, (u32)buf.len);
    put(input, buf.bytes, buf.len);
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return EXIT_FAILURE;
    FILE *input = fopen(argv[1], "wb");
    if (!input)
        return EXIT_FAILURE;
    for (unsigned sample = 0; sample < 4096; ++sample)
        board_case(input, sample);
    for (unsigned sample = 0; sample < 2048; ++sample)
        manifest_case(input, sample);
    return fclose(input) || fflush(stdout);
}
