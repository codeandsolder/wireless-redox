// SPDX-License-Identifier: GPL-2.0-only
// Compile the original Linux QMI encoder against original ath12k EI tables.
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "The original kernel encoder copies little-endian fields from C structs"
#endif
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __le16;
#define __packed __attribute__((packed))
#define U8_MAX UINT8_MAX
#define ETOOSMALL 525
#define GFP_KERNEL 0
#define kzalloc(n, flags) calloc(1, (n))
#define kfree free
#define ERR_PTR(n) ((void *)(intptr_t)(n))
#define cpu_to_le16(x) ((u16)(x))
#define le16_to_cpu(x) ((u16)(x))
#define pr_err(...) fprintf(stderr, __VA_ARGS__)
#include "qmi-kernel.inc"
#include "qmi-ath.inc"
#include "qmi-tables.inc"
#include "qmi-encoder.inc"

static void emit(FILE *stream, int type, unsigned id, unsigned txn,
                 const struct qmi_elem_info *schema, const void *value,
                 size_t max_payload)
{
    size_t size = max_payload;
    void *bytes = qmi_encode_message(type, id, &size, txn, schema, value);
    if ((uintptr_t)bytes >= (uintptr_t)-4095 ||
        size > max_payload + sizeof(struct qmi_header) ||
        fwrite(bytes, 1, size, stream) != size) {
        fputs("original QMI encode/write failed\n", stderr);
        exit(EXIT_FAILURE);
    }
    free(bytes);
}

int main(int argc, char **argv)
{
    if (argc != 2)
        return EXIT_FAILURE;
    FILE *requests = fopen(argv[1], "wb");
    if (!requests)
        return EXIT_FAILURE;
    for (unsigned sample = 0; sample < 4096; ++sample) {
        struct qmi_wlanfw_request_mem_ind_msg_v01 request = {0};
        struct qmi_wlanfw_respond_mem_req_msg_v01 response = {0};
        request.mem_seg_len = 1 + sample % ATH12K_QMI_WLANFW_MAX_NUM_MEM_SEG_V01;
        response.mem_seg_len = sample % 7 ? request.mem_seg_len : 0;
        for (u32 i = 0; i < request.mem_seg_len; ++i) {
            struct qmi_wlanfw_mem_seg_s_v01 *seg = &request.mem_seg[i];
            seg->size = (sample + 1) * 4096 + i * 8192;
            seg->type = (enum qmi_wlanfw_mem_type_enum_v01)((int)((sample + i) % 17) - 4);
            seg->mem_cfg_len = (sample + i) % (QMI_WLANFW_MAX_NUM_MEM_CFG_V01 + 1);
            for (u32 j = 0; j < seg->mem_cfg_len; ++j) {
                seg->mem_cfg[j].offset = UINT64_C(0x100000000) + (u64)sample * 65536 + i * 4096 + j * 256;
                seg->mem_cfg[j].size = (j + 1) * 256;
                seg->mem_cfg[j].secure_flag = (sample + i + j) % 256;
            }
            response.mem_seg[i].addr = UINT64_C(0x123400000000) + (u64)sample * 0x100000 + (u64)i * 65536;
            response.mem_seg[i].size = seg->size;
            response.mem_seg[i].type = seg->type;
            response.mem_seg[i].restore = (sample + i) % 2;
        }
        emit(requests, QMI_INDICATION, QMI_WLANFW_REQUEST_MEM_IND_V01,
             sample, qmi_wlanfw_request_mem_ind_msg_v01_ei, &request,
             QMI_WLANFW_REQUEST_MEM_IND_MSG_V01_MAX_LEN);
        emit(stdout, QMI_REQUEST, QMI_WLANFW_RESPOND_MEM_REQ_V01,
             sample, qmi_wlanfw_respond_mem_req_msg_v01_ei, &response,
             QMI_WLANFW_RESPOND_MEM_REQ_MSG_V01_MAX_LEN);
    }
    return fclose(requests) || fflush(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
