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
typedef int32_t s32;
typedef uint16_t __le16;
typedef uint32_t __le32;
#define __cpu_to_le32(x) ((u32)(x))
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
#include "ce-profile.inc"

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

/* Minimal platform state for the original WSI assignment helper. */
struct ath12k_base {
    struct { u8 index, hw_link_id_base; } wsi_info;
    struct { u8 num_radios; } qmi;
};
struct ath12k_hw_group {
    struct ath12k_base *ab[QMI_WLFW_MAX_NUM_MLO_CHIPS_V01];
    int num_devices;
    bool hw_link_id_init_done;
};
#include "qmi-host-helper.inc"

static void host_caps(unsigned sample)
{
    struct qmi_wlanfw_host_cap_req_msg_v01 req = {0};
    struct ath12k_base chips[QMI_WLFW_MAX_NUM_MLO_CHIPS_V01] = {0};
    struct ath12k_hw_group group = {0};
    unsigned count = 1 + sample % QMI_WLFW_MAX_NUM_MLO_CHIPS_V01;
    unsigned local = (sample / 3) % count;
    req.num_clients_valid = 1;
    req.num_clients = 1;
    req.mem_cfg_mode_valid = 1;
    req.mem_cfg_mode = sample % 256;
    req.bdf_support_valid = 1;
    req.bdf_support = 1;
    req.cal_done_valid = 1;
    req.cal_done = (sample / 2) % 256;
    if (sample & 0x1) {
        req.m3_support_valid = 1;
        req.m3_support = 1;
        req.m3_cache_support_valid = 1;
        req.m3_cache_support = 1;
    }
    if (sample & 0x2) {
        req.nm_modem_valid = 1;
        req.nm_modem = SLEEP_CLOCK_SELECT_INTERNAL_BIT | HOST_CSTATE_BIT |
                       PLATFORM_CAP_PCIE_GLOBAL_RESET;
    }
    if (sample & 0x4) {
        req.feature_list_valid = 1;
        req.feature_list = UINT64_C(0x8000000000000000) | sample;
    }
    if (sample & 0x8) {
        group.num_devices = count;
        for (unsigned i = 0; i < count; ++i) {
            unsigned wsi = (i + sample / 7) % count;
            chips[i].wsi_info.index = (sample & 0x10) ? count - 1 - wsi : wsi;
            chips[i].qmi.num_radios = 1 + (sample + i) % 2;
            group.ab[i] = &chips[i];
        }
        ath12k_host_cap_hw_link_id_init(&group);
        req.mlo_capable_valid = 1;
        req.mlo_capable = 1;
        req.mlo_chip_id_valid = 1;
        req.mlo_chip_id = 3 + local * 7;
        req.mlo_group_id_valid = 1;
        req.mlo_group_id = sample % 251;
        req.max_mlo_peer_valid = 1;
        req.max_mlo_peer = sample + 1;
        req.mlo_num_chips_valid = 1;
        req.mlo_num_chips = count;
        req.mlo_chip_info_valid = 1;
        for (unsigned i = 0; i < count; ++i) {
            struct wlfw_host_mlo_chip_info_s_v01 *info = &req.mlo_chip_info[i];
            info->chip_id = 3 + i * 7;
            info->num_local_links = chips[i].qmi.num_radios;
            for (unsigned j = 0; j < info->num_local_links; ++j) {
                info->hw_link_id[j] = chips[i].wsi_info.hw_link_id_base + j;
                info->valid_mlo_link_id[j] = 1;
            }
        }
    }
    if (sample & 0x20) {
        req.platform_name_valid = 1;
        for (unsigned i = 0; i < 1 + sample % 64; ++i)
            req.platform_name[i] = 'A' + (sample + i) % 26;
    }
    emit(stdout, QMI_REQUEST, QMI_WLANFW_HOST_CAP_REQ_V01, sample,
         qmi_wlanfw_host_cap_req_msg_v01_ei, &req,
         QMI_WLANFW_HOST_CAP_REQ_MSG_V01_MAX_LEN);
}

static void download(unsigned sample)
{
    static const unsigned sizes[] = {1, 2, 6143, 6144, 6145, 12288, 12289, 128, 4096};
    unsigned kind = sample % 6;
    unsigned total = kind == 3 ? 64 : sizes[(sample / 6) % 9];
    for (unsigned offset = 0, index = 0; offset < total; ++index) {
        unsigned remaining = total - offset;
        unsigned count = remaining < QMI_WLANFW_MAX_DATA_SIZE_V01 ?
                         remaining : QMI_WLANFW_MAX_DATA_SIZE_V01;
        if (kind == 5) {
            struct qmi_wlanfw_ini_file_download_req_msg_v01 req = {0};
            req.file_id_valid = req.total_size_valid = req.seg_id_valid = 1;
            req.data_valid = req.end_valid = 1;
            req.total_size = total;
            req.seg_id = index;
            req.data_len = count;
            req.end = count == remaining;
            for (unsigned i = 0; i < count; ++i)
                req.data[i] = (sample + (offset + i) * 7) % 256;
            emit(stdout, QMI_REQUEST, QMI_WLANFW_INI_FILE_DOWNLOAD_REQ_V01, index,
                 qmi_wlanfw_ini_file_download_req_msg_v01_ei, &req,
                 QMI_WLANFW_INI_FILE_DOWNLOAD_REQ_MSG_V01_MAX_LEN);
        } else {
            struct qmi_wlanfw_bdf_download_req_msg_v01 req = {0};
            req.valid = req.file_id_valid = req.total_size_valid = req.seg_id_valid = 1;
            req.end_valid = req.bdf_type_valid = 1;
            req.file_id = (enum qmi_wlanfw_cal_temp_id_enum_v01)((int)sample - 256);
            req.total_size = remaining;
            req.seg_id = index;
            req.end = count == remaining;
            req.bdf_type = kind;
            if (kind != 3) {
                req.data_valid = 1;
                req.data_len = count;
                for (unsigned i = 0; i < count; ++i)
                    req.data[i] = (sample + (offset + i) * 7) % 256;
            }
            emit(stdout, QMI_REQUEST, QMI_WLANFW_BDF_DOWNLOAD_REQ_V01, index,
                 qmi_wlanfw_bdf_download_req_msg_v01_ei, &req,
                 QMI_WLANFW_BDF_DOWNLOAD_REQ_MSG_V01_MAX_LEN);
        }
        offset += count;
    }
}

static void wlan(unsigned sample, bool actual)
{
    struct qmi_wlanfw_wlan_ini_req_msg_v01 ini = { .enable_fwlog_valid = 1, .enable_fwlog = sample % 2 };
    struct qmi_wlanfw_wlan_mode_req_msg_v01 mode = { .hw_debug_valid = 1 };
    struct qmi_wlanfw_wlan_cfg_req_msg_v01 config = {0};
    config.host_version_valid = config.tgt_cfg_valid = config.svc_cfg_valid = 1;
    strcpy(config.host_version, "WIN");
    if (actual) {
        config.tgt_cfg_len = sizeof(ath12k_wifi7_target_ce_config_wlan_ipq5332) /
                             sizeof(ath12k_wifi7_target_ce_config_wlan_ipq5332[0]);
        config.svc_cfg_len = sizeof(ath12k_wifi7_target_service_to_ce_map_wlan_ipq5332) /
                             sizeof(ath12k_wifi7_target_service_to_ce_map_wlan_ipq5332[0]);
        /* IPQ5332 declares 18 mappings, QCN6432 the full 19-entry
         * table including the terminal zero record (wifi7/hw.c). */
        if (sample == 512)
            --config.svc_cfg_len;
        for (u32 i = 0; i < config.tgt_cfg_len; ++i) {
            const struct ce_pipe_config *p = &ath12k_wifi7_target_ce_config_wlan_ipq5332[i];
            config.tgt_cfg[i] = (struct qmi_wlanfw_ce_tgt_pipe_cfg_s_v01){
                p->pipenum, p->pipedir, p->nentries, p->nbytes_max, p->flags
            };
        }
        for (u32 i = 0; i < config.svc_cfg_len; ++i) {
            const struct service_to_pipe *p = &ath12k_wifi7_target_service_to_ce_map_wlan_ipq5332[i];
            config.svc_cfg[i] = (struct qmi_wlanfw_ce_svc_pipe_cfg_s_v01){
                p->service_id, p->pipedir, p->pipenum
            };
        }
    } else {
        config.tgt_cfg_len = sample % 13;
        config.svc_cfg_len = (sample * 3) % 25;
        config.shadow_reg_v3_valid = sample % 3 != 0;
        config.shadow_reg_v3_len = (sample * 7) % 61;
        for (u32 i = 0; i < config.tgt_cfg_len; ++i)
            config.tgt_cfg[i] = (struct qmi_wlanfw_ce_tgt_pipe_cfg_s_v01){
                i, (sample + i) % 5, sample * 16 + i, 256 + i * 64, 0x80000000u | sample
            };
        for (u32 i = 0; i < config.svc_cfg_len; ++i)
            config.svc_cfg[i] = (struct qmi_wlanfw_ce_svc_pipe_cfg_s_v01){
                0x100 + sample + i, (sample + i) % 5, i % 12
            };
        for (u32 i = 0; i < config.shadow_reg_v3_len; ++i)
            config.shadow_reg_v3[i].addr = 0x12340000 + sample * 256 + i * 4;
    }
    emit(stdout, QMI_REQUEST, ATH12K_QMI_WLANFW_WLAN_INI_REQ_V01, sample,
         qmi_wlanfw_wlan_ini_req_msg_v01_ei, &ini, QMI_WLANFW_WLAN_INI_REQ_MSG_V01_MAX_LEN);
    emit(stdout, QMI_REQUEST, QMI_WLANFW_WLAN_CFG_REQ_V01, sample,
         qmi_wlanfw_wlan_cfg_req_msg_v01_ei, &config, QMI_WLANFW_WLAN_CFG_REQ_MSG_V01_MAX_LEN);
    mode.mode = sample % 2;
    emit(stdout, QMI_REQUEST, QMI_WLANFW_WLAN_MODE_REQ_V01, sample,
         qmi_wlanfw_wlan_mode_req_msg_v01_ei, &mode, QMI_WLANFW_WLAN_MODE_REQ_MSG_V01_MAX_LEN);
    mode.mode = 4;
    emit(stdout, QMI_REQUEST, QMI_WLANFW_WLAN_MODE_REQ_V01, sample,
         qmi_wlanfw_wlan_mode_req_msg_v01_ei, &mode, QMI_WLANFW_WLAN_MODE_REQ_MSG_V01_MAX_LEN);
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
        host_caps(sample);
    }
    for (unsigned sample = 0; sample < 512; ++sample)
        download(sample);
    for (unsigned sample = 0; sample < 512; ++sample)
        wlan(sample, false);
    wlan(512, true);
    wlan(513, true);
    return fclose(requests) || fflush(stdout) ? EXIT_FAILURE : EXIT_SUCCESS;
}
