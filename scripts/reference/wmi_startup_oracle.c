/* SPDX-License-Identifier: GPL-2.0-only */
/* Original pinned backports structs and enum values, not Rust layouts. */
#define _DEFAULT_SOURCE
#include <endian.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef u32 __le32;
#define __packed __attribute__((packed))
#define ETH_ALEN 6
#include "wmi_startup_definitions.inc"

static void fill(void *object, size_t bytes, u32 start)
{
    u8 *ptr = object;
    for (size_t i = 0; i < bytes / 4; ++i) {
        u32 value = htole32(start + (u32)i);
        memcpy(ptr + i * 4, &value, 4);
    }
}

struct buffer {
    u8 bytes[2048];
    size_t size;
};

static void append(struct buffer *buf, const void *value, size_t bytes)
{
    if (bytes > sizeof(buf->bytes) - buf->size)
        exit(1);
    memcpy(buf->bytes + buf->size, value, bytes);
    buf->size += bytes;
}

static void word(struct buffer *buf, u32 value)
{
    value = htole32(value);
    append(buf, &value, sizeof(value));
}

static void tlv(struct buffer *buf, u32 tag, const void *value, size_t bytes)
{
    if (bytes > UINT16_MAX)
        exit(1);
    word(buf, (tag << 16) | (u32)bytes);
    append(buf, value, bytes);
}

static void emit(const struct buffer *buf)
{
    u32 bytes = htole32((u32)buf->size);
    if (fwrite(&bytes, sizeof(bytes), 1, stdout) != 1 ||
        fwrite(buf->bytes, 1, buf->size, stdout) != buf->size)
        exit(1);
}

static void base_event(u32 sample)
{
    struct buffer event = {0};
    struct wmi_service_ready_event fixed;
    u32 bitmap[32] = {0};
    fill(&fixed, sizeof(fixed), sample * 1000);
    bitmap[(sample / 4) % 32] = htole32(1u << (sample % 4));
    word(&event, WMI_SERVICE_READY_EVENTID);
    tlv(&event, WMI_TAG_SERVICE_READY_EVENT, &fixed, sizeof(fixed));
    tlv(&event, WMI_TAG_ARRAY_UINT32, bitmap, sizeof(bitmap));
    emit(&event);
}

static void extended_event(u32 sample)
{
    struct buffer event = {0};
    struct buffer array = {0};
    struct wmi_service_ready_ext_event fixed;
    struct ath12k_wmi_soc_mac_phy_hw_mode_caps_params modes = {
        .num_hw_modes = htole32(1), .num_chainmask_tables = htole32(sample),
    };
    struct ath12k_wmi_hw_mode_cap_params mode = {
        .hw_mode_id = htole32(sample), .phy_id_map = htole32(1),
        .hw_mode_config_type = htole32(sample + 1),
    };
    struct ath12k_wmi_mac_phy_caps_params phy;
    struct ath12k_wmi_soc_hal_reg_caps_params regs = {.num_phy = htole32(1)};
    struct ath12k_wmi_hal_reg_caps_ext_params reg;
    fill(&fixed, sizeof(fixed), sample * 1000);
    fill(&phy, sizeof(phy), sample * 1000);
    phy.pdev_and_hw_link_ids = htole32((sample << 16) | 42);
    fill(&reg, sizeof(reg), sample * 1000);
    word(&event, WMI_SERVICE_READY_EXT_EVENTID);
    tlv(&event, WMI_TAG_SERVICE_READY_EXT_EVENT, &fixed, sizeof(fixed));
    tlv(&event, WMI_TAG_SOC_MAC_PHY_HW_MODE_CAPS, &modes, sizeof(modes));
    tlv(&array, WMI_TAG_HW_MODE_CAPABILITIES, (u8 *)&mode + 4, sizeof(mode) - 4);
    tlv(&event, WMI_TAG_ARRAY_STRUCT, array.bytes, array.size);
    array.size = 0;
    tlv(&array, WMI_TAG_MAC_PHY_CAPABILITIES, &phy, sizeof(phy));
    tlv(&event, WMI_TAG_ARRAY_STRUCT, array.bytes, array.size);
    tlv(&event, WMI_TAG_SOC_HAL_REG_CAPABILITIES, &regs, sizeof(regs));
    array.size = 0;
    tlv(&array, WMI_TAG_HAL_REG_CAPABILITIES_EXT, (u8 *)&reg + 4, sizeof(reg) - 4);
    tlv(&event, WMI_TAG_ARRAY_STRUCT, array.bytes, array.size);
    emit(&event);
}

static void extended2_event(u32 sample)
{
    struct buffer event = {0};
    struct buffer array = {0};
    struct wmi_service_ready_ext2_event fixed;
    struct ath12k_wmi_caps_ext_params phy;
    fill(&fixed, sizeof(fixed), sample * 1000);
    fill(&phy, sizeof(phy), sample * 1000);
    phy.pdev_and_hw_link_ids = htole32((sample << 16) | 42);
    word(&event, WMI_SERVICE_READY_EXT2_EVENTID);
    tlv(&event, WMI_TAG_SERVICE_READY_EXT2_EVENT, &fixed, sizeof(fixed));
    tlv(&event, WMI_TAG_ARRAY_STRUCT, array.bytes, 0);
    tlv(&event, WMI_TAG_ARRAY_STRUCT, array.bytes, 0);
    tlv(&array, WMI_TAG_MAC_PHY_CAPABILITIES_EXT, &phy, sizeof(phy));
    tlv(&event, WMI_TAG_ARRAY_STRUCT, array.bytes, array.size);
    emit(&event);
}

static void ready_event(u32 sample)
{
    struct buffer event = {0};
    struct wmi_ready_event fixed;
    struct ath12k_wmi_mac_addr_params addresses[2] = {
        {.addr = {2,3,4,5,6,7}}, {.addr = {2,3,4,5,6,8}},
    };
    fill(&fixed, sizeof(fixed), sample * 1000);
    fixed.ready_event_min.mac_addr = addresses[0];
    fixed.ready_event_min.num_extra_mac_addr = htole32(sample % 3);
    fixed.ready_event_min.status = htole32(sample % 7);
    word(&event, WMI_READY_EVENTID);
    tlv(&event, WMI_TAG_READY_EVENT, &fixed,
        sample % 2 ? sizeof(fixed) : sizeof(fixed.ready_event_min));
    if (sample % 3)
        tlv(&event, WMI_TAG_ARRAY_FIXED_STRUCT, addresses,
            (sample % 3) * sizeof(addresses[0]));
    emit(&event);
}

int main(void)
{
    for (u32 sample = 0; sample < 1024; ++sample) {
        base_event(sample);
        extended_event(sample);
        extended2_event(sample);
        ready_event(sample);
    }
    return fflush(stdout) == EOF;
}
