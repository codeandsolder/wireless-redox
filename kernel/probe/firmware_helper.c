// SPDX-License-Identifier: GPL-2.0-only
#include <linux/firmware.h>

#ifdef WIRELESS_REDOX_WAVE7_RF_SHA256
#include <linux/module.h>

const char wireless_redox_wave7_rf_hash[] = __stringify(WIRELESS_REDOX_WAVE7_RF_SHA256);
static_assert(sizeof(wireless_redox_wave7_rf_hash) == 65);
MODULE_INFO(wave7_rf_sha256, __stringify(WIRELESS_REDOX_WAVE7_RF_SHA256));
#endif

int wireless_redox_request_firmware(struct device *device, const char *name, bool direct,
                               const void **handle, const u8 **data, size_t *size);
void wireless_redox_release_firmware(const void *handle);

int wireless_redox_request_firmware(struct device *device, const char *name, bool direct,
                               const void **handle, const u8 **data, size_t *size)
{
    const struct firmware *fw;
    int ret = direct ? request_firmware_direct(&fw, name, device) :
                       firmware_request_nowarn(&fw, name, device);

    if (ret)
        return ret;
    *handle = fw;
    *data = fw->data;
    *size = fw->size;
    return 0;
}

void wireless_redox_release_firmware(const void *handle)
{
    release_firmware(handle);
}
