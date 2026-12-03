// SPDX-License-Identifier: GPL-2.0-only
#include <linux/firmware.h>

int wireless_redox_request_firmware(struct device *device, const char *name,
                               const void **handle, const u8 **data, size_t *size);
void wireless_redox_release_firmware(const void *handle);

int wireless_redox_request_firmware(struct device *device, const char *name,
                               const void **handle, const u8 **data, size_t *size)
{
    const struct firmware *fw;
    int ret = firmware_request_nowarn(&fw, name, device);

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
