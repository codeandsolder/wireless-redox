// SPDX-License-Identifier: GPL-2.0-only
/* Test-only generic physical parent. Never used by a production frontend. */
#include <linux/device.h>
#include <linux/err.h>
int wireless_redox_test_parent_register(struct device **out);
void wireless_redox_test_parent_unregister(struct device *dev);

int wireless_redox_test_parent_register(struct device **out)
{
    struct device *dev = root_device_register("redox-test-parent");
    if (IS_ERR(dev)) return PTR_ERR(dev);
    *out = dev;
    return 0;
}

void wireless_redox_test_parent_unregister(struct device *dev)
{
    root_device_unregister(dev);
}
