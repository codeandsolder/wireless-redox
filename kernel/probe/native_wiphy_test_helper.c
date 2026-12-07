// SPDX-License-Identifier: GPL-2.0-only
/* Test-only generic physical parent. Never used by a production frontend. */
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/moduleparam.h>
/* Only the event-driven guest requests a widened scheduling window.
 * The ordinary diagnostic APK has no startup delay.
 */
static unsigned int publication_delay_ms;
module_param(publication_delay_ms, uint, 0);

void wireless_redox_test_publication_delay(void);
void wireless_redox_test_publication_delay(void)
{
    if (publication_delay_ms)
        msleep(min(publication_delay_ms, 2000U));
}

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
