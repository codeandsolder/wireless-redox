// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/irq.h>
#include <linux/msi.h>
#include <linux/msi_api.h>
#include <linux/of.h>
#include <linux/of_irq.h>
#include <linux/platform_device.h>

struct wireless_redox_msi_vector {
	u64 address;
	u32 data;
	u32 irq;
};

int wireless_redox_direct_irq(struct device *device, const char *name);
int wireless_redox_umac_reset_irq(struct device *device, u32 spi);
int wireless_redox_msi_allocate(struct device *device,
			       struct wireless_redox_msi_vector *vectors,
			       unsigned int count);
void wireless_redox_msi_release(struct device *device);

int wireless_redox_direct_irq(struct device *device, const char *name)
{
	if (!dev_is_platform(device) ||
	    !of_device_is_compatible(device->of_node, "qcom,ipq5332-wifi"))
		return -EINVAL;
	return platform_get_irq_byname(to_platform_device(device), name);
}

/*
 * The OEM IPQ5332 and QCN6432 nodes both describe a separate direct
 * recovery IRQ. An image without this optional feature can still boot;
 * an explicitly declared but invalid interrupt must not be hidden.
 * Mapping the named interrupt does not register or enable its handler.
 */
int wireless_redox_umac_reset_irq(struct device *device, u32 spi)
{
	struct device_node *node = device->of_node;
	struct of_phandle_args route;
	int index, irq, ret;

	if (!dev_is_platform(device) ||
	    (!of_device_is_compatible(node, "qcom,ipq5332-wifi") &&
	     !of_device_is_compatible(node, "qcom,qcn6432-wifi")))
		return -EINVAL;

	index = of_property_match_string(node, "interrupt-names", "umac-reset");
	if (index == -EINVAL || index == -ENODATA)
		return 0;
	if (index < 0)
		return index;

	/* The Wave7 ABI identifies an original direct GIC SPI, not an
	 * arbitrary interrupt carrying a matching label.
	 */
	ret = of_irq_parse_one(node, index, &route);
	if (ret)
		return ret;
	ret = !of_device_is_compatible(route.np, "qcom,msm-qgic2") ||
	      route.args_count != 3 || route.args[0] != 0 ||
	      route.args[1] != spi || route.args[2] != IRQ_TYPE_EDGE_RISING
	      ? -EINVAL : 0;
	of_node_put(route.np);
	if (ret)
		return ret;

	irq = of_irq_get(node, index);
	return irq == 0 ? -EINVAL : irq;
}

static void wireless_redox_msi_write(struct msi_desc *desc, struct msi_msg *msg)
{
	/* GICv2m message is immutable for the allocation: affinity changes
	 * do not change its doorbell or SPI. Rust programs the ring messages.
	 */
	desc->msg = *msg;
}

static int wireless_redox_msi_message(unsigned int irq, struct msi_msg *msg)
{
	struct irq_data *data;

	/* Platform MSI is not activated early. Compose the message from the
	 * allocated parent just as irq_chip_compose_msi_msg does at activation.
	 * The original domain and descriptors are retained by the caller.
	 */
	for (data = irq_get_irq_data(irq); data; data = data->parent_data) {
		if (data->chip && data->chip->irq_compose_msi_msg) {
			data->chip->irq_compose_msi_msg(data, msg);
			return 0;
		}
	}
	return -ENODEV;
}

int wireless_redox_msi_allocate(struct device *device,
			       struct wireless_redox_msi_vector *vectors,
			       unsigned int count)
{
	struct device_node *parent;
	unsigned int i, irq;
	int ret;

	if (!dev_is_platform(device) ||
	    !of_device_is_compatible(device->of_node, "qcom,qcn6432-wifi"))
		return -EINVAL;
	parent = of_parse_phandle(device->of_node, "msi-parent", 0);
	if (!parent)
		return -ENODEV;
	/* This helper relies on the stable message of the GICv2m parent,
	 * not on arbitrary MSI domains that may rewrite hardware messages.
	 */
	ret = of_device_is_compatible(parent, "arm,gic-v2m-frame") ? 0 : -EINVAL;
	of_node_put(parent);
	if (ret)
		return ret;

	ret = platform_device_msi_init_and_alloc_irqs(device, count,
						     wireless_redox_msi_write);
	if (ret)
		return ret;
	for (i = 0; i < count; i++) {
		struct msi_msg msg = {};

		irq = msi_get_virq(device, i);
		if (!irq) {
			ret = -ENODEV;
			goto release;
		}
		ret = wireless_redox_msi_message(irq, &msg);
		if (ret)
			goto release;
		vectors[i].address = ((u64)msg.address_hi << 32) | msg.address_lo;
		vectors[i].data = msg.data;
		vectors[i].irq = irq;
	}
	return 0;

release:
	platform_device_msi_free_irqs_all(device);
	return ret;
}

void wireless_redox_msi_release(struct device *device)
{
	platform_device_msi_free_irqs_all(device);
}
