// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/of.h>
#include <linux/remoteproc.h>

int wireless_redox_userpd_get(struct device *device, void **handle);
void wireless_redox_userpd_put(void *handle);
int wireless_redox_userpd_snapshot(void *handle, u32 *references, u32 *state);
int wireless_redox_userpd_boot(void *handle);
int wireless_redox_userpd_shutdown(void *handle);

int wireless_redox_userpd_get(struct device *device, void **handle)
{
	struct device_node *node;
	struct rproc *processor;

	node = of_parse_phandle(device->of_node, "qcom,rproc", 0);
	if (!node)
		return -ENODEV;

	processor = rproc_get_by_phandle(node->phandle);
	of_node_put(node);
	if (!processor)
		return -EPROBE_DEFER;

	*handle = processor;
	return 0;
}

void wireless_redox_userpd_put(void *handle)
{
	rproc_put(handle);
}

int wireless_redox_userpd_snapshot(void *handle, u32 *references, u32 *state)
{
	struct rproc *processor = handle;
	int count;

	mutex_lock(&processor->lock);
	count = atomic_read(&processor->power);
	if (count < 0) {
		mutex_unlock(&processor->lock);
		return -EIO;
	}

	*references = count;
	switch (processor->state) {
	case RPROC_OFFLINE:
		*state = 0;
		break;
	case RPROC_RUNNING:
		*state = 1;
		break;
	case RPROC_CRASHED:
		*state = 2;
		break;
	default:
		*state = 3;
		break;
	}
	mutex_unlock(&processor->lock);
	return 0;
}

int wireless_redox_userpd_boot(void *handle)
{
	return rproc_boot(handle);
}

int wireless_redox_userpd_shutdown(void *handle)
{
	return rproc_shutdown(handle);
}
