// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/of.h>
#include <linux/remoteproc.h>
#include <linux/remoteproc/qcom_rproc.h>
#include <linux/notifier.h>
#include <linux/slab.h>

int wireless_redox_userpd_get(struct device *device, void **handle,
			     u32 *pd, bool *hybrid);
void wireless_redox_userpd_put(void *handle);
int wireless_redox_userpd_snapshot(void *handle, u32 *references, u32 *state);
int wireless_redox_userpd_root_snapshot(void *handle, u32 *references, u32 *state);
bool wireless_redox_userpd_same_root(void *first, void *second);
int wireless_redox_userpd_boot(void *handle);
int wireless_redox_userpd_shutdown(void *handle);

static struct device *wireless_redox_root(struct rproc *child)
{
	struct device *parent = child->dev.parent;
	struct device *root = parent ? parent->parent : NULL;

	if (!root || !of_device_is_compatible(root->of_node,
					     "qcom,ipq5332-q6-mpd"))
		return NULL;
	return root;
}

#ifdef WIRELESS_REDOX_COLD_BOOT
/* The diagnostic image has read-only sysfs and no debugfs or module
 * removal. Disable Linux autonomous recovery before the first boot.
 * Do not change any original power reference or firmware state.
 */
static int wireless_redox_coldboot_lock_rproc(struct rproc *processor)
{
	int ret = -EBUSY;

	mutex_lock(&processor->lock);
	if (processor->state == RPROC_OFFLINE &&
	    atomic_read(&processor->power) == 0) {
		processor->recovery_disabled = true;
		processor->sysfs_read_only = true;
		ret = 0;
	}
	mutex_unlock(&processor->lock);
	return ret;
}

static int wireless_redox_coldboot_lock_processors(struct rproc *child)
{
	struct device *root_dev = wireless_redox_root(child);
	struct rproc *root;
	int ret = -ENODEV;

	if (!root_dev)
		return ret;
	device_lock(root_dev);
	root = dev_get_drvdata(root_dev);
	if (root && root->dev.parent == root_dev)
		ret = wireless_redox_coldboot_lock_rproc(root);
	device_unlock(root_dev);
	if (ret)
		return ret;
	return wireless_redox_coldboot_lock_rproc(child);
}
#endif

int wireless_redox_userpd_get(struct device *device, void **handle,
			     u32 *pd, bool *hybrid)
{
	struct of_phandle_args spawn;
	struct device_node *node;
	struct rproc *processor;
	int index, ret;

	node = of_parse_phandle(device->of_node, "qcom,rproc", 0);
	if (!node)
		return -ENODEV;

	/* Match the target's actual MultiPD child binding. ASID is derived
	 * from the spawn SMEM bit by qcom_q6v5_mpd.c, not the WSI index.
	 */
	if (of_device_is_compatible(node, "qcom,ipq5332-wcss-ahb-mpd"))
		*hybrid = false;
	else if (of_device_is_compatible(node, "qcom,ipq5332-wcss-pcie-mpd"))
		*hybrid = true;
	else {
		ret = -EINVAL;
		goto put_node;
	}
	index = of_property_match_string(node, "qcom,smem-state-names", "spawn");
	if (index < 0) {
		ret = index;
		goto put_node;
	}
	ret = of_parse_phandle_with_args(node, "qcom,smem-states",
					"#qcom,smem-state-cells", index, &spawn);
	if (ret)
		goto put_node;
	if (spawn.args_count != 1 || spawn.args[0] >= 32) {
		ret = -EINVAL;
		of_node_put(spawn.np);
		goto put_node;
	}
	*pd = spawn.args[0] / 8;
	of_node_put(spawn.np);

	processor = rproc_get_by_phandle(node->phandle);
	if (!processor) {
		ret = -EPROBE_DEFER;
		goto put_node;
	}
	if (!wireless_redox_root(processor)) {
		rproc_put(processor);
		ret = -EINVAL;
		goto put_node;
	}
#ifdef WIRELESS_REDOX_COLD_BOOT
	ret = wireless_redox_coldboot_lock_processors(processor);
	if (ret) {
		rproc_put(processor);
		goto put_node;
	}
#endif
	*handle = processor;
	ret = 0;
put_node:
	of_node_put(node);
	return ret;
}

void wireless_redox_userpd_put(void *handle)
{
	rproc_put(handle);
}

static int wireless_redox_snapshot(struct rproc *processor, u32 *references,
				   u32 *state)
{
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

int wireless_redox_userpd_snapshot(void *handle, u32 *references, u32 *state)
{
	return wireless_redox_snapshot(handle, references, state);
}

int wireless_redox_userpd_root_snapshot(void *handle, u32 *references, u32 *state)
{
	struct device *root_dev = wireless_redox_root(handle);
	struct rproc *root;
	int ret = -ENODEV;

	if (!root_dev)
		return ret;
	/* The child handle keeps the device hierarchy alive. The parent
	 * binding lock protects its driver data against concurrent unbind.
	 * Called only after all child shutdowns, never from an SSR callback.
	 */
	device_lock(root_dev);
	root = dev_get_drvdata(root_dev);
	if (root && root->dev.parent == root_dev)
		ret = wireless_redox_snapshot(root, references, state);
	device_unlock(root_dev);
	return ret;
}

bool wireless_redox_userpd_same_root(void *first, void *second)
{
	struct device *root = wireless_redox_root(first);

	return root && root == wireless_redox_root(second);
}

int wireless_redox_userpd_boot(void *handle)
{
	return rproc_boot(handle);
}

int wireless_redox_userpd_shutdown(void *handle)
{
	return rproc_shutdown(handle);
}

/* Generic SRCU notifier registration glue. The Rust owner decides which
 * events invalidate a boot and retains its callback context until join.
 */
struct redox_root_watch {
	struct notifier_block notifier;
	void *cookie;
	const void *owner;
	void (*event)(const void *owner, u32 event);
};

static int wireless_redox_root_event(struct notifier_block *nb,
				    unsigned long event, void *data)
{
	struct redox_root_watch *watch =
		container_of(nb, struct redox_root_watch, notifier);
	u32 wire;

	switch (event) {
	case QCOM_SSR_BEFORE_POWERUP: wire = 0; break;
	case QCOM_SSR_AFTER_POWERUP: wire = 1; break;
	case QCOM_SSR_BEFORE_SHUTDOWN: wire = 2; break;
	case QCOM_SSR_AFTER_SHUTDOWN: wire = 3; break;
	default: return NOTIFY_DONE;
	}
	watch->event(watch->owner, wire);
	return NOTIFY_OK;
}

int wireless_redox_root_watch_register(struct device *device, void *child,
		const void *owner, void (*event)(const void *, u32), void **output);
int wireless_redox_root_watch_unregister(void *handle);

int wireless_redox_root_watch_register(struct device *device, void *child,
		const void *owner, void (*event)(const void *, u32), void **output)
{
	struct redox_root_watch *watch;
	const char *name;
	int ret;

	if (!wireless_redox_root(child))
		return -EINVAL;
	ret = of_property_read_string(device->of_node, "qcom,root-ssr-name", &name);
	if (ret)
		return ret;
	/* The IPQ5332 MultiPD root driver registers this exact SSR name. */
	if (strcmp(name, "q6wcss"))
		return -EINVAL;
	watch = kzalloc(sizeof(*watch), GFP_KERNEL);
	if (!watch)
		return -ENOMEM;
	watch->owner = owner;
	watch->event = event;
	watch->notifier.notifier_call = wireless_redox_root_event;
	watch->cookie = qcom_register_ssr_notifier(name, &watch->notifier);
	if (IS_ERR_OR_NULL(watch->cookie)) {
		ret = watch->cookie ? PTR_ERR(watch->cookie) : -EOPNOTSUPP;
		kfree(watch);
		return ret;
	}
	*output = watch;
	return 0;
}

int wireless_redox_root_watch_unregister(void *handle)
{
	struct redox_root_watch *watch = handle;
	int ret;

	ret = qcom_unregister_ssr_notifier(watch->cookie, &watch->notifier);
	if (!ret)
		kfree(watch);
	return ret;
}
