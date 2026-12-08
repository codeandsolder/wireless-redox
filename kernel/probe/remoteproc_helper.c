// SPDX-License-Identifier: GPL-2.0-only
#include <linux/device.h>
#include <linux/of.h>
#include <linux/remoteproc.h>
#include <linux/remoteproc/qcom_rproc.h>
#include <linux/notifier.h>
#include <linux/module.h>
#include <linux/workqueue.h>
#include <linux/slab.h>

struct redox_userpd {
	struct rproc *child;
	struct rproc *root;
	struct module *root_owner;
	struct device *root_dev;
};

struct redox_rproc_pair {
	u32 child_references, child_state, child_crashes;
	u32 root_references, root_state, root_crashes;
};

int wireless_redox_userpd_with_pair(void *handle, void *owner,
		int (*callback)(void *, const struct redox_rproc_pair *));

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

int wireless_redox_userpd_get(struct device *device, void **handle,
			     u32 *pd, bool *hybrid)
{
	struct of_phandle_args spawn;
	struct device_node *node;
	struct rproc *processor, *root;
	struct redox_userpd *pair;
	struct device *root_dev;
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
	root_dev = wireless_redox_root(processor);
	if (!root_dev) {
		ret = -EINVAL;
		goto put_child;
	}
	pair = kzalloc(sizeof(*pair), GFP_KERNEL);
	if (!pair) {
		ret = -ENOMEM;
		goto put_child;
	}

	/* The root node need not have a phandle. Pin the exact bound root
	 * object and its implementation under the binding lock instead of
	 * resolving driver data again after each restart.
	 */
	device_lock(root_dev);
	root = dev_get_drvdata(root_dev);
	if (!root || root->dev.parent != root_dev || !root_dev->driver ||
	    !try_module_get(root_dev->driver->owner)) {
		ret = -EPROBE_DEFER;
		device_unlock(root_dev);
		kfree(pair);
		goto put_child;
	}
	pair->root_owner = root_dev->driver->owner;
	pair->root_dev = get_device(root_dev);
	get_device(&root->dev);
	pair->root = root;
	pair->child = processor;
	device_unlock(root_dev);
	*handle = pair;
	ret = 0;
	goto put_node;

put_child:
	rproc_put(processor);
put_node:
	of_node_put(node);
	return ret;
}

void wireless_redox_userpd_put(void *handle)
{
	struct redox_userpd *pair = handle;

	rproc_put(pair->child);
	put_device(&pair->root->dev);
	put_device(pair->root_dev);
	module_put(pair->root_owner);
	kfree(pair);
}

/* Caller holds the processor mutex. */
static int wireless_redox_snapshot_locked(struct rproc *processor,
					  u32 *references, u32 *state)
{
	int count = atomic_read(&processor->power);

	if (count < 0 || READ_ONCE(processor->deleting))
		return -EIO;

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
	return 0;
}

static int wireless_redox_snapshot(struct rproc *processor, u32 *references,
				   u32 *state)
{
	int ret;

	mutex_lock(&processor->lock);
	ret = wireless_redox_snapshot_locked(processor, references, state);
	mutex_unlock(&processor->lock);
	return ret;
}

int wireless_redox_userpd_snapshot(void *handle, u32 *references, u32 *state)
{
	struct redox_userpd *pair = handle;

	return wireless_redox_snapshot(pair->child, references, state);
}

int wireless_redox_userpd_root_snapshot(void *handle, u32 *references, u32 *state)
{
	struct redox_userpd *pair = handle;
	struct device *root_dev = pair->root_dev;
	int ret = -ENODEV;

	device_lock(root_dev);
	if (dev_get_drvdata(root_dev) == pair->root)
		ret = wireless_redox_snapshot(pair->root, references, state);
	device_unlock(root_dev);
	return ret;
}

/*
 * Keep the original root binding and both remoteproc transition locks
 * throughout a synchronous observation or powered operation. MPD child
 * start/stop acquires the root mutex while holding the child mutex, so
 * use that same order. The callback must not re-enter remoteproc or
 * wait for an SSR worker. A new asynchronous physical fault is still
 * possible; reject already queued/reported crash work, not just OFFLINE.
 */
int wireless_redox_userpd_with_pair(void *handle, void *owner,
		int (*callback)(void *, const struct redox_rproc_pair *))
{
	struct redox_userpd *pair = handle;
	struct rproc *child = pair->child, *root = pair->root;
	struct device *root_dev = pair->root_dev;
	struct redox_rproc_pair snapshot;
	int ret = -ENODEV;

	device_lock(root_dev);
	if (dev_get_drvdata(root_dev) != root)
		goto unlock_device;

	mutex_lock(&child->lock);
	mutex_lock_nested(&root->lock, SINGLE_DEPTH_NESTING);
	ret = wireless_redox_snapshot_locked(child, &snapshot.child_references,
					     &snapshot.child_state);
	if (ret)
		goto unlock_pair;
	ret = wireless_redox_snapshot_locked(root, &snapshot.root_references,
					     &snapshot.root_state);
	if (ret)
		goto unlock_pair;

	if (work_busy(&child->crash_handler) || work_busy(&root->crash_handler)) {
		ret = -EBUSY;
		goto unlock_pair;
	}
	snapshot.child_crashes = child->crash_cnt;
	snapshot.root_crashes = root->crash_cnt;
	ret = callback(owner, &snapshot);
	if (!ret && (work_busy(&child->crash_handler) ||
		     work_busy(&root->crash_handler)))
		ret = -EBUSY;

unlock_pair:
	mutex_unlock(&root->lock);
	mutex_unlock(&child->lock);
unlock_device:
	device_unlock(root_dev);
	return ret;
}

bool wireless_redox_userpd_same_root(void *first, void *second)
{
	struct redox_userpd *a = first, *b = second;

	return a->root == b->root;
}

int wireless_redox_userpd_boot(void *handle)
{
	struct redox_userpd *pair = handle;

	return rproc_boot(pair->child);
}

int wireless_redox_userpd_shutdown(void *handle)
{
	struct redox_userpd *pair = handle;

	return rproc_shutdown(pair->child);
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
	struct redox_userpd *pair = child;
	const char *name;
	int ret;

	if (wireless_redox_root(pair->child) != pair->root_dev)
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
