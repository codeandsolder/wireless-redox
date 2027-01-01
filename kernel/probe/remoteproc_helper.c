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

int wireless_redox_userpd_with_group(void *first, void *second, void *owner,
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

#endif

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
#ifdef WIRELESS_REDOX_COLD_BOOT
	ret = wireless_redox_coldboot_lock_rproc(root);
	device_unlock(root_dev);
	if (!ret)
		ret = wireless_redox_coldboot_lock_rproc(processor);
	if (ret) {
		wireless_redox_userpd_put(pair);
		goto put_node;
	}
#else
	device_unlock(root_dev);
#endif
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
static bool crash_pending(struct rproc *processor)
{
	return work_busy(&processor->crash_handler);
}

static int snapshot_pair_locked(struct redox_userpd *pair,
				struct redox_rproc_pair *snapshot)
{
	int ret;

	ret = wireless_redox_snapshot_locked(pair->child,
					     &snapshot->child_references,
					     &snapshot->child_state);
	if (ret)
		return ret;
	ret = wireless_redox_snapshot_locked(pair->root,
					     &snapshot->root_references,
					     &snapshot->root_state);
	if (ret)
		return ret;
	snapshot->child_crashes = pair->child->crash_cnt;
	snapshot->root_crashes = pair->root->crash_cnt;
	return 0;
}

/*
 * The root binding mutex serializes all calls of this helper, including
 * single-member calls. Both children are locked before the shared root,
 * following the MPD child-to-root power order. The caller must not
 * enter remoteproc or await firmware/SSR while these locks are held.
 */
static int with_members(struct redox_userpd *first, struct redox_userpd *second,
			void *owner,
			int (*callback)(void *, const struct redox_rproc_pair *))
{
	struct rproc *root = first->root;
	struct device *root_dev = first->root_dev;
	struct redox_rproc_pair snapshots[2];
	int ret = -ENODEV;

	if (second && (second->root != root || second->root_dev != root_dev ||
		       first->child == second->child))
		return -EINVAL;

	device_lock(root_dev);
	if (dev_get_drvdata(root_dev) != root)
		goto unlock_device;

	mutex_lock(&first->child->lock);
	if (second) {
		mutex_lock_nested(&second->child->lock, SINGLE_DEPTH_NESTING);
		mutex_lock_nested(&root->lock, 2);
	} else {
		mutex_lock_nested(&root->lock, SINGLE_DEPTH_NESTING);
	}

	ret = -EBUSY;
	if (crash_pending(first->child) || crash_pending(root) ||
	    (second && crash_pending(second->child)))
		goto unlock_members;

	ret = snapshot_pair_locked(first, &snapshots[0]);
	if (ret)
		goto unlock_members;
	if (second) {
		ret = snapshot_pair_locked(second, &snapshots[1]);
		if (ret)
			goto unlock_members;
	}

	ret = callback(owner, snapshots);
	if (!ret && (crash_pending(first->child) || crash_pending(root) ||
		     (second && crash_pending(second->child))))
		ret = -EBUSY;

unlock_members:
	mutex_unlock(&root->lock);
	if (second)
		mutex_unlock(&second->child->lock);
	mutex_unlock(&first->child->lock);
unlock_device:
	device_unlock(root_dev);
	return ret;
}

int wireless_redox_userpd_with_pair(void *handle, void *owner,
		int (*callback)(void *, const struct redox_rproc_pair *))
{
	return with_members(handle, NULL, owner, callback);
}

int wireless_redox_userpd_with_group(void *first, void *second, void *owner,
		int (*callback)(void *, const struct redox_rproc_pair *))
{
	if (!second)
		return -EINVAL;

	return with_members(first, second, owner, callback);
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

int wireless_redox_crash_watch_register(void *child, const void *owner,
		void (*crash)(const void *), void **output);
int wireless_redox_crash_watch_unregister(void *handle);

#ifdef RPROC_RETAINED_CRASH_NOTIFIER
struct redox_crash_watch {
	struct notifier_block notifier;
	struct rproc *child;
	struct rproc *root;
	const void *owner;
	void (*crash)(const void *owner);
};

static int wireless_redox_crash_event(struct notifier_block *nb,
				      unsigned long action, void *data)
{
	struct redox_crash_watch *watch =
		container_of(nb, struct redox_crash_watch, notifier);

	/* Identity is the original held processor, never a name or index. */
	if (data == watch->child || data == watch->root)
		watch->crash(watch->owner);
	return NOTIFY_DONE;
}

static void wireless_redox_crash_watch_free(struct redox_crash_watch *watch)
{
	put_device(&watch->child->dev);
	put_device(&watch->root->dev);
	kfree(watch);
}
#endif

int wireless_redox_crash_watch_register(void *child, const void *owner,
		void (*crash)(const void *), void **output)
{
#ifdef RPROC_RETAINED_CRASH_NOTIFIER
	struct redox_userpd *pair = child;
	struct redox_crash_watch *watch;
	int ret;

	watch = kzalloc(sizeof(*watch), GFP_KERNEL);
	if (!watch)
		return -ENOMEM;
	/* Keep the exact identities live until atomic unregister has joined. */
	watch->child = pair->child;
	watch->root = pair->root;
	get_device(&watch->child->dev);
	get_device(&watch->root->dev);
	watch->owner = owner;
	watch->crash = crash;
	watch->notifier.notifier_call = wireless_redox_crash_event;
	ret = rproc_register_retained_crash_notifier(&watch->notifier);
	if (ret) {
		wireless_redox_crash_watch_free(watch);
		return ret;
	}
	*output = watch;
#else
	/* Legacy providers retain the original SSR and paired observations. */
	*output = NULL;
#endif
	return 0;
}

int wireless_redox_crash_watch_unregister(void *handle)
{
#ifdef RPROC_RETAINED_CRASH_NOTIFIER
	struct redox_crash_watch *watch = handle;
	int ret;

	ret = rproc_unregister_retained_crash_notifier(&watch->notifier);
	if (!ret)
		wireless_redox_crash_watch_free(watch);
	return ret;
#else
	return -EOPNOTSUPP;
#endif
}
