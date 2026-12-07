// SPDX-License-Identifier: GPL-2.0-only
/* Generic device/class ABI bridge. The native inventory owns the index,
 * name, address qualification, namespace and lifecycle. No cfg80211 object.
 * Attribute layouts from Linux net/wireless/sysfs.c:
 * Copyright 2005-2006 Jiri Benc, 2006 Johannes Berg,
 * Copyright (C) 2020-2021, 2023-2024 Intel Corporation.
 */
#include <linux/device.h>
#include <linux/etherdevice.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include <net/net_namespace.h>

struct redox_wiphy_identity {
    u32 index;
    u8 address[ETH_ALEN];
    u8 mask[ETH_ALEN];
    size_t count;
    bool announced;
    u8 addresses[][ETH_ALEN];
};

static ssize_t index_show(struct device *dev, struct device_attribute *attr, char *buf)
{
    const struct redox_wiphy_identity *id = dev_get_drvdata(dev);
    return sysfs_emit(buf, "%u\n", id->index);
}
static DEVICE_ATTR_RO(index);

static ssize_t macaddress_show(struct device *dev, struct device_attribute *attr, char *buf)
{
    const struct redox_wiphy_identity *id = dev_get_drvdata(dev);
    return sysfs_emit(buf, "%pM\n", id->address);
}
static DEVICE_ATTR_RO(macaddress);

static ssize_t address_mask_show(struct device *dev, struct device_attribute *attr, char *buf)
{
    const struct redox_wiphy_identity *id = dev_get_drvdata(dev);
    return sysfs_emit(buf, "%pM\n", id->mask);
}
static DEVICE_ATTR_RO(address_mask);

static ssize_t addresses_show(struct device *dev, struct device_attribute *attr, char *buf)
{
    const struct redox_wiphy_identity *id = dev_get_drvdata(dev);
    size_t i;
    int pos = 0;
    if (!id->count)
        return sysfs_emit(buf, "%pM\n", id->address);
    for (i = 0; i < id->count; i++)
        pos += sysfs_emit_at(buf, pos, "%pM\n", id->addresses[i]);
    return pos;
}
static DEVICE_ATTR_RO(addresses);

static ssize_t name_show(struct device *dev, struct device_attribute *attr, char *buf)
{
    return sysfs_emit(buf, "%s\n", dev_name(dev));
}
static DEVICE_ATTR_RO(name);

static struct attribute *native_attrs[] = {
    &dev_attr_index.attr, &dev_attr_macaddress.attr,
    &dev_attr_address_mask.attr, &dev_attr_addresses.attr,
    &dev_attr_name.attr, NULL,
};
ATTRIBUTE_GROUPS(native);

static const void *initial_namespace(const struct device *dev)
{
    return &init_net;
}

/* The generic device_create helper emits KOBJ_ADD inside device_add.
 * Reserved inventory must not be discovered by userspace hotplug yet.
 * The class callback is invoked before kobject_uevent marks or broadcasts
 * the add. No Rust/inventory lock or callback is needed here.
 */
static int native_uevent(const struct device *dev, struct kobj_uevent_env *env)
{
    const struct redox_wiphy_identity *id = dev_get_drvdata(dev);

    return id && READ_ONCE(id->announced) ? 0 : -EAGAIN;
}

static struct class native_class = {
    .name = "ieee80211",
    .dev_groups = native_groups,
    .dev_uevent = native_uevent,
    .ns_type = &net_ns_type_operations,
    .namespace = initial_namespace,
};

int wireless_redox_native_wiphy_class_register(void);
void wireless_redox_native_wiphy_class_unregister(void);
int wireless_redox_native_wiphy_register(void *net, struct device *parent,
    u32 index, const char *name, const u8 *address, const u8 *mask,
    const u8 *addresses, size_t count, struct device **out);
void wireless_redox_native_wiphy_announce(struct device *dev);
void wireless_redox_native_wiphy_unregister(struct device *dev);
int wireless_redox_native_wiphy_rename(struct device *dev,
    const char *old_name, const char *new_name);
int wireless_redox_native_wiphy_link(struct device *phy, struct net_device *dev);
void wireless_redox_native_wiphy_unlink(struct net_device *dev);

int wireless_redox_native_wiphy_class_register(void)
{
    return class_register(&native_class);
}

void wireless_redox_native_wiphy_class_unregister(void)
{
    class_unregister(&native_class);
}

int wireless_redox_native_wiphy_register(void *net, struct device *parent,
    u32 index, const char *name, const u8 *address, const u8 *mask,
    const u8 *addresses, size_t count, struct device **out)
{
    struct redox_wiphy_identity *id;
    struct device *dev;

    *out = NULL;
    if (!net_eq(net, &init_net))
        return -EOPNOTSUPP;
    /* Bound the ABI buffer to one sysfs PAGE_SIZE. Rust checks the
     * board identity and name before calling this mechanism. */
    if (!parent || count > (PAGE_SIZE - 1) / 18)
        return -EINVAL;
    id = kzalloc(struct_size(id, addresses, count), GFP_KERNEL);
    if (!id)
        return -ENOMEM;
    id->index = index;
    id->count = count;
    memcpy(id->address, address, ETH_ALEN);
    memcpy(id->mask, mask, ETH_ALEN);
    if (count)
        memcpy(id->addresses, addresses, count * ETH_ALEN);
    /* Generic device-core release, not a module callback: delayed
     * external device references cannot call unloaded Rust/C code. */
    dev = device_create_with_groups(&native_class, parent, 0,
                                    id, NULL, "%s", name);
    if (IS_ERR(dev)) {
        kfree(id);
        return PTR_ERR(dev);
    }
    *out = dev;
    return 0;
}

void wireless_redox_native_wiphy_announce(struct device *dev)
{
    struct redox_wiphy_identity *id = dev_get_drvdata(dev);
    int ret;

    /* Serialized by the original projection owner with rename and del.
     * The native inventory has already committed. Like device_add, a
     * lossy notification failure cannot roll back a live registration.
     */
    if (READ_ONCE(id->announced))
        return;
    WRITE_ONCE(id->announced, true);
    ret = kobject_uevent(&dev->kobj, KOBJ_ADD);
    if (ret)
        dev_warn(dev, "native wiphy add event failed: %d\n", ret);
}

void wireless_redox_native_wiphy_unregister(struct device *dev)
{
    void *id = dev_get_drvdata(dev);
    /* device_del joins active sysfs callbacks before the immutable
     * attribute backing data is freed. The generic release owns dev. */
    device_del(dev);
    dev_set_drvdata(dev, NULL);
    kfree(id);
    put_device(dev);
}

int wireless_redox_native_wiphy_rename(struct device *dev,
    const char *old_name, const char *new_name)
{
    int ret;
    rtnl_lock();
    if (strcmp(dev_name(dev), old_name))
        ret = -ESTALE;
    else
        ret = device_rename(dev, new_name);
    rtnl_unlock();
    return ret;
}

int wireless_redox_native_wiphy_link(struct device *phy, struct net_device *dev)
{
    if (!net_eq(dev_net(dev), &init_net) ||
        dev->dev.parent != phy->parent)
        return -EINVAL;
    return sysfs_create_link(&dev->dev.kobj, &phy->kobj, "phy80211");
}

void wireless_redox_native_wiphy_unlink(struct net_device *dev)
{
    sysfs_remove_link(&dev->dev.kobj, "phy80211");
}
