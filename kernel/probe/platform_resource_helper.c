// SPDX-License-Identifier: GPL-2.0-only
#include <linux/clk.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/of_graph.h>
#include <linux/of_reserved_mem.h>
#include <linux/platform_device.h>
#include <linux/string.h>

/* Only unsolicited startup indications and cross-member barriers use
 * this budget. QMI transactions, HTC responses and refill retain their
 * protocol-specific clocks. Read once before the original group starts.
 */
static unsigned int startup_wait_ms = 60000;
module_param(startup_wait_ms, uint, 0444);
MODULE_PARM_DESC(startup_wait_ms, "Asynchronous native startup wait per phase in milliseconds (nonzero)");

u32 wireless_redox_startup_wait_ms(void);

u32 wireless_redox_startup_wait_ms(void)
{
	return startup_wait_ms;
}

struct wireless_redox_range {
	u64 base;
	u64 bytes;
};

struct wireless_redox_platform_info {
	struct wireless_redox_range registers;
	struct wireless_redox_range ddr;
	struct wireless_redox_range m3;
	struct wireless_redox_range mlo;
	u32 chip;
	u32 mode;
	u32 bdf;
	u32 has_bdf;
};

int wireless_redox_platform_info(struct device *device,
				 struct wireless_redox_platform_info *info);
int wireless_redox_platform_dma_mask(struct device *device);
int wireless_redox_recovery_pcie(struct device *device, u64 address);
int wireless_redox_platform_xo_get(struct device *device, void **handle);
void wireless_redox_platform_xo_put(void *handle);
int wireless_redox_platform_claim(u64 base, u64 bytes);
void wireless_redox_platform_release(u64 base, u64 bytes);

int wireless_redox_wave7_board_id(struct device *device, u32 *board_id);

int wireless_redox_wave7_board_id(struct device *device, u32 *board_id)
{
	struct device_node *node = device->of_node;
	int count;

	if (!dev_is_platform(device) || !node ||
	    !of_machine_is_compatible("acer,wave7"))
		return -ENODEV;
	if (!of_property_present(node, "qcom,board_id"))
		return -ENOENT;
	count = of_property_count_u32_elems(node, "qcom,board_id");
	if (count != 1)
		return -EINVAL;
	return of_property_read_u32(node, "qcom,board_id", board_id);
}

static int wireless_redox_platform_reservation(struct device_node *node,
					       const char *name,
					       bool required,
					       struct wireless_redox_range *range)
{
	struct device_node *target;
	struct reserved_mem *reserved;
	int index;

	index = of_property_match_string(node, "memory-region-names", name);
	if (index < 0) {
		if (!required && index == -ENODATA)
			return 0;
		return index;
	}

	target = of_parse_phandle(node, "memory-region", index);
	if (!target)
		return -EINVAL;
	reserved = of_reserved_mem_lookup(target);
	if (!reserved) {
		of_node_put(target);
		return -EINVAL;
	}
	/* Reserved memory must remain unavailable to the ordinary allocator.
	 * The exact target uses no-map for all WLFW memory regions.
	 */
	if (!of_property_read_bool(target, "no-map")) {
		of_node_put(target);
		return -EINVAL;
	}
	range->base = reserved->base;
	range->bytes = reserved->size;
	of_node_put(target);
	if (!range->base || !range->bytes)
		return -EINVAL;
	return 0;
}

int wireless_redox_platform_info(struct device *device,
				 struct wireless_redox_platform_info *info)
{
	struct device_node *node = device->of_node;
	struct resource *resource;
	int count, ret;

	if (!dev_is_platform(device) || !node)
		return -EINVAL;
	*info = (struct wireless_redox_platform_info) {};

	if (of_device_is_compatible(node, "qcom,ipq5332-wifi")) {
		info->chip = 0;
		resource = platform_get_resource(to_platform_device(device),
						 IORESOURCE_MEM, 0);
		if (!resource || resource->end < resource->start)
			return -ENODEV;
		info->registers.base = resource->start;
		info->registers.bytes = resource_size(resource);
	} else if (of_device_is_compatible(node, "qcom,qcn6432-wifi")) {
		info->chip = 1;
		/* Its BAR is supplied by the correlated WLFW device-info reply. */
	} else {
		return -ENODEV;
	}

	if (of_property_present(node, "qcom,tgt-mem-mode")) {
		ret = of_property_read_u32(node, "qcom,tgt-mem-mode", &info->mode);
		if (ret)
			return ret;
	}

	if (of_property_present(node, "qcom,bdf-addr")) {
		count = of_property_count_u32_elems(node, "qcom,bdf-addr");
		if (count < 0)
			return count;
		if (info->mode < count) {
			ret = of_property_read_u32_index(node, "qcom,bdf-addr",
							  info->mode, &info->bdf);
			if (ret)
				return ret;
			info->has_bdf = 1;
		}
	}
	ret = wireless_redox_platform_reservation(node, "host-ddr-mem",
						   true, &info->ddr);
	if (ret)
		return ret;
	ret = wireless_redox_platform_reservation(node, "m3-dump",
						   false, &info->m3);
	if (ret)
		return ret;
	return wireless_redox_platform_reservation(node, "mlo-global-mem",
						   false, &info->mlo);
}

/*
 * The Wave7 QCN6432 is attached to a firmware-owned PCIe controller, not
 * a Linux-enumerated endpoint. Validate the original board slot and its
 * disabled host controller's named DBI aperture before claiming one word.
 * Never map a live Linux PCI host's registers or guess a slot from an IRQ.
 */
int wireless_redox_recovery_pcie(struct device *device, u64 address)
{
	struct device_node *node;
	struct resource dbi;
	const char *status;
	u32 slot, domain;
	int index, ret;
	bool found = false;

	if (!dev_is_platform(device) || !device->of_node ||
	    !of_machine_is_compatible("acer,wave7") ||
	    !of_device_is_compatible(device->of_node, "qcom,qcn6432-wifi"))
		return -ENODEV;

	if (of_property_count_u32_elems(device->of_node, "qcom,pci_slot_id") != 1 ||
	    of_property_read_u32(device->of_node, "qcom,pci_slot_id", &slot) ||
	    slot != 1)
		return -EINVAL;

	for_each_compatible_node(node, NULL, "qcom,pcie-ipq5332") {
		if (of_property_read_u32(node, "linux,pci-domain", &domain) ||
		    domain != slot)
			continue;

		ret = -EINVAL;
		if (found || of_device_is_available(node) ||
		    of_property_read_string(node, "status", &status) ||
		    strcmp(status, "disabled"))
			goto out;

		index = of_property_match_string(node, "reg-names", "dbi");
		if (index < 0)
			goto out;
		ret = of_address_to_resource(node, index, &dbi);
		if (ret)
			goto out;
		ret = -EINVAL;
		if (!(dbi.flags & IORESOURCE_MEM) || dbi.end < dbi.start ||
		    resource_size(&dbi) < 0x888 ||
		    address < dbi.start || address - dbi.start != 0x884)
			goto out;

		found = true;
	}

	return found ? 0 : -ENODEV;
out:
	of_node_put(node);
	return ret;
}

int wireless_redox_platform_dma_mask(struct device *device)
{
	return dma_set_mask_and_coherent(device, DMA_BIT_MASK(32));
}

int wireless_redox_platform_xo_get(struct device *device, void **handle)
{
	struct clk *clock;
	int ret;

	if (!of_device_is_compatible(device->of_node, "qcom,ipq5332-wifi"))
		return -EINVAL;
	clock = clk_get(device, "xo");
	if (IS_ERR(clock))
		return PTR_ERR(clock);
	ret = clk_prepare_enable(clock);
	if (ret) {
		clk_put(clock);
		return ret;
	}
	*handle = clock;
	return 0;
}

void wireless_redox_platform_xo_put(void *handle)
{
	struct clk *clock = handle;

	clk_disable_unprepare(clock);
	clk_put(clock);
}

int wireless_redox_platform_claim(u64 base, u64 bytes)
{
	/* Native geometry validation rejects empty/overflowing ranges. A
	 * resource claim prevents collisions with another bound driver.
	 */
	if (!bytes || (resource_size_t)base != base ||
	    (resource_size_t)bytes != bytes ||
	    (resource_size_t)(base + bytes - 1) != base + bytes - 1 ||
	    base + bytes - 1 < base)
		return -EINVAL;
	if (!request_mem_region(base, bytes, "wireless-redox"))
		return -EBUSY;
	return 0;
}

void wireless_redox_platform_release(u64 base, u64 bytes)
{
	release_mem_region(base, bytes);
}

void wireless_redox_reserved_zero(void __iomem *address, size_t bytes);

void wireless_redox_reserved_zero(void __iomem *address, size_t bytes)
{
	memset_io(address, 0, bytes);
	wmb();
	/* Complete the last posted write before allowing the QMI grant. */
	readb(address + bytes - 1);
}

/* Only copy immutable DT/device strings. Path and selection logic is Rust. */
struct wireless_redox_file_names {
	u8 subdirectory[100];
	u8 variant[32];
	u8 device[64];
};

int wireless_redox_file_names(struct device *device,
			     struct wireless_redox_file_names *names);

static int wireless_redox_optional_string(struct device_node *node,
					  const char *property,
					  char *output, size_t size)
{
	const char *value;
	int ret;

	if (!of_property_present(node, property))
		return 0;
	ret = of_property_read_string(node, property, &value);
	if (ret)
		return ret;
	return strscpy(output, value, size) < 0 ? -E2BIG : 0;
}

int wireless_redox_file_names(struct device *device,
			     struct wireless_redox_file_names *names)
{
	struct device_node *node = device->of_node;
	int ret;

	if (!node || !dev_is_platform(device))
		return -EINVAL;
	*names = (struct wireless_redox_file_names) {};
	ret = wireless_redox_optional_string(node, "firmware-name",
					     (char *)names->subdirectory,
					     sizeof(names->subdirectory));
	if (ret)
		return ret;
	ret = wireless_redox_optional_string(node, "qcom,calibration-variant",
					     (char *)names->variant,
					     sizeof(names->variant));
	if (ret)
		return ret;
	return strscpy((char *)names->device, dev_name(device),
		       sizeof(names->device)) < 0 ? -E2BIG : 0;
}

/* Generic OF graph access. Rust validates and orders the complete ring.
 * Every returned device-node pointer owns an OF reference. */

struct wireless_redox_node_info {
	struct device_node *next;
	struct device_node *previous;
	u32 chip;
	u32 controller;
};

struct device_node *wireless_redox_platform_node(struct device *device);
void wireless_redox_platform_node_put(struct device_node *node);
int wireless_redox_platform_node_info(struct device_node *node,
				      struct wireless_redox_node_info *info);

struct device_node *wireless_redox_platform_node(struct device *device)
{
	if (!dev_is_platform(device))
		return NULL;
	return of_node_get(device->of_node);
}

void wireless_redox_platform_node_put(struct device_node *node)
{
	of_node_put(node);
}

static int wireless_redox_graph_peer(struct device_node *node, u32 port,
				     u32 peer_port, struct device_node **out)
{
	struct device_node *endpoint, *remote, *reverse, *parent = NULL;
	struct of_endpoint parsed;
	int ret = -EINVAL;

	endpoint = of_graph_get_endpoint_by_regs(node, port, -1);
	if (!endpoint)
		return -EINVAL;
	remote = of_graph_get_remote_endpoint(endpoint);
	if (!remote)
		goto put_endpoint;
	if (of_graph_parse_endpoint(remote, &parsed) || parsed.port != peer_port)
		goto put_remote;
	reverse = of_graph_get_remote_endpoint(remote);
	if (reverse == endpoint)
		parent = of_graph_get_port_parent(remote);
	of_node_put(reverse);
	if (parent) {
		*out = parent;
		ret = 0;
	}
put_remote:
	of_node_put(remote);
put_endpoint:
	of_node_put(endpoint);
	return ret;
}

int wireless_redox_platform_node_info(struct device_node *node,
				      struct wireless_redox_node_info *info)
{
	int ret;

	*info = (struct wireless_redox_node_info) {};
	if (!of_device_is_available(node))
		return -ENODEV;
	if (of_device_is_compatible(node, "qcom,ipq5332-wifi"))
		info->chip = 0;
	else if (of_device_is_compatible(node, "qcom,qcn6432-wifi"))
		info->chip = 1;
	else
		return -ENODEV;
	info->controller = of_property_read_bool(node, "qcom,wsi-controller");

	if (!of_graph_is_present(node))
		return 0;
	/* These are directed point-to-point links, not arbitrary graph
	 * endpoints. A present but malformed graph cannot become a singleton.
	 */
	if (of_graph_get_endpoint_count(node) != 2)
		return -EINVAL;
	ret = wireless_redox_graph_peer(node, 0, 1, &info->next);
	if (ret)
		return ret;
	ret = wireless_redox_graph_peer(node, 1, 0, &info->previous);
	if (ret) {
		of_node_put(info->next);
		info->next = NULL;
	}
	return ret;
}


bool wireless_redox_platform_module_hold(void);
void wireless_redox_platform_module_release(void);
int wireless_redox_platform_bound(struct device *device);

/* The last probe can queue group work before the driver core installs
 * drvdata and calls driver_bound(). Never wait for the device mutex here:
 * remove holds it while closing the group queue and joining the worker.
 */
int wireless_redox_platform_bound(struct device *device)
{
	bool ready;

	if (!device_trylock(device))
		return -EAGAIN;
	ready = device_is_bound(device) && device->driver &&
		device->driver->owner == THIS_MODULE && dev_get_drvdata(device);
	device_unlock(device);
	return ready ? 0 : -ENODEV;
}

bool wireless_redox_platform_module_hold(void)
{
	return try_module_get(THIS_MODULE);
}

void wireless_redox_platform_module_release(void)
{
	module_put(THIS_MODULE);
}

#ifdef WIRELESS_REDOX_COLD_BOOT
#include <linux/panic.h>

int wireless_redox_coldboot_validate(void);

int wireless_redox_coldboot_validate(void)
{
	struct device_node *chosen;
	bool diagnostic, powered;

	if (IS_ENABLED(CONFIG_MODULE_UNLOAD) || IS_ENABLED(CONFIG_WATCHDOG) ||
	    IS_ENABLED(CONFIG_MAGIC_SYSRQ) || IS_ENABLED(CONFIG_KEXEC_CORE) ||
	    IS_ENABLED(CONFIG_CRASH_DUMP) || IS_ENABLED(CONFIG_OF_DYNAMIC) ||
	    IS_ENABLED(CONFIG_DEBUG_FS) || READ_ONCE(panic_timeout) != 0 ||
	    !of_machine_is_compatible("acer,wave7"))
		return -EPERM;

	chosen = of_find_node_by_path("/chosen");
	if (!chosen)
		return -ENODEV;
	diagnostic = of_property_read_bool(chosen,
					  "wireless-redox,coldboot-diagnostic");
	powered = of_property_read_bool(chosen,
				       "wireless-redox,powered-diagnostic");
	of_node_put(chosen);

	/* These immutable markers distinguish the two diagnostic images;
	 * neither is a physical reset or DMA retirement witness.
	 */
	return diagnostic &&
	       powered == IS_ENABLED(WIRELESS_REDOX_POWERED_DIAGNOSTIC)
	       ? 0 : -EPERM;
}
#endif
