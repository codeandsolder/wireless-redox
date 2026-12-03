// SPDX-License-Identifier: GPL-2.0-only
#include <linux/clk.h>
#include <linux/device.h>
#include <linux/dma-mapping.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/of.h>
#include <linux/of_reserved_mem.h>
#include <linux/platform_device.h>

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
int wireless_redox_platform_xo_get(struct device *device, void **handle);
void wireless_redox_platform_xo_put(void *handle);
int wireless_redox_platform_claim(u64 base, u64 bytes);
void wireless_redox_platform_release(u64 base, u64 bytes);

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
