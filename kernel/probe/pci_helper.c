// SPDX-License-Identifier: GPL-2.0-only
#include <linux/pci.h>
#include <linux/ioport.h>
#include <linux/module.h>
#include <linux/lockdep.h>

int wireless_redox_pci_request_bar0(void *device);
void wireless_redox_pci_release_bar0(void *device);
void *wireless_redox_pci_iomap_bar0(void *device);
void wireless_redox_pci_iounmap(void *device, void *address);
void wireless_redox_pci_disable(void *device);
int wireless_redox_pci_master(void *device, bool enable);
int wireless_redox_pci_irq_vector(void *device);
void wireless_redox_pci_free_irq(void *device);
int wireless_redox_pci_aspm(void *device);
int wireless_redox_pci_fence_locked(void *device);
int wireless_redox_pci_contain_locked(void *device);
u64 wireless_redox_pci_address(void *device);
bool wireless_redox_pci_module_hold(void);
void wireless_redox_pci_module_release(void);

int wireless_redox_pci_request_bar0(void *device)
{
	struct pci_dev *pdev = device;
	unsigned long flags = pci_resource_flags(pdev, 0);

	if (!(flags & IORESOURCE_MEM) || (flags & IORESOURCE_UNSET))
		return -EINVAL;
	return pci_request_region(pdev, 0, "wireless-mt7925");
}

void wireless_redox_pci_release_bar0(void *device)
{
	pci_release_region(device, 0);
}

void *wireless_redox_pci_iomap_bar0(void *device)
{
	return pci_iomap(device, 0, 0);
}

void wireless_redox_pci_iounmap(void *device, void *address)
{
	pci_iounmap(device, address);
}

void wireless_redox_pci_disable(void *device)
{
	pci_disable_device(device);
}

int wireless_redox_pci_master(void *device, bool enable)
{
	struct pci_dev *pdev = device;
	u16 command;
	int ret;

	if (enable)
		pci_set_master(pdev);
	else
		pci_clear_master(pdev);
	ret = pci_read_config_word(pdev, PCI_COMMAND, &command);
	if (ret)
		return pcibios_err_to_errno(ret);
	if (command == 0xffff)
		return -ENODEV;
	if (!!(command & PCI_COMMAND_MASTER) != enable)
		return -EIO;
	return 0;
}

/* Return 1 for an exclusive MSI/MSI-X vector, 0 for shared INTx. */
int wireless_redox_pci_irq_vector(void *device)
{
	struct pci_dev *pdev = device;
	int ret = pci_alloc_irq_vectors(pdev, 1, 1, PCI_IRQ_ALL_TYPES);

	if (ret < 0)
		return ret;
	return !!(pdev->msi_enabled || pdev->msix_enabled);
}

void wireless_redox_pci_free_irq(void *device)
{
	pci_free_irq_vectors(device);
}

int wireless_redox_pci_aspm(void *device)
{
	struct pci_dev *pdev = device;
	struct pci_dev *parent = pci_upstream_bridge(pdev);
	u16 endpoint, upstream = 0;
	int ret;

	ret = pcie_capability_read_word(pdev, PCI_EXP_LNKCTL, &endpoint);
	if (ret)
		return pcibios_err_to_errno(ret);
	if (endpoint == 0xffff)
		return -ENODEV;
	if (parent) {
		ret = pcie_capability_read_word(parent, PCI_EXP_LNKCTL, &upstream);
		if (ret)
			return pcibios_err_to_errno(ret);
		if (upstream == 0xffff)
			return -ENODEV;
	}
	return !!((endpoint | upstream) & PCI_EXP_LNKCTL_ASPMC);
}

/*
 * The PCI driver core holds the device mutex across probe/remove. Also
 * block userspace config transactions across the entire reset/verification
 * sequence, as pci_reset_function() does when it acquires its own locks.
 */
static int redox_pci_contain(struct pci_dev *pdev)
{
	int ret = wireless_redox_pci_master(pdev, false);

	if (ret)
		return ret;
	if (!pci_wait_for_pending_transaction(pdev))
		return -ETIMEDOUT;
	return wireless_redox_pci_master(pdev, false);
}

int wireless_redox_pci_contain_locked(void *device)
{
	struct pci_dev *pdev = device;
	int ret;

	lockdep_assert_held(&pdev->dev.mutex);
	pci_cfg_access_lock(pdev);
	ret = redox_pci_contain(pdev);
	pci_cfg_access_unlock(pdev);
	return ret;
}

int wireless_redox_pci_fence_locked(void *device)
{
	struct pci_dev *pdev = device;
	int ret;

	lockdep_assert_held(&pdev->dev.mutex);
	pci_cfg_access_lock(pdev);
	ret = wireless_redox_pci_master(pdev, false);
	if (!ret)
		ret = pci_reset_function_locked(pdev);
	if (!ret)
		ret = redox_pci_contain(pdev);
	else
		/* Preserve the reset error, but contain even on reset failure. */
		wireless_redox_pci_master(pdev, false);
	pci_cfg_access_unlock(pdev);
	return ret;
}

u64 wireless_redox_pci_address(void *device)
{
	struct pci_dev *pdev = device;

	return ((u64)(u32)pci_domain_nr(pdev->bus) << 16) |
	       ((u64)pdev->bus->number << 8) | pdev->devfn;
}

/* A bound or quarantined graph may contain module-owned callbacks.
 * Normal administrative unload therefore requires unbinding first.
 */
bool wireless_redox_pci_module_hold(void)
{
	return try_module_get(THIS_MODULE);
}

void wireless_redox_pci_module_release(void)
{
	module_put(THIS_MODULE);
}
