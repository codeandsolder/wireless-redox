// SPDX-License-Identifier: GPL-2.0-only
#include <linux/pci.h>
#include <linux/ioport.h>
#include <linux/firmware.h>

int wireless_redox_pci_request_bar0(void *device);
void wireless_redox_pci_release_bar0(void *device);
void *wireless_redox_pci_iomap_bar0(void *device);
void wireless_redox_pci_iounmap(void *device, void *address);
void wireless_redox_pci_disable(void *device);
int wireless_redox_pci_master(void *device, bool enable);
int wireless_redox_pci_irq_vector(void *device);
void wireless_redox_pci_free_irq(void *device);
int wireless_redox_pci_aspm(void *device);
int wireless_redox_pci_reset_locked(void *device);
bool wireless_redox_pci_transactions_idle(void *device);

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

int wireless_redox_pci_reset_locked(void *device)
{
	return pci_reset_function_locked(device);
}

bool wireless_redox_pci_transactions_idle(void *device)
{
	return pci_wait_for_pending_transaction(device) != 0;
}

int wireless_redox_pci_firmware(void *device, const char *name,
                               const void **handle, const u8 **data, size_t *size);
void wireless_redox_release_firmware(const void *handle);

int wireless_redox_pci_firmware(void *device, const char *name,
                               const void **handle, const u8 **data, size_t *size)
{
    struct pci_dev *pdev = device;
    const struct firmware *fw;
    int ret = request_firmware(&fw, name, &pdev->dev);

    if (ret)
        return ret;
    *handle = fw;
    *data = fw->data;
    *size = fw->size;
    return 0;
}

void wireless_redox_release_firmware(const void *handle)
{
    release_firmware(handle);
}
