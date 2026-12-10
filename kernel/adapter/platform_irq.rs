// SPDX-License-Identifier: GPL-2.0-only
//! Original direct IRQ or GIC domain allocation for the Wave 7 boot.

use core::{mem::ManuallyDrop, num::NonZeroU32};
use kernel::prelude::*;
use wireless_ath12k::{
    ce_hw::{Chip, PIPE_COUNT},
    dp_irq::Direct,
    firmware_boot::{self, Boot},
    htt::umac_recovery::NotificationRoute,
    platform_irq::{HYBRID_COUNT, Routing, Vector},
    platform_lifecycle::GroupDrained,
    srng_hw::Msi,
    transport::BootIdentity,
};

use super::streaming::DeviceRef;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawVector {
    address: u64,
    data: u32,
    irq: u32,
}

unsafe extern "C" {
    fn wireless_redox_direct_irq(device: *mut c_void, name: *const c_char) -> c_int;
    fn wireless_redox_umac_reset_irq(device: *mut c_void, spi: u32) -> c_int;
    fn wireless_redox_msi_allocate(
        device: *mut c_void,
        vectors: *mut RawVector,
        count: u32,
    ) -> c_int;
    fn wireless_redox_msi_release(device: *mut c_void);
}

fn direct_irq(device: &DeviceRef, name: &kernel::str::CStr) -> Result<NonZeroU32> {
    // SAFETY: retained original device, valid nul-terminated name.
    let irq = unsafe { wireless_redox_direct_irq(device.raw().cast(), name.as_char_ptr()) };
    if irq < 0 {
        return Err(Error::from_errno(irq));
    }
    NonZeroU32::new(u32::try_from(irq).map_err(|_| EINVAL)?).ok_or(EINVAL)
}

fn umac_reset_irq(device: &DeviceRef, chip: Chip) -> Result<Option<NonZeroU32>> {
    // SAFETY: retained original device. The helper resolves only the
    // declared named line and never installs a handler.
    let route = NotificationRoute::new(chip);
    let irq = unsafe { wireless_redox_umac_reset_irq(device.raw().cast(), route.spi()) };
    if irq < 0 {
        return Err(Error::from_errno(irq));
    }
    Ok(NonZeroU32::new(u32::try_from(irq).map_err(|_| EINVAL)?))
}

#[inline(never)]
fn direct(device: &DeviceRef, boot: BootIdentity) -> Result<Routing> {
    let mut ce = [None; PIPE_COUNT];
    for (index, name) in [
        (0, kernel::c_str!("ce0")),
        (1, kernel::c_str!("ce1")),
        (2, kernel::c_str!("ce2")),
        (3, kernel::c_str!("ce3")),
        (5, kernel::c_str!("ce5")),
        (9, kernel::c_str!("ce9")),
    ] {
        ce[index] = Some(direct_irq(device, name)?);
    }
    let dp = Direct {
        tx: [
            direct_irq(device, kernel::c_str!("wbm2host-tx-completions-ring1"))?,
            direct_irq(device, kernel::c_str!("wbm2host-tx-completions-ring2"))?,
            direct_irq(device, kernel::c_str!("wbm2host-tx-completions-ring3"))?,
            direct_irq(device, kernel::c_str!("wbm2host-tx-completions-ring4"))?,
        ],
        reo: [
            direct_irq(device, kernel::c_str!("reo2host-destination-ring1"))?,
            direct_irq(device, kernel::c_str!("reo2host-destination-ring2"))?,
            direct_irq(device, kernel::c_str!("reo2host-destination-ring3"))?,
            direct_irq(device, kernel::c_str!("reo2host-destination-ring4"))?,
        ],
        exception: direct_irq(device, kernel::c_str!("reo2ost-exception"))?,
        rx_release: direct_irq(device, kernel::c_str!("wbm2host-rx-release"))?,
        status: direct_irq(device, kernel::c_str!("reo2host-status"))?,
        monitor: direct_irq(
            device,
            kernel::c_str!("rxdma2host-monitor-destination-mac1"),
        )?,
    };
    let reset = umac_reset_irq(device, Chip::Ipq5332)?;
    report_reset(boot, reset);
    Routing::direct(ce, dp, reset).map_err(|_| EINVAL)
}

// Keep the full allocation off the HIF startup stack. The device
// reference becomes owned only when the kernel allocation succeeds.
struct Domain {
    device: Option<DeviceRef>,
    vectors: [Vector; HYBRID_COUNT],
}

impl Drop for Domain {
    fn drop(&mut self) {
        if let Some(device) = &self.device {
            // SAFETY: this is the exclusive successful allocation.
            // Armed owners can release it only after physical retirement.
            unsafe { wireless_redox_msi_release(device.raw().cast()) };
        }
    }
}

#[inline(never)]
fn hybrid(device: &DeviceRef, boot: BootIdentity) -> Result<(KBox<Domain>, Routing)> {
    let mut raw = KBox::new([RawVector::default(); HYBRID_COUNT], GFP_KERNEL)?;
    let mut domain = KBox::new(
        Domain {
            device: None,
            vectors: [Vector {
                irq: NonZeroU32::MIN,
                message: Msi {
                    address: 0,
                    data: 0,
                },
            }; HYBRID_COUNT],
        },
        GFP_KERNEL,
    )?;
    // SAFETY: platform device is exclusively bound; output covers count.
    kernel::error::to_result(unsafe {
        wireless_redox_msi_allocate(device.raw().cast(), raw.as_mut_ptr(), HYBRID_COUNT as u32)
    })?;
    domain.device = Some(device.clone());
    for (vector, raw) in domain.vectors.iter_mut().zip(raw.iter().copied()) {
        *vector = Vector {
            irq: NonZeroU32::new(raw.irq).ok_or(EINVAL)?,
            message: Msi {
                address: raw.address,
                data: raw.data,
            },
        };
    }
    let reset = umac_reset_irq(device, Chip::Qcn6432)?;
    report_reset(boot, reset);
    let routing = Routing::hybrid(&domain.vectors, reset).map_err(|_| EINVAL)?;
    report_vectors(boot, &domain.vectors);
    Ok((domain, routing))
}

#[inline(never)]
fn report_vectors(boot: BootIdentity, vectors: &[Vector; HYBRID_COUNT]) {
    for (index, vector) in vectors.iter().enumerate() {
        pr_info!(
            "Wave7 MSI allocation: boot={:?} index={} irq={} address={:#x} data={:#x}\n",
            boot,
            index,
            vector.irq,
            vector.message.address,
            vector.message.data,
        );
    }
}

#[inline(never)]
fn report_reset(boot: BootIdentity, reset: Option<NonZeroU32>) {
    if let Some(irq) = reset {
        pr_info!(
            "Wave7 named UMAC reset candidate: boot={:?} irq={}\n",
            boot,
            irq,
        );
    }
}

/// Unpublished interrupt allocation. Automatic rollback remains possible
/// until any hardware message is programmed or physical line registered.
pub(crate) struct Prepared {
    boot: BootIdentity,
    device: DeviceRef,
    routing: Routing,
    domain: Option<KBox<Domain>>,
}

impl Prepared {
    /// # Safety
    /// The caller exclusively controls this bound platform device and its
    /// interrupt domain. Do not register handlers or publish MSI messages
    /// until the prepared allocation is armed and retained.
    pub(crate) unsafe fn allocate(
        device: DeviceRef,
        boot: BootIdentity,
        chip: Chip,
    ) -> Result<Self> {
        let (domain, routing) = match chip {
            Chip::Ipq5332 => (None, direct(&device, boot)?),
            Chip::Qcn6432 => {
                let (domain, routing) = hybrid(&device, boot)?;
                (Some(domain), routing)
            }
        };
        Ok(Self {
            boot,
            device,
            routing,
            domain,
        })
    }

    /// Retain the domain even on incomplete ring initialization.
    pub(crate) fn arm(self) -> Armed {
        Armed {
            boot: self.boot,
            device: ManuallyDrop::new(self.device),
            domain: ManuallyDrop::new(self.domain),
            routing: self.routing,
        }
    }
}

/// Interrupt resources that may be visible to device hardware.
pub(crate) struct Armed {
    boot: BootIdentity,
    device: ManuallyDrop<DeviceRef>,
    domain: ManuallyDrop<Option<KBox<Domain>>>,
    routing: Routing,
}

impl Armed {
    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) const fn routing(&self) -> &Routing {
        &self.routing
    }

    /// Complete original MSI allocation in descriptor-index order.
    /// No vector is assigned to another consumer by reading this inventory.
    /// Direct interrupt domains have no MSI descriptors.
    pub(crate) fn hybrid_vectors(&self) -> Option<&[Vector; HYBRID_COUNT]> {
        self.domain.as_ref().map(|domain| &domain.vectors)
    }

    pub(crate) fn chip(&self) -> Chip {
        self.routing.dp().chip()
    }

    pub(super) fn device(&self) -> &DeviceRef {
        &self.device
    }

    /// The firmware-ready gate requires the actual allocated hybrid
    /// domain. Handler registration and enablement occur during HIF
    /// startup, after the WLAN configuration has been acknowledged.
    pub(crate) fn confirm_firmware_msi(
        &self,
        boot: &mut Boot<impl AsRef<[u8]>>,
    ) -> core::result::Result<(), firmware_boot::Error> {
        let origin = boot.identity();
        if self.boot != origin.boot || self.chip() != Chip::Qcn6432 {
            return Err(firmware_boot::Error::WrongHif);
        }
        boot.confirm_msi(origin)
    }

    /// # Safety
    /// All original CE and DP registrations have been destroyed; group
    /// proof establishes device quiescence. A failed proof retains owner.
    pub(crate) unsafe fn release(self, proof: &GroupDrained<'_>) -> core::result::Result<(), Self> {
        if !proof.quiesced().contains(self.boot) {
            return Err(self);
        }
        drop(ManuallyDrop::into_inner(self.domain));
        drop(ManuallyDrop::into_inner(self.device));
        Ok(())
    }
}
