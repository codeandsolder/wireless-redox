// SPDX-License-Identifier: GPL-2.0-only
//! Concrete Linux group recovery composition.
//!
//! The platform owns the physical device binding and external producers.
//! This adapter owns the actual HTC, CE, NAPI, datapath and group resources,
//! so a successful shutdown cannot skip those owners or release their IRQ
//! domain while callbacks or coherent allocations remain.

use core::mem::ManuallyDrop;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_lifecycle::{
        DeviceOps, DevicesDrained, GroupDrained, Inventory, MAX_DEVICES, OwnedRecovery, Quiesced,
        SharedOps, Shutdown,
    },
    transport::BootIdentity,
};

use super::{
    datapath, firmware_memory, htc, napi, peer_group, platform_irq, platform_resources, remoteproc,
    service, spt, wlfw, wlfw_group,
};

/// Bus-specific resources and callbacks not owned by CE/NAPI.
/// Includes external callback producers not owned by the native adapters.
/// MMIO, clock and IRQ resources belong to the concrete device owner.
/// The real hardware DMA fence is a required operation, not a notification
/// or an inference from IRQ shutdown. All operations are retry-safe.
pub(crate) trait Platform {
    fn boot(&self) -> BootIdentity;
    fn close(&mut self) -> Result;
    fn mask(&mut self) -> Result;
    fn join(&mut self) -> Result;
    fn fence_dma(&mut self) -> Result;
    fn drain(&mut self, proof: &Quiesced) -> Result;
    fn release(&mut self, proof: &GroupDrained<'_>) -> Result;
}

/// Device-local runtime. Optional owners represent partial startup, not
/// alternative paths: each successfully acquired owner must be transferred.
pub(crate) struct Parts<P: htc::Protocol, T: Send + 'static, S: datapath::Sink<T>> {
    pub qmi: Option<Arc<dyn wlfw::Callbacks>>,
    pub interrupts: Option<platform_irq::Armed>,
    pub htc: Option<htc::Controller<P>>,
    pub hif: Option<service::Hif<htc::Controller<P>>>,
    pub radio: Option<Arc<datapath::Radio<T, S>>>,
    pub napi: Option<napi::Irqs<Arc<datapath::Radio<T, S>>>>,
}

impl<P: htc::Protocol, T: Send + 'static, S: datapath::Sink<T>> Parts<P, T, S> {
    fn matches(&self, firmware: &remoteproc::UserPd, shared: &GroupResources) -> bool {
        let boot = firmware.boot();
        if self.interrupts.as_ref().is_some_and(|interrupts| {
            interrupts.boot() != boot || interrupts.device().raw() != firmware.device().raw()
        }) {
            return false;
        }
        if let Some(controller) = &self.htc {
            if controller.boot() != boot || !controller.uses_peers(&shared.peers) {
                return false;
            }
        }
        if let Some(hif) = &self.hif {
            if !self
                .interrupts
                .as_ref()
                .is_some_and(|interrupts| hif.uses_interrupts(interrupts))
                || hif.boot() != boot
                || !self
                    .htc
                    .as_ref()
                    .is_some_and(|controller| hif.handler().same_controller(controller))
            {
                return false;
            }
        }
        if let Some(radio) = &self.radio {
            if radio.boot() != boot
                || !shared
                    .pools
                    .as_ref()
                    .is_some_and(|pools| radio.uses_pools(pools))
            {
                return false;
            }
        }
        if let Some(napi) = &self.napi {
            if !self
                .interrupts
                .as_ref()
                .is_some_and(|interrupts| napi.uses_interrupts(interrupts))
                || !self
                    .radio
                    .as_ref()
                    .is_some_and(|radio| Arc::ptr_eq(radio, napi.service()))
            {
                return false;
            }
        }
        true
    }
}

/// Physical member, retaining every acquired owner until fenced release.
/// Dropping an incomplete recovery deliberately retains the original
/// binding rather than freeing possibly hardware-visible resources.
pub(crate) struct Device<B, P: htc::Protocol, T: Send + 'static, S: datapath::Sink<T>> {
    platform: ManuallyDrop<B>,
    resources: ManuallyDrop<Option<platform_resources::Owner>>,
    parts: ManuallyDrop<Parts<P, T, S>>,
    firmware: ManuallyDrop<remoteproc::UserPd>,
    released: bool,
}

impl<B: Platform, P: htc::Protocol, T: Send + 'static, S: datapath::Sink<T>> Device<B, P, T, S> {
    pub(crate) fn new(
        platform: B,
        resources: platform_resources::Owner,
        firmware: remoteproc::UserPd,
        parts: Parts<P, T, S>,
    ) -> Self {
        Self {
            platform: ManuallyDrop::new(platform),
            resources: ManuallyDrop::new(Some(resources)),
            parts: ManuallyDrop::new(parts),
            firmware: ManuallyDrop::new(firmware),
            released: false,
        }
    }

    fn close(&mut self) -> Result {
        if let Some(qmi) = &self.parts.qmi {
            qmi.close();
        }
        if let Some(controller) = &self.parts.htc {
            controller.close();
        }
        if let Some(radio) = &self.parts.radio {
            radio.close_admission();
        }
        if let Some(hif) = &mut self.parts.hif {
            hif.close_admission().map_err(|_| EIO)?;
        }
        self.platform.close()
    }

    fn mask(&mut self) -> Result {
        if let Some(hif) = &mut self.parts.hif {
            hif.mask_interrupts()?;
        }
        if let Some(napi) = &self.parts.napi {
            napi.close();
        }
        self.platform.mask()
    }

    fn join(&mut self) -> Result {
        if let Some(qmi) = &self.parts.qmi {
            qmi.join()?;
        }
        if let Some(hif) = &mut self.parts.hif {
            hif.join()?;
        }
        if let Some(napi) = &mut self.parts.napi {
            napi.join()?;
        }
        if self
            .parts
            .radio
            .as_ref()
            .is_some_and(|radio| !radio.admission_drained())
        {
            return Err(EBUSY);
        }
        self.platform.join()
    }
}

impl<B: Platform, P: htc::Protocol, T: Send + 'static, S: datapath::Sink<T>> DeviceOps
    for Device<B, P, T, S>
{
    type Error = Error;

    fn boot(&self) -> BootIdentity {
        self.platform.boot()
    }

    fn shutdown(&mut self, action: Shutdown) -> Result {
        match action {
            Shutdown::CloseAdmission => self.close(),
            Shutdown::MaskInterrupts => self.mask(),
            Shutdown::JoinCallbacks => self.join(),
            Shutdown::StopFirmware => self.firmware.stop_firmware().map_err(|reason| {
                use wireless_ath12k::remoteproc_power::Error as PowerError;
                match reason {
                    PowerError::State(_) => EBUSY,
                    PowerError::Observe(error)
                    | PowerError::Boot(error)
                    | PowerError::Shutdown(error) => error,
                    PowerError::Phase(_) => EIO,
                }
            }),
            Shutdown::StopDma => {
                self.firmware.verify_root_offline()?;
                self.platform.fence_dma()
            }
        }
    }

    fn drain(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot()) {
            return Err(EINVAL);
        }
        if let Some(hif) = &mut self.parts.hif {
            hif.drain(proof).map_err(|_| EIO)?;
        }
        if let Some(radio) = &self.parts.radio {
            radio.drain(proof)?;
        }
        self.platform.drain(proof)
    }

    fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot()) {
            return Err(EINVAL);
        }
        if self.released {
            return Ok(());
        }
        if let Some(hif) = &mut self.parts.hif {
            hif.release(proof)?;
        }
        if let Some(radio) = &self.parts.radio {
            radio.release(proof)?;
        }
        // Registration destruction joins and unregisters the original
        // physical IRQs before releasing their actual allocated domain.
        drop(self.parts.qmi.take());
        drop(self.parts.napi.take());
        drop(self.parts.hif.take());
        drop(self.parts.radio.take());
        drop(self.parts.htc.take());
        if let Some(interrupts) = self.parts.interrupts.take() {
            // SAFETY: group-wide drain passed; both actual registration
            // sets were destroyed above and cannot be reopened.
            if let Err(interrupts) = unsafe { interrupts.release(proof) } {
                self.parts.interrupts = Some(interrupts);
                return Err(EINVAL);
            }
        }
        self.platform.release(proof)?;
        if let Some(resources) = self.resources.as_ref() {
            // SAFETY: all original register users and their callbacks have
            // been retired, and platform release completed.
            unsafe { resources.release(proof) }?;
        }
        drop(self.resources.take());
        self.released = true;
        Ok(())
    }
}

impl<B, P: htc::Protocol, T: Send + 'static, S: datapath::Sink<T>> Drop for Device<B, P, T, S> {
    fn drop(&mut self) {
        if self.released {
            // SAFETY: all original callbacks and resources are retired.
            unsafe {
                ManuallyDrop::drop(&mut self.parts);
                ManuallyDrop::drop(&mut self.resources);
                ManuallyDrop::drop(&mut self.firmware);
                ManuallyDrop::drop(&mut self.platform);
            }
        }
    }
}

/// Other station-wide owners, including external callback producers,
/// shared station/key/reorder storage and pending management operations.
pub(crate) trait GroupUpper {
    fn close(&mut self) -> Result;
    fn join(&mut self) -> Result;
    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result;
}

/// The original shared DMA and peer resources, retained through recovery.
pub(crate) struct GroupResources {
    pub peers: peer_group::Group,
    pub memory: firmware_memory::Group,
    pub wlfw: wlfw_group::Group,
    pub pools: Option<Arc<datapath::Pools>>,
    pub spt: Option<spt::ArmedGroup>,
}

impl GroupResources {
    fn matches(&self, inventory: &Inventory) -> bool {
        self.peers.inventory() == *inventory
            && self.memory.inventory() == inventory
            && self.wlfw.inventory() == inventory
            && self
                .pools
                .as_ref()
                .is_none_or(|pools| pools.inventory() == inventory)
            && self
                .spt
                .as_ref()
                .is_none_or(|spt| spt.inventory() == Some(inventory))
    }
}

/// Group backend, including the shared peer handle retained across restart.
pub(crate) struct Shared<U> {
    inventory: Inventory,
    resources: ManuallyDrop<GroupResources>,
    upper: ManuallyDrop<U>,
    released: bool,
}

impl<U: GroupUpper> Shared<U> {
    /// Transfer the original resources only after exact inventory preflight.
    pub(crate) fn new(
        inventory: &Inventory,
        resources: &mut Option<GroupResources>,
        upper: &mut Option<U>,
    ) -> Result<Self> {
        if !resources
            .as_ref()
            .is_some_and(|resources| resources.matches(inventory))
            || upper.is_none()
        {
            return Err(EINVAL);
        }
        Ok(Self {
            inventory: *inventory,
            resources: ManuallyDrop::new(resources.take().ok_or(EINVAL)?),
            upper: ManuallyDrop::new(upper.take().ok_or(EINVAL)?),
            released: false,
        })
    }

    pub(crate) fn peers(&self) -> &peer_group::Group {
        &self.resources.peers
    }
}

impl<U: GroupUpper> SharedOps for Shared<U> {
    type Error = Error;

    fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    fn close(&mut self) -> Result {
        self.resources.wlfw.close();
        self.resources.memory.close();
        if let Some(pools) = &self.resources.pools {
            pools.close_admission();
        }
        self.upper.close()
    }

    fn join(&mut self) -> Result {
        self.upper.join()?;
        if !self.resources.wlfw.joined() {
            return Err(EBUSY);
        }
        if self
            .resources
            .pools
            .as_ref()
            .is_some_and(|pools| !pools.admission_drained())
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        self.upper.drain(proof)?;
        if let Some(pools) = &self.resources.pools {
            pools.drain(proof)?;
        }
        self.resources
            .peers
            .retire(proof)
            .map_err(|reason| match reason {
                wireless_ath12k::peer::Error::Busy => EBUSY,
                _ => EINVAL,
            })
    }

    fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        if let Some(pools) = &self.resources.pools {
            pools.release(proof)?;
        }
        if let Some(spt) = &mut self.resources.spt {
            spt.release(proof)?;
        }
        self.resources.memory.release(proof)?;
        drop(self.resources.pools.take());
        drop(self.resources.spt.take());
        self.released = true;
        Ok(())
    }
}

impl<U> Drop for Shared<U> {
    fn drop(&mut self) {
        if self.released {
            // SAFETY: the complete group release barrier succeeded.
            unsafe {
                ManuallyDrop::drop(&mut self.resources);
                ManuallyDrop::drop(&mut self.upper);
            }
        }
    }
}

pub(crate) type Group<B, P, T, S, U> = OwnedRecovery<Device<B, P, T, S>, Shared<U>>;

/// Bind the concrete Linux owners to the sole group recovery cursor.
/// Failed preflight leaves every original resource in its input slot.
pub(crate) fn bind<
    B: Platform,
    P: htc::Protocol,
    T: Send + 'static,
    S: datapath::Sink<T>,
    U: GroupUpper,
>(
    inventory: &Inventory,
    devices: &mut Option<[Option<Device<B, P, T, S>>; MAX_DEVICES]>,
    shared: &mut Option<Shared<U>>,
) -> Result<Group<B, P, T, S, U>> {
    let resources = &shared.as_ref().ok_or(EINVAL)?.resources;
    let devices_ref = devices.as_ref().ok_or(EINVAL)?;
    let first = devices_ref.iter().flatten().next().ok_or(EINVAL)?;
    for device in devices_ref.iter().flatten() {
        let resources_match = device.resources.as_ref().is_some_and(|platform| {
            platform.boot() == device.boot()
                && device.parts.qmi.as_ref().is_none_or(|qmi| {
                    qmi.boot() == device.boot()
                        && qmi.uses(platform, &resources.memory, &resources.wlfw)
                })
                && platform
                    .with(|armed| {
                        Ok(armed.uses_memory(&resources.memory)
                            && armed.device().raw() == device.firmware.device().raw())
                    })
                    .unwrap_or(false)
                && device
                    .parts
                    .interrupts
                    .as_ref()
                    .is_none_or(|interrupts| interrupts.chip() == platform.chip())
        });
        if !resources_match
            || device.firmware.boot() != device.boot()
            || !first.firmware.same_root(&device.firmware)
            || !device.parts.matches(&device.firmware, resources)
        {
            return Err(EINVAL);
        }
    }
    OwnedRecovery::new(inventory, devices, shared).map_err(|_| EINVAL)
}
