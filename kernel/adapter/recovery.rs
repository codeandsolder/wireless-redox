// SPDX-License-Identifier: GPL-2.0-only
//! Concrete Linux group recovery composition.
//!
//! The platform owns the physical device binding and external producers.
//! This adapter owns the actual HTC, CE, NAPI, datapath and group resources,
//! so a successful shutdown cannot skip those owners or release their IRQ
//! domain while callbacks or coherent allocations remain.
//! Advance recovery from process context outside RTNL, wiphy, HIF and
//! upper callback locks: the monitor worker may be waiting for RTNL.

use core::mem::ManuallyDrop;
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    platform_lifecycle::{
        DeviceOps, DevicesDrained, GroupDrained, GroupShutdown, Inventory, MAX_DEVICES,
        OwnedRecovery, ParkedDiagnostic, Quiesced, SharedOps, Shutdown, StartupDevice,
        StartupShared,
    },
    transport::BootIdentity,
};

use super::{
    ath12k_platform::Graph, firmware_memory, hif_start, htc, monitor_netdev, peer_group,
    platform_resources, remoteproc, wlfw, wlfw_group,
};

/// Bus-specific resources and callbacks not owned by CE/NAPI.
/// Includes external callback producers not owned by the native adapters.
/// MMIO, clock and IRQ resources belong to the concrete device owner.
/// The real hardware DMA fence is a required operation, not a notification
/// or an inference from IRQ shutdown. All operations are retry-safe.
pub(crate) trait Platform {
    /// Only a distinct immutable cold-only diagnostic image may enable this.
    const POWERED_DIAGNOSTIC: bool;

    fn boot(&self) -> BootIdentity;
    fn close(&mut self) -> Result;
    fn mask(&mut self) -> Result;
    fn join(&mut self) -> Result;
    /// Hold the original group's powered producers after callback join.
    /// The backend obtains exact WLAN OFF acknowledgements on the
    /// original joined services when its physical contract requires them.
    /// A failed/lost service may only use an independently qualified
    /// physical shutdown path, never a manufactured OFF witness.
    fn halt_powered_group<P: htc::Protocol>(
        inventory: &Inventory,
        members: [Option<PoweredMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result
    where
        Self: Sized;
    /// An independent one-shot diagnostic on the original joined members.
    /// Success must not imply a DMA fence or permit firmware shutdown.
    fn diagnose_powered_group<P: htc::Protocol>(
        inventory: &Inventory,
        members: [Option<PoweredMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result
    where
        Self: Sized;
    /// Establish held isolation and transaction drainage across the exact
    /// original group, after its firmware execution owners have stopped.
    fn fence_group<P: htc::Protocol>(
        inventory: &Inventory,
        members: [Option<PhysicalMember<'_, Self, P>>; MAX_DEVICES],
    ) -> Result
    where
        Self: Sized;
    fn drain(&mut self, proof: &Quiesced) -> Result;
    fn release(&mut self, proof: &GroupDrained<'_>) -> Result;
}

/// Original retained physical member, borrowed only by a group barrier.
pub(crate) struct PhysicalMember<'a, B, P: htc::Protocol> {
    pub(crate) platform: &'a mut B,
    pub(crate) firmware: &'a remoteproc::UserPd,
    pub(crate) resources: &'a platform_resources::Owner,
    pub(crate) hif: Option<&'a hif_start::Owner<P>>,
}

/// Original joined member before firmware shutdown. The original service
/// remains accessible even when ordinary ingress has permanently closed.
pub(crate) struct PoweredMember<'a, B, P: htc::Protocol> {
    pub(crate) physical: PhysicalMember<'a, B, P>,
    service: &'a dyn wlfw::Retirement,
}

/// Borrow the original joined device independently from its mutable
/// physical backend. This is not a new service or resource owner.
pub(crate) struct JoinedMember<'a, P: htc::Protocol> {
    pub(crate) firmware: &'a remoteproc::UserPd,
    pub(crate) resources: &'a platform_resources::Owner,
    hif: Option<&'a hif_start::Owner<P>>,
    service: &'a dyn wlfw::Retirement,
}

impl<'a, B: Platform, P: htc::Protocol> PoweredMember<'a, B, P> {
    /// Split the original backend and joined service so the retained
    /// fence cursor can advance using the exact same physical resources.
    pub(crate) fn split(self) -> Result<(&'a mut B, JoinedMember<'a, P>)> {
        let PhysicalMember {
            platform,
            firmware,
            resources,
            hif,
        } = self.physical;
        let boot = platform.boot();
        if boot != firmware.boot()
            || boot != resources.boot()
            || boot != self.service.boot()
            || hif.is_some_and(|hif| hif.boot() != boot || !hif.uses_resources(resources))
        {
            return Err(EINVAL);
        }
        Ok((
            platform,
            JoinedMember {
                firmware,
                resources,
                hif,
                service: self.service,
            },
        ))
    }
}

impl<P: htc::Protocol> JoinedMember<'_, P> {
    pub(crate) fn boot(&self) -> BootIdentity {
        self.resources.boot()
    }

    /// The exact joined service incarnation for the original physical
    /// member. A not-yet-running or already-stopped lane has no origin.
    pub(crate) fn diagnostic_origin(&self) -> Result<wireless_ath12k::qmi_session::Identity> {
        let origin = self.service.diagnostic_origin()?;
        if origin.boot != self.boot() || origin.boot != self.firmware.boot() {
            return Err(EINVAL);
        }
        Ok(origin)
    }

    /// Exchange one typed pre-OFF firmware diagnostic on the original
    /// joined service. No new socket or firmware session is acquired.
    /// The backend must close host admission, verify each actual gate
    /// readback and obtain separate physical quiescence evidence.
    pub(crate) fn diagnostic(
        &self,
        origin: wireless_ath12k::qmi_session::Identity,
        command: wireless_ath12k::qmi::diagnostic::Command,
    ) -> Result<wireless_ath12k::qmi::diagnostic::Reply> {
        if origin != self.diagnostic_origin()? {
            return Err(EINVAL);
        }
        self.service.diagnostic(origin, command)
    }

    fn cache_hif(&self) -> Result<&hif_start::Owner<P>> {
        let hif = self.hif.ok_or(ENODEV)?;
        if hif.boot() != self.boot() || !hif.uses_resources(self.resources) {
            return Err(EINVAL);
        }
        Ok(hif)
    }

    /// Drain the original joined cache lane before taking its baseline.
    pub(crate) fn cache_prepare_step(&self, deadline_ns: u64) -> Result<bool> {
        self.cache_hif()?.cache_prepare_step(deadline_ns)
    }

    /// Advance the original joined flush under the caller's powered
    /// epoch lock. No normal producer is reopened.
    pub(crate) fn cache_flush_step(
        &self,
        original: wireless_ath12k::dp_hw::observation::ReoCacheBlock,
        address: u64,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::CacheProgress> {
        self.cache_hif()?
            .cache_flush_step(original, address, deadline_ns)
    }

    /// Advance the same retained lane's whole-cache unblock and readback.
    pub(crate) fn cache_unblock_step(
        &self,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::RestoreProgress> {
        self.cache_hif()?.cache_unblock_step(deadline_ns)
    }

    /// Reobserve the original joined restoration without publishing.
    pub(crate) fn cache_revalidate(&self) -> Result<wireless_ath12k::reo::CacheRestore> {
        self.cache_hif()?.cache_revalidate()
    }

    /// Transfer the original initialized host-ring stop plan once.
    /// Partial setup without an initialized witness cannot use this
    /// stage as evidence of absent DMA. The backend retains the plan
    /// through every subsequent powered transition and failed attempt.
    pub(crate) fn take_host_source_stop(
        &self,
    ) -> Result<KBox<wireless_ath12k::dp_hw::HostSourceStop>> {
        let hif = self.hif.ok_or(ENODEV)?;
        if hif.boot() != self.boot() || !hif.uses_resources(self.resources) {
            return Err(EINVAL);
        }
        hif.take_host_source_stop()
    }

    /// Transfer the original initialized host completion-ring inventory once.
    pub(crate) fn take_host_destination_stop(
        &self,
    ) -> Result<KBox<wireless_ath12k::dp_hw::HostDestinationStop>> {
        let hif = self.hif.ok_or(ENODEV)?;
        if hif.boot() != self.boot() || !hif.uses_resources(self.resources) {
            return Err(EINVAL);
        }
        hif.take_host_destination_stop()
    }

    /// Publish the original joined WLAN OFF without waiting for its reply.
    pub(crate) fn begin_stop_wlan(&self, origin: wireless_ath12k::qmi_session::Identity) -> Result {
        if origin != self.diagnostic_origin()? {
            return Err(EINVAL);
        }
        self.service.begin_stop(origin)
    }

    /// Advance the original WLAN retirement lane, retaining its exact
    /// service and OFF witness across retries. An unstarted WLAN mode
    /// does not prove that earlier firmware memory activity was absent.
    pub(crate) fn stop_wlan(&self) -> Result<wireless_ath12k::wlfw::StopOutcome> {
        let outcome = self.service.stop()?;
        if let wireless_ath12k::wlfw::StopOutcome::Off(off) = outcome
            && (off.identity().boot != self.boot() || off.chip() != self.resources.chip())
        {
            return Err(EINVAL);
        }
        Ok(outcome)
    }
}

/// Device-local runtime. Optional owners represent partial startup, not
/// alternative paths: each successfully acquired owner must be transferred.
pub(crate) struct Parts<P: htc::Protocol> {
    pub qmi: Option<Arc<dyn wlfw::Callbacks<P>>>,
    pub hif: Option<hif_start::Owner<P>>,
    pub monitor: Option<Arc<dyn monitor_netdev::Callbacks<P>>>,
}

impl<P: htc::Protocol> Parts<P> {
    fn matches(&self, firmware: &remoteproc::UserPd, shared: &GroupResources) -> bool {
        self.hif
            .as_ref()
            .is_none_or(|hif| hif.boot() == firmware.boot() && hif.uses_group(&shared.wlfw))
            && self.monitor.as_ref().is_none_or(|monitor| {
                monitor.boot() == firmware.boot()
                    && self.hif.as_ref().is_some_and(|hif| monitor.uses(hif))
            })
    }
}

/// Physical member, retaining every acquired owner until fenced release.
/// Dropping an incomplete recovery deliberately retains the original
/// binding rather than freeing possibly hardware-visible resources.
struct DeviceState<B, P: htc::Protocol> {
    platform: ManuallyDrop<B>,
    resources: ManuallyDrop<Option<platform_resources::Owner>>,
    parts: ManuallyDrop<Parts<P>>,
    firmware: ManuallyDrop<remoteproc::UserPd>,
    graph: ManuallyDrop<Graph>,
    exposed: bool,
    released: bool,
}

impl<B: Platform, P: htc::Protocol> DeviceState<B, P> {
    fn new(
        platform: B,
        resources: platform_resources::Owner,
        firmware: remoteproc::UserPd,
        graph: Graph,
        parts: Parts<P>,
    ) -> Self {
        Self {
            platform: ManuallyDrop::new(platform),
            resources: ManuallyDrop::new(Some(resources)),
            parts: ManuallyDrop::new(parts),
            firmware: ManuallyDrop::new(firmware),
            graph: ManuallyDrop::new(graph),
            exposed: false,
            released: false,
        }
    }

    fn close(&mut self) -> Result {
        self.firmware.close_watch();
        if let Some(monitor) = &self.parts.monitor {
            monitor.close();
        }
        if let Some(qmi) = &self.parts.qmi {
            qmi.close();
        }
        if let Some(hif) = &self.parts.hif {
            hif.close()?;
        }
        self.platform.close()
    }

    fn mask(&mut self) -> Result {
        if let Some(hif) = &self.parts.hif {
            hif.mask()?;
        }
        self.platform.mask()
    }

    fn join(&mut self) -> Result {
        self.firmware.join_watch()?;
        if let Some(monitor) = &self.parts.monitor {
            monitor.join()?;
        }
        if let Some(qmi) = &self.parts.qmi {
            qmi.join()?;
        }
        if let Some(hif) = &self.parts.hif {
            hif.join()?;
        }
        self.platform.join()
    }
}

impl<B: Platform, P: htc::Protocol> DeviceState<B, P> {
    fn boot(&self) -> BootIdentity {
        self.platform.boot()
    }

    fn shutdown(&mut self, action: Shutdown) -> Result {
        match action {
            Shutdown::CloseAdmission => self.close(),
            Shutdown::MaskInterrupts => self.mask(),
            Shutdown::JoinCallbacks => self.join(),
            Shutdown::StopFirmware => {
                if let Some(qmi) = &self.parts.qmi {
                    qmi.finish()?;
                }
                self.firmware.stop_firmware().map_err(power_error)
            }
        }
    }

    fn physical_parts<'a>(
        platform: &'a mut B,
        resources: &'a Option<platform_resources::Owner>,
        firmware: &'a remoteproc::UserPd,
        hif: &'a Option<hif_start::Owner<P>>,
    ) -> Result<PhysicalMember<'a, B, P>> {
        Ok(PhysicalMember {
            platform,
            firmware,
            resources: resources.as_ref().ok_or(EINVAL)?,
            hif: hif.as_ref(),
        })
    }

    fn powered(&mut self) -> Result<PoweredMember<'_, B, P>> {
        Ok(PoweredMember {
            physical: Self::physical_parts(
                &mut self.platform,
                &self.resources,
                &self.firmware,
                &self.parts.hif,
            )?,
            service: self.parts.qmi.as_deref().ok_or(EINVAL)?,
        })
    }

    fn physical(&mut self) -> Result<PhysicalMember<'_, B, P>> {
        Self::physical_parts(
            &mut self.platform,
            &self.resources,
            &self.firmware,
            &self.parts.hif,
        )
    }

    fn drain(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot()) {
            return Err(EINVAL);
        }
        let drained = self
            .parts
            .hif
            .as_ref()
            .map(|hif| hif.drain(proof))
            .transpose()?;
        if let Some(monitor) = &self.parts.monitor {
            // The original HIF has already joined NAPI and drained its
            // binding; now discard unpublished session ownership.
            monitor.drain(drained.as_ref().ok_or(EINVAL)?)?;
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
        // The group proof includes HIF drain and monitor-router retirement.
        // Unregister the original wiphy child before releasing platform resources.
        if let Some(monitor) = &self.parts.monitor {
            monitor.release(proof)?;
        }
        drop(self.parts.monitor.take());
        // The HIF releases its native NAPI and CE registrations before
        // releasing the actual interrupt domain.
        drop(self.parts.qmi.take());
        if let Some(hif) = &self.parts.hif {
            // SAFETY: the HIF retains and retires its own DP/NAPI registrations.
            // All external register users are joined and fenced.
            unsafe { hif.release(proof) }?;
        }
        drop(self.parts.hif.take());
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

impl<B, P: htc::Protocol> Drop for DeviceState<B, P> {
    fn drop(&mut self) {
        if self.released || !self.exposed {
            // SAFETY: all original callbacks and resources are retired, or
            // the device never exposed any hardware-visible ownership.
            unsafe {
                ManuallyDrop::drop(&mut self.parts);
                ManuallyDrop::drop(&mut self.resources);
                ManuallyDrop::drop(&mut self.firmware);
                ManuallyDrop::drop(&mut self.graph);
                ManuallyDrop::drop(&mut self.platform);
            }
        }
    }
}

/// Heap-owned physical member: group transitions never copy the full
/// firmware, graph and resource inventory onto the kernel stack.
pub(crate) struct Device<B, P: htc::Protocol>(KBox<DeviceState<B, P>>);

impl<B: Platform, P: htc::Protocol> Device<B, P> {
    pub(crate) fn new(
        platform: B,
        resources: platform_resources::Owner,
        firmware: remoteproc::UserPd,
        graph: Graph,
        parts: Parts<P>,
    ) -> Result<Self> {
        // Allocation failure drops the still-private original arguments.
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        Ok(Self(storage.write(DeviceState::new(
            platform, resources, firmware, graph, parts,
        ))))
    }
}

impl<B: Platform, P: htc::Protocol> DeviceOps for Device<B, P> {
    type Error = Error;

    fn boot(&self) -> BootIdentity {
        self.0.boot()
    }

    // Keep per-device shutdown and the two group-member arrays out of
    // the coordinator's recovery cursor frame on ARM64.
    #[inline(never)]
    fn shutdown(&mut self, action: Shutdown) -> Result {
        self.0.shutdown(action)
    }

    #[inline(never)]
    fn shutdown_group(
        inventory: &Inventory,
        devices: &mut [Option<Self>; MAX_DEVICES],
        action: GroupShutdown,
    ) -> Result {
        match action {
            GroupShutdown::HaltPoweredDma => {
                let mut members = core::array::from_fn(|_| None);
                for (slot, device) in members.iter_mut().zip(devices.iter_mut()) {
                    if let Some(device) = device {
                        *slot = Some(device.0.powered()?);
                    }
                }
                B::halt_powered_group(inventory, members)
            }
            GroupShutdown::StopDma => {
                for device in devices.iter_mut().flatten() {
                    device.0.firmware.verify_root_offline()?;
                }
                let mut members = core::array::from_fn(|_| None);
                for (slot, device) in members.iter_mut().zip(devices.iter_mut()) {
                    if let Some(device) = device {
                        *slot = Some(device.0.physical()?);
                    }
                }
                B::fence_group(inventory, members)
            }
        }
    }

    fn drain(&mut self, proof: &Quiesced) -> Result {
        self.0.drain(proof)
    }
    fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        self.0.release(proof)
    }
}

impl<B: Platform, P: htc::Protocol> ParkedDiagnostic for Device<B, P> {
    fn diagnose_powered_group(
        inventory: &Inventory,
        devices: &mut [Option<Self>; MAX_DEVICES],
    ) -> Result {
        if !B::POWERED_DIAGNOSTIC {
            return Err(ENOTSUPP);
        }
        let mut members = core::array::from_fn(|_| None);
        for (slot, device) in members.iter_mut().zip(devices.iter_mut()) {
            if let Some(device) = device {
                *slot = Some(device.0.powered()?);
            }
        }
        B::diagnose_powered_group(inventory, members)?;
        #[cfg(wireless_redox_powered_pas_trial)]
        diagnose_retained_pas(inventory, devices)?;
        Ok(())
    }
}

// Cold-only diagnostic continuation. The enclosing OwnedRecovery remains
// parked at HaltPoweredDma; no call to advance or to a release/drain
// operation follows this observation. Use the same firmware shutdown
// operation as the real lifecycle, not a second owner or sysfs control.
#[cfg(wireless_redox_powered_pas_trial)]
#[inline(never)]
fn diagnose_retained_pas<B: Platform, P: htc::Protocol>(
    inventory: &Inventory,
    devices: &mut [Option<Device<B, P>>; MAX_DEVICES],
) -> Result {
    use wireless_ath12k::ce_hw::Chip;
    let mut members = devices.iter_mut().flatten();
    let first = &mut *members.next().ok_or(EINVAL)?.0;
    let second = &mut *members.next().ok_or(EINVAL)?.0;
    if members.next().is_some() || inventory.boots().iter().flatten().count() != 2 {
        return Err(EINVAL);
    }
    let (ahb, hybrid) = if first.resources.as_ref().ok_or(EINVAL)?.chip() == Chip::Ipq5332 {
        (first, second)
    } else {
        (second, first)
    };
    if ahb.resources.as_ref().ok_or(EINVAL)?.chip() != Chip::Ipq5332
        || hybrid.resources.as_ref().ok_or(EINVAL)?.chip() != Chip::Qcn6432
        || !inventory.contains(ahb.boot())
        || !inventory.contains(hybrid.boot())
    {
        return Err(EINVAL);
    }
    report_pas_stage("before", &ahb.firmware, &hybrid.firmware, [false; 2])?;
    pr_info!("Wave7 retained PAS stop begin: member=0\n");
    ahb.shutdown(Shutdown::StopFirmware)?;
    report_pas_stage("after-pd1", &ahb.firmware, &hybrid.firmware, [true, false])?;
    pr_info!("Wave7 retained PAS stop begin: member=1\n");
    hybrid.shutdown(Shutdown::StopFirmware)?;
    report_pas_stage("after-pd2", &ahb.firmware, &hybrid.firmware, [true; 2])?;
    pr_info!(
        "Wave7 retained PAS trial completed; both children and root offline, DMA epoch retained\n"
    );
    Ok(())
}

#[cfg(wireless_redox_powered_pas_trial)]
#[inline(never)]
fn report_pas_stage(
    phase: &str,
    ahb: &remoteproc::UserPd,
    hybrid: &remoteproc::UserPd,
    stopped: [bool; 2],
) -> Result {
    let pairs = ahb.observe_retirement_group(hybrid, stopped)?;
    for (member, pair) in pairs.into_iter().enumerate() {
        pr_info!(
            "Wave7 retained PAS state: phase={} member={} snapshot={:?}\n",
            phase,
            member,
            pair
        );
    }
    // GCC is the existing independently validated always-accessible
    // provider. Never access a radio, PCIe or TCSR aperture after PAS.
    let gcc = super::wave7_dma_fence::observe(ahb, hybrid)?;
    pr_info!(
        "Wave7 retained PAS GCC: phase={} registers={:#x?}\n",
        phase,
        gcc.registers
    );
    ahb.observe_retirement_group(hybrid, stopped)?;
    Ok(())
}

/// The experimental cold-only paired suspend runs before the existing
/// per-device close/mask/join barriers. Both original CE lanes are
/// prepared before either command is published, then both ACKs awaited.
#[cfg(wireless_redox_powered_idle_trial)]
impl<B: Platform, P: htc::Protocol> wireless_ath12k::platform_lifecycle::LiveDiagnostic
    for Device<B, P>
{
    fn prepare_live_group(
        inventory: &Inventory,
        devices: &mut [Option<Self>; MAX_DEVICES],
    ) -> Result {
        use wireless_ath12k::ce_hw::Chip;
        if !B::POWERED_DIAGNOSTIC {
            return Err(ENOTSUPP);
        }
        let mut members = devices.iter().flatten();
        let first = &members.next().ok_or(EINVAL)?.0;
        let second = &members.next().ok_or(EINVAL)?.0;
        if members.next().is_some()
            || first.boot() == second.boot()
            || !inventory.contains(first.boot())
            || !inventory.contains(second.boot())
            || !first.firmware.same_root(&second.firmware)
        {
            return Err(EINVAL);
        }
        let mut pair = [first, second];
        if pair[0].resources.as_ref().ok_or(EINVAL)?.chip() == Chip::Qcn6432 {
            pair.swap(0, 1);
        }
        for (member, chip) in pair.iter().zip([Chip::Ipq5332, Chip::Qcn6432]) {
            if member.resources.as_ref().ok_or(EINVAL)?.chip() != chip {
                return Err(EINVAL);
            }
        }
        let [first, second] = pair;
        first
            .firmware
            .with_powered_group(&second.firmware, || Ok(()))?;
        let left = first.parts.hif.as_ref().ok_or(EINVAL)?;
        let right = second.parts.hif.as_ref().ok_or(EINVAL)?;
        if left.boot() != first.boot() || right.boot() != second.boot() {
            return Err(EINVAL);
        }
        // Acknowledge removal of both MLO members while HTC is still
        // live, before requesting the terminal HTC suspend. Do not trigger
        // partner UMAC reset or treat teardown as a producer fence.
        for action in [
            htc::TerminalAction::MloTeardown,
            htc::TerminalAction::Suspend,
        ] {
            let left_ticket = left.prepare_terminal_control(action)?;
            let right_ticket = right.prepare_terminal_control(action)?;
            left.publish_terminal_control(action, left_ticket)?;
            right.publish_terminal_control(action, right_ticket)?;
            left.wait_terminal_control(action, left_ticket)?;
            right.wait_terminal_control(action, right_ticket)?;
            // Reobserve the first receipt after the second arrives.
            left.wait_terminal_control(action, left_ticket)?;
        }
        first
            .firmware
            .with_powered_group(&second.firmware, || Ok(()))
    }
}

impl<B: Platform, P: htc::Protocol> StartupDevice for Device<B, P> {
    fn preflight(&mut self) -> Result {
        self.0.preflight()
    }
    fn retain(&mut self) -> Result {
        self.0.retain()
    }
    fn connect(&mut self) -> Result {
        self.0.connect()
    }
    fn boot_firmware(&mut self) -> Result {
        self.0.boot_firmware()
    }
    fn cancel_unbooted(&mut self) -> Result {
        self.0.cancel_unbooted()
    }
}

/// Other station-wide owners, including external callback producers,
/// shared station/key/reorder storage and pending management operations.
pub(crate) trait GroupUpper {
    fn close(&mut self) -> Result;
    /// Join submission work, including all private HIF staging leases.
    /// Must not wait for hardware terminal events.
    fn join_producers(&mut self) -> Result;
    fn join(&mut self) -> Result;
    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result;
}

/// The original shared DMA and peer resources, retained through recovery.
pub(crate) struct GroupResources {
    pub peers: peer_group::Group,
    pub memory: firmware_memory::Group,
    pub wlfw: wlfw_group::Group,
}

impl GroupResources {
    fn matches(&self, inventory: &Inventory) -> bool {
        self.peers.inventory() == *inventory
            && self.memory.inventory() == inventory
            && self.wlfw.inventory() == inventory
            && self.wlfw.uses_peers(&self.peers)
    }
}

/// Group backend, including the shared peer handle retained across restart.
pub(crate) struct Shared<U> {
    inventory: Inventory,
    resources: ManuallyDrop<GroupResources>,
    upper: ManuallyDrop<U>,
    exposed: bool,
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
            exposed: false,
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
        self.upper.close()
    }

    fn join_producers(&mut self) -> Result {
        self.upper.join_producers()
    }

    fn join(&mut self) -> Result {
        self.upper.join()?;
        if !self.resources.wlfw.joined() {
            return Err(EBUSY);
        }
        Ok(())
    }

    fn drain(&mut self, proof: &DevicesDrained<'_>) -> Result {
        if proof.quiesced().inventory() != &self.inventory {
            return Err(EINVAL);
        }
        self.upper.drain(proof)?;
        self.resources.wlfw.drain_datapath(proof)?;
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
        self.resources.wlfw.release_datapath(proof)?;
        self.resources.memory.release(proof)?;
        self.released = true;
        Ok(())
    }
}

impl<U> Drop for Shared<U> {
    fn drop(&mut self) {
        if self.released || !self.exposed {
            // SAFETY: the group never exposed resources, or the complete
            // group release barrier succeeded.
            unsafe {
                ManuallyDrop::drop(&mut self.resources);
                ManuallyDrop::drop(&mut self.upper);
            }
        }
    }
}

pub(crate) type Group<B, P, U> = OwnedRecovery<Device<B, P>, Shared<U>>;

/// Live recovery borrows the exact original processor owners on every pass.
/// The pair holds its original HIFs, but never a second remoteproc reference.
pub(crate) struct LivePair<P: htc::Protocol> {
    owner: KBox<hif_start::umac_pair::Owner<P>>,
    host: hif_start::umac_pair::NativeHost,
}

fn live_firmware<B: Platform, P: htc::Protocol>(
    devices: &[Option<Device<B, P>>; MAX_DEVICES],
) -> Result<[&DeviceState<B, P>; 2]> {
    use wireless_ath12k::ce_hw::Chip;
    let mut members = devices.iter().flatten();
    let first = &*members.next().ok_or(EINVAL)?.0;
    let second = &*members.next().ok_or(EINVAL)?.0;
    if members.next().is_some() {
        return Err(EINVAL);
    }
    let [ahb, hybrid] = if first.resources.as_ref().ok_or(EINVAL)?.chip() == Chip::Ipq5332 {
        [first, second]
    } else {
        [second, first]
    };
    if ahb.resources.as_ref().ok_or(EINVAL)?.chip() != Chip::Ipq5332
        || hybrid.resources.as_ref().ok_or(EINVAL)?.chip() != Chip::Qcn6432
        || !ahb.firmware.same_root(&hybrid.firmware)
    {
        return Err(EINVAL);
    }
    Ok([ahb, hybrid])
}

impl<P: hif_start::umac_pair::RecoveryProtocol> LivePair<P> {
    /// The original binding worker owns this instance before activation.
    #[inline(never)]
    pub(crate) fn prepare<B: Platform, U: GroupUpper>(
        group: &mut Group<B, P, U>,
        wake: Arc<dyn wlfw_group::Kick>,
    ) -> Result<Option<Self>> {
        group
            .with_live(|_, devices, shared| {
                use core::num::NonZeroU64;
                let [ahb, hybrid] = live_firmware(devices)?;
                let hifs = [
                    ahb.parts.hif.as_ref().ok_or(EINVAL)?.clone(),
                    hybrid.parts.hif.as_ref().ok_or(EINVAL)?.clone(),
                ];
                // No PPE/diagnostic TX monitor reconstruction is supplied by
                // this native composition. Do not publish a reset mailbox for
                // a graph with one of those additional owners installed.
                hif_start::umac_pair::NativeHost::preflight(&hifs)?;
                let owner = hif_start::umac_pair::Owner::prepare(
                    hifs,
                    &shared.resources.wlfw,
                    wake,
                    // Both deployed images default to a 200 ms stage timeout.
                    NonZeroU64::new(150_000_000).ok_or(EINVAL)?,
                    NonZeroU64::new(1_000_000).ok_or(EINVAL)?,
                )
                .map_err(live_error)?;
                Ok(owner.map(|owner| Self {
                    owner,
                    host: hif_start::umac_pair::NativeHost,
                }))
            })
            .map_err(|_| EBUSY)?
    }

    #[inline(never)]
    pub(crate) fn activate<B: Platform, U: GroupUpper>(
        &mut self,
        group: &mut Group<B, P, U>,
    ) -> Result {
        group
            .with_live(|_, devices, _| {
                let [ahb, hybrid] = live_firmware(devices)?;
                // SAFETY: this is the original binding worker; activation is
                // explicitly selected on an image with qualified IPC routes.
                unsafe { self.owner.activate([&ahb.firmware, &hybrid.firmware]) }
                    .map_err(live_error)
            })
            .map_err(|_| EBUSY)?
    }

    #[inline(never)]
    pub(crate) fn advance<B: Platform, U: GroupUpper>(
        &mut self,
        group: &mut Group<B, P, U>,
    ) -> Result<Option<u64>> {
        group
            .with_live(|_, devices, _| {
                let [ahb, hybrid] = live_firmware(devices)?;
                let progress = self
                    .owner
                    .advance([&ahb.firmware, &hybrid.firmware], &mut self.host)
                    .map_err(live_error)?;
                use hif_start::umac_pair::Event;
                use wireless_ath12k::htt::umac_recovery::PairProgress;
                if !matches!(
                    progress.event,
                    Event::SetupPending | Event::Recovery(PairProgress::Pending)
                ) {
                    pr_info!("Wave7 live UMAC recovery: {:?}\n", progress.event);
                }
                Ok(progress.next_ns)
            })
            .map_err(|_| EBUSY)?
    }
}

fn live_error(reason: hif_start::umac_pair::Failure) -> Error {
    pr_err!("Wave7 live UMAC recovery failed: {:?}\n", reason);
    EIO
}

/// Bind the concrete Linux owners to the sole group recovery cursor.
/// Failed preflight leaves every original resource in its input slot.
pub(crate) fn bind<B: Platform, P: htc::Protocol, U: GroupUpper>(
    inventory: &Inventory,
    devices: &mut Option<[Option<Device<B, P>>; MAX_DEVICES]>,
    shared: &mut Option<Shared<U>>,
) -> Result<Group<B, P, U>> {
    let resources = &shared.as_ref().ok_or(EINVAL)?.resources;
    let devices_ref = devices.as_ref().ok_or(EINVAL)?;
    let first = &*devices_ref.iter().flatten().next().ok_or(EINVAL)?.0;
    for device in devices_ref.iter().flatten() {
        let device = &*device.0;
        let resources_match = device.resources.as_ref().is_some_and(|platform| {
            platform.boot() == device.boot()
                && device.parts.qmi.as_ref().is_none_or(|qmi| {
                    qmi.boot() == device.boot()
                        && device.parts.hif.as_ref().is_some_and(|hif| {
                            qmi.uses(platform, &resources.memory, &resources.wlfw, hif)
                        })
                })
                && platform
                    .with(|armed| {
                        Ok(armed.uses_memory(&resources.memory)
                            && armed.device().raw() == device.firmware.device().raw())
                    })
                    .unwrap_or(false)
                && device
                    .parts
                    .hif
                    .as_ref()
                    .is_none_or(|hif| hif.uses(platform, &resources.peers))
        });
        if !resources_match
            || device.graph.topology() != first.graph.topology()
            || device
                .graph
                .topology()
                .slot(device.graph.origin())
                .and_then(|i| u8::try_from(i).ok())
                != inventory.device_index(device.boot())
            || device.firmware.boot() != device.boot()
            || !first.firmware.same_root(&device.firmware)
            || !device.parts.matches(&device.firmware, resources)
        {
            return Err(EINVAL);
        }
    }
    OwnedRecovery::new(inventory, devices, shared).map_err(|_| EINVAL)
}

fn power_error(reason: wireless_ath12k::remoteproc_power::Error<Error>) -> Error {
    use wireless_ath12k::remoteproc_power::Error as PowerError;
    match reason {
        PowerError::State(_) => EBUSY,
        PowerError::Observe(error) | PowerError::Boot(error) | PowerError::Shutdown(error) => error,
        PowerError::Phase(_) => EIO,
    }
}

impl<B: Platform, P: htc::Protocol> DeviceState<B, P> {
    fn preflight(&mut self) -> Result {
        if self.exposed
            || self.released
            || self.parts.hif.is_none()
            || self.parts.qmi.is_none()
            || self.parts.monitor.is_some()
        {
            return Err(EINVAL);
        }
        self.firmware.verify_preboot()
    }

    fn retain(&mut self) -> Result {
        if self.exposed {
            return Err(EBUSY);
        }
        // Retain even on a failed external publication attempt.
        self.exposed = true;
        self.resources.as_ref().ok_or(EINVAL)?.expose()
    }

    fn connect(&mut self) -> Result {
        self.firmware.register_watch()?;
        self.parts
            .qmi
            .as_ref()
            .ok_or(EINVAL)?
            .start(&self.firmware, self.firmware.boot().generation)
    }

    fn boot_firmware(&mut self) -> Result {
        pr_info!("Wave7 remoteproc boot: boot={:?}\n", self.boot());
        self.firmware.start().map_err(power_error)?;
        pr_info!("Wave7 remoteproc running: boot={:?}\n", self.boot());
        Ok(())
    }

    fn cancel_unbooted(&mut self) -> Result {
        // The shared gate has permanently closed before this operation.
        // Neither the private HIF nor the upper frontend could publish.
        self.firmware.close_watch();
        if let Some(qmi) = &self.parts.qmi {
            qmi.close();
            qmi.join()?;
            qmi.finish()?;
        }
        self.firmware.join_watch()?;
        self.firmware.verify_preboot()?;
        // SAFETY: the original group never opened firmware ingress and
        // all of this member's preboot registrations have joined.
        unsafe { self.resources.as_ref().ok_or(EINVAL)?.cancel_unbooted() }?;
        self.exposed = false;
        Ok(())
    }
}

impl<U: GroupUpper> StartupShared for Shared<U> {
    fn retain(&mut self) -> Result {
        if self.exposed {
            return Err(EBUSY);
        }
        self.exposed = true;
        Ok(())
    }

    fn activate_firmware(&mut self) -> Result {
        self.resources.wlfw.activate()
    }

    fn close_unbooted(&mut self) -> Result {
        self.resources.wlfw.close();
        if self.resources.wlfw.activated() {
            return Err(EBUSY);
        }
        self.resources.memory.close();
        Ok(())
    }

    fn cancel_unbooted(&mut self) -> Result {
        if self.resources.wlfw.activated() || !self.resources.wlfw.joined() {
            return Err(EBUSY);
        }
        // No firmware ingress or upper publication occurred. The original
        // private resources can drop, without a DMA retirement proof.
        self.exposed = false;
        Ok(())
    }
}
