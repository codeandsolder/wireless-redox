// SPDX-License-Identifier: GPL-2.0-only
//! QCN6432 direct-switch WLAN SRNGs bound to the original UMAC mapping
//! and device-wide RDP table. CPU accesses only the locally coherent WBM
//! ring and RDP; EDMA owns both shared descriptor allocations.

use super::super::spt::OwnedDirectory;
use super::{
    Armed, Destination, Mapping, Prepared, ReadPointers, Registers as MappingRegisters,
    UmacBindings, parts, wireless_redox_dma_read_once, wireless_redox_dma_rmb,
    wireless_redox_dma_wmb, wireless_redox_mmio_mb,
};
use core::sync::atomic::Ordering;
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::Arc,
};
use wireless_ath12k::{
    ce_hw::Chip,
    platform_lifecycle::{GroupDrained, Quiesced},
    ppe_direct_switch::{
        self, InitialIndices, Port, Ring, Rings, TxRecord, WlanInitError, WlanPlan, WlanRing,
        local_port, wlan_control,
    },
    srng,
    srng_hw::{self, Direction, DmaRegion, Register},
    transport::BootIdentity,
    wbm,
};

const ENABLE: u32 = 1 << 6;
const ROLES: [WlanRing; 3] = [WlanRing::Reo, WlanRing::Tcl, WlanRing::Completion];

fn read_register(mapping: &Mapping, register: Register) -> Result<u32> {
    let (region, offset) = mapping.resolve(register)?;
    let value = region.io().try_read32(offset)?;
    if value == u32::MAX {
        return Err(EIO);
    }
    Ok(value)
}

fn write_checked(mapping: &Mapping, register: Register, value: u32, mask: u32) -> Result {
    let (region, offset) = mapping.resolve(register)?;
    region.io().try_write32(value, offset)?;
    if read_register(mapping, register)? & mask != value & mask {
        return Err(EIO);
    }
    Ok(())
}

/// Same original fixed mapping as all SRNG operations; no independent
/// selector or TCL common-register owner.
struct ControlIo<'a>(&'a Mapping);

impl wlan_control::Io for ControlIo<'_> {
    type Error = Error;

    fn read(&mut self, register: Register) -> Result<u32> {
        read_register(self.0, register)
    }

    fn write(&mut self, register: Register, value: u32) -> Result {
        let (region, offset) = self.0.resolve(register)?;
        region.io().try_write32(value, offset)
    }
}

fn control_error(error: wlan_control::Error<Error>) -> Error {
    match error {
        wlan_control::Error::Io(error) => error,
        wlan_control::Error::State => EBUSY,
        wlan_control::Error::Readback => EIO,
    }
}

fn port_error(error: local_port::Error<Error>) -> Error {
    match error {
        local_port::Error::Io(error) => error,
        local_port::Error::State => EBUSY,
        local_port::Error::Readback => EIO,
    }
}

fn rdp(table: &ReadPointers, role: WlanRing) -> Result<DmaRegion> {
    table
        .table
        .storage
        .region
        .slice(u32::from(role.id()) * 4, 4)
        .map_err(|_| EINVAL)
}

fn registers(role: WlanRing) -> Result<srng_hw::Registers> {
    role.registers().map_err(|_| EINVAL)
}

/// One original claim over all three dedicated RDP slots. Scoped EDMA
/// restarts reuse this same WLAN allocation and claim.
pub(in super::super) struct Wlan {
    boot: BootIdentity,
    read: Arc<ReadPointers>,
    release_ring: Ring,
    release: Option<Armed>,
    completion: Option<srng::Destination<Destination>>,
    control: Option<wlan_control::Control>,
    ports: KVVec<local_port::Slot>,
    published: Option<(u32, u32)>,
    completion_fault: bool,
}

impl UmacBindings<'_> {
    /// Allocate the one original WBM2SW6 ring before any direct-switch
    /// register publication. All coherent backing remains owned by the
    /// returned group-held node across every scoped restart.
    pub(in super::super) fn take_ppe_wlan(
        &mut self,
        device: &Device<Bound>,
        entries: u16,
    ) -> Result<KBox<Wlan>> {
        let init = self.initialized();
        let boot = init.init().boot();
        let read = &self.inventory.read;
        if init.init().chip() != Chip::Qcn6432
            || self.mapping.boot != boot
            || !matches!(&self.mapping.registers, MappingRegisters::Hybrid { .. })
            || read.table.storage.boot != boot
            || read.table.retired.load(Ordering::Acquire)
            || read.ppe_claimed.load(Ordering::Acquire)
            || entries < 2
        {
            return Err(EINVAL);
        }
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let release = Prepared::allocate(
            device,
            boot,
            u32::from(entries) * ppe_direct_switch::RELEASE_BYTES,
        )?;
        let release_ring = Ring::release(release.region(), entries).map_err(|_| EINVAL)?;
        if release.region().overlaps(read.table.storage.region)
            || init
                .regions()
                .iter()
                .any(|region| region.overlaps(release.region()))
        {
            return Err(EINVAL);
        }
        for role in ROLES {
            let _ = read.word(boot, rdp(read, role)?)?;
            let _ = self.mapping.resolve(registers(role)?.control())?;
        }
        let mut ports = KVVec::with_capacity(ppe_direct_switch::VP_COUNT, GFP_KERNEL)?;
        for _ in 0..ppe_direct_switch::VP_COUNT {
            ports.push(local_port::Slot::vacant(), GFP_KERNEL)?;
        }
        if read.ppe_claimed.swap(true, Ordering::AcqRel) {
            return Err(EBUSY);
        }
        Ok(storage.write(Wlan {
            boot,
            read: read.clone(),
            release_ring,
            release: Some(release.arm()),
            completion: None,
            control: None,
            ports,
            published: None,
            completion_fault: false,
        }))
    }
}

/// Exactly the original coherent writeback slots plus one WLAN allocation
/// are CPU-accessible during initialization. External primary DMA pages
/// are not in the adapter's allocation list at all.
struct InitIo<'a> {
    mapping: &'a Mapping,
    read: &'a ReadPointers,
    release: &'a Armed,
    reo: DmaRegion,
    tcl: DmaRegion,
    completion: DmaRegion,
}

impl srng_hw::Io for InitIo<'_> {
    type Error = Error;

    fn write32(&mut self, register: Register, value: u32) -> Result {
        // MISC includes hardware-owned status fields; check only its
        // programmed low control bits. Other writes are static config
        // or quiescent cursor values.
        let mask = if ROLES
            .iter()
            .any(|role| registers(*role).is_ok_and(|r| r.control() == register))
        {
            0x7f
        } else {
            u32::MAX
        };
        write_checked(self.mapping, register, value, mask)
    }

    fn read32(&mut self, register: Register) -> Result<u32> {
        read_register(self.mapping, register)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        if region == self.completion {
            self.read.table.storage.zero(region)
        } else if region == self.release.region() {
            self.release.zero(region)
        } else {
            Err(EINVAL)
        }
    }

    fn publish_dma(&mut self) -> Result {
        // SAFETY: architecture DMA barrier, no pointer arguments.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }
}

impl srng_hw::ExternalIo for InitIo<'_> {
    fn seed_remote(&mut self, region: DmaRegion, offset_words: u32) -> Result {
        if region != self.reo && region != self.tcl {
            return Err(EINVAL);
        }
        let storage = &self.read.table.storage;
        let range = storage.region.word_range(region).map_err(|_| EINVAL)?;
        let allocation = &*storage.allocation;
        kernel::dma_write!(allocation, range.start, = offset_words.to_le())
    }
}

impl Wlan {
    pub(in super::super) const fn release_ring(&self) -> Ring {
        self.release_ring
    }

    pub(in super::super) fn check(&self, mapping: &Mapping) -> Result {
        if mapping.boot != self.boot || self.read.table.retired.load(Ordering::Acquire) {
            return Err(EINVAL);
        }
        let MappingRegisters::Hybrid { bar, .. } = &mapping.registers else {
            return Err(EINVAL);
        };
        let bytes = u32::try_from(bar.io().maxsize()).map_err(|_| EOVERFLOW)?;
        let selector = bar
            .io()
            .try_read32(wireless_ath12k::mmio::SELECTOR as usize)?;
        wireless_ath12k::mmio::FixedWindows::verify(bytes, selector).map_err(|_| EIO)?;
        Ok(())
    }

    /// # Safety
    /// Caller holds the original powered boot and has established exclusive
    /// quiescence of these rings and all steering producers. The original
    /// EDMA registration is inactive; its DMA backing is retained.
    pub(in super::super) unsafe fn initialize(
        &mut self,
        mapping: &Mapping,
        rings: &Rings,
        initial: InitialIndices,
    ) -> Result {
        self.check(mapping)?;
        if self.control.is_some()
            || rings.wbm() != self.release_ring
            || self.completion.is_some()
            || !local_port::empty(&self.ports)
        {
            return Err(EBUSY);
        }
        let plan = WlanPlan::new(
            Chip::Qcn6432,
            rings,
            initial,
            self.read.table.storage.region,
        )
        .map_err(|_| EINVAL)?;
        // Never overwrite a previously enabled SRNG even if its current
        // pointers happen to agree.
        for role in ROLES {
            if read_register(mapping, registers(role)?.control())? & ENABLE != 0 {
                return Err(EBUSY);
            }
        }
        // Claim the inactive control state before any write, then retain
        // that original state even on ambiguous conversion programming.
        let mut control_io = ControlIo(mapping);
        self.control = Some(wlan_control::Control::claim(&mut control_io).map_err(control_error)?);
        self.control
            .as_mut()
            .ok_or(EINVAL)?
            .enable(&mut control_io)
            .map_err(control_error)?;
        self.program_rings(mapping, rings, initial, &plan)
    }

    /// Reuse exactly the original completion allocation and RDP claim.
    /// Both initial registration and retained reconstruction use this
    /// one physical programming path.
    #[inline(never)]
    fn program_rings(
        &mut self,
        mapping: &Mapping,
        rings: &Rings,
        initial: InitialIndices,
        plan: &WlanPlan<'_>,
    ) -> Result {
        let mut io = InitIo {
            mapping,
            read: &self.read,
            release: self.release.as_ref().ok_or(EINVAL)?,
            reo: rdp(&self.read, WlanRing::Reo)?,
            tcl: rdp(&self.read, WlanRing::Tcl)?,
            completion: rdp(&self.read, WlanRing::Completion)?,
        };
        plan.initialize(&mut io).map_err(|error| match error {
            WlanInitError::Geometry(_) => EINVAL,
            WlanInitError::Io(error) => error,
        })?;
        let parameters = plan.parameters(WlanRing::Completion).map_err(|_| EINVAL)?;
        let (memory, pointer) = parts(
            self.boot,
            &parameters,
            &mut self.release,
            &self.read,
            mapping,
        )?;
        let mut input = Some((memory, pointer));
        let backend = match Destination::new(parameters.geometry, &mut input) {
            Ok(backend) => backend,
            Err(_) => {
                self.release = input.take().map(|(memory, _)| memory.into_storage());
                return Err(EINVAL);
            }
        };
        self.completion = Some(srng::Destination::new(parameters.geometry, backend));
        self.check(mapping)?;
        self.published = Some((
            rings.tcl().words(initial.tcl_head).map_err(|_| EINVAL)?,
            rings.reo().words(initial.reo_tail).map_err(|_| EINVAL)?,
        ));
        Ok(())
    }

    fn disable_rings(&self, mapping: &Mapping) -> Result {
        for role in ROLES {
            let control = registers(role)?.control();
            let value = read_register(mapping, control)?;
            write_checked(mapping, control, value & !ENABLE, ENABLE)?;
        }
        Ok(())
    }

    /// Reconstruct the original WLAN peer cursors and coherent WBM
    /// completion ring. Retain the VP and control journals; never touch
    /// either external streaming descriptor allocation.
    ///
    /// # Safety
    /// Both original producer domains and all callbacks are excluded,
    /// all old packet owners are joined, and EDMA has already rebased its
    /// original host cursors under the same retained recovery authority.
    #[inline(never)]
    pub(in super::super) unsafe fn reconstruct(
        &mut self,
        mapping: &Mapping,
        rings: &Rings,
        initial: InitialIndices,
    ) -> Result {
        self.check(mapping)?;
        if self.published.is_some()
            || rings.wbm() != self.release_ring
            || self.halt_observed(mapping)? != Some(wlan_control::Halt::Acknowledged)
        {
            return Err(EBUSY);
        }
        let plan = WlanPlan::new(
            Chip::Qcn6432,
            rings,
            initial,
            self.read.table.storage.region,
        )
        .map_err(|_| EINVAL)?;
        self.disable_rings(mapping)?;
        self.recover_completion();
        self.control
            .as_mut()
            .ok_or(EINVAL)?
            .recover_conversion(&mut ControlIo(mapping))
            .map_err(control_error)?;
        local_port::recover_all(&mut self.ports, &mut ControlIo(mapping)).map_err(port_error)?;
        self.program_rings(mapping, rings, initial, &plan)?;
        self.completion_fault = false;
        Ok(())
    }

    /// # Safety
    /// The exact paired restart is authorized, the original rings and
    /// fresh refill are ready, and external ingress remains closed.
    pub(in super::super) unsafe fn resume(&mut self, mapping: &Mapping) -> Result {
        self.check(mapping)?;
        if self.published.is_none() || self.completion_fault {
            return Err(EBUSY);
        }
        self.control
            .as_mut()
            .ok_or(EINVAL)?
            .resume(&mut ControlIo(mapping))
            .map_err(control_error)
    }

    /// Actual WLAN-owned TCL consumer and REO producer in DWORD units.
    /// No descriptor CPU reads are needed for the shared primary rings.
    pub(in super::super) fn observe(&self, mapping: &Mapping) -> Result<(u32, u32)> {
        self.check(mapping)?;
        if self.published.is_none() {
            return Err(EBUSY);
        }
        let read = |role| -> Result<u32> {
            let word = self.read.word(self.boot, rdp(&self.read, role)?)?;
            // SAFETY: exact checked coherent pointer word in retained RDP.
            Ok(u32::from_le(unsafe {
                wireless_redox_dma_read_once(word.as_ptr())
            }))
        };
        let tcl = read(WlanRing::Tcl)?;
        let reo = read(WlanRing::Reo)?;
        // SAFETY: order hardware cursor visibility before the cross-engine
        // peer index publication. No pointer arguments.
        unsafe { wireless_redox_dma_rmb() };
        Ok((tcl, reo))
    }

    /// Publish only the validated peer observations returned by the
    /// original EDMA cursor exchange. The caller latches a node fault on
    /// either uncertain half of the two-register publication.
    pub(in super::super) fn publish(
        &mut self,
        mapping: &Mapping,
        tcl_head: u32,
        reo_tail: u32,
    ) -> Result {
        self.check(mapping)?;
        let (old_tcl, old_reo) = self.published.take().ok_or(EBUSY)?;
        let tcl = registers(WlanRing::Tcl)?.doorbell(Direction::Source);
        let reo = registers(WlanRing::Reo)?.doorbell(Direction::Destination);
        // Verify the original host-owned cursors before either write.
        // On any ambiguity do not reuse the previous acknowledged pair.
        if read_register(mapping, tcl)? != old_tcl || read_register(mapping, reo)? != old_reo {
            return Err(EIO);
        }
        // SAFETY: order observed descriptor/pointer transactions
        // before publishing the two original WLAN doorbells.
        unsafe { wireless_redox_mmio_mb() };
        if tcl_head != old_tcl {
            write_checked(mapping, tcl, tcl_head, u32::MAX)?;
        }
        if reo_tail != old_reo {
            write_checked(mapping, reo, reo_tail, u32::MAX)?;
        }
        self.check(mapping)?;
        self.published = Some((tcl_head, reo_tail));
        Ok(())
    }

    /// Close local pointer publication and request actual TCL halt.
    /// This does not disable REO steering or establish DMA exclusion.
    pub(in super::super) fn request_stop(&mut self, mapping: &Mapping) -> Result {
        self.published = None;
        if self.control.is_none() {
            // No local register programming was attempted.
            return Ok(());
        }
        self.check(mapping)?;
        self.control
            .as_mut()
            .ok_or(EINVAL)?
            .request_halt(&mut ControlIo(mapping))
            .map_err(control_error)
    }

    /// Observe the real local request/acknowledgment, not a fence.
    pub(in super::super) fn halt_observed(
        &self,
        mapping: &Mapping,
    ) -> Result<Option<wlan_control::Halt>> {
        let Some(control) = self.control.as_ref() else {
            return Ok(None);
        };
        self.check(mapping)?;
        control
            .observe_halt(&mut ControlIo(mapping))
            .map(Some)
            .map_err(control_error)
    }

    /// # Safety
    /// The original external VP has been exclusively allocated, both
    /// ingress directions are closed and the original table is owned by
    /// this boot. The caller holds the route serialization boundary.
    pub(in super::super) unsafe fn install_port(
        &mut self,
        mapping: &Mapping,
        port: Port,
        word: u32,
    ) -> Result {
        self.check(mapping)?;
        if port.vif().radio.boot != self.boot || self.published.is_none() {
            return Err(EBUSY);
        }
        local_port::install(&mut self.ports, &mut ControlIo(mapping), port, word)
            .map_err(port_error)
    }

    /// # Safety
    /// The route is closed and the value derives from the revalidated
    /// original live peer/AST mapping under route serialization.
    pub(in super::super) unsafe fn set_ast(
        &mut self,
        mapping: &Mapping,
        port: Port,
        value: Option<local_port::AstOverride>,
    ) -> Result {
        self.check(mapping)?;
        if port.vif().radio.boot != self.boot || self.published.is_none() {
            return Err(EBUSY);
        }
        local_port::set_ast(&mut self.ports, &mut ControlIo(mapping), port, value)
            .map_err(port_error)
    }

    /// # Safety
    /// The actual port-specific ingress, DMA and callback fence has
    /// completed; the external allocation remains retained.
    pub(in super::super) unsafe fn restore_port(
        &mut self,
        mapping: &Mapping,
        port: Port,
    ) -> Result {
        self.check(mapping)?;
        if port.vif().radio.boot != self.boot {
            return Err(EINVAL);
        }
        local_port::restore(&mut self.ports, &mut ControlIo(mapping), port).map_err(port_error)
    }

    /// Copy and consume the original WBM2SW6 completion, then resolve only
    /// the terminal's identity in this node's dedicated conversion range.
    /// One record per call; nonterminal work is budgeted by the caller.
    pub(in super::super) fn next_tx_record(
        &mut self,
        mapping: &Mapping,
        directory: &OwnedDirectory,
    ) -> Result<TxRecord> {
        if self.completion_fault || directory.boot() != self.boot {
            return Err(EBUSY);
        }
        let result = self.next_tx_record_inner(mapping, directory);
        if result.is_err() {
            self.completion_fault = true;
        }
        result
    }

    fn next_tx_record_inner(
        &mut self,
        mapping: &Mapping,
        directory: &OwnedDirectory,
    ) -> Result<TxRecord> {
        self.check(mapping)?;
        let ring = self.completion.as_mut().ok_or(EBUSY)?;
        let doorbell = registers(WlanRing::Completion)?.doorbell(Direction::Destination);
        // Reject foreign host-tail changes before acquiring a descriptor.
        if read_register(mapping, doorbell)? != ring.released_offset() {
            return Err(EIO);
        }
        ring.refresh().map_err(|_| EIO)?;
        if ring.available() == 0 {
            return Ok(TxRecord::Empty);
        }
        let mut bytes = [0; wbm::COMPLETION_BYTES];
        if !ring.consume(|io, slot| io.read(slot, 0, &mut bytes).map_err(|_| EIO))? {
            return Err(EIO);
        }
        if ring.release() != 1 || read_register(mapping, doorbell)? != ring.released_offset() {
            return Err(EIO);
        }
        let completion = wbm::Completion::parse(&bytes).map_err(|_| EIO)?;
        Ok(
            match directory.terminal(self.boot, completion).map_err(|_| EIO)? {
                Some(terminal) => TxRecord::Terminal(terminal),
                None => TxRecord::Nonterminal,
            },
        )
    }

    fn recover_completion(&mut self) {
        if let Some(ring) = self.completion.take() {
            let (words, _) = ring.into_io().into_parts();
            self.release = Some(words.into_storage());
        }
    }

    /// # Safety
    /// The real bilateral hardware fence and callback/packet-owner join
    /// have completed for this node. A local enable readback is not proof.
    pub(in super::super) unsafe fn retire(&mut self, mapping: &Mapping) -> Result {
        self.published = None;
        if self.control.is_some() {
            self.check(mapping)?;
            // Disable all three original WLAN rings after exclusion and
            // before allowing the provider to retire their shared backing.
            self.disable_rings(mapping)?;
            local_port::restore_all(&mut self.ports, &mut ControlIo(mapping))
                .map_err(port_error)?;
            self.control
                .as_mut()
                .ok_or(EINVAL)?
                .restore(&mut ControlIo(mapping))
                .map_err(control_error)?;
            self.control = None;
            self.recover_completion();
            self.completion_fault = false;
        }
        Ok(())
    }

    /// Abandon old local register state after the original whole-device
    /// reset. No old MMIO access is permitted after this transition.
    /// # Safety
    /// The caller has physically invalidated this WLAN boot, joined the
    /// bilateral fence, and retired all original packet owners. A mere
    /// local halt or callback fence cannot authorize abandoning fields.
    pub(in super::super) unsafe fn retire_after_reset(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        self.published = None;
        self.control = None;
        for slot in self.ports.iter_mut() {
            *slot = local_port::Slot::vacant();
        }
        self.recover_completion();
        self.completion_fault = false;
        Ok(())
    }

    /// Retire the local completion backing under the original whole-group
    /// proof, even if the hardware is no longer powered.
    pub(in super::super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        self.recover_completion();
        if let Some(storage) = self.release.take() {
            if let Err(storage) = storage.release(proof) {
                self.release = Some(storage);
                return Err(EINVAL);
            }
        }
        Ok(())
    }
}
