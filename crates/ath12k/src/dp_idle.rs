// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Geometry: backports-7.2 ath12k/dp.c, dp.h, hal.h, wifi7/hal.c.
//! Initial WBM idle link list and its coherent bank ownership.

use core::num::NonZeroU16;

use crate::{
    dp_hw,
    htt::umac_recovery::StagePermit,
    rx_link::{self, Bank, Pool, State, StateStorage},
    srng::Geometry,
    srng_hw::{self, Direction, DmaRegion, Interrupt, Parameters, Registers, Space, restore},
    transport::BootIdentity,
    wmi_init,
};

/// The reference estimate rounds the sum of MPDU links, MPDU queue
/// descriptors, TX MSDU links and RX MSDU links to the next power of two.
pub const DEFAULT_ENTRIES: u32 =
    (128u32 * 128 / 6 + (128 * 128 / 6) / 12 + 128 * 2 * 128 / 7 + 128 * 128 * 4 / 6)
        .next_power_of_two();
/// Maximum hardware link-bank count encoded by descriptor cookies.
pub const MAX_BANKS: usize = rx_link::BANKS as usize;

pub(crate) const fn registers() -> Result<Registers, srng_hw::Error> {
    Registers::new(Space::Device, 0x00a3_4d3c, 0x00a3_70b8)
}

/// Hardware idle-list SRNG control, also used by retained reset.
/// # Errors
/// Invalid register geometry.
pub const fn control_register() -> Result<srng_hw::Register, srng_hw::Error> {
    match registers() {
        Ok(registers) => Ok(registers.control()),
        Err(error) => Err(error),
    }
}

/// Invalid idle-list geometry or initialization state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Physical WSI index cannot select a supported idle-list manager.
    Device,
    /// Descriptor bank count, alignment or extent is invalid.
    Banks,
    /// Idle ring cannot contain all publishable descriptors.
    Capacity,
    /// Hardware publication has already been attempted.
    Attempted,
    /// Invalid hardware ring geometry or register configuration.
    Hardware(srng_hw::Error),
    /// Link descriptor bank or ownership validation failed.
    Link(rx_link::Error),
}

impl From<srng_hw::Error> for Error {
    fn from(error: srng_hw::Error) -> Self {
        Self::Hardware(error)
    }
}

impl From<rx_link::Error> for Error {
    fn from(error: rx_link::Error) -> Self {
        Self::Link(error)
    }
}

/// Failure during idle-ring initialization or publication.
#[derive(Debug)]
pub enum InitError<E> {
    /// Platform register or coherent memory access failed.
    Io(E),
    /// Geometry or link ownership validation failed.
    Invalid(Error),
}

/// Additional access for the idle list's two-word descriptors.
pub trait Io: srng_hw::Io {
    /// Write one entry at the exact coherent DMA subregion.
    ///
    /// # Errors
    /// The entry cannot be written completely.
    fn write_entry(&mut self, region: DmaRegion, bytes: [u8; 8]) -> Result<(), Self::Error>;
}

/// Validated boot-specific idle-ring plan and its registered coherent banks.
#[derive(Debug)]
pub struct Plan {
    init: wmi_init::Plan,
    manager: u8,
    ring: srng_hw::Plan,
    regions: [Option<DmaRegion>; MAX_BANKS],
    banks: [Option<Bank>; MAX_BANKS],
}

impl Plan {
    /// The platform supplies aligned banks containing only publishable
    /// descriptors. Each bank may be partially populated. The ring must
    /// have room for every registered descriptor plus the reserved slot.
    ///
    /// # Errors
    /// Rejects invalid device indices, bank extents, aliases, and ring size.
    #[inline(never)]
    pub fn new(
        hardware: &dp_hw::Initialized,
        device: u8,
        ring: DmaRegion,
        regions: &[DmaRegion],
    ) -> Result<Self, Error> {
        if usize::from(device) >= crate::platform_lifecycle::MAX_DEVICES {
            return Err(Error::Device);
        }
        if regions.is_empty() || regions.len() > MAX_BANKS {
            return Err(Error::Banks);
        }
        let conflicts = |region: DmaRegion| {
            region.overlaps(hardware.read_pointers())
                || hardware
                    .regions()
                    .iter()
                    .any(|other| other.overlaps(region))
        };
        if conflicts(ring) {
            return Err(srng_hw::Error::Overlap.into());
        }
        let mut banks = [None; MAX_BANKS];
        let mut count = 0u32;
        let link_bytes = u32::try_from(rx_link::BYTES).map_err(|_| Error::Banks)?;
        for (index, &region) in regions.iter().enumerate() {
            if conflicts(region)
                || region.overlaps(ring)
                || regions[..index].iter().any(|other| other.overlaps(region))
            {
                return Err(srng_hw::Error::Overlap.into());
            }
            if !region.bytes().is_multiple_of(link_bytes) {
                return Err(Error::Banks);
            }
            let slots = u16::try_from(region.bytes() / link_bytes)
                .ok()
                .and_then(NonZeroU16::new)
                .ok_or(Error::Banks)?;
            banks[index] = Some(Bank::new(
                u8::try_from(index).map_err(|_| Error::Banks)?,
                region.address(),
                slots,
            )?);
            count += u32::from(slots.get());
        }
        let geometry = Geometry::new(count + 1, 8).map_err(|_| Error::Capacity)?;
        if ring.bytes() != geometry.words() * 4 || ring.address() == 0 {
            return Err(Error::Capacity);
        }
        let ring = srng_hw::Plan::new(Parameters {
            registers: registers()?,
            direction: Direction::Source,
            ring_id: srng_hw::WBM_IDLE_RING_ID,
            geometry,
            ring,
            remote: hardware
                .read_pointers()
                .slice(u32::from(srng_hw::WBM_IDLE_RING_ID) * 4, 4)?,
            interrupt: Interrupt {
                batch_entries: 1,
                timer_us: 256,
                ..Interrupt::default()
            },
        })?;
        Ok(Self {
            init: *hardware.init(),
            manager: device + 1,
            ring,
            regions: core::array::from_fn(|index| regions.get(index).copied()),
            banks,
        })
    }

    /// Hardware ring parameters derived from the validated idle layout.
    #[must_use = "claim the idle ring's exact RDP slot"]
    pub const fn parameters(&self) -> Parameters {
        self.ring.parameters()
    }

    /// Validate and initialize every owner before any hardware publication.
    ///
    /// # Errors
    /// Requires an empty output and exactly one vacant state entry for
    /// every link descriptor. Failed preflight leaves both unchanged.
    #[inline(never)]
    pub fn prepare<S: StateStorage>(
        self,
        slots: &mut [Option<S>; MAX_BANKS],
        output: &mut Option<Prepared<S>>,
    ) -> Result<(), Error> {
        if output.is_some() {
            return Err(Error::Attempted);
        }
        // Validate every bank and every state slot before consuming any
        // storage. A failed preflight leaves all input allocations intact.
        for (bank, storage) in self.banks.iter().zip(slots.iter()) {
            match (bank, storage) {
                (Some(bank), Some(storage)) => {
                    let states = storage.as_ref();
                    if states.len() != usize::from(bank.slots()) {
                        return Err(rx_link::Error::InvalidStorage.into());
                    }
                    if states.iter().any(|state| *state != State::Vacant) {
                        return Err(rx_link::Error::OccupiedStorage.into());
                    }
                }
                (None, None) => {}
                _ => return Err(rx_link::Error::InvalidStorage.into()),
            }
        }
        *output = Some(Prepared {
            plan: self,
            pools: [const { None }; MAX_BANKS],
            // Fail closed until every bank has been transferred.
            attempted: true,
        });
        let prepared = output.as_mut().ok_or(Error::Attempted)?;
        for ((target, bank), storage) in prepared
            .pools
            .iter_mut()
            .zip(prepared.plan.banks)
            .zip(slots)
        {
            if let Some(bank) = bank {
                let storage = storage.take().ok_or(rx_link::Error::InvalidStorage)?;
                *target = Some(Pool::new(
                    prepared.plan.init.boot(),
                    bank,
                    prepared.plan.manager,
                    storage,
                )?);
            }
        }
        prepared.attempted = false;
        Ok(())
    }
}

/// A complete set of host ownership records, not yet visible to WBM.
#[derive(Debug)]
pub struct Prepared<S> {
    plan: Plan,
    pools: [Option<Pool<S>>; MAX_BANKS],
    attempted: bool,
}

impl<S: StateStorage> Prepared<S> {
    /// Exact pointer word of the original prepared idle ring.
    #[must_use = "retain the original RDP pointer geometry"]
    pub const fn parameters(&self) -> Parameters {
        self.plan.parameters()
    }

    /// Read one registered descriptor bank without transferring ownership.
    #[must_use = "retain attempted setup state until fenced retirement"]
    pub fn pool(&self, bank: u8) -> Option<&Pool<S>> {
        self.pools.get(usize::from(bank))?.as_ref()
    }

    /// Retire a failed or unpublished preparation after group quiescence.
    ///
    /// # Errors
    /// The fence must cover the original boot.
    pub fn retire(&mut self, proof: &crate::platform_lifecycle::Quiesced) -> Result<(), Error> {
        if !proof.contains(self.plan.init.boot()) {
            return Err(rx_link::Error::WrongOrigin.into());
        }
        for pool in self.pools.iter_mut().flatten() {
            pool.retire(proof)?;
        }
        self.attempted = true;
        Ok(())
    }

    /// Populate the list, order DMA writes, then advertise it in one head
    /// publication. There is no scatter list for these bank limits.
    ///
    /// # Errors
    /// Any failed access prevents a success witness. The platform retains
    /// all DMA allocations and ownership storage until a hardware fence.
    #[inline(never)]
    pub fn initialize<I: Io>(&mut self, io: &mut I) -> Result<Initialized<S>, InitError<I::Error>> {
        if self.attempted {
            return Err(InitError::Invalid(Error::Attempted));
        }
        self.attempted = true;
        let plan = &self.plan;
        let reset = restore::Ring::new(plan.init.boot(), plan.ring)
            .map_err(|error| InitError::Invalid(error.into()))?;
        for region in plan.regions.into_iter().flatten() {
            io.zero_dma(region).map_err(InitError::Io)?;
        }
        let parameters = plan.parameters();
        plan.ring.initialize(io).map_err(InitError::Io)?;
        let mut offset = 0;
        for bank in plan.banks.into_iter().flatten() {
            for index in 0..bank.slots() {
                let bytes = bank
                    .address(index, plan.manager)
                    .and_then(|address| address.encode().map_err(rx_link::Error::Wire))
                    .map_err(|error| InitError::Invalid(error.into()))?;
                let region = parameters
                    .ring
                    .slice(offset, 8)
                    .map_err(|error| InitError::Invalid(error.into()))?;
                io.write_entry(region, bytes).map_err(InitError::Io)?;
                offset += 8;
            }
        }
        io.publish_dma().map_err(InitError::Io)?;
        io.write32(parameters.registers.doorbell(Direction::Source), offset / 4)
            .map_err(InitError::Io)?;
        Ok(Initialized {
            init: plan.init,
            manager: plan.manager,
            reset,
            pools: core::mem::take(&mut self.pools),
            retired: false,
        })
    }
}

/// The original idle-list publication and unique link-bank owners.
#[derive(Debug)]
pub struct Initialized<S> {
    init: wmi_init::Plan,
    manager: u8,
    reset: restore::Ring,
    pools: [Option<Pool<S>>; MAX_BANKS],
    retired: bool,
}

impl<S: StateStorage> Initialized<S> {
    /// Boot identity of the initialized idle ring and banks.
    #[must_use = "bind packet admission to the same hardware boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.init.boot()
    }

    /// Whether initialization belongs to the same hardware datapath plan.
    #[must_use = "publish INIT only against its original initialized idle list"]
    pub fn matches(&self, hardware: &dp_hw::Initialized) -> bool {
        !self.retired
            && self.init == *hardware.init()
            && hardware
                .read_pointers()
                .slice(u32::from(srng_hw::WBM_IDLE_RING_ID) * 4, 4)
                == Ok(self.parameters().remote)
    }

    /// WBM return-buffer-manager encoding for the physical device.
    #[must_use = "route returning link descriptors to their origin"]
    pub const fn manager(&self) -> u8 {
        self.manager
    }

    /// Total registered link-descriptor capacity across all banks.
    #[must_use = "bound exception traversal to the real registered link inventory"]
    pub fn capacity(&self) -> usize {
        self.pools
            .iter()
            .flatten()
            .map(|pool| pool.states().len())
            .sum()
    }

    /// Published hardware ring parameters.
    #[must_use = "retain the programmed idle list allocation"]
    pub const fn parameters(&self) -> &Parameters {
        self.reset.parameters()
    }

    /// Disable the original WBM idle ring during the paired post-reset
    /// start stage. The caller has joined both host datapath services.
    ///
    /// # Errors
    /// A retired or foreign owner, failed register access or expired
    /// stage cannot establish recovery.
    pub fn disable_for_recovery<I: Io + restore::RecoveryIo>(
        &mut self,
        permit: &StagePermit,
        io: &mut I,
    ) -> Result<u64, restore::Error<I::Error>> {
        if self.retired {
            return Err(restore::Error::Ownership);
        }
        self.reset.disable(permit, io)
    }

    /// Reconstruct the original idle list after all original UMAC rings
    /// are disabled and idle. Device-owned bank slots are zeroed and
    /// republished exactly once. Host claims remain excluded from the
    /// list, keep their original bytes and claim serial, and can later
    /// be resolved by their actual owner. No coherent allocation moves.
    ///
    /// The caller must reconcile outstanding packet and link owners
    /// before entering this operation; it must not discard a live claim.
    /// # Errors
    /// Failed or uncertain restoration retains the original allocations.
    #[inline(never)]
    pub fn restore_for_recovery<I: Io + restore::RecoveryIo>(
        &mut self,
        permit: &StagePermit,
        group_ready_ns: u64,
        io: &mut I,
    ) -> Result<restore::Progress, restore::Error<I::Error>> {
        if self.retired {
            return Err(restore::Error::Ownership);
        }
        let pools = &self.pools;
        let manager = self.manager;
        let parameters = *self.reset.parameters();
        self.reset.restore(
            permit,
            group_ready_ns,
            io,
            |io| zero_available(pools, manager, permit, io),
            |io| publish_available(pools, manager, parameters, permit, io),
        )
    }

    /// Invalidate the published inventory after the full producer fence.
    ///
    /// # Errors
    /// A mismatched fence leaves every bank owner and witness untouched.
    pub fn retire(&mut self, proof: &crate::platform_lifecycle::Quiesced) -> Result<(), Error> {
        if !proof.contains(self.boot()) {
            return Err(rx_link::Error::WrongOrigin.into());
        }
        for pool in self.pools.iter_mut().flatten() {
            pool.retire(proof)?;
        }
        self.retired = true;
        Ok(())
    }

    /// Mutably access a registered bank for link-owner transitions.
    #[must_use = "retain the unique ownership state of all published banks"]
    pub fn pool_mut(&mut self, bank: u8) -> Option<&mut Pool<S>> {
        if self.retired {
            return None;
        }
        self.pools.get_mut(usize::from(bank))?.as_mut()
    }
}

// The initial idle-list publication has no host claims. In-place recovery
// does: validate the entire original state inventory before the first
// destructive access, then zero only contiguous device-owned runs.
fn zero_available<S: StateStorage, I: Io + restore::RecoveryIo>(
    pools: &[Option<Pool<S>>; MAX_BANKS],
    manager: u8,
    permit: &StagePermit,
    io: &mut I,
) -> Result<(), restore::Error<I::Error>> {
    for pool in pools.iter().flatten() {
        if pool.states().contains(&State::Vacant) {
            return Err(restore::Error::Ownership);
        }
    }
    let bytes = u32::try_from(rx_link::BYTES).map_err(|_| restore::Error::Ownership)?;
    for pool in pools.iter().flatten() {
        // Bound each coherent zeroing operation so the clock can be
        // sampled during a large bank rebuild, without one call per slot.
        for (chunk, states) in pool.states().chunks(256).enumerate() {
            let mut start = 0;
            while start < states.len() {
                if states[start] != State::Device {
                    start += 1;
                    continue;
                }
                let end = start
                    + states[start..]
                        .iter()
                        .take_while(|&&s| s == State::Device)
                        .count();
                check_deadline(permit, io)?;
                let index =
                    u16::try_from(chunk * 256 + start).map_err(|_| restore::Error::Ownership)?;
                let address = pool
                    .bank()
                    .address(index, manager)
                    .map_err(|_| restore::Error::Ownership)?
                    .address;
                let extent =
                    u32::try_from(end - start).map_err(|_| restore::Error::Ownership)? * bytes;
                let region =
                    DmaRegion::new(address, extent).map_err(|_| restore::Error::Ownership)?;
                io.zero_dma(region).map_err(restore::Error::Access)?;
                start = end;
            }
        }
    }
    check_deadline(permit, io)
}

fn check_deadline<I: restore::RecoveryIo>(
    permit: &StagePermit,
    io: &mut I,
) -> Result<(), restore::Error<I::Error>> {
    if io.now_ns().map_err(restore::Error::Access)? >= permit.deadline_ns() {
        return Err(restore::Error::Deadline);
    }
    Ok(())
}

fn publish_available<S: StateStorage, I: Io + restore::RecoveryIo>(
    pools: &[Option<Pool<S>>; MAX_BANKS],
    manager: u8,
    parameters: Parameters,
    permit: &StagePermit,
    io: &mut I,
) -> Result<(), restore::Error<I::Error>> {
    let mut offset = 0u32;
    for pool in pools.iter().flatten() {
        for (index, state) in pool.states().iter().enumerate() {
            if *state != State::Device {
                continue;
            }
            if offset.is_multiple_of(256 * 8) {
                check_deadline(permit, io)?;
            }
            let index = u16::try_from(index).map_err(|_| restore::Error::Ownership)?;
            let address = pool
                .bank()
                .address(index, manager)
                .map_err(|_| restore::Error::Ownership)?;
            let bytes = address.encode().map_err(|_| restore::Error::Ownership)?;
            let region = parameters
                .ring
                .slice(offset, 8)
                .map_err(|_| restore::Error::Ownership)?;
            io.write_entry(region, bytes)
                .map_err(restore::Error::Access)?;
            offset += 8;
        }
    }
    check_deadline(permit, io)?;
    io.publish_dma().map_err(restore::Error::Access)?;
    check_deadline(permit, io)?;
    let head = parameters.registers.doorbell(Direction::Source);
    io.write32(head, offset / 4)
        .map_err(restore::Error::Access)?;
    if io.read32(head).map_err(restore::Error::Access)? != offset / 4 {
        return Err(restore::Error::Readback);
    }
    Ok(())
}
