// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-bound REO queue lookup for the two Wave 7 peer namespaces.
//!
//! Both IPQ5332 (downstream patch 730) and QCN6432 support these registers.
//! The device lifecycle serializes updates with peer/queue admission and
//! retirement. An uncertain coherent or register update closes this owner;
//! only group quiescence permits retirement of its backing allocations.

use core::num::NonZeroU64;

use crate::{
    dp_hw,
    htt::umac_recovery::{Setup, Stage, StagePermit},
    platform_lifecycle::Quiesced,
    reo::{Allocation, AllocationId, Peer, Queue, Reference, State, Tid},
    srng_hw::{self, DmaRegion, Register, Space},
    wmi_init,
};

/// Number of peer rows provisioned in each queue reference table.
pub const PEERS: u16 = 2048;
/// Traffic identifiers per peer, including the non-QoS identifier.
pub const TIDS: u32 = 17;
/// Byte size of one complete coherent queue lookup table.
pub const TABLE_BYTES: u32 = PEERS as u32 * TIDS * 8;
/// Separate link-peer and MLD-peer queue-reference namespaces.
pub const TABLES: usize = 2;
/// Total host-side ownership entries for both tables.
pub const SLOTS: usize = PEERS as usize * TIDS as usize * TABLES;
const BASE: u32 = 0x00a3_8000;
const LINK_BASE: Register = reg(0x74);
const MLD_BASE: Register = reg(0x78);
const CONTROL: Register = reg(0x7c);
const MAX_PEER: Register = reg(0x88);
const CLEAR: u32 = 1 << 6;
const ENABLE: u32 = 1 << 7;
const GXI_SWAP: u32 = 1 << 8;
const MAX_PEER_MASK: u32 = 0x1fff;

const fn reg(offset: u32) -> Register {
    Register {
        space: Space::Device,
        offset: BASE + offset,
    }
}

/// Validation or lifecycle failure for REO queue lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Table or ownership storage extent is invalid.
    Extent,
    /// Lookup table aliases another coherent hardware region.
    Overlap,
    /// Peer index or traffic identifier exceeds the allocated namespace.
    Peer,
    /// Queue allocation belongs to another firmware boot.
    Boot,
    /// Queue reference slot is already occupied by another allocation.
    Occupied,
    /// Queue lifecycle does not permit the requested lookup transition.
    QueueState,
    /// Lookup owner is not in the required phase.
    State,
    /// MMIO returned a known unavailable value, not evidence.
    Unavailable(Register),
    /// The original global lookup configuration was not retained.
    RegisterMismatch {
        /// Actual hardware register.
        register: Register,
        /// Expected original value (before masking).
        expected: u32,
        /// Observed raw value.
        observed: u32,
        /// Architecturally relevant bits.
        mask: u32,
    },
}

/// Lookup operation failure distinguishing validation from hardware access.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Queue or table ownership validation failed.
    State(Error),
    /// Platform register or coherent memory access failed.
    Io(E),
}

/// The host's compact per-slot ownership identity. The boot is implicit in
/// the enclosing owner. Neither a peer ID nor a recycled DMA address alone
/// identifies the allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    serial: NonZeroU64,
    address: u64,
}

impl Entry {
    const fn new(allocation: Allocation) -> Self {
        Self {
            serial: allocation.id().serial,
            address: allocation.address(),
        }
    }
}

/// Platform access to the REO queue-reference table memory and registers.
pub trait Io: srng_hw::Io {
    /// Write the two little-endian words of the queue reference. The caller
    /// must keep the queue and both LUT mappings alive on uncertain failure.
    /// # Errors
    /// The coherent slot could not be completely written.
    fn write_entry(&mut self, slot: DmaRegion, words: [u32; 2]) -> Result<(), Self::Error>;
}

/// Lifecycle of the boot-specific hardware lookup table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Coherent tables allocated but not published.
    Prepared,
    /// Hardware lookup initialized and available for queue updates.
    Ready,
    /// An uncertain update prevents further admission until recovery.
    Faulted,
    /// Queue ownership retired after the complete group fence.
    Retired,
}

/// Exclusive lookup owner binding both tables to one initialized datapath.
#[derive(Debug)]
pub struct Owner<S> {
    init: wmi_init::Plan,
    regions: [DmaRegion; TABLES],
    entries: S,
    phase: Phase,
    swap: u32,
}

impl<S: AsRef<[Option<Entry>]> + AsMut<[Option<Entry>]>> Owner<S> {
    /// Bind exactly sized, 256-byte aligned coherent tables and empty state.
    /// # Errors
    /// Wrong storage geometry, aliases or nonempty ownership state.
    pub fn new(
        hardware: &dp_hw::Initialized,
        regions: [DmaRegion; TABLES],
        entries: S,
    ) -> Result<Self, Error> {
        if entries.as_ref().len() != SLOTS
            || entries.as_ref().iter().any(Option::is_some)
            || regions.iter().any(|r| {
                r.bytes() != TABLE_BYTES || r.address() == 0 || !r.address().is_multiple_of(256)
            })
        {
            return Err(Error::Extent);
        }
        if regions[0].overlaps(regions[1])
            || regions.iter().any(|r| {
                r.overlaps(hardware.read_pointers())
                    || hardware.regions().iter().any(|ring| r.overlaps(*ring))
            })
        {
            return Err(Error::Overlap);
        }
        Ok(Self {
            init: *hardware.init(),
            regions,
            entries,
            phase: Phase::Prepared,
            swap: 0,
        })
    }

    /// Whether this ready lookup belongs to the supplied hardware initialization.
    #[must_use = "WMI INIT requires the same initialized radio lookup"]
    pub fn matches(&self, hardware: &dp_hw::Initialized) -> bool {
        self.phase == Phase::Ready && self.init == *hardware.init()
    }

    /// Current table lifecycle phase.
    #[must_use = "observe whether queue lookup admission is still open"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Publish zeroed tables, bound hardware indexing to the actual 2048
    /// rows (unlike the reference's 8191 limit), and enable lookup last.
    /// # Errors
    /// A failed attempt cannot be repeated without a fresh boot.
    pub fn initialize<I: Io>(&mut self, io: &mut I) -> Result<(), Failure<I::Error>> {
        if self.phase != Phase::Prepared {
            return Err(Failure::State(Error::State));
        }
        self.phase = Phase::Faulted;
        let control =
            Self::read_available(CONTROL, |register| io.read32(register))? & !(ENABLE | CLEAR);
        io.write32(CONTROL, control).map_err(Failure::Io)?;
        for region in self.regions {
            io.zero_dma(region).map_err(Failure::Io)?;
        }
        io.publish_dma().map_err(Failure::Io)?;
        for (reg, region) in [LINK_BASE, MLD_BASE].into_iter().zip(self.regions) {
            let base =
                u32::try_from(region.address() >> 8).map_err(|_| Failure::State(Error::Extent))?;
            io.write32(reg, base).map_err(Failure::Io)?;
        }
        io.write32(MAX_PEER, u32::from(PEERS - 1))
            .map_err(Failure::Io)?;
        io.write32(CONTROL, control | ENABLE | CLEAR)
            .map_err(Failure::Io)?;
        io.write32(CONTROL, control | ENABLE).map_err(Failure::Io)?;
        self.swap = control & GXI_SWAP;
        self.phase = Phase::Ready;
        Ok(())
    }

    fn read_available<E>(
        register: Register,
        read: impl FnOnce(Register) -> Result<u32, E>,
    ) -> Result<u32, Failure<E>> {
        let value = read(register).map_err(Failure::Io)?;
        if matches!(value, u32::MAX | 0xdead_c0de) {
            return Err(Failure::State(Error::Unavailable(register)));
        }
        Ok(value)
    }

    /// Check the original global table configuration after both firmware
    /// post-reset-complete requests, before either host producer resumes.
    /// The vendor recovery leaves these globals to firmware retention or
    /// reconstruction. Never clear or replace the live coherent tables.
    ///
    /// The paired owner must check both original setups under the powered
    /// group locks. The indexed read selector and reserved bits are not
    /// configuration; only enable, clear and the original GXI byte swap
    /// are relevant in the control word.
    ///
    /// # Errors
    /// Wrong setup or stage, unavailable register, or mismatched
    /// configuration. No hardware writes or ownership changes occur.
    pub fn verify_recovered<E>(
        &self,
        permit: &StagePermit,
        setup: Setup,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<(), Failure<E>> {
        if permit.stage() != Stage::PostResetComplete
            || (setup != permit.setup() && setup != permit.peer())
            || setup.boot() != self.init.boot()
            || setup.route().chip() != self.init.chip()
        {
            return Err(Failure::State(Error::Boot));
        }
        if self.phase != Phase::Ready {
            return Err(Failure::State(Error::State));
        }
        let base = |region: DmaRegion| {
            u32::try_from(region.address() >> 8).map_err(|_| Failure::State(Error::Extent))
        };
        let control = ENABLE | self.swap;
        let control_mask = ENABLE | CLEAR | GXI_SWAP;
        // Check the enable/clear/swap state both before and after the
        // addresses and peer limit, under the retained powered mapping.
        for (register, expected, mask) in [
            (CONTROL, control, control_mask),
            (LINK_BASE, base(self.regions[0])?, u32::MAX),
            (MLD_BASE, base(self.regions[1])?, u32::MAX),
            (MAX_PEER, u32::from(PEERS - 1), MAX_PEER_MASK),
            (CONTROL, control, control_mask),
        ] {
            let observed = Self::read_available(register, &mut read)?;
            if observed & mask != expected & mask {
                return Err(Failure::State(Error::RegisterMismatch {
                    register,
                    expected,
                    observed,
                    mask,
                }));
            }
        }
        Ok(())
    }

    fn locate(&self, peer: Peer, tid: Tid) -> Result<(usize, DmaRegion), Error> {
        let (table, id) = match peer {
            Peer::Link(id) => (0, id),
            Peer::Mld(id) => (1, id),
        };
        if id >= PEERS {
            return Err(Error::Peer);
        }
        let row = u32::from(id) * TIDS + u32::from(tid.get());
        let slot = self.regions[table]
            .slice(row * 8, 8)
            .map_err(|_| Error::Extent)?;
        let index = table * (SLOTS / TABLES) + usize::try_from(row).map_err(|_| Error::Extent)?;
        Ok((index, slot))
    }

    fn check(&self, allocation: Allocation) -> Result<(usize, DmaRegion), Error> {
        if self.phase != Phase::Ready {
            return Err(Error::State);
        }
        if allocation.id().boot != self.init.boot() {
            return Err(Error::Boot);
        }
        self.locate(allocation.peer(), allocation.tid())
    }

    fn update<I: Io>(
        &mut self,
        io: &mut I,
        slot: DmaRegion,
        tid: Tid,
        address: u64,
    ) -> Result<(), Failure<I::Error>> {
        self.phase = Phase::Faulted;
        let [low0, low1, low2, low3, high, ..] = address.to_le_bytes();
        io.write_entry(
            slot,
            [
                u32::from_le_bytes([low0, low1, low2, low3]),
                u32::from(high) | (u32::from(tid.get()) << 16),
            ],
        )
        .map_err(Failure::Io)?;
        io.publish_dma().map_err(Failure::Io)?;
        let control = io.read32(CONTROL).map_err(Failure::Io)?;
        if control & (ENABLE | CLEAR) != ENABLE {
            return Err(Failure::State(Error::State));
        }
        io.write32(CONTROL, control | CLEAR).map_err(Failure::Io)?;
        io.write32(CONTROL, control & !CLEAR).map_err(Failure::Io)?;
        self.phase = Phase::Ready;
        Ok(())
    }

    /// Publish a live queue in an empty slot. The adapter serializes this
    /// operation with peer admission; replacing a live allocation requires
    /// explicit detach first. An uncertain write faults the entire lookup.
    /// # Errors
    /// Wrong boot, occupied slot, non-live queue or failed hardware update.
    pub fn install<T, I: Io>(
        &mut self,
        queue: &Queue<T>,
        io: &mut I,
    ) -> Result<(), Failure<I::Error>> {
        if queue.state() != State::Live {
            return Err(Failure::State(Error::QueueState));
        }
        let allocation = queue.allocation();
        let (index, slot) = self.check(allocation).map_err(Failure::State)?;
        if self.entries.as_ref()[index].is_some() {
            return Err(Failure::State(Error::Occupied));
        }
        self.update(io, slot, allocation.tid(), allocation.address())?;
        self.entries.as_mut()[index] = Some(Entry::new(allocation));
        Ok(())
    }

    /// Clear only the exact allocation. A stale detach cannot clear a new
    /// queue even when the DMA address is recycled. The caller must prevent
    /// new users of the queue before invoking its detach callback.
    /// # Errors
    /// Wrong boot, faulted lookup or failed hardware update.
    pub fn unlink<I: Io>(
        &mut self,
        allocation: Allocation,
        io: &mut I,
    ) -> Result<bool, Failure<I::Error>> {
        let (index, slot) = self.check(allocation).map_err(Failure::State)?;
        if self.entries.as_ref()[index] != Some(Entry::new(allocation)) {
            return Ok(false);
        }
        self.update(io, slot, allocation.tid(), 0)?;
        self.entries.as_mut()[index] = None;
        Ok(true)
    }

    /// Read the authoritative reference only while admission is healthy.
    /// # Errors
    /// Invalid peer or closed lookup.
    pub fn reference(&self, peer: Peer, tid: Tid) -> Result<Option<Reference>, Error> {
        if self.phase != Phase::Ready {
            return Err(Error::State);
        }
        let (index, _) = self.locate(peer, tid)?;
        Ok(self.entries.as_ref()[index].map(|entry| Reference {
            id: AllocationId {
                boot: self.init.boot(),
                serial: entry.serial,
            },
            address: entry.address,
        }))
    }

    /// Verify the actual original coherent table entry against its host
    /// allocation identity during paired post-reset-start. A detached
    /// entry must have a zero DMA address; no lookup entry is rewritten.
    ///
    /// # Errors
    /// Foreign stage/boot, inconsistent table contents or failed read.
    pub fn recovery_reference<E>(
        &self,
        permit: &crate::htt::umac_recovery::StagePermit,
        peer: Peer,
        tid: Tid,
        read: impl FnOnce(DmaRegion) -> Result<[u32; 2], E>,
    ) -> Result<Option<Reference>, Failure<E>> {
        if permit.setup().boot() != self.init.boot() || permit.stage() != Stage::PostResetStart {
            return Err(Failure::State(Error::Boot));
        }
        let expected = self.reference(peer, tid).map_err(Failure::State)?;
        let (_, slot) = self.locate(peer, tid).map_err(Failure::State)?;
        let [low, high] = read(slot).map_err(Failure::Io)?;
        let address = u64::from(low) | (u64::from(high & 0xff) << 32);
        if expected.is_some_and(|reference| {
            reference.address != address || high >> 16 != u32::from(tid.get())
        }) || (expected.is_none() && address != 0)
        {
            return Err(Failure::State(Error::State));
        }
        Ok(expected)
    }

    /// Invalidate the host inventory after actual group DMA quiescence.
    /// No register access is required after the producer has been stopped.
    /// # Errors
    /// The fence does not cover this boot.
    pub fn retire(&mut self, proof: &Quiesced) -> Result<(), Error> {
        if !proof.contains(self.init.boot()) {
            return Err(Error::Boot);
        }
        self.entries.as_mut().fill(None);
        self.phase = Phase::Retired;
        Ok(())
    }
}
