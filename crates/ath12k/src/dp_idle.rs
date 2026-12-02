// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Geometry: backports-7.2 ath12k/dp.c, dp.h, hal.h, wifi7/hal.c.
//! Initial WBM idle link list and its coherent bank ownership.

use core::num::NonZeroU16;

use crate::{
    dp_hw,
    rx_link::{self, Bank, Pool, State},
    srng::Geometry,
    srng_hw::{self, Direction, DmaRegion, Interrupt, Parameters, Registers, Space},
    transport::BootIdentity,
    wmi_init,
};

/// The reference estimate rounds the sum of MPDU links, MPDU queue
/// descriptors, TX MSDU links and RX MSDU links to the next power of two.
pub const DEFAULT_ENTRIES: u32 =
    (128u32 * 128 / 6 + (128 * 128 / 6) / 12 + 128 * 2 * 128 / 7 + 128 * 128 * 4 / 6)
        .next_power_of_two();
pub const MAX_BANKS: usize = rx_link::BANKS as usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Device,
    Banks,
    Capacity,
    Hardware(srng_hw::Error),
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

#[derive(Debug)]
pub enum InitError<E> {
    Io(E),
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

#[derive(Debug)]
pub struct Plan<'a> {
    init: wmi_init::Plan,
    manager: u8,
    ring: srng_hw::Plan,
    regions: &'a [DmaRegion],
    banks: [Option<Bank>; MAX_BANKS],
}

impl<'a> Plan<'a> {
    /// The platform supplies aligned banks containing only publishable
    /// descriptors. Each bank may be partially populated. The ring must
    /// have room for every registered descriptor plus the reserved slot.
    ///
    /// # Errors
    /// Rejects invalid device indices, bank extents, aliases, and ring size.
    pub fn new(
        hardware: &dp_hw::Initialized,
        device: u8,
        ring: DmaRegion,
        regions: &'a [DmaRegion],
    ) -> Result<Self, Error> {
        if device >= 3 {
            return Err(Error::Device);
        }
        if regions.is_empty() || regions.len() > MAX_BANKS {
            return Err(Error::Banks);
        }
        let conflicts = |region: DmaRegion| {
            region.overlaps(hardware.read_pointers())
                || hardware
                    .rings()
                    .iter()
                    .any(|other| other.ring.overlaps(region))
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
            registers: Registers::new(Space::Device, 0x00a3_4d3c, 0x00a3_70b8)?,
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
            regions,
            banks,
        })
    }

    #[must_use = "claim the idle ring's exact RDP slot"]
    pub const fn parameters(&self) -> Parameters {
        self.ring.parameters()
    }

    /// Validate and initialize every owner before any hardware publication.
    ///
    /// # Errors
    /// Requires exactly one vacant state entry for every link descriptor.
    pub fn prepare<'slots>(
        self,
        slots: &'slots mut [State],
    ) -> Result<Prepared<'a, 'slots>, Error> {
        if u32::try_from(slots.len()).ok() != Some(self.parameters().geometry.capacity()) {
            return Err(rx_link::Error::InvalidStorage.into());
        }
        if slots.iter().any(|state| *state != State::Vacant) {
            return Err(rx_link::Error::OccupiedStorage.into());
        }
        let mut pools = [const { None }; MAX_BANKS];
        let mut remaining = slots;
        for (target, bank) in pools
            .iter_mut()
            .zip(self.banks)
            .filter_map(|(target, bank)| bank.map(|bank| (target, bank)))
        {
            let (storage, tail) = remaining
                .split_at_mut_checked(usize::from(bank.slots()))
                .ok_or(rx_link::Error::InvalidStorage)?;
            *target = Some(Pool::new(self.init.boot(), bank, self.manager, storage)?);
            remaining = tail;
        }
        Ok(Prepared { plan: self, pools })
    }
}

/// A complete set of host ownership records, not yet visible to WBM.
#[derive(Debug)]
pub struct Prepared<'a, 'slots> {
    plan: Plan<'a>,
    pools: [Option<Pool<'slots>>; MAX_BANKS],
}

impl<'slots> Prepared<'_, 'slots> {
    /// Populate the list, order DMA writes, then advertise it in one head
    /// publication. There is no scatter list for these bank limits.
    ///
    /// # Errors
    /// Any failed access prevents a success witness. The platform retains
    /// all DMA allocations and ownership storage until a hardware fence.
    pub fn initialize<I: Io>(self, io: &mut I) -> Result<Initialized<'slots>, InitError<I::Error>> {
        let plan = self.plan;
        for &region in plan.regions {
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
            parameters,
            pools: self.pools,
            retired: false,
        })
    }
}

/// The original idle-list publication and unique link-bank owners.
#[derive(Debug)]
pub struct Initialized<'a> {
    init: wmi_init::Plan,
    manager: u8,
    parameters: Parameters,
    pools: [Option<Pool<'a>>; MAX_BANKS],
    retired: bool,
}

impl<'a> Initialized<'a> {
    #[must_use = "bind packet admission to the same hardware boot"]
    pub const fn boot(&self) -> BootIdentity {
        self.init.boot()
    }

    #[must_use = "publish INIT only against its original initialized idle list"]
    pub fn matches(&self, hardware: &dp_hw::Initialized) -> bool {
        !self.retired
            && self.init == *hardware.init()
            && hardware
                .read_pointers()
                .slice(u32::from(srng_hw::WBM_IDLE_RING_ID) * 4, 4)
                == Ok(self.parameters.remote)
    }

    #[must_use = "route returning link descriptors to their origin"]
    pub const fn manager(&self) -> u8 {
        self.manager
    }

    #[must_use = "retain the programmed idle list allocation"]
    pub const fn parameters(&self) -> &Parameters {
        &self.parameters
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

    #[must_use = "retain the unique ownership state of all published banks"]
    pub fn pool_mut(&mut self, bank: u8) -> Option<&mut Pool<'a>> {
        if self.retired {
            return None;
        }
        self.pools.get_mut(usize::from(bank))?.as_mut()
    }
}
