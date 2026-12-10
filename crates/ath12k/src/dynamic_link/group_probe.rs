// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide AP probe metadata ordering. The original group lock serializes
//! all radio CE publication and WMI ingress. No partner transport is locked
//! by the receiving radio.

use super::{Error, MgmtCountdowns, ap_removal::ApRemovalTicket};
use crate::{
    platform_lifecycle::{Inventory, MAX_DEVICES},
    transport::{Radio, RadioReady},
    vdev,
    wmi::Message,
    wmi_mgmt::Received,
};
use core::num::NonZeroU64;

/// Original acknowledged radio and its independent WMI hardware-link ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin {
    radio: Radio,
    hardware: u16,
}

impl Origin {
    pub(crate) const fn from_ready(ready: &RadioReady) -> Self {
        Self {
            radio: ready.radio(),
            hardware: ready.plan().radio().hw_link(),
        }
    }
}

/// Validated ancillary records from the original clean probe request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeRecords<'a> {
    origin: Origin,
    records: MgmtCountdowns<'a>,
}

impl<'a> ProbeRecords<'a> {
    pub(crate) fn parse(
        ready: &RadioReady,
        received: &Received<'_>,
        payload: &'a [u8],
    ) -> Result<Option<Self>, Error> {
        if received.bytes()[0] >> 4 != 4 || !received.metadata().status.clean() {
            return Ok(None);
        }
        let message = Message::parse(payload).map_err(|_| Error::Wire)?;
        let records = MgmtCountdowns::parse(message)?;
        Ok(records.entries().next().is_some().then_some(Self {
            origin: Origin::from_ready(ready),
            records,
        }))
    }
}

/// Ordered observation of the original WMI packet.
///
/// The packet owner must retain the exact validated WMI payload until all probe consumers finish.
/// The stamp is not an authenticated station announcement or producer fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeStamp {
    source: Origin,
    epoch: NonZeroU64,
}

/// Borrow of a single validated probe delivery, including its original
/// immutable WMI payload. Only the CE ingress owner can bind the two.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProbeObservation<'a> {
    stamp: ProbeStamp,
    payload: &'a [u8],
}

impl<'a> ProbeObservation<'a> {
    pub(crate) const fn new(stamp: ProbeStamp, payload: &'a [u8]) -> Self {
        Self { stamp, payload }
    }
}

/// Original physical group publication clock and acknowledged radio routing.
///
/// Store alongside the existing group peer authority, under its IRQ-safe
/// serialization. A new instance requires a new fenced physical inventory.
/// No per-VDEV mirror is needed: original transport records own publication.
#[derive(Debug)]
pub struct GroupProbe {
    inventory: Inventory,
    origins: [Option<Origin>; MAX_DEVICES],
    epoch: u64,
}

impl GroupProbe {
    /// Bind the complete sparse physical inventory.
    #[must_use = "retain one publication clock per original physical inventory"]
    pub const fn new(inventory: &Inventory) -> Self {
        Self {
            inventory: *inventory,
            origins: [None; MAX_DEVICES],
            epoch: 0,
        }
    }

    fn bind(&mut self, origin: Origin) -> Result<(), Error> {
        let index = usize::from(
            self.inventory
                .device_index(origin.radio.boot)
                .ok_or(Error::Identity)?,
        );
        if self.origins[index].is_some_and(|prior| prior != origin)
            || self.origins.iter().enumerate().any(|(slot, existing)| {
                slot != index
                    && existing.is_some_and(|existing| existing.hardware == origin.hardware)
            })
        {
            return Err(Error::Identity);
        }
        self.origins[index] = Some(origin);
        Ok(())
    }

    pub(crate) fn publication(&mut self, ready: &RadioReady) -> Result<NonZeroU64, Error> {
        self.bind(Origin::from_ready(ready))?;
        self.epoch
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)
    }

    // Only the prevalidated, actually committed CE transaction advances it.
    // The exclusive group borrow excludes any concurrent producer/ingress.
    pub(crate) const fn commit(&mut self, epoch: NonZeroU64) {
        self.epoch = epoch.get();
    }

    /// Stamp the original received probe under the group lock. Duplicate
    /// records in a known hardware-link namespace are ambiguous; this
    /// does not affect validity of the MPDU itself.
    ///
    /// # Errors
    /// Foreign or aliased radio, or repeated qualified record.
    pub(crate) fn capture(
        &mut self,
        records: ProbeRecords<'_>,
    ) -> Result<Option<ProbeStamp>, Error> {
        self.bind(records.origin)?;
        let Some(epoch) = NonZeroU64::new(self.epoch) else {
            return Ok(None);
        };
        let mut masks = [0u32; MAX_DEVICES];
        for record in records.records.entries() {
            let Some(index) = self.origins.iter().position(|origin| {
                origin.is_some_and(|origin| origin.hardware == u16::from(record.hardware_link))
            }) else {
                continue;
            };
            if usize::from(record.vdev) >= vdev::CAPACITY {
                continue;
            }
            let bit = 1u32 << record.vdev;
            if masks[index] & bit != 0 {
                return Err(Error::Wire);
            }
            masks[index] |= bit;
        }
        Ok(masks.iter().any(|mask| *mask != 0).then_some(ProbeStamp {
            source: records.origin,
            epoch,
        }))
    }

    // Consume only with the original retained packet and a live local
    // publication epoch supplied by the actual target transport owner.
    pub(crate) fn count(
        &self,
        observation: ProbeObservation<'_>,
        ready: &RadioReady,
        ticket: ApRemovalTicket,
        published: NonZeroU64,
    ) -> Result<Option<u16>, Error> {
        let ProbeObservation { stamp, payload } = observation;
        let target = Origin::from_ready(ready);
        if !self.origins.contains(&Some(stamp.source))
            || !self.origins.contains(&Some(target))
            || ticket.target().radio != target.radio
            || stamp.epoch.get() > self.epoch
        {
            return Err(Error::Identity);
        }
        if published > stamp.epoch {
            return Ok(None);
        }
        // The retained packet's validated WMI extent, not the MPDU. Check
        // origin and subtype again at the actual consumer boundary.
        let received = Received::parse(payload).map_err(|_| Error::Wire)?;
        if received.metadata().pdev != stamp.source.radio.firmware_pdev
            || received.bytes()[0] >> 4 != 4
            || !received.metadata().status.clean()
        {
            return Err(Error::Identity);
        }
        let records = MgmtCountdowns::parse(Message::parse(payload).map_err(|_| Error::Wire)?)?;
        let mut matching = records.entries().filter(|record| {
            u32::from(record.vdev) == ticket.target().vdev
                && u16::from(record.hardware_link) == target.hardware
        });
        let count = matching.next().map(|record| record.count);
        if matching.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(count)
    }
}
