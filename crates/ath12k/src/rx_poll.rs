// SPDX-License-Identifier: GPL-2.0-only
//! Separate RX descriptor work, logical MSDU budget and origin refill debt.
//!
//! A finite descriptor snapshot bounds malformed or continuation-only rings.
//! Zero-budget NAPI polls are TX-only, including no page-pool operations.

use crate::{
    platform_lifecycle::MAX_DEVICES,
    rx_owner::{Mapping, Reaped},
};

/// Failure to account descriptor work or originating-device refill obligations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Poll packet or descriptor budget is exhausted.
    Exhausted,
    /// Physical origin index is outside the supported WSI inventory.
    InvalidOrigin,
    /// Refill or accounting addition would overflow.
    Overflow,
    /// Refill completion exceeds the outstanding obligation.
    InvalidRefill,
    /// Descriptor or processing batch has an invalid extent.
    InvalidBatch,
}

/// One finite snapshot of a receive ring. The outer NAPI scheduler
/// carries the remaining packet budget between rings and services REO
/// status before RX on positive-budget polls (Wave 7 patch 764).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Budget {
    packets: u32,
    descriptor_limit: u32,
    consumed: u32,
    completed: u32,
    invalid: u32,
    refill: [u32; MAX_DEVICES],
}

impl Budget {
    /// Construct independent packet and descriptor budgets with no refill debt.
    #[must_use = "track descriptor and packet work for this poll"]
    pub const fn new(packets: u32, descriptor_limit: u32) -> Self {
        Self {
            packets,
            descriptor_limit,
            consumed: 0,
            completed: 0,
            invalid: 0,
            refill: [0; MAX_DEVICES],
        }
    }

    /// Whether another destination descriptor can be consumed.
    #[must_use = "do not consume another RX descriptor after either limit"]
    pub const fn can_consume(&self) -> bool {
        self.completed < self.packets && self.consumed < self.descriptor_limit
    }

    /// Remaining logical packet budget.
    #[must_use = "carry packet budget between receive rings"]
    pub const fn remaining(&self) -> u32 {
        self.packets - self.completed
    }

    /// Remaining destination descriptor budget.
    #[must_use = "bound batches by remaining descriptor work"]
    pub const fn descriptor_remaining(&self) -> u32 {
        self.descriptor_limit - self.consumed
    }

    /// Number of logical packet units charged to this poll.
    #[must_use = "report logical MSDU work, including dropped terminal records"]
    pub const fn completed(&self) -> u32 {
        self.completed
    }

    /// Number of physical destination descriptors consumed.
    #[must_use = "report physical descriptor work separately"]
    pub const fn consumed(&self) -> u32 {
        self.consumed
    }

    /// Number of consumed entries classified as invalid.
    #[must_use = "diagnose malformed or unowned descriptor entries"]
    pub const fn invalid(&self) -> u32 {
        self.invalid
    }

    /// Pending replacement buffers by originating physical WSI index.
    #[must_use = "replenish every originating device even without a complete MSDU"]
    pub const fn refill(&self) -> &[u32; MAX_DEVICES] {
        &self.refill
    }

    /// Account a transferred buffer before CPU synchronization or assembly.
    /// A dropped or incomplete RXDMA buffer earns a refill at the
    /// originating device. Reinjected streaming owners never consume
    /// a refill-ring entry and therefore create no additional refill debt.
    ///
    /// # Errors
    /// Rejects exhausted budget or an unregistered origin index.
    pub fn record<T>(&mut self, buffer: &Reaped<T>) -> Result<(), Error> {
        if !self.can_consume() {
            return Err(Error::Exhausted);
        }
        let count = self
            .refill
            .get_mut(usize::from(buffer.origin().device))
            .ok_or(Error::InvalidOrigin)?;
        if matches!(buffer.mapping(), Mapping::Refill(_)) {
            *count = count.checked_add(1).ok_or(Error::Overflow)?;
        }
        self.consumed += 1;
        if !buffer.event().msdu().continuation() {
            self.completed += 1;
        }
        Ok(())
    }

    /// One exception-ring entry may transfer an entire coherent link chain.
    /// Charge the actual buffer count, saturating at the remaining NAPI
    /// packet quota as the original driver does. All RXDMA buffers still
    /// earn refill debt, including those beyond the quota.
    ///
    /// # Errors
    /// Rejects exhausted budget, invalid origin or debt overflow. Preflight
    /// leaves accounting unchanged on failure.
    pub fn record_exception<T>(&mut self, buffers: &[Option<Reaped<T>>]) -> Result<(), Error> {
        if !self.can_consume() {
            return Err(Error::Exhausted);
        }
        let mut refill = self.refill;
        let mut count = 0u32;
        for buffer in buffers.iter().flatten() {
            let origin = refill
                .get_mut(usize::from(buffer.origin().device))
                .ok_or(Error::InvalidOrigin)?;
            if matches!(buffer.mapping(), Mapping::Refill(_)) {
                *origin = origin.checked_add(1).ok_or(Error::Overflow)?;
            }
            count = count.checked_add(1).ok_or(Error::Overflow)?;
        }
        self.refill = refill;
        self.consumed += 1;
        self.completed += count.min(self.remaining());
        Ok(())
    }

    /// Account a consumed ring entry whose owner could not be resolved.
    /// Unknown continuation state still consumes descriptor work; a known
    /// terminal record also consumes one logical MSDU budget unit.
    ///
    /// # Errors
    /// Rejects exhausted packet or descriptor budget.
    pub const fn record_invalid(&mut self, continuation: Option<bool>) -> Result<(), Error> {
        if !self.can_consume() {
            return Err(Error::Exhausted);
        }
        self.consumed += 1;
        self.invalid += 1;
        if matches!(continuation, Some(false)) {
            self.completed += 1;
        }
        Ok(())
    }
}

/// Refill obligations survive ring polls and allocation failures. Only
/// successful publication repays debt. A budget transfers its accounting
/// exactly once, including RX buffers dropped during admission.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Debt([u32; MAX_DEVICES]);

impl Debt {
    /// Current unpublished replacement-buffer obligations.
    #[must_use = "retry only the outstanding originating-device work"]
    pub const fn outstanding(&self) -> &[u32; MAX_DEVICES] {
        &self.0
    }

    /// Add initial fill or newly owed buffers for one originating device.
    ///
    /// # Errors
    /// Rejects invalid device ID or overflow.
    pub fn add(&mut self, device: u8, count: u32) -> Result<(), Error> {
        let debt = self
            .0
            .get_mut(usize::from(device))
            .ok_or(Error::InvalidOrigin)?;
        *debt = debt.checked_add(count).ok_or(Error::Overflow)?;
        Ok(())
    }

    /// Move the exact per-device obligations out of a poll budget.
    ///
    /// # Errors
    /// On overflow both original accounting objects are unchanged.
    pub fn absorb(&mut self, budget: &mut Budget) -> Result<(), Error> {
        let mut next = self.0;
        for (total, count) in next.iter_mut().zip(budget.refill) {
            *total = total.checked_add(count).ok_or(Error::Overflow)?;
        }
        self.0 = next;
        budget.refill.fill(0);
        Ok(())
    }

    /// Transfer another poll's originating-device obligations.
    ///
    /// # Errors
    /// Overflow leaves both debt owners intact.
    pub fn merge(&mut self, other: &mut Self) -> Result<(), Error> {
        let mut next = self.0;
        for (total, count) in next.iter_mut().zip(other.0) {
            *total = total.checked_add(count).ok_or(Error::Overflow)?;
        }
        self.0 = next;
        other.0.fill(0);
        Ok(())
    }

    /// Rebase one origin's debt to the actual republished inventory after
    /// both original recovery members have joined all packet producers and
    /// reconciled every old local obligation. The other origin is unchanged.
    ///
    /// # Errors
    /// Unknown device or more published buffers than ring capacity.
    pub fn rebase_recovery(&mut self, device: u8, capacity: u32, posted: u32) -> Result<(), Error> {
        let debt = self
            .0
            .get_mut(usize::from(device))
            .ok_or(Error::InvalidOrigin)?;
        *debt = capacity.checked_sub(posted).ok_or(Error::InvalidRefill)?;
        Ok(())
    }

    /// Pay off only the number of descriptors actually published.
    ///
    /// # Errors
    /// Rejects over-reporting or an unknown device without altering debt.
    pub fn posted(&mut self, device: u8, count: u32) -> Result<(), Error> {
        let debt = self
            .0
            .get_mut(usize::from(device))
            .ok_or(Error::InvalidOrigin)?;
        *debt = debt.checked_sub(count).ok_or(Error::InvalidRefill)?;
        Ok(())
    }
}

use crate::{
    dp_poll::{InvalidRx, RxRecord},
    rx_compact::Metadata,
    rx_msdu::{self, Assembler, Packet, Progress},
    rx_route::{Group, Resolved},
};

/// Platform actions after the destination descriptor has been copied and
/// its slot released.
///
/// Claim must return the exact resolved owner; only
/// synchronize may establish CPU access. Delivery runs outside ring and
/// descriptor pool locks, with the original packet owners intact.
pub trait Io {
    /// Exact platform packet owner returned by descriptor claim.
    type Packet;
    /// Platform descriptor claim or CPU synchronization failure.
    type Error;

    /// # Errors
    /// The published owner remains in its originating pool on failure.
    fn claim(&mut self, resolved: Resolved) -> Result<Reaped<Self::Packet>, Self::Error>;

    /// # Errors
    /// Failure must not expose CPU bytes or release a device-owned mapping.
    fn synchronize(
        &mut self,
        packet: &mut Self::Packet,
        mapping: Mapping,
    ) -> Result<(), Self::Error>;

    /// CPU-visible bytes of the already synchronized packet.
    fn bytes(packet: &Self::Packet) -> &[u8];

    /// Deliver one assembled packet with its resolved receive metadata.
    fn deliver(&mut self, packet: Packet<'_, Self::Packet>, metadata: Metadata);

    /// Report a rejected descriptor or packet assembly.
    fn rejected(&mut self, failure: Failure<Self::Error>);
}

/// Failure encountered while processing one copied receive descriptor.
#[derive(Debug)]
pub enum Failure<E> {
    /// Descriptor validation failed before owner transfer.
    Descriptor(InvalidRx),
    /// Originating packet claim failed.
    Claim(E),
    /// CPU synchronization failed after owner transfer.
    Synchronize(E),
    /// Packet assembly rejected the synchronized owner.
    Assembly(rx_msdu::Error),
    /// Previous assembled output has not been consumed.
    OccupiedAssembler,
}

/// Results of one copied-descriptor processing batch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Processed {
    /// Number of original packet owners successfully claimed.
    pub claimed: u32,
    /// Number of complete packets assembled for delivery.
    pub assembled: u32,
    /// Number of processing failures reported.
    pub rejected: u32,
}

fn reject<I: Io>(
    assembler: &mut Assembler<I::Packet, impl rx_msdu::Storage<I::Packet>>,
    io: &mut I,
    continuation: Option<bool>,
    failure: Failure<I::Error>,
) {
    assembler.invalidate(continuation);
    io.rejected(failure);
}

/// Account and transfer the copied prefix. Validate the entire batch's
/// descriptor and logical work limits before transferring any owner.
///
/// # Errors
/// A hole or excessive work leaves the original batch and budget intact.
/// Accounting errors are only possible for an inconsistent adapter origin
/// or overflowing debt; the transferred owner is then recycled.
pub fn process<I: Io>(
    budget: &mut Budget,
    group: &Group<impl crate::cookie::DirectoryHandle>,
    assembler: &mut Assembler<I::Packet, impl rx_msdu::Storage<I::Packet>>,
    records: &mut [Option<RxRecord>],
    io: &mut I,
) -> Result<Processed, Error> {
    let count = u32::try_from(records.len()).map_err(|_| Error::InvalidBatch)?;
    if count > budget.descriptor_remaining() || records.iter().any(Option::is_none) {
        return Err(Error::InvalidBatch);
    }
    let mut remaining = budget.remaining();
    for record in records.iter().flatten() {
        if remaining == 0 {
            return Err(Error::Exhausted);
        }
        if record.continuation() == Some(false) {
            remaining -= 1;
        }
    }
    let mut result = Processed::default();
    for record in records.iter_mut().filter_map(Option::take) {
        let continuation = record.continuation();
        let reaped = match record {
            RxRecord::Packet(packet) => match io.claim(packet) {
                Ok(reaped) => reaped,
                Err(error) => {
                    budget.record_invalid(continuation)?;
                    reject(assembler, io, continuation, Failure::Claim(error));
                    result.rejected += 1;
                    continue;
                }
            },
            RxRecord::Invalid(error) => {
                budget.record_invalid(continuation)?;
                reject(assembler, io, continuation, Failure::Descriptor(error));
                result.rejected += 1;
                continue;
            }
        };
        budget.record(&reaped)?;
        result.claimed += 1;
        let buffer = match reaped.sync(|owner, mapping| io.synchronize(owner, mapping)) {
            Ok(buffer) => buffer,
            Err(error) => {
                // Terminal ownership has already transferred. Recycling
                // without reading is valid even if CPU synchronization fails.
                reject(
                    assembler,
                    io,
                    continuation,
                    Failure::Synchronize(error.reason),
                );
                result.rejected += 1;
                continue;
            }
        };
        match assembler.push(buffer) {
            Ok(Progress::Pending) => {}
            Ok(Progress::Ready) => match assembler.finish_compact(group, I::bytes) {
                Ok((packet, metadata)) => {
                    io.deliver(packet, metadata);
                    result.assembled += 1;
                }
                Err(reason) => {
                    io.rejected(Failure::Assembly(reason));
                    result.rejected += 1;
                }
            },
            Ok(Progress::Dropped(reason)) => {
                io.rejected(Failure::Assembly(reason));
                result.rejected += 1;
            }
            Err(_) => {
                reject(assembler, io, continuation, Failure::OccupiedAssembler);
                result.rejected += 1;
            }
        }
    }
    Ok(result)
}
