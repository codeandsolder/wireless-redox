// SPDX-License-Identifier: GPL-2.0-only
//! Concrete WFDMA command and firmware ring binding for the MCU transport.

use crate::{
    descriptor::{Buffer, DMA_LEN_MAX, TxDescriptor},
    mcu_rx::Boundary,
    pci::RingKind,
    ring::{self, Ring, Storage},
    transport::{Doorbell, GuardedLink, Link, MCU_TIMEOUT_MS, Observation, Publication, Received},
};

const SEGMENT_BYTES: usize = DMA_LEN_MAX as usize;

/// A streaming mapping and its retained platform owner.
#[derive(Debug)]
pub struct Mapping<T> {
    /// Validated address and length of the retained streaming mapping.
    pub buffer: Buffer,
    /// Platform owner keeping the mapped bytes alive.
    pub owner: T,
}

/// Mapping owners of the one or two segments in a hardware descriptor.
#[derive(Debug)]
pub enum Owners<T> {
    /// One mapping for a single-segment descriptor.
    One(T),
    /// Two mappings in their on-wire segment order.
    Two(T, T),
}

impl<T> Owners<T> {
    /// Release only after descriptor consumption, known-unpublished rollback,
    /// or the platform's explicit reset fence.
    pub fn reclaim<P: Platform<Mapping = T>>(self, platform: &mut P) {
        match self {
            Self::One(owner) => platform.reclaim(owner),
            Self::Two(first, second) => {
                platform.reclaim(first);
                platform.reclaim(second);
            }
        }
    }
}

/// Platform memory, RX queue and wait operations, independent of the WFDMA
/// descriptor and producer logic.
///
/// Mapping must retain or copy the supplied
/// bytes in order; no borrowed caller bytes may outlive this call.
pub trait Platform {
    /// Error from the platform memory, queue, or wait implementation.
    type Error;
    /// Unique owner of one streaming DMA mapping.
    type Mapping;

    /// Map the concatenation of two slices as one nonempty DMA segment.
    ///
    /// # Errors
    /// Allocation, mapping, or ownership failure.
    fn map(&mut self, first: &[u8], second: &[u8]) -> Result<Mapping<Self::Mapping>, Self::Error>;

    /// Unmap and release one retained streaming mapping.
    fn reclaim(&mut self, owner: Self::Mapping);

    /// Serialize the short producer update with receive admission.
    /// Invoke the nonblocking callback exactly once under the original
    /// mailbox lock, returning its prepublication boundary and result.
    ///
    /// # Errors
    /// Reject a closed or invalid queue before invoking the callback.
    fn with_receive_boundary<R>(
        &mut self,
        publish: impl FnOnce() -> R,
    ) -> Result<(Boundary, R), Self::Error>;

    /// Monotonic milliseconds in the deadline time domain.
    fn now_ms(&self) -> u64;

    /// Wait for a TX progress notification or the absolute deadline.
    /// Must not busy-loop when the device has made no progress.
    ///
    /// # Errors
    /// Device, wait or scheduling failure.
    fn wait_tx(&mut self, ring: RingKind, deadline_ms: u64) -> Result<(), Self::Error>;

    /// Copy an entire MCU RX frame to caller-owned scratch.
    ///
    /// # Errors
    /// Receive, buffer or wait failure.
    fn receive(
        &mut self,
        scratch: &mut [u8],
        deadline_ms: u64,
    ) -> Result<Option<Received>, Self::Error>;

    /// Dispatch an unsolicited MCU event.
    ///
    /// # Errors
    /// Event dispatch failure.
    fn event(&mut self, event: Observation<'_>) -> Result<(), Self::Error>;
}

/// Failure to bind the dedicated command and firmware queues.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitError {
    /// At least one ring does not have the required physical identity.
    WrongRing,
}

/// Failure while publishing or retiring a command or download fragment.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<R, P> {
    /// WFDMA ring ownership or backend access failed.
    Ring(ring::Error<R>),
    /// Platform allocation, queue, event, or wait operation failed.
    Platform(P),
    /// Logical frame is empty or exceeds the representable transfer extent.
    Geometry,
    /// Returned mapping length differs from the requested byte count.
    MappingLength,
    /// The ring unexpectedly contains unpublished descriptors.
    UnexpectedStaged,
    /// Requested queue is not an MCU or firmware TX ring.
    WrongRing,
    /// Ring progress was not observed within the absolute deadline.
    Timeout,
    /// An absolute deadline cannot be represented.
    ClockOverflow,
    /// Published descriptor count differs from the staged chain length.
    PublicationCount,
    /// A gate returned success without invoking the actual publication.
    GateSkipped,
}

type Failure<B, P> = Error<<B as ring::Io>::Error, <P as Platform>::Error>;
type PublishResult<B, P> = Result<Boundary, Publication<Failure<B, P>>>;
type Mapped<P> = Mapping<<P as Platform>::Mapping>;

/// Borrows the two exclusive WFDMA TX ring owners. RX ingress and the
/// platform wait queue are separate from the ring publication path.
#[derive(Debug)]
pub struct DmaLink<'a, B, P: Platform, S: Storage<Owner = Owners<P::Mapping>>> {
    mcu: &'a mut Ring<B, S>,
    firmware: &'a mut Ring<B, S>,
    platform: &'a mut P,
}

impl<'a, B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>> DmaLink<'a, B, P, S> {
    /// Bind the command and raw firmware rings, not the data TX ring.
    ///
    /// # Errors
    /// Either ring is not the expected hardware queue.
    pub fn new(
        mcu: &'a mut Ring<B, S>,
        firmware: &'a mut Ring<B, S>,
        platform: &'a mut P,
    ) -> Result<Self, InitError> {
        if mcu.kind() != RingKind::TxMcu || firmware.kind() != RingKind::TxFirmware {
            return Err(InitError::WrongRing);
        }
        Ok(Self {
            mcu,
            firmware,
            platform,
        })
    }

    /// Retire consumed MCU and firmware descriptors outside a request, e.g.
    /// from the serialized TX poll worker.
    ///
    /// # Errors
    /// Invalid device consumer state or ring failure.
    pub fn reap_completions(&mut self) -> Result<usize, Failure<B, P>> {
        let mcu = reap(self.mcu, self.platform)?;
        let firmware = reap(self.firmware, self.platform)?;
        Ok(mcu + firmware)
    }
}

impl<B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>> Link
    for DmaLink<'_, B, P, S>
{
    type Error = Failure<B, P>;

    fn publish(&mut self, ring: RingKind, header: &[u8], payload: &[u8]) -> PublishResult<B, P> {
        self.publish_guarded(ring, header, payload, |doorbell| {
            doorbell.commit();
            Ok(())
        })
    }

    fn now_ms(&self) -> u64 {
        self.platform.now_ms()
    }

    fn receive(
        &mut self,
        scratch: &mut [u8],
        deadline_ms: u64,
    ) -> Result<Option<Received>, Self::Error> {
        self.platform
            .receive(scratch, deadline_ms)
            .map_err(Error::Platform)
    }

    fn event(&mut self, event: Observation<'_>) -> Result<(), Self::Error> {
        self.platform.event(event).map_err(Error::Platform)
    }

    fn flush_firmware(&mut self, deadline_ms: u64) -> Result<(), Self::Error> {
        if self.firmware.queued() != self.firmware.published() {
            return Err(Error::UnexpectedStaged);
        }
        loop {
            reap(self.firmware, self.platform)?;
            if self.firmware.published() == 0 {
                return Ok(());
            }
            wait(self.firmware.kind(), self.platform, deadline_ms)?;
        }
    }
}

impl<B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>> GuardedLink
    for DmaLink<'_, B, P, S>
{
    fn publish_guarded(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
        gate: impl FnOnce(&mut Doorbell<'_>) -> Result<(), Self::Error>,
    ) -> PublishResult<B, P> {
        let ring = match ring {
            RingKind::TxMcu => &mut *self.mcu,
            RingKind::TxFirmware => &mut *self.firmware,
            _ => return Err(Publication::Unpublished(Error::WrongRing)),
        };
        publish(ring, self.platform, header, payload, gate)
    }
}

fn reap<B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>>(
    ring: &mut Ring<B, S>,
    platform: &mut P,
) -> Result<usize, Failure<B, P>> {
    let mut count = 0;
    while let Some(owner) = ring.poll_tx().map_err(Error::Ring)? {
        owner.reclaim(platform);
        count += 1;
    }
    Ok(count)
}

fn wait<R, P: Platform>(
    kind: RingKind,
    platform: &mut P,
    deadline: u64,
) -> Result<(), Error<R, P::Error>> {
    if platform.now_ms() >= deadline {
        return Err(Error::Timeout);
    }
    platform.wait_tx(kind, deadline).map_err(Error::Platform)
}

/// Split a logical packet into maximum-sized hardware segments without
/// introducing padding or changing the contiguous header/payload stream.
#[derive(Debug)]
struct Segments<'a> {
    header: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Iterator for Segments<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.header.is_empty() && self.payload.is_empty() {
            return None;
        }
        let header = core::mem::take(&mut self.header);
        let (payload, rest) = self
            .payload
            .split_at(self.payload.len().min(SEGMENT_BYTES - header.len()));
        self.payload = rest;
        Some((header, payload))
    }
}

fn map<R, P: Platform>(
    platform: &mut P,
    (first, second): (&[u8], &[u8]),
) -> Result<Mapped<P>, Error<R, P::Error>> {
    let mapping = platform.map(first, second).map_err(Error::Platform)?;
    if usize::from(mapping.buffer.length()) != first.len() + second.len() {
        platform.reclaim(mapping.owner);
        return Err(Error::MappingLength);
    }
    Ok(mapping)
}

fn stage<B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>>(
    ring: &mut Ring<B, S>,
    platform: &mut P,
    mut segments: Segments<'_>,
) -> Result<(), Failure<B, P>> {
    while let Some(first) = segments.next() {
        let first = map(platform, first)?;
        let (descriptor, owners) = if let Some(second) = segments.next() {
            let second = match map(platform, second) {
                Ok(mapping) => mapping,
                Err(error) => {
                    platform.reclaim(first.owner);
                    return Err(error);
                }
            };
            let terminal = segments.payload.is_empty();
            (
                TxDescriptor::pair(first.buffer, second.buffer, terminal),
                Owners::Two(first.owner, second.owner),
            )
        } else {
            (TxDescriptor::single(first.buffer), Owners::One(first.owner))
        };
        if let Err(failure) = ring.stage_tx(descriptor, owners) {
            failure.owner.reclaim(platform);
            return Err(Error::Ring(failure.error));
        }
    }
    Ok(())
}

fn abort<B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>>(
    ring: &mut Ring<B, S>,
    platform: &mut P,
    primary: Failure<B, P>,
) -> Publication<Failure<B, P>> {
    // No doorbell was written if the ring is active. If rollback fails,
    // retain any still-owned mappings until a platform reset fence.
    loop {
        match ring.cancel_last_staged() {
            Ok(Some(owner)) => owner.reclaim(platform),
            Ok(None) => return Publication::Unpublished(primary),
            Err(_) => return Publication::Ambiguous(primary),
        }
    }
}

fn publish<B: ring::Io, P: Platform, S: Storage<Owner = Owners<P::Mapping>>>(
    ring: &mut Ring<B, S>,
    platform: &mut P,
    header: &[u8],
    payload: &[u8],
    gate: impl FnOnce(&mut Doorbell<'_>) -> Result<(), Failure<B, P>>,
) -> PublishResult<B, P> {
    let total = header
        .len()
        .checked_add(payload.len())
        .ok_or(Publication::Unpublished(Error::Geometry))?;
    if total == 0 || total > usize::from(u16::MAX) || header.len() > SEGMENT_BYTES {
        return Err(Publication::Unpublished(Error::Geometry));
    }
    if ring.queued() != ring.published() {
        return Err(Publication::Ambiguous(Error::UnexpectedStaged));
    }
    let needed = total.div_ceil(SEGMENT_BYTES).div_ceil(2);
    let deadline = platform
        .now_ms()
        .checked_add(MCU_TIMEOUT_MS)
        .ok_or(Publication::Unpublished(Error::ClockOverflow))?;
    loop {
        reap(ring, platform).map_err(Publication::Ambiguous)?;
        if ring.kind().capacity() - ring.queued() >= needed {
            break;
        }
        wait(ring.kind(), platform, deadline).map_err(Publication::Unpublished)?;
    }
    if let Err(error) = stage(ring, platform, Segments { header, payload }) {
        return Err(abort(ring, platform, error));
    }
    // Mapping, descriptor preparation and ring-space waits are complete.
    // The gate owns the short serialized producer transition only. Keep
    // the backend result even if the gate returns a contradictory result.
    let mut published = None;
    let mut commit = || published = Some(platform.with_receive_boundary(|| ring.publish()));
    let admitted = gate(&mut Doorbell::new(&mut commit));
    match published {
        Some(Ok((boundary, Ok(count)))) if count == needed => {
            admitted.map(|()| boundary).map_err(Publication::Ambiguous)
        }
        Some(Ok((_, Ok(_)))) => Err(Publication::Ambiguous(Error::PublicationCount)),
        Some(Ok((_, Err(error)))) => Err(abort(ring, platform, Error::Ring(error))),
        Some(Err(error)) => Err(abort(ring, platform, Error::Platform(error))),
        None => Err(abort(
            ring,
            platform,
            admitted.err().unwrap_or(Error::GateSkipped),
        )),
    }
}
