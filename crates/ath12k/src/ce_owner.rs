// SPDX-License-Identifier: GPL-2.0-only
//! Copy-engine streaming DMA ownership, sharing the SRNG cursor layer.
//!
//! The backend owns initialized coherent descriptor rings and DMA/MMIO
//! barriers. The caller serializes pipe operations and retains the mapping
//! through retirement. CE TX completion retires DMA, not HTC credits.
//! RX destination consumption alone never retires a buffer.

use core::{marker::PhantomData, mem::ManuallyDrop, num::NonZeroU16};

use crate::{
    broadcast_ttlm,
    ce_hw::{InitializedRx, InitializedTx},
    ce_profile,
    ce_wire::{self, Window},
    mgmt_tx, peer,
    platform_lifecycle::Quiesced,
    srng::{self, Destination, DestinationIo, Geometry, Slot, Source, SourceIo},
    transport::{self, BootIdentity, Reservation, Transport},
};

// Extra publication ownership required by commands whose lifecycle is
// not exhausted by their HTC credit reservation.
enum Submission<'a, 'r> {
    Service,
    BroadcastTtlm(transport::ControlTicket),
    Management(&'a mut dyn mgmt_tx::Publication),
    UlOfdma {
        request: &'a crate::ul_ofdma::Request<'r>,
        clock: &'a mut dyn FnMut() -> wireless_mac80211::telemetry::Stamp,
    },
}

/// Identity of a CE pipe for one device boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Device boot epoch.
    pub boot: BootIdentity,
    /// Hardware copy-engine index.
    pub pipe: u8,
}

/// Copy-engine ownership or ring state failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Operation identifies a different pipe.
    WrongPipe,
    /// Pipe has stopped accepting new operations.
    Inactive,
    /// Ring, transfer or owner storage geometry is invalid.
    Geometry,
    /// Required ownership slot or output storage is occupied.
    Occupied,
    /// Expected posted owner is absent.
    MissingOwner,
    /// Required initialization or submission input is absent.
    MissingInput,
    /// Receive status advances beyond the number of published buffers.
    StatusBeyondPublished,
    /// Ring has outstanding staged operations.
    RingBusy,
    /// HTC transport validation or reservation failure.
    Transport(transport::Error),
    /// Original AP broadcast mapping publication validation failed.
    BroadcastTtlm(broadcast_ttlm::Error),
    /// Invalid completed payload length.
    Length,
    /// Source or destination ring cursor failure.
    Ring(srng::Error),
}

impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

/// Original mapping window and its unique owner.
#[derive(Debug)]
pub struct Buffer<T> {
    window: Window,
    owner: T,
}

impl<T> Buffer<T> {
    /// Bind the mapping window to its original owner.
    pub const fn new(window: Window, owner: T) -> Self {
        Self { window, owner }
    }

    /// Original mapped DMA window.
    #[must_use = "retain the exact DMA mapping"]
    pub const fn window(&self) -> Window {
        self.window
    }

    /// Transfer the original resource owner.
    #[must_use = "recover the original packet and mapping owner"]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

/// A slot's owner must not drop implicitly while the hardware can access it.
#[derive(Debug)]
pub struct OwnerSlot<T>(Option<ManuallyDrop<Buffer<T>>>);

impl<T> Default for OwnerSlot<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> OwnerSlot<T> {
    /// Whether this slot retains a posted owner.
    #[must_use = "observe the slot's ownership without transferring it"]
    pub const fn occupied(&self) -> bool {
        self.0.is_some()
    }

    fn take(&mut self) -> Option<Buffer<T>> {
        self.0.take().map(ManuallyDrop::into_inner)
    }
}

/// The source ring backend writes the source descriptor prefix without
/// altering the fourth word. Failure must not publish the descriptor.
pub trait TxIo: SourceIo {
    /// Backend source descriptor write failure.
    type Error;
    /// # Errors
    /// A failed descriptor write must leave the slot unpublished.
    fn write_source(
        &mut self,
        slot: Slot,
        prefix: &[u8; ce_wire::SOURCE_PREFIX_BYTES],
    ) -> Result<(), Self::Error>;
}

/// Host-produced receive-buffer ring backend.
pub trait RxIo: SourceIo {
    /// Backend destination descriptor write failure.
    type Error;
    /// # Errors
    /// A failed descriptor write must leave the slot unpublished.
    fn write_destination(&mut self, slot: Slot, descriptor: [u8; 8]) -> Result<(), Self::Error>;
}

/// Hardware-produced RX status ring backend. Read the flags word once
/// after acquire; clearing writes just that word before release.
pub trait StatusIo: DestinationIo {
    /// Backend status descriptor read or clear failure.
    type Error;
    /// # Errors
    /// A failed read must leave the status descriptor available for retry.
    fn read_status(&mut self, slot: Slot) -> Result<[u8; 16], Self::Error>;
    /// # Errors
    /// A failed clear must leave the flags word unchanged and the slot owned.
    fn clear_length(&mut self, slot: Slot, flags: [u8; 4]) -> Result<(), Self::Error>;
}

/// Pipe operation failure before ownership transfer.
#[derive(Debug, Eq, PartialEq)]
pub enum IoError<E> {
    /// Ownership or ring validation failed.
    Owner(Error),
    /// Descriptor backend operation failed.
    Io(E),
}

impl<E> From<Error> for IoError<E> {
    fn from(error: Error) -> Self {
        Self::Owner(error)
    }
}

/// Bounded completion work from a single acquired pointer snapshot.
///
/// A nonzero ready count requests another service pass; a nonzero blocked
/// count means a receive status is visible before its destination pointer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Reaped {
    /// Owners completed during this pass.
    pub completed: u32,
    /// Completed entries remaining in the acquired snapshot.
    pub ready: u32,
    /// Status entries blocked by destination pointer progress.
    pub blocked: u32,
}

/// Receive replenishment progress. Remaining debt is retried by the
/// platform's refill scheduler, not by spinning on allocation failure.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Refilled {
    /// Receive buffers newly posted.
    pub posted: u32,
    /// Remaining replenishment debt.
    pub needed: u32,
}

/// Earlier successful operations remain committed, even if a later
/// descriptor access fails. The caller retains every returned owner.
#[derive(Debug, Eq, PartialEq)]
pub struct BatchFailure<E> {
    /// Operations completed before the failure.
    pub completed: u32,
    /// Reason the batch stopped.
    pub reason: E,
}

impl<E> BatchFailure<E> {
    const fn new(completed: u32, reason: E) -> Self {
        Self { completed, reason }
    }
}

fn collect<T, E>(
    output: &mut [Option<T>],
    mut complete: impl FnMut() -> Result<Option<T>, E>,
) -> Result<u32, BatchFailure<E>> {
    let mut count = 0;
    for slot in output {
        match complete() {
            Ok(Some(owner)) => {
                *slot = Some(owner);
                count += 1;
            }
            Ok(None) => break,
            Err(reason) => return Err(BatchFailure::new(count, reason)),
        }
    }
    Ok(count)
}

/// Retain the entire pipe on an unsuccessful retirement attempt.
#[derive(Debug)]
pub struct RetireFailure<R> {
    /// Reason retirement cannot proceed.
    pub reason: Error,
    /// Original pipe or resource owner.
    pub owner: R,
}

#[derive(Debug)]
struct Posted<T, B, O> {
    identity: Identity,
    ring: Source<B>,
    slots: O,
    max_bytes: NonZeroU16,
    active: bool,
    _owner: PhantomData<T>,
}

impl<T, B: SourceIo, O: AsRef<[OwnerSlot<T>]> + AsMut<[OwnerSlot<T>]>> Posted<T, B, O> {
    fn validate(
        slots: &[OwnerSlot<T>],
        geometry: Geometry,
        max_bytes: u32,
    ) -> Result<NonZeroU16, Error> {
        let max_bytes = NonZeroU16::new(u16::try_from(max_bytes).map_err(|_| Error::Geometry)?)
            .ok_or(Error::Geometry)?;
        if usize::try_from(geometry.entries()).ok() != Some(slots.len())
            || slots.iter().any(OwnerSlot::occupied)
        {
            return Err(Error::Geometry);
        }
        Ok(max_bytes)
    }

    const fn new(
        identity: Identity,
        io: B,
        slots: O,
        geometry: Geometry,
        max_bytes: NonZeroU16,
    ) -> Self {
        Self {
            identity,
            ring: Source::new(geometry, io),
            slots,
            max_bytes,
            active: true,
            _owner: PhantomData,
        }
    }

    fn validate_retirement(&self, proof: &Quiesced) -> Result<(), Error> {
        if !proof.contains(self.identity.boot) {
            return Err(Error::WrongPipe);
        }
        if self.active {
            return Err(Error::Inactive);
        }
        if self.slots.as_ref().iter().any(OwnerSlot::occupied) {
            return Err(Error::Occupied);
        }
        Ok(())
    }

    fn into_parts(self) -> (B, O) {
        (self.ring.into_io(), self.slots)
    }

    fn live(&self, identity: Identity) -> Result<(), Error> {
        if identity != self.identity {
            return Err(Error::WrongPipe);
        }
        if !self.active {
            return Err(Error::Inactive);
        }
        Ok(())
    }

    fn stage<E>(
        &mut self,
        identity: Identity,
        input: &mut Option<Buffer<T>>,
        receive: bool,
        write: impl FnOnce(&mut B, Slot, Window) -> Result<(), E>,
    ) -> Result<bool, IoError<E>> {
        self.live(identity)?;
        let window = input.as_ref().ok_or(Error::MissingInput)?.window;
        if (receive && window.bytes() < self.max_bytes.get())
            || (!receive && window.bytes() > self.max_bytes.get())
        {
            return Err(Error::Length.into());
        }
        let slots = self.slots.as_mut();
        self.ring.stage(|io, slot| {
            let storage = slots
                .get_mut(usize::try_from(slot.index()).map_err(|_| Error::Geometry)?)
                .ok_or(Error::Geometry)?;
            if storage.occupied() {
                return Err(Error::Occupied.into());
            }
            write(io, slot, window).map_err(IoError::Io)?;
            storage.0 = input.take().map(ManuallyDrop::new);
            Ok(())
        })
    }

    fn publish(&mut self, identity: Identity) -> Result<u32, Error> {
        self.live(identity)?;
        Ok(self.ring.publish())
    }

    fn refresh(&mut self, identity: Identity) -> Result<u32, Error> {
        self.live(identity)?;
        Ok(self.ring.refresh()?)
    }

    fn stop(&mut self, identity: Identity) -> Result<(), Error> {
        if identity != self.identity {
            return Err(Error::WrongPipe);
        }
        self.active = false;
        Ok(())
    }

    fn drain(&mut self, proof: &Quiesced, index: usize) -> Result<Option<Buffer<T>>, Error> {
        if !proof.contains(self.identity.boot) {
            return Err(Error::WrongPipe);
        }
        if self.active {
            return Err(Error::Inactive);
        }
        Ok(self
            .slots
            .as_mut()
            .get_mut(index)
            .ok_or(Error::Geometry)?
            .take())
    }
}

/// A mapped HTC frame and its unique, unpublished credit reservation.
/// The adapter must have encoded the reservation header into the frame.
#[derive(Debug)]
pub struct HtcSend<T> {
    /// Mapped HTC frame and its original owner.
    pub buffer: Buffer<T>,
    /// Unique unpublished HTC credit reservation.
    pub reservation: Reservation,
}

/// Failure before mapping ownership is transferred to a typed send.
#[derive(Debug)]
pub enum BroadcastMapError<E> {
    /// Original reservation or immutable payload validation failed.
    State(Error),
    /// Platform mapping failed.
    Mapping(E),
}

/// Original broadcast command mapped from its reserved immutable payload.
///
/// Construction passes the exact original header and payload to the mapping
/// backend before DMA ownership is transferred. There is deliberately no CPU
/// read of an already mapped buffer and no constructor accepting an unrelated
/// preexisting mapping.
#[derive(Debug)]
#[must_use = "publish or cancel the original mapping"]
pub struct BroadcastSend<T> {
    send: HtcSend<T>,
}

impl<T> BroadcastSend<T> {
    /// Map the exact reserved frame through the platform's mapping backend.
    /// The backend must copy the supplied header and payload into the
    /// returned mapping, with no mutable aliases or later CPU access.
    ///
    /// # Errors
    /// Invalid reservation, stale slot, wrong extent or mapping failure;
    /// ownership of the original credit token returns on every failure.
    pub fn map<E>(
        slot: &broadcast_ttlm::Slot,
        reservation: &mut Option<Reservation>,
        map: impl FnOnce(&[u8], &[u8]) -> Result<Buffer<T>, E>,
    ) -> Result<Self, BroadcastMapError<E>> {
        let buffer = {
            let reservation = reservation
                .as_ref()
                .ok_or(BroadcastMapError::State(Error::MissingInput))?;
            let ticket = reservation
                .broadcast_ttlm_ticket()
                .ok_or(BroadcastMapError::State(Error::Transport(
                    transport::Error::InvalidReservation,
                )))?;
            let payload = slot
                .transport_payload(ticket)
                .map_err(|error| BroadcastMapError::State(Error::BroadcastTtlm(error)))?;
            let header = reservation.header();
            if payload.len() != usize::from(header.payload_len) {
                return Err(BroadcastMapError::State(Error::Length));
            }
            let buffer = map(&header.to_wire(), payload).map_err(BroadcastMapError::Mapping)?;
            if usize::from(buffer.window.bytes()) != payload.len() + 8 {
                return Err(BroadcastMapError::State(Error::Length));
            }
            buffer
        };
        let reservation = reservation
            .take()
            .ok_or(BroadcastMapError::State(Error::MissingInput))?;
        Ok(Self {
            send: HtcSend {
                buffer,
                reservation,
            },
        })
    }

    /// Cancel through the original transport; return the mapping for
    /// retirement outside the transport lock. A rejected cancellation
    /// retains the entire original mapped owner in the input slot.
    ///
    /// # Errors
    /// Missing input or invalid slot/transport; any original owner is retained.
    pub fn cancel(
        pending: &mut Option<Self>,
        cancel: impl FnOnce(Reservation) -> Result<(), transport::RetirementError>,
    ) -> Result<Buffer<T>, transport::Error> {
        let HtcSend {
            buffer,
            reservation,
        } = pending
            .take()
            .ok_or(transport::Error::InvalidReservation)?
            .send;
        match cancel(reservation) {
            Ok(()) => Ok(buffer),
            Err(error) => {
                *pending = Some(Self {
                    send: HtcSend {
                        buffer,
                        reservation: error.reservation,
                    },
                });
                Err(error.reason)
            }
        }
    }
}

/// One CE TX pipe; source-tail progress is the terminal DMA completion.
#[derive(Debug)]
pub struct Tx<T, B, O> {
    posted: Posted<T, B, O>,
    byte_swap: bool,
}

impl<T, B: TxIo, O: AsRef<[OwnerSlot<T>]> + AsMut<[OwnerSlot<T>]>> Tx<T, B, O> {
    /// Transfer initialized resources only after validating their storage.
    ///
    /// # Errors
    /// Requires initialized source geometry and empty owner storage matching
    /// the host pipe's configured source count and maximum buffer size.
    /// On failure the input retains all three resources.
    pub fn new(input: &mut Option<(InitializedTx, B, O)>) -> Result<Self, Error> {
        let (initialized, _, slots) = input.as_ref().ok_or(Error::MissingInput)?;
        let geometry = initialized.parameters().geometry;
        let max_bytes =
            Posted::<T, B, O>::validate(slots.as_ref(), geometry, initialized.profile.max_bytes)?;
        let (initialized, io, slots) = input.take().ok_or(Error::MissingInput)?;
        let (identity, profile, _) = initialized.into_parts();
        Ok(Self {
            posted: Posted::new(identity, io, slots, geometry, max_bytes),
            byte_swap: profile.flags & ce_profile::BYTE_SWAP != 0,
        })
    }

    /// Identity of this initialized TX pipe.
    #[must_use = "bind service and retirement to the actual initialized pipe"]
    pub const fn identity(&self) -> Identity {
        self.posted.identity
    }

    /// Number of entries in the TX source ring.
    #[must_use = "size service storage and drain the exact ring"]
    pub const fn entries(&self) -> u32 {
        self.posted.ring.geometry().entries()
    }

    /// Stage a contiguous transfer; the input remains owned by the caller
    /// on full ring or error. Batch by staging several entries before publish.
    ///
    /// # Errors
    /// Rejects wrong pipe, invalid length, occupied slots and write failures.
    pub fn stage(
        &mut self,
        identity: Identity,
        input: &mut Option<Buffer<T>>,
        transfer_id: u16,
    ) -> Result<bool, IoError<B::Error>> {
        let swap = self.byte_swap;
        self.posted
            .stage(identity, input, false, |io, slot, window| {
                io.write_source(slot, &window.source(transfer_id, swap))
            })
    }

    /// Publish an entire batch of mapped HTC frames in one doorbell.
    ///
    /// The caller serializes the CE and HTC owners together. Validate the
    /// entire batch before writing any descriptors, retain every mapping
    /// and reservation on failure, then transfer owners and consume credits
    /// before the single hardware publication.
    ///
    /// # Errors
    /// Rejects wrong boot, pipe, frame length, busy ring, invalid credit
    /// accounting, occupied owner slots and descriptor write failure.
    pub fn submit_htc(
        &mut self,
        identity: Identity,
        transport: &mut Transport,
        pending: &mut [Option<HtcSend<T>>],
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Result<u32, IoError<B::Error>> {
        self.submit_htc_inner(identity, transport, pending, peers, Submission::Service)
    }

    /// Publish an original management MPDU and its HTC command at the
    /// same CE doorbell. The independent MPDU is not a CE completion owner.
    /// # Errors
    /// Invalid packet/command binding or any CE publication failure.
    pub fn submit_management<M, S: AsRef<[mgmt_tx::Slot<M>]> + AsMut<[mgmt_tx::Slot<M>]>>(
        &mut self,
        identity: Identity,
        transport: &mut Transport,
        pending: &mut Option<HtcSend<T>>,
        peers: Option<&mut peer::Registry<'_>>,
        table: &mut mgmt_tx::Table<M, S>,
    ) -> Result<u32, IoError<B::Error>> {
        self.submit_htc_inner(
            identity,
            transport,
            core::slice::from_mut(pending),
            peers,
            Submission::Management(table),
        )
    }

    /// Publish an original experimental UL trigger at a real CE doorbell.
    ///
    /// The caller retains the original exclusive scheduler/RF authorization
    /// and supplies its freshly checked request. The clock callback samples
    /// the original ingress clock only after descriptor staging succeeds,
    /// immediately before the nonfallible publication.
    ///
    /// # Errors
    /// Changed admission or peer incarnation, wrong reservation, or CE failure.
    pub fn submit_ul_ofdma(
        &mut self,
        identity: Identity,
        transport: &mut Transport,
        pending: &mut Option<HtcSend<T>>,
        peers: &mut peer::Registry<'_>,
        request: crate::ul_ofdma::Request<'_>,
        clock: &mut dyn FnMut() -> wireless_mac80211::telemetry::Stamp,
    ) -> Result<u32, IoError<B::Error>> {
        self.submit_htc_inner(
            identity,
            transport,
            core::slice::from_mut(pending),
            Some(peers),
            Submission::UlOfdma {
                request: &request,
                clock,
            },
        )
    }

    /// Publish one original AP broadcast mapping command at the actual CE
    /// doorbell. The typed mapping owner seals the exact reserved bytes.
    /// A failed/full ring retains the original buffer, credits and shared intent.
    ///
    /// # Errors
    /// Wrong original slot or route, stale authority or VDEV, or CE staging
    /// failure. A post-doorbell authority failure retains the ingress fence
    /// requirement and must fault the AP's data admission.
    pub fn submit_broadcast_ttlm(
        &mut self,
        identity: Identity,
        transport: &mut Transport,
        pending: &mut Option<BroadcastSend<T>>,
        slot: &mut broadcast_ttlm::Slot,
        authority: &mut wireless_mac80211::tid_link::Authority,
        evidence: broadcast_ttlm::PublicationEvidence<'_, '_>,
    ) -> Result<u32, IoError<B::Error>> {
        let send = pending.as_ref().ok_or(Error::MissingInput)?;
        let ticket = send
            .send
            .reservation
            .broadcast_ttlm_ticket()
            .ok_or(Error::Transport(transport::Error::InvalidReservation))?;
        let floor = transport
            .broadcast_ttlm_floor(evidence.beacons.target())
            .map_err(Error::Transport)?;
        let publication = slot
            .publication_transport(ticket, authority, floor, evidence)
            .map_err(Error::BroadcastTtlm)?;
        let mut raw = pending.take().map(|send| send.send);
        let result = self.submit_htc_inner(
            identity,
            transport,
            core::slice::from_mut(&mut raw),
            None,
            Submission::BroadcastTtlm(ticket),
        );
        *pending = raw.map(|send| BroadcastSend { send });
        let count = result?;
        if count != 0 {
            publication.published().map_err(Error::BroadcastTtlm)?;
        }
        Ok(count)
    }

    fn submit_htc_inner(
        &mut self,
        identity: Identity,
        transport: &mut Transport,
        pending: &mut [Option<HtcSend<T>>],
        mut peers: Option<&mut peer::Registry<'_>>,
        mut submission: Submission<'_, '_>,
    ) -> Result<u32, IoError<B::Error>> {
        self.posted.live(identity)?;
        if self.posted.ring.staged() != 0 {
            return Err(Error::RingBusy.into());
        }
        let count = u32::try_from(pending.len()).map_err(|_| Error::Geometry)?;
        if count == 0 || count > self.posted.ring.free() {
            return Ok(0);
        }
        let first = self.posted.ring.next_slot().ok_or(Error::Geometry)?;
        let start = usize::try_from(first.index()).map_err(|_| Error::Geometry)?;
        let slots = self.posted.slots.as_mut();
        if u32::try_from(slots.len()).ok() != Some(self.posted.ring.geometry().entries()) {
            return Err(Error::Geometry.into());
        }
        let (before, after) = slots.split_at_mut_checked(start).ok_or(Error::Geometry)?;
        let mut publication = transport::Publication::default();
        for (slot, send) in after.iter().chain(before.iter()).zip(pending.iter()) {
            let send = send.as_ref().ok_or(Error::MissingInput)?;
            if slot.occupied() {
                return Err(Error::Occupied.into());
            }
            let bytes = send.buffer.window.bytes();
            if bytes > self.posted.max_bytes.get() {
                return Err(Error::Length.into());
            }
            match (
                send.reservation.management_identity(),
                send.reservation.ul_ofdma_generation(),
                send.reservation.broadcast_ttlm_ticket(),
                &submission,
            ) {
                (Some(packet), None, None, Submission::Management(table)) => table
                    .validate(packet)
                    .map_err(|error| Error::Transport(error.into()))?,
                (None, Some(generation), None, Submission::UlOfdma { request, .. }) => transport
                    .validate_ul_ofdma(
                        generation,
                        **request,
                        peers
                            .as_deref()
                            .ok_or(Error::Transport(transport::Error::PeerRegistryRequired))?,
                    )
                    .map_err(Error::Transport)?,
                (None, None, None, Submission::Service) => (),
                (None, None, Some(token), Submission::BroadcastTtlm(expected))
                    if token == *expected => {}
                _ => return Err(Error::Transport(transport::Error::InvalidReservation).into()),
            }
            transport
                .validate_ce_publication(
                    identity.boot,
                    identity.pipe,
                    &send.reservation,
                    bytes,
                    &mut publication,
                    peers.as_deref(),
                )
                .map_err(Error::Transport)?;
        }
        let staged = self.posted.ring.stage_batch(count, |io, slot, index| {
            let index = usize::try_from(index).map_err(|_| Error::Geometry)?;
            let send = pending[index].as_ref().ok_or(Error::MissingInput)?;
            let endpoint = send.reservation.header().endpoint.get();
            let descriptor = send
                .buffer
                .window
                .source(u16::from(endpoint), self.byte_swap);
            io.write_source(slot, &descriptor).map_err(IoError::Io)
        })?;
        if !staged {
            return Ok(0);
        }
        // Every slot and input was checked above while exclusively borrowed.
        // Moving the packet and dropping its non-copy reservation cannot fail.
        for (slot, send) in after.iter_mut().chain(before.iter_mut()).zip(pending) {
            slot.0 = send.take().map(|send| {
                if let (Some(ticket), Some(peers)) =
                    (send.reservation.peer_ticket(), peers.as_deref_mut())
                {
                    peers.commit_prevalidated(ticket, true);
                }
                if let (Some(packet), Submission::Management(table)) =
                    (send.reservation.management_identity(), &mut submission)
                {
                    table.commit(packet);
                }
                ManuallyDrop::new(send.buffer)
            });
        }
        transport.commit_ce_publications(publication);
        if let Submission::UlOfdma { clock, .. } = submission {
            transport.commit_ul_ofdma(clock());
        }
        Ok(self.posted.ring.publish())
    }

    /// # Errors
    /// Requires the active pipe identity.
    pub fn publish(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.publish(identity)
    }

    /// # Errors
    /// Rejects invalid source-tail progress or stale pipe identity.
    pub fn refresh(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.refresh(identity)
    }

    /// Retire one consumed transfer. HTC credits remain with HTC.
    ///
    /// # Errors
    /// Rejects stale pipe identity or missing descriptor owner.
    pub fn complete(&mut self, identity: Identity) -> Result<Option<Buffer<T>>, Error> {
        self.posted.live(identity)?;
        let mut result = None;
        let slots = self.posted.slots.as_mut();
        self.posted.ring.reclaim(|_, slot| {
            result = Some(
                slots
                    .get_mut(usize::try_from(slot.index()).map_err(|_| Error::Geometry)?)
                    .ok_or(Error::Geometry)?
                    .take()
                    .ok_or(Error::MissingOwner)?,
            );
            Ok::<(), Error>(())
        })?;
        Ok(result)
    }

    /// Reap a bounded FIFO batch into empty caller-owned slots.
    ///
    /// The caller can retire the returned mappings outside the ring lock.
    /// No credits are returned by CE TX completion. An empty output does
    /// not touch hardware.
    ///
    /// # Errors
    /// Rejects occupied output, stale identity and invalid hardware progress.
    /// A later failure preserves the earlier returned owners.
    pub fn reap(
        &mut self,
        identity: Identity,
        output: &mut [Option<Buffer<T>>],
    ) -> Result<Reaped, BatchFailure<Error>> {
        self.posted
            .live(identity)
            .map_err(|reason| BatchFailure::new(0, reason))?;
        if output.iter().any(Option::is_some) {
            return Err(BatchFailure::new(0, Error::Occupied));
        }
        let completed = if output.is_empty() {
            0
        } else {
            self.refresh(identity)
                .map_err(|reason| BatchFailure::new(0, reason))?;
            collect(output, || self.complete(identity))?
        };
        Ok(Reaped {
            completed,
            ready: self.posted.ring.consumed(),
            blocked: 0,
        })
    }

    /// The number of staged or published transfers still owned by this
    /// pipe. For interrupt-disabled CE TX the reference driver polls when
    /// this exceeds 32, as well as on incoming HTC service traffic.
    #[must_use = "bound polling work without returning HTC credits"]
    pub const fn in_flight(&self) -> u32 {
        self.posted.ring.outstanding() + self.posted.ring.staged()
    }

    /// # Errors
    /// Rejects a stale pipe identity. Does not authorize DMA release.
    pub fn stop(&mut self, identity: Identity) -> Result<(), Error> {
        self.posted.stop(identity)
    }

    /// Drain after the platform has stopped the hardware, DMA and callbacks.
    ///
    /// # Errors
    /// Requires the stopped pipe identity and valid slot index.
    pub fn drain_quiesced(
        &mut self,
        proof: &Quiesced,
        index: usize,
    ) -> Result<Option<Buffer<T>>, Error> {
        self.posted.drain(proof, index)
    }

    /// Recover the original backends and slot storage after fenced shutdown.
    ///
    /// # Errors
    /// Retains the entire owner if the proof does not cover this boot,
    /// admission remains active, or any mapped packets remain in the slots.
    pub fn retire(self, proof: &Quiesced) -> Result<(B, O), RetireFailure<Self>> {
        if let Err(reason) = self.posted.validate_retirement(proof) {
            return Err(RetireFailure {
                reason,
                owner: self,
            });
        }
        Ok(self.posted.into_parts())
    }
}

/// Completed receive buffer awaiting CPU ownership transfer.
#[derive(Debug)]
pub struct Received<T> {
    identity: Identity,
    buffer: Buffer<T>,
    status: ce_wire::Status,
    max_bytes: NonZeroU16,
}

impl<T> Received<T> {
    /// Original receive pipe identity.
    #[must_use = "retain the source pipe and boot generation"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Original completion status.
    #[must_use = "retain the original completion metadata"]
    pub const fn status(&self) -> ce_wire::Status {
        self.status
    }

    /// Recover the original completed DMA buffer.
    #[must_use = "recover the completed DMA owner for recycling"]
    pub fn into_buffer(self) -> Buffer<T> {
        self.buffer
    }

    /// Transfer the completed DMA owner to a distinct CPU owner.
    ///
    /// Synchronize or unmap the original streaming window, not the reported
    /// length. Invalid lengths still need DMA retirement. The returned CPU
    /// owner has no reusable DMA window.
    ///
    /// # Errors
    /// Synchronization failure returns the unchanged receive owner for retry or recycling.
    pub fn sync<U, E>(
        self,
        synchronize: impl FnOnce(T, Window, Option<NonZeroU16>) -> Result<U, SyncFailure<T, E>>,
    ) -> Result<CpuReceived<U>, SyncError<T, E>> {
        let length = self.valid_length();
        let Self {
            identity,
            buffer,
            status,
            max_bytes,
        } = self;
        let Buffer { window, owner } = buffer;
        match synchronize(owner, window, length) {
            Ok(owner) => Ok(CpuReceived {
                identity,
                length,
                owner,
            }),
            Err(SyncFailure { reason, owner }) => Err(SyncError {
                reason,
                received: Self {
                    identity,
                    buffer: Buffer::new(window, owner),
                    status,
                    max_bytes,
                },
            }),
        }
    }

    /// Reject zero or oversized data but still return the original DMA owner
    /// for unmap/recycle. The adapter synchronizes before reading any data.
    #[must_use = "only valid completed bytes may be exposed to HTC"]
    pub const fn valid_length(&self) -> Option<NonZeroU16> {
        let length = self.status.length();
        if length > self.buffer.window.bytes() || length > self.max_bytes.get() {
            None
        } else {
            NonZeroU16::new(length)
        }
    }
}

/// Failed DMA ownership transfer returns the original mapping owner.
#[derive(Debug)]
pub struct SyncFailure<T, E> {
    /// Synchronization backend failure.
    pub reason: E,
    /// Original mapping owner returned on failure.
    pub owner: T,
}

/// Failed CPU ownership transfer with recoverable receive buffer.
#[derive(Debug)]
pub struct SyncError<T, E> {
    /// Synchronization backend failure.
    pub reason: E,
    /// Original receive buffer, retaining completion metadata.
    pub received: Received<T>,
}

/// Unique synchronized receive owner. Dispatch consumes it so that a credit
/// trailer cannot be applied twice through the normal receive path.
#[derive(Debug)]
pub struct CpuReceived<T> {
    identity: Identity,
    length: Option<NonZeroU16>,
    owner: T,
}

/// CPU owner and outcome of a single ingress dispatch.
#[derive(Debug)]
pub struct Dispatch<T, R> {
    /// Original CPU packet owner.
    pub owner: T,
    /// Decoded ingress outcome or rejection.
    pub result: Result<R, Error>,
}

impl<T> CpuReceived<T> {
    /// Identity of the original receive pipe.
    #[must_use = "retain the original completion identity"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Recover the CPU owner without dispatching.
    #[must_use = "return the CPU owner even for rejected ingress"]
    pub fn into_owner(self) -> T {
        self.owner
    }

    /// Decode the initial HTC Ready before a transport exists.
    /// The event carries the original boot/pipe and all credit reports.
    #[must_use = "retire the CPU packet and retain the startup event"]
    pub fn startup(self, bytes: impl FnOnce(&T) -> &[u8]) -> Dispatch<T, transport::ReadyEvent> {
        let result = self
            .length
            .and_then(|length| bytes(&self.owner).get(..usize::from(length.get())))
            .ok_or(Error::Length)
            .and_then(|payload| {
                transport::ReadyEvent::parse(self.identity.boot, self.identity.pipe, payload)
                    .map_err(Error::Transport)
            });
        Dispatch {
            owner: self.owner,
            result,
        }
    }

    /// Deliver only bytes covered by the hardware completion and original mapping.
    ///
    /// Return the CPU owner for recycling even for malformed messages.
    /// The callback cannot retain a borrow beyond the dispatch.
    #[must_use = "recycle the returned CPU owner and handle the dispatch result"]
    pub fn dispatch<R>(
        self,
        transport: &mut Transport,
        bytes: impl FnOnce(&T) -> &[u8],
        deliver: impl FnOnce(transport::Inbound<'_>) -> R,
        peers: Option<&mut peer::Registry<'_>>,
    ) -> Dispatch<T, R> {
        let result = if let Some(payload) = self
            .length
            .and_then(|length| bytes(&self.owner).get(..usize::from(length.get())))
        {
            transport
                .receive(self.identity.boot, self.identity.pipe, payload, peers)
                .map_err(Error::Transport)
                .map(deliver)
        } else {
            transport.lost_receive(self.identity.boot, self.identity.pipe);
            Err(Error::Length)
        };
        Dispatch {
            owner: self.owner,
            result,
        }
    }
}

/// RX buffer source and completion status ring. Owner reuse is constrained
/// by both destination consumption and FIFO status completion.
#[derive(Debug)]
pub struct Rx<T, B, S, O> {
    posted: Posted<T, B, O>,
    status: Destination<S>,
}

impl<T, B: RxIo, S: StatusIo, O: AsRef<[OwnerSlot<T>]> + AsMut<[OwnerSlot<T>]>> Rx<T, B, S, O> {
    /// Transfer initialized resources only after validating their storage.
    ///
    /// # Errors
    /// Requires matching destination/status geometry and empty storage.
    /// On failure the input retains both backends, the witness and storage.
    pub fn new(input: &mut Option<(InitializedRx, B, S, O)>) -> Result<Self, Error> {
        let (initialized, _, _, slots) = input.as_ref().ok_or(Error::MissingInput)?;
        let (destination, status) = initialized.parameters();
        let max_bytes = Posted::<T, B, O>::validate(
            slots.as_ref(),
            destination.geometry,
            initialized.profile.max_bytes,
        )?;
        let (initialized, io, status_io, slots) = input.take().ok_or(Error::MissingInput)?;
        let (identity, _, _, _) = initialized.into_parts();
        Ok(Self {
            posted: Posted::new(identity, io, slots, destination.geometry, max_bytes),
            status: Destination::new(status.geometry, status_io),
        })
    }

    /// Identity of this initialized RX pipe.
    #[must_use = "bind service and retirement to the actual initialized pipe"]
    pub const fn identity(&self) -> Identity {
        self.posted.identity
    }

    /// Number of entries in the receive destination ring.
    #[must_use = "size service storage and drain the exact ring"]
    pub const fn entries(&self) -> u32 {
        self.posted.ring.geometry().entries()
    }

    /// Retain the original CE `nentries - 2` receive target, independent of
    /// how far hardware has consumed destination descriptors.
    #[must_use = "bound replenishment to the original receive capacity"]
    pub const fn needed(&self) -> u32 {
        self.posted
            .ring
            .free()
            .saturating_sub(1 + self.status.processed())
    }

    /// # Errors
    /// Rejects stale pipe identity, invalid extent and descriptor write error.
    pub fn stage(
        &mut self,
        identity: Identity,
        input: &mut Option<Buffer<T>>,
    ) -> Result<bool, IoError<B::Error>> {
        self.posted.live(identity)?;
        if self.needed() == 0 {
            return Ok(false);
        }
        self.posted
            .stage(identity, input, true, |io, slot, window| {
                io.write_destination(slot, window.destination())
            })
    }

    /// # Errors
    /// Requires active pipe identity.
    pub fn publish(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.publish(identity)
    }

    /// Acquire status and destination progress. A status may become visible
    /// before the destination pointer update; wait without consuming it.
    ///
    /// # Errors
    /// Rejects invalid remote progress or stale identity.
    pub fn refresh(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.live(identity)?;
        let count = self.status.refresh()?;
        if self.status.available() > self.posted.ring.outstanding() {
            self.posted.stop(identity)?;
            return Err(Error::StatusBeyondPublished);
        }
        self.posted.refresh(identity)?;
        Ok(count)
    }

    /// Consume a paired status and FIFO buffer owner. A failed status read
    /// leaves both cursors unchanged; malformed lengths still retire owners.
    ///
    /// # Errors
    /// Rejects stale pipe identity, missing owners and status read failures.
    pub fn complete(
        &mut self,
        identity: Identity,
    ) -> Result<Option<Received<T>>, IoError<S::Error>> {
        self.posted.live(identity)?;
        if self.status.available() == 0 {
            return Ok(None);
        }
        let mut result = None;
        let max_bytes = self.posted.max_bytes;
        let status_ring = &mut self.status;
        let slots = self.posted.slots.as_mut();
        self.posted.ring.reclaim(|_, slot| {
            let storage = slots
                .get_mut(usize::try_from(slot.index()).map_err(|_| Error::Geometry)?)
                .ok_or(Error::Geometry)?;
            if !storage.occupied() {
                return Err(Error::MissingOwner.into());
            }
            let consumed = status_ring.consume(|io, status_slot| {
                let status =
                    ce_wire::Status::decode(io.read_status(status_slot).map_err(IoError::Io)?);
                io.clear_length(status_slot, status.cleared_flags())
                    .map_err(IoError::Io)?;
                let buffer = storage.take().ok_or(Error::MissingOwner)?;
                result = Some(Received {
                    identity,
                    buffer,
                    status,
                    max_bytes,
                });
                Ok::<(), IoError<S::Error>>(())
            })?;
            if !consumed {
                return Err(Error::MissingOwner.into());
            }
            Ok::<(), IoError<S::Error>>(())
        })?;
        Ok(result)
    }

    /// # Errors
    /// Requires the active pipe identity. Publish status tail only after all
    /// status reads and length clears are complete.
    pub fn release(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.live(identity)?;
        Ok(self.status.release())
    }

    /// Reap one finite snapshot of paired destination/status completions.
    ///
    /// Return status slots with one tail publication, including the
    /// successfully consumed prefix on failure. CPU synchronization and
    /// packet dispatch occur outside the caller's ring lock. Zero output
    /// capacity does not acquire or return any hardware slots.
    ///
    /// # Errors
    /// Rejects occupied output, stale identity and corrupt pointer progress.
    /// A failed status read/clear retains its mapped owner and status slot.
    pub fn reap(
        &mut self,
        identity: Identity,
        output: &mut [Option<Received<T>>],
    ) -> Result<Reaped, BatchFailure<IoError<S::Error>>> {
        self.posted
            .live(identity)
            .map_err(|reason| BatchFailure::new(0, reason.into()))?;
        if output.iter().any(Option::is_some) {
            return Err(BatchFailure::new(0, Error::Occupied.into()));
        }
        let completed = if output.is_empty() {
            0
        } else {
            self.refresh(identity)
                .map_err(|reason| BatchFailure::new(0, reason.into()))?;
            let result = collect(output, || self.complete(identity));
            self.status.release();
            result?
        };
        let available = self.status.available();
        let ready = available.min(self.posted.ring.consumed());
        Ok(Reaped {
            completed,
            ready,
            blocked: available - ready,
        })
    }

    /// Publish a finite prefix of pre-mapped receive buffers in one doorbell.
    ///
    /// The allocator can prepare these buffers outside the ring lock.
    /// Input slots become empty only after successful descriptor staging.
    /// On a failed write publish the successful prefix, leaving the failed
    /// and later mappings untouched. Unfilled debt is visible in `needed()`.
    ///
    /// # Errors
    /// Rejects stale identity, previously staged entries, invalid mappings
    /// and descriptor errors. Returns the published count on partial failure.
    pub fn refill(
        &mut self,
        identity: Identity,
        input: &mut [Option<Buffer<T>>],
    ) -> Result<Refilled, BatchFailure<IoError<B::Error>>> {
        self.posted
            .live(identity)
            .map_err(|reason| BatchFailure::new(0, reason.into()))?;
        if self.posted.ring.staged() != 0 {
            return Err(BatchFailure::new(0, Error::RingBusy.into()));
        }
        let mut failure = None;
        for item in input {
            if self.needed() == 0 || item.is_none() {
                break;
            }
            match self.stage(identity, item) {
                Ok(true) => {}
                Ok(false) => break,
                Err(reason) => {
                    failure = Some(reason);
                    break;
                }
            }
        }
        let posted = self.posted.ring.publish();
        if let Some(reason) = failure {
            return Err(BatchFailure::new(posted, reason));
        }
        Ok(Refilled {
            posted,
            needed: self.needed(),
        })
    }

    /// # Errors
    /// Rejects stale identity. Does not authorize DMA release.
    pub fn stop(&mut self, identity: Identity) -> Result<(), Error> {
        self.posted.stop(identity)
    }

    /// # Errors
    /// Requires actual external quiescence, stopped pipe and valid slot index.
    pub fn drain_quiesced(
        &mut self,
        proof: &Quiesced,
        index: usize,
    ) -> Result<Option<Buffer<T>>, Error> {
        self.posted.drain(proof, index)
    }

    /// Recover the original backends and slot storage after fenced shutdown.
    ///
    /// # Errors
    /// Retains the entire owner if the proof does not cover this boot,
    /// admission remains active, or any mapped packets remain in the slots.
    pub fn retire(self, proof: &Quiesced) -> Result<(B, S, O), RetireFailure<Self>> {
        if let Err(reason) = self.posted.validate_retirement(proof) {
            return Err(RetireFailure {
                reason,
                owner: self,
            });
        }
        Ok({
            let (io, slots) = self.posted.into_parts();
            (io, self.status.into_io(), slots)
        })
    }
}
