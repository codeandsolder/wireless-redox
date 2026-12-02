// SPDX-License-Identifier: GPL-2.0-only
//! Native bridge from synchronized REO exception owners to MAC reassembly.
//!
//! Resolve the live peer and key epoch on each fragment. Retain the
//! authenticated full PN range with the independently mapped owner and
//! commit only after the ordered REO return.

use core::num::NonZeroU64;
use wireless_ieee80211::{
    frame::{Frame, FrameType},
    qos::Tid,
    scatter::Span,
};
use wireless_mac80211::rx_fragments::{
    self, Domain, Drained, Fragment, PacketNumber, Progress, Set, Stored,
    raw::{self, Cipher, Context, Key},
};

use crate::{
    peer::{self, Registry, Resolved},
    reo::{Allocation, Peer, Queue, State},
    rx_admission::{Admitted as ReplayAdmitted, Cleartext, Policy},
    rx_compact::{self, DESCRIPTOR_BYTES, Metadata},
    rx_decap::{self, Admission, Received},
    rx_link::{FragmentLink, ReturnRequest},
    rx_owner::{CpuBuffer, Mapping},
    rx_reinject::{self, QueueMode, Request, Window},
    rx_route::Event,
    rx_wire::{MetadataVersion, RX_DMA_BYTES, ReoDestination},
};
use wireless_mac80211::rx_security::{
    self, Algorithm, KeyEpoch, Keys, MichaelFailure, Scope, Ticket, Traffic,
};

/// Live receive context supplied under the adapter's peer/key lifetime lock.
#[derive(Debug)]
pub struct Live<'a, 'r, K> {
    /// Current live station and link registry.
    pub registry: &'a Registry<'r>,
    /// Current key inventory, when protected traffic is admitted.
    pub keys: Option<&'a Keys<K>>,
    /// Live REO queue allocation associated with this fragment.
    pub allocation: Allocation,
    /// Negotiated peer metadata layout for the physical device.
    pub metadata_version: MetadataVersion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Session {
    context: Context,
    peer: Resolved,
    peer_id: u16,
    allocation: Allocation,
    metadata_version: MetadataVersion,
    key: Option<KeyEpoch>,
    traffic: Traffic,
}

impl Session {
    fn check<K>(&self, registry: &Registry<'_>, keys: Option<&Keys<K>>) -> Result<(), Error> {
        let origin = crate::rx_route::Origin {
            device: self.peer.spec.device,
            boot: self.peer.boot,
            link: Some(self.peer.spec.hardware_link),
            pdev: Some(self.peer.spec.pdev),
        };
        if registry
            .resolve(origin, self.peer_id)
            .map_err(Error::Peer)?
            != self.peer
        {
            return Err(Error::WrongSession);
        }
        if let Some(key) = self.key {
            keys.ok_or(Error::Unauthenticated)?
                .check_epoch(key)
                .map_err(Error::Key)?;
        }
        Ok(())
    }
}

/// Fragment capture, authentication, reassembly or reinjection failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Packet owner does not match the retained coherent fragment link.
    WrongOwner,
    /// Fragment no longer belongs to the captured live session.
    WrongSession,
    /// Peer identity does not match the fragment's receive metadata.
    WrongPeer,
    /// REO queue identity is invalid or no longer current.
    WrongQueue,
    /// Compact descriptor metadata is inconsistent with fragment handling.
    InvalidMetadata,
    /// Hardware encryption selector is unsupported for raw fragment processing.
    UnsupportedCipher,
    /// Protected fragment lacks current authenticated security evidence.
    Unauthenticated,
    /// Raw fragment or reassembled DMA extent is invalid.
    InvalidExtent,
    /// Wireless header does not match captured metadata or expected frame semantics.
    Header,
    /// Compact receive descriptor decoding failed.
    Compact(rx_compact::Error),
    /// Raw fragment layout or authentication validation failed.
    Raw(raw::Error),
    /// Shared MAC fragment sequence processing failed.
    Mac(rx_fragments::Error),
    /// Fragment zero or its retained coherent link is missing.
    MissingFirst,
    /// Fragment sequence has already failed and requires retirement.
    FailedSequence,
    /// Live peer registry validation failed.
    Peer(peer::Error),
    /// Current key or replay security validation failed.
    Key(rx_security::Error),
    /// Final receive-format normalization failed.
    Normalize(rx_decap::Error),
}

/// Only final reassembly can produce a whole-MSDU MIC notification.
/// Keep this richer result out of the descriptor and DMA-owner errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FinishError {
    /// Reassembly rejected without a verified MIC-failure notification.
    Rejected(Error),
    /// Verified whole-MSDU Michael integrity failure.
    MichaelFailure(MichaelFailure),
}

impl From<Error> for FinishError {
    fn from(error: Error) -> Self {
        Self::Rejected(error)
    }
}

/// A coherent link and its exact synchronized packet owner.
#[derive(Debug)]
pub struct Input<T> {
    /// Original coherent link claim associated with the packet.
    pub link: FragmentLink,
    /// Synchronized original packet buffer.
    pub buffer: CpuBuffer<T>,
}

/// Retained packet storage. Only the checked raw extent is passed to
/// the MAC layer; bytes outside the synchronized RX window are ignored.
#[derive(Debug)]
pub struct Packet<T> {
    buffer: CpuBuffer<T>,
    end: usize,
    number: Option<PacketNumber>,
}

impl<T> Packet<T> {
    /// Recover the synchronized original buffer for recycling or retirement.
    #[must_use = "recycle the original CPU-owned buffer with its mapping"]
    pub fn into_buffer(self) -> CpuBuffer<T> {
        self.buffer
    }

    fn raw<'a>(&'a self, bytes: &impl for<'b> Fn(&'b T) -> &'b [u8]) -> &'a [u8] {
        bytes(self.buffer.owner())
            .get(DESCRIPTOR_BYTES..self.end)
            .unwrap_or_default()
    }
}

fn check_header(session: &Session, metadata: Metadata, frame: Frame<'_>) -> Result<(), Error> {
    let header = metadata.mpdu;
    let sequence = frame.sequence_control().ok_or(Error::Header)?;
    if !header.frame_control_valid()
        || !header.sequence_valid()
        || header.frame_control != u16::from_le_bytes(frame.control().to_wire())
        || header.sequence() != sequence.sequence().get()
        || header.sequence_control != u16::from_le_bytes(sequence.to_wire())
    {
        return Err(Error::InvalidMetadata);
    }
    let addresses = frame.addresses().ok_or(Error::Header)?;
    if header.peer_id != session.peer_id
        || addresses.transmitter != session.peer.spec.address
        || matches!(session.allocation.peer(), Peer::Link(id) if id != session.peer_id)
    {
        return Err(Error::WrongPeer);
    }
    if header.address2_valid() && header.addresses[1] != addresses.transmitter {
        return Err(Error::InvalidMetadata);
    }
    let tid = frame.tid().map_or(16, Tid::get);
    if session.allocation.tid().get() != tid || (tid < 16 && metadata.msdu.tid() != tid) {
        return Err(Error::WrongQueue);
    }
    Ok(())
}

fn inspect<T, K>(
    live: &Live<'_, '_, K>,
    input: &Input<T>,
    bytes: &impl for<'a> Fn(&'a T) -> &'a [u8],
) -> Result<(Session, Fragment, usize, Option<PacketNumber>), Error> {
    let buffer = &input.buffer;
    let origin = buffer.origin();
    if input.link.packet_identity() != buffer.identity()
        || input.link.origin() != origin
        || !matches!(buffer.mapping(), Mapping::Refill(_))
        || !matches!(buffer.event(), Event::Link { .. })
    {
        return Err(Error::WrongOwner);
    }
    if origin.boot != live.allocation.id().boot {
        return Err(Error::WrongQueue);
    }
    let data = bytes(buffer.owner());
    let metadata = Metadata::decode(data, data).map_err(Error::Compact)?;
    if metadata.msdu.decap() != 0
        || !metadata.msdu.first()
        || !metadata.msdu.last()
        || metadata.msdu.error_bitmap() != 0
        || metadata.msdu.status() & ((1 << 30) | (1 << 23) | (1 << 15)) != 0
    {
        return Err(Error::InvalidMetadata);
    }
    let end = DESCRIPTOR_BYTES + usize::from(metadata.msdu.end(false).length);
    if end > usize::from(RX_DMA_BYTES) {
        return Err(Error::InvalidExtent);
    }
    let raw = data
        .get(DESCRIPTOR_BYTES..end)
        .ok_or(Error::InvalidExtent)?;
    let frame = Frame::parse(raw).map_err(|_| Error::Header)?;
    if frame.control().frame_type() != FrameType::Data {
        return Err(Error::Header);
    }
    let peer = live
        .registry
        .resolve(origin, metadata.mpdu.peer_id)
        .map_err(Error::Peer)?;
    if !match live.allocation.peer() {
        Peer::Link(id) => id == peer.peer.peer,
        Peer::Mld(id) => peer.mld == Some(id),
    } {
        return Err(Error::WrongQueue);
    }
    let cipher = rx_compact::cipher(metadata.mpdu.encryption()).ok_or(Error::UnsupportedCipher)?;
    let traffic = Traffic::from_frame(frame).ok_or(Error::Header)?;
    let (key, number) = if cipher == Cipher::Open {
        (None, None)
    } else {
        // Without retained Michael MIC there is no whole-MSDU proof on
        // this raw exception path.
        if cipher == Cipher::Tkip || !metadata.msdu.decrypted() {
            return Err(Error::Unauthenticated);
        }
        let keys = live.keys.ok_or(Error::Unauthenticated)?;
        if keys.scope()
            != (Scope::Pairwise {
                peer: peer.station.generation(),
            })
        {
            return Err(Error::WrongSession);
        }
        let index = metadata.mpdu.info5().to_le_bytes()[0];
        let key = keys.epoch(index).ok_or(Error::Unauthenticated)?;
        if Algorithm::from_wire_layout(cipher) != Some(key.algorithm()) {
            return Err(Error::Unauthenticated);
        }
        let number = key
            .algorithm()
            .packet_number(frame.body(), index)
            .map_err(Error::Key)?;
        let pn = metadata.mpdu.packet_number;
        if number.get() != u64::from_le_bytes([pn[0], pn[1], pn[2], pn[3], pn[4], pn[5], 0, 0]) {
            return Err(Error::InvalidMetadata);
        }
        (Some(key), Some(number))
    };
    let session = Session {
        context: Context {
            domain: Domain {
                peer: peer.station.generation(),
                link: peer.spec.hardware_link,
            },
            cipher,
            key: key.map(|key| Key {
                generation: key.identity().generation,
                index: key.identity().index,
            }),
        },
        peer,
        peer_id: metadata.mpdu.peer_id,
        allocation: live.allocation,
        metadata_version: live.metadata_version,
        key,
        traffic,
    };
    check_header(&session, metadata, frame)?;
    let fragment = session.context.admit(raw).map_err(Error::Raw)?;
    Ok((session, fragment, end, number))
}

/// Successful admission returns non-first links immediately; the
/// retained fragment zero link is released only on drain or reinjection.
#[derive(Debug)]
pub struct Admitted {
    /// Shared MAC fragment collector's admission progress.
    pub progress: Progress,
    /// Non-first fragment link ready for independent idle-list return.
    pub idle: Option<ReturnRequest>,
}

/// Bounded collector retaining a fragment session and the first coherent link.
#[derive(Debug)]
pub struct Collector<'a, T> {
    set: Set<'a, Packet<T>>,
    session: Option<Session>,
    first_link: Option<FragmentLink>,
    failed: bool,
}

impl<'a, T> Collector<'a, T> {
    /// # Errors
    /// Requires sixteen vacant fragment slots and a positive payload bound.
    pub fn new(
        slots: &'a mut [Option<Stored<Packet<T>>>],
        max_payload: usize,
        timeout: NonZeroU64,
    ) -> Result<Self, Error> {
        Ok(Self {
            set: Set::new(slots, max_payload, timeout).map_err(Error::Mac)?,
            session: None,
            first_link: None,
            failed: false,
        })
    }

    /// Deadline for the incomplete fragment sequence.
    #[must_use = "schedule expiration of retained fragment owners"]
    pub const fn deadline(&self) -> Option<u64> {
        self.set.deadline()
    }

    /// # Errors
    /// Rejects inconsistent peer/key/queue or raw hardware evidence and
    /// leaves both original owners in the input slot.
    pub fn admit(
        &mut self,
        now: u64,
        live: &Live<'_, '_, impl AsRef<[u8]>>,
        input: &mut Option<Input<T>>,
        bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
    ) -> Result<Admitted, Error> {
        if self.failed {
            return Err(Error::FailedSequence);
        }
        let (session, fragment, end, number) =
            inspect(live, input.as_ref().ok_or(Error::WrongOwner)?, &bytes)?;
        if self
            .session
            .as_ref()
            .is_some_and(|active| *active != session)
        {
            return Err(Error::WrongSession);
        }
        let Input { link, buffer } = input.take().ok_or(Error::WrongOwner)?;
        let progress = match self.set.push(
            now,
            Stored {
                fragment,
                owner: Packet {
                    buffer,
                    end,
                    number,
                },
            },
        ) {
            Ok(progress) => progress,
            Err(rejected) => {
                *input = Some(Input {
                    link,
                    buffer: rejected.fragment.owner.buffer,
                });
                return Err(Error::Mac(rejected.reason));
            }
        };
        self.session = Some(session);
        let idle = if fragment.number() == 0 {
            self.first_link = Some(link);
            None
        } else {
            Some(link.return_idle())
        };
        Ok(Admitted { progress, idle })
    }

    /// Explicit owner transfer for timeout, replacement and teardown.
    ///
    /// # Errors
    /// Insufficient or occupied output leaves the collector unchanged.
    pub fn drain(
        &mut self,
        output: &mut [Option<Stored<Packet<T>>>],
    ) -> Result<(Drained, Option<ReturnRequest>), Error> {
        let result = self.set.drain(output).map_err(Error::Mac)?;
        self.session = None;
        self.failed = false;
        Ok((
            result,
            self.first_link.take().map(FragmentLink::return_idle),
        ))
    }

    /// Materialize a verified raw frame and its original compact prefix.
    ///
    /// The caller supplies the new linear destination; it is not mapped
    /// for the device until this succeeds. All original packet owners
    /// are transferred to vacant output slots for recycling.
    ///
    /// # Errors
    /// Incomplete sequence, wrong current session, failed MIC, invalid
    /// extent or insufficient output preserves the retained owners.
    pub fn finish(
        &mut self,
        live: &Live<'_, '_, impl AsRef<[u8]>>,
        bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
        bytes_mut: impl for<'b> Fn(&'b mut T) -> &'b mut [u8],
        destination: &mut Option<T>,
        owners: &mut [Option<Stored<Packet<T>>>],
    ) -> Result<Prepared<T>, FinishError> {
        if self.failed {
            return Err(Error::FailedSequence.into());
        }
        let session = self.session.ok_or(Error::WrongSession)?;
        if live.allocation != session.allocation
            || live.metadata_version != session.metadata_version
        {
            return Err(Error::WrongQueue.into());
        }
        session.check(live.registry, live.keys)?;
        if !self.set.complete() || self.first_link.is_none() {
            return Err(Error::MissingFirst.into());
        }
        if owners
            .get(..self.set.count())
            .is_none_or(|slots| slots.iter().any(Option::is_some))
        {
            return Err(Error::Mac(rx_fragments::Error::OutputTooSmall).into());
        }
        let (ticket, michael_key) = if let Some(key) = session.key {
            let keys = live.keys.ok_or(Error::Unauthenticated)?;
            let mut numbers =
                [PacketNumber::new(0).ok_or(Error::InvalidMetadata)?; rx_fragments::FRAGMENTS];
            let count = self.set.count();
            for (slot, stored) in numbers.iter_mut().zip(self.set.fragments()) {
                *slot = stored.owner.number.ok_or(Error::Unauthenticated)?;
            }
            let ticket = keys
                .preflight(key.identity(), session.traffic, &numbers[..count])
                .map_err(Error::Key)?;
            let michael_key = if session.context.cipher == Cipher::TkipMichael {
                let material = keys.material(key.identity()).map_err(Error::Key)?.as_ref();
                Some(
                    material
                        .get(24..32)
                        .and_then(|bytes| bytes.try_into().ok())
                        .ok_or(Error::Unauthenticated)?,
                )
            } else {
                None
            };
            (Some(ticket), michael_key)
        } else {
            (None, None)
        };
        let first = self.set.first().ok_or(Error::MissingFirst)?;
        let sequence = first.fragment.sequence().get();
        let first_number = first.owner.number;
        let mut first_header = [0; 36];
        let original = Frame::parse(first.owner.raw(&bytes)).map_err(|_| Error::Header)?;
        let header_len = original.header().len();
        first_header[..header_len].copy_from_slice(original.header());
        first_header[1] &= !4;

        let prefix = *bytes(first.owner.buffer.owner())
            .first_chunk::<DESCRIPTOR_BYTES>()
            .ok_or(Error::InvalidExtent)?;
        let (header, raw) = bytes_mut(destination.as_mut().ok_or(Error::WrongOwner)?)
            .split_at_mut_checked(DESCRIPTOR_BYTES)
            .ok_or(Error::InvalidExtent)?;
        let raw_len = raw.len().min(0x3fff);
        let result = match self.set.materialize_raw(
            session.context,
            michael_key,
            |packet| packet.raw(&bytes),
            &mut raw[..raw_len],
        ) {
            Ok(result) => result,
            Err(raw::Error::MichaelMismatch) => {
                self.failed = true;
                let failure = live
                    .keys
                    .ok_or(Error::Unauthenticated)?
                    .michael_failure(
                        ticket.ok_or(Error::Unauthenticated)?,
                        session.peer.spec.address,
                    )
                    .map_err(Error::Key)?;
                return Err(FinishError::MichaelFailure(failure));
            }
            Err(error) => return Err(Error::Raw(error).into()),
        };
        let frame_bytes = u16::try_from(result.frame_bytes).map_err(|_| Error::InvalidExtent)?;
        header.copy_from_slice(&prefix);
        rx_compact::set_reassembled_length(header, frame_bytes).map_err(Error::Compact)?;
        self.set.drain(owners).map_err(Error::Mac)?;
        self.session = None;
        let link = self.first_link.take().ok_or(Error::MissingFirst)?;
        Ok(Prepared {
            owner: destination.take().ok_or(Error::WrongOwner)?,
            link,
            evidence: Reassembly {
                session,
                sequence,
                first_number,
                ticket,
                first_header,
                header_len,
            },
            frame_bytes,
        })
    }
}

/// A reconstructed frame ready for bidirectional DMA mapping.
#[derive(Debug)]
#[must_use = "map the reconstructed frame or return its retained coherent link"]
pub struct Prepared<T> {
    owner: T,
    link: FragmentLink,
    evidence: Reassembly,
    frame_bytes: u16,
}

impl<T> Prepared<T> {
    /// Origin whose original link will be reinjected or returned.
    #[must_use = "map the reassembled frame on its original device"]
    pub const fn origin(&self) -> crate::rx_route::Origin {
        self.link.origin()
    }

    /// Validated reassembled frame length excluding the RX descriptor prefix.
    #[must_use = "map the complete reconstructed prefix and frame"]
    pub const fn frame_bytes(&self) -> u16 {
        self.frame_bytes
    }

    /// Cancel unpublished reassembly and recover both link and packet owners.
    pub fn cancel(self) -> (ReturnRequest, T) {
        (self.link.return_idle(), self.owner)
    }

    /// Access the actual reconstructed owner for DMA mapping. The adapter
    /// must not modify authenticated packet bytes.
    #[must_use = "map the actual authenticated streaming buffer"]
    pub const fn owner_mut(&mut self) -> &mut T {
        &mut self.owner
    }

    /// Borrow the retained original reassembly owner.
    #[must_use = "inspect the authenticated streaming buffer"]
    pub const fn owner(&self) -> &T {
        &self.owner
    }

    /// # Errors
    /// Invalid mapping extent leaves both the retained link and the
    /// streaming owner so the adapter can unmap and recover.
    pub fn mapped(
        prepared: &mut Option<Self>,
        address: u64,
        mapped_bytes: u32,
        mode: QueueMode,
    ) -> Result<Request<T>, rx_reinject::Error>
    where
        T: ReplayOwner,
    {
        let pending = prepared.as_mut().ok_or(rx_reinject::Error::MissingOwner)?;
        let window = Window::new(address, mapped_bytes, pending.frame_bytes)?;
        let mut value = prepared.take().ok_or(rx_reinject::Error::MissingOwner)?;
        let allocation = value.evidence.allocation();
        let sequence = value.evidence.sequence();
        let Some(slot) = value.owner.replay_slot().filter(|slot| slot.0.is_none()) else {
            *prepared = Some(value);
            return Err(rx_reinject::Error::MissingOwner);
        };
        slot.0 = Some(value.evidence);
        Ok(Request::new(
            value.link,
            value.owner,
            window,
            allocation,
            sequence,
            mode,
        ))
    }
}

/// Opaque evidence storage in the streaming DMA allocation, not the RX
/// descriptor pool. The adapter must keep this slot with its packet owner
/// through mapping, synchronization, completion and recycling.
#[derive(Debug, Default)]
pub struct ReplaySlot(Option<Reassembly>);

/// Routing information retained by the exact reassembly owner. This is
/// only a lookup key; it is not replay admission or proof of a live queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReinjectionRoute {
    /// Resolved live peer identity captured for the reassembly.
    pub peer: Resolved,
    /// Exact original live REO queue allocation.
    pub allocation: Allocation,
    /// Protected key incarnation, absent for open traffic.
    pub key: Option<KeyEpoch>,
    /// Traffic class controlling the replay floor.
    pub traffic: Traffic,
    /// Reassembled wireless sequence number.
    pub sequence: u16,
}

impl ReplaySlot {
    /// Original routing identity when a reinjection replay ticket is present.
    #[must_use = "resolve the original live peer, key and REO allocation"]
    pub fn route(&self) -> Option<ReinjectionRoute> {
        self.0.as_ref().map(Reassembly::route)
    }

    pub(crate) fn check_live<K>(
        &self,
        live: &Live<'_, '_, K>,
        lookup: Option<u32>,
    ) -> Result<(), Error> {
        self.0
            .as_ref()
            .ok_or(Error::WrongOwner)?
            .check_live(live, lookup)
    }

    /// Retire the ticket on an unpublished cancellation, terminal drop,
    /// or quiesced drain. Never advances the replay floor.
    pub const fn discard(&mut self) {
        self.0 = None;
    }

    pub(crate) const fn take(&mut self) -> Option<Reassembly> {
        self.0.take()
    }
}

/// The adapter exposes evidence storage only for independently mapped
/// streaming owners. Ordinary page-pool owners need no extra storage.
pub trait ReplayOwner {
    /// Borrow the owner's retained reinjection replay state, if present.
    fn replay_slot(&mut self) -> Option<&mut ReplaySlot>;
}

/// Non-copyable authentication evidence carried by the exact streaming owner.
#[derive(Debug)]
pub(crate) struct Reassembly {
    session: Session,
    sequence: u16,
    first_number: Option<PacketNumber>,
    ticket: Option<Ticket>,
    first_header: [u8; 36],
    header_len: usize,
}

impl Reassembly {
    pub(crate) const fn route(&self) -> ReinjectionRoute {
        ReinjectionRoute {
            peer: self.session.peer,
            allocation: self.session.allocation,
            key: self.session.key,
            traffic: self.session.traffic,
            sequence: self.sequence,
        }
    }

    pub(crate) fn check_live<K>(
        &self,
        live: &Live<'_, '_, K>,
        lookup: Option<u32>,
    ) -> Result<(), Error> {
        if live.allocation != self.session.allocation
            || live.metadata_version != self.session.metadata_version
        {
            return Err(Error::WrongQueue);
        }
        self.session.check(live.registry, live.keys)?;
        if let Some(raw) = lookup {
            let origin = crate::rx_route::Origin {
                device: self.session.peer.spec.device,
                boot: self.session.peer.boot,
                link: Some(self.session.peer.spec.hardware_link),
                pdev: Some(self.session.peer.spec.pdev),
            };
            self.check_route(live.registry, origin, raw)?;
            // Lookup selects the peer namespace actually bound to the queue.
            let expected = match self.session.allocation.peer() {
                Peer::Link(id) => id,
                Peer::Mld(id) => id | peer::MLD_BIT,
            };
            if self.session.metadata_version.decode(raw).peer != expected {
                return Err(Error::WrongQueue);
            }
        }
        if let Some(ticket) = &self.ticket {
            live.keys
                .ok_or(Error::Unauthenticated)?
                .check_ticket(ticket)
                .map_err(Error::Key)?;
        }
        Ok(())
    }

    fn check_route(
        &self,
        registry: &Registry<'_>,
        origin: crate::rx_route::Origin,
        raw: u32,
    ) -> Result<(), Error> {
        if registry
            .resolve_metadata(origin, self.session.metadata_version.decode(raw))
            .map_err(Error::Peer)?
            != self.session.peer
        {
            return Err(Error::WrongPeer);
        }
        Ok(())
    }

    pub(crate) const fn allocation(&self) -> Allocation {
        self.session.allocation
    }
    pub(crate) const fn sequence(&self) -> u16 {
        self.sequence
    }

    pub(crate) fn admit<'a, K, Q>(
        self,
        registry: &Registry<'_>,
        keys: Option<&mut Keys<K>>,
        queue: &Queue<Q>,
        routing: (crate::rx_route::Origin, Metadata, ReoDestination),
        raw: &'a [u8],
        policy: Policy,
    ) -> Result<(Received<'a>, ReplayAdmitted), Error> {
        let (origin, metadata, event) = routing;
        if queue.state() != State::Live
            || queue.allocation() != self.session.allocation
            || origin.boot != self.session.peer.boot
            || origin.link != Some(self.session.peer.spec.hardware_link)
            || origin.device != self.session.peer.spec.device
            || origin.pdev != Some(self.session.peer.spec.pdev)
        {
            return Err(Error::WrongQueue);
        }
        self.session.check(registry, keys.as_deref())?;
        self.check_route(registry, origin, event.mpdu().metadata())?;
        if event
            .mpdu()
            .tid()
            .is_some_and(|tid| tid != self.session.allocation.tid().get())
        {
            return Err(Error::WrongQueue);
        }
        if raw.get(..self.header_len) != Some(&self.first_header[..self.header_len])
            || metadata.mpdu.peer_id != self.session.peer_id
            || metadata.mpdu.sequence() != self.sequence
            || metadata.msdu.decap() != 0
            || !metadata.msdu.first()
            || !metadata.msdu.last()
        {
            return Err(Error::InvalidMetadata);
        }
        let cipher = self.session.context.cipher;
        if let Some(key) = self.session.key {
            let index = key.identity().index;
            let number = key
                .algorithm()
                .packet_number(raw.get(self.header_len..).ok_or(Error::Header)?, index)
                .map_err(Error::Key)?;
            let pn = metadata.mpdu.packet_number;
            if self.first_number != Some(number)
                || number.get()
                    != u64::from_le_bytes([pn[0], pn[1], pn[2], pn[3], pn[4], pn[5], 0, 0])
                || metadata.mpdu.info5().to_le_bytes()[0] != index
            {
                return Err(Error::InvalidMetadata);
            }
        }
        let authorized = if cipher == Cipher::Open {
            match policy.cleartext {
                Cleartext::Allowed => policy.authorized,
                Cleartext::ControlPortOnly => false,
                Cleartext::Rejected => return Err(Error::Unauthenticated),
            }
        } else {
            policy.authorized
        };
        let received = rx_decap::normalize_verified(
            metadata,
            Span::linear(raw),
            Admission {
                peer_id: self.session.peer_id,
                transmitter: self.session.peer.spec.address,
                role: policy.role,
                local: policy.local,
                four_address: policy.four_address,
                direct_link_peer: policy.direct_link_peer,
                authorized,
                verified_cipher: cipher,
            },
        )
        .map_err(Error::Normalize)?;
        let replay = match self.ticket {
            Some(ticket) => ReplayAdmitted::Protected(
                keys.ok_or(Error::Unauthenticated)?
                    .commit_authenticated(ticket)
                    .map_err(Error::Key)?,
            ),
            None => ReplayAdmitted::Open,
        };
        Ok((received, replay))
    }
}
