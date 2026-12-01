// SPDX-License-Identifier: GPL-2.0-only
//! Native bridge from synchronized REO exception owners to MAC reassembly.
//!
//! The peer/key resolver and replay admission remain the adapter's
//! responsibility. This layer checks hardware evidence, retains only
//! the first fragment link, and transfers the reconstructed raw frame
//! into the separate streaming DMA reinjection transaction.

use core::num::NonZeroU64;
use wireless_ieee80211::{frame::Frame, qos::Tid};
use wireless_mac80211::rx_fragments::{
    self, Drained, Fragment, Progress, Set, Stored,
    raw::{self, Cipher, Context},
};

use crate::{
    reo::{Allocation, Peer},
    rx_compact::{self, DESCRIPTOR_BYTES, Metadata},
    rx_link::{FragmentLink, ReturnRequest},
    rx_owner::{CpuBuffer, Mapping},
    rx_reinject::{self, QueueMode, Request, Window},
    rx_route::Event,
    rx_wire::RX_DMA_BYTES,
};

/// Resolved live peer, key and queue for this fragment sequence.
/// The resolver must authenticate the key incarnation and perform the
/// receive replay check for each protected MPDU before calling admit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Session {
    pub context: Context,
    pub peer_id: u16,
    pub transmitter: [u8; 6],
    pub allocation: Allocation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongOwner,
    WrongSession,
    WrongPeer,
    WrongQueue,
    InvalidMetadata,
    UnsupportedCipher,
    Unauthenticated,
    InvalidExtent,
    Header,
    Compact(rx_compact::Error),
    Raw(raw::Error),
    Mac(rx_fragments::Error),
    MissingFirst,
}

const fn cipher(code: u8) -> Result<Cipher, Error> {
    match code {
        2 => Ok(Cipher::Tkip),
        4 => Ok(Cipher::TkipMichael),
        6 => Ok(Cipher::Ccmp128),
        7 => Ok(Cipher::Open),
        8 => Ok(Cipher::Ccmp256),
        9 => Ok(Cipher::Gcmp128),
        10 => Ok(Cipher::Gcmp256),
        _ => Err(Error::UnsupportedCipher),
    }
}

/// A coherent link and its exact synchronized packet owner.
#[derive(Debug)]
pub struct Input<T> {
    pub link: FragmentLink,
    pub buffer: CpuBuffer<T>,
}

/// Retained packet storage. Only the checked raw extent is passed to
/// the MAC layer; bytes outside the synchronized RX window are ignored.
#[derive(Debug)]
pub struct Packet<T> {
    buffer: CpuBuffer<T>,
    end: usize,
}

impl<T> Packet<T> {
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

fn check_header(session: Session, metadata: Metadata, frame: Frame<'_>) -> Result<(), Error> {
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
        || addresses.transmitter != session.transmitter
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

fn inspect<T>(
    session: Session,
    input: &Input<T>,
    bytes: &impl for<'a> Fn(&'a T) -> &'a [u8],
) -> Result<(Fragment, usize), Error> {
    let buffer = &input.buffer;
    let origin = buffer.origin();
    if input.link.packet_identity() != buffer.identity()
        || input.link.origin() != origin
        || !matches!(buffer.mapping(), Mapping::Refill(_))
        || !matches!(buffer.event(), Event::Link { .. })
    {
        return Err(Error::WrongOwner);
    }
    if origin.link != Some(session.context.domain.link)
        || origin.boot != session.allocation.id().boot
    {
        return Err(Error::WrongSession);
    }
    let data = bytes(buffer.owner());
    let metadata = Metadata::decode(data, data).map_err(Error::Compact)?;
    if metadata.msdu.decap() != 0
        || metadata.msdu.error_bitmap() != 0
        || metadata.msdu.status() & ((1 << 30) | (1 << 23) | (1 << 15)) != 0
    {
        return Err(Error::InvalidMetadata);
    }
    let received_cipher = cipher(metadata.mpdu.encryption())?;
    if received_cipher != session.context.cipher
        || (received_cipher != Cipher::Open && !metadata.msdu.decrypted())
    {
        return Err(Error::Unauthenticated);
    }
    let end = DESCRIPTOR_BYTES + usize::from(metadata.msdu.end(false).length);
    if end > usize::from(RX_DMA_BYTES) {
        return Err(Error::InvalidExtent);
    }
    let raw = data
        .get(DESCRIPTOR_BYTES..end)
        .ok_or(Error::InvalidExtent)?;
    let frame = Frame::parse(raw).map_err(|_| Error::Header)?;
    check_header(session, metadata, frame)?;
    let fragment = session.context.admit(raw).map_err(Error::Raw)?;
    Ok((fragment, end))
}

#[derive(Debug)]
pub struct Rejected<T> {
    pub reason: Error,
    pub input: Input<T>,
}

/// Successful admission returns non-first links immediately; the
/// retained fragment zero link is released only on drain or reinjection.
#[derive(Debug)]
pub struct Admitted {
    pub progress: Progress,
    pub idle: Option<ReturnRequest>,
}

#[derive(Debug)]
pub struct Collector<'a, T> {
    set: Set<'a, Packet<T>>,
    session: Option<Session>,
    first_link: Option<FragmentLink>,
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
        })
    }

    #[must_use = "schedule expiration of retained fragment owners"]
    pub const fn deadline(&self) -> Option<u64> {
        self.set.deadline()
    }

    /// # Errors
    /// Rejects inconsistent peer/key/queue or raw hardware evidence and
    /// returns both original owners unchanged.
    pub fn admit(
        &mut self,
        now: u64,
        session: Session,
        input: Input<T>,
        bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
    ) -> Result<Admitted, Rejected<T>> {
        if self.session.is_some_and(|active| active != session) {
            return Err(Rejected {
                reason: Error::WrongSession,
                input,
            });
        }
        let (fragment, end) = match inspect(session, &input, &bytes) {
            Ok(checked) => checked,
            Err(reason) => return Err(Rejected { reason, input }),
        };
        let Input { link, buffer } = input;
        let progress = match self.set.push(
            now,
            Stored {
                fragment,
                owner: Packet { buffer, end },
            },
        ) {
            Ok(progress) => progress,
            Err(rejected) => {
                return Err(Rejected {
                    reason: Error::Mac(rejected.reason),
                    input: Input {
                        link,
                        buffer: rejected.fragment.owner.buffer,
                    },
                });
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
        session: Session,
        michael_key: Option<[u8; 8]>,
        bytes: impl for<'b> Fn(&'b T) -> &'b [u8],
        destination: &mut [u8],
        owners: &mut [Option<Stored<Packet<T>>>],
    ) -> Result<Prepared, Error> {
        if self.session != Some(session) {
            return Err(Error::WrongSession);
        }
        if !self.set.complete() || self.first_link.is_none() {
            return Err(Error::MissingFirst);
        }
        if owners
            .get(..self.set.count())
            .is_none_or(|slots| slots.iter().any(Option::is_some))
        {
            return Err(Error::Mac(rx_fragments::Error::OutputTooSmall));
        }
        let first = self.set.first().ok_or(Error::MissingFirst)?;
        let sequence = first.fragment.sequence().get();
        let prefix = *bytes(first.owner.buffer.owner())
            .first_chunk::<DESCRIPTOR_BYTES>()
            .ok_or(Error::InvalidExtent)?;
        let (header, raw) = destination
            .split_at_mut_checked(DESCRIPTOR_BYTES)
            .ok_or(Error::InvalidExtent)?;
        let raw_len = raw.len().min(0x3fff);
        let result = self
            .set
            .materialize_raw(
                session.context,
                michael_key,
                |packet| packet.raw(&bytes),
                &mut raw[..raw_len],
            )
            .map_err(Error::Raw)?;
        let frame_bytes = u16::try_from(result.frame_bytes).map_err(|_| Error::InvalidExtent)?;
        header.copy_from_slice(&prefix);
        rx_compact::set_reassembled_length(header, frame_bytes).map_err(Error::Compact)?;
        self.set.drain(owners).map_err(Error::Mac)?;
        self.session = None;
        let link = self.first_link.take().ok_or(Error::MissingFirst)?;
        Ok(Prepared {
            link,
            session,
            sequence,
            frame_bytes,
        })
    }
}

/// A reconstructed frame ready for bidirectional DMA mapping.
#[derive(Debug)]
#[must_use = "map the reconstructed frame or return its retained coherent link"]
pub struct Prepared {
    link: FragmentLink,
    session: Session,
    sequence: u16,
    frame_bytes: u16,
}

#[derive(Debug)]
pub struct MapRejected<T> {
    pub reason: rx_reinject::Error,
    pub prepared: Prepared,
    pub owner: T,
}

impl Prepared {
    #[must_use = "map the complete reconstructed prefix and frame"]
    pub const fn frame_bytes(&self) -> u16 {
        self.frame_bytes
    }

    pub const fn cancel(self) -> ReturnRequest {
        self.link.return_idle()
    }

    /// # Errors
    /// Invalid mapping extent returns both the retained link and the
    /// streaming owner so the adapter can unmap and recover.
    pub fn mapped<T>(
        self,
        owner: T,
        address: u64,
        mapped_bytes: u32,
        mode: QueueMode,
    ) -> Result<Request<T>, MapRejected<T>> {
        let window = match Window::new(address, mapped_bytes, self.frame_bytes) {
            Ok(window) => window,
            Err(reason) => {
                return Err(MapRejected {
                    reason,
                    prepared: self,
                    owner,
                });
            }
        };
        Ok(Request::new(
            self.link,
            owner,
            window,
            self.session.allocation,
            self.sequence,
            mode,
        ))
    }
}
