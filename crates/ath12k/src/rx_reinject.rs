// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
//! Native Wi-Fi 7 REO reinjection of reassembled fragments.
//!
//! The reassembled linear buffer is independently mapped bidirectionally
//! (Wave 7 patches 741 and 754), not recycled through RXDMA's page pool.
//! A retained first-fragment link and the current live REO queue must
//! both remain valid until the entrance ring doorbell is published.

use core::num::NonZeroU16;

use crate::{
    cookie::Cookie,
    reo::{Allocation, Queue, State, Tid},
    rx_compact::DESCRIPTOR_BYTES_U16,
    rx_fragment::{self, Live, ReplayOwner},
    rx_link::{FragmentLink, ReturnRequest},
    rx_wire::{self, BufferAddress},
};

/// REO reinjection validation or descriptor staging failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Reassembled frame or streaming DMA extent is invalid.
    InvalidExtent,
    /// Sequence number does not fit the wireless sequence field.
    InvalidSequence,
    /// Live REO queue does not match the original captured allocation.
    WrongQueue,
    /// Required retained streaming owner or replay ticket is absent.
    MissingOwner,
    /// Current fragment replay identity could not be revalidated.
    Replay(rx_fragment::Error),
    /// Hardware address descriptor encoding failed.
    Wire(rx_wire::Error),
}

/// Exact streaming DMA mapping extent, which may exceed the ordinary
/// 2 KiB receive window. The frame length excludes the compact RX prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Window {
    address: u64,
    mapped_bytes: u32,
    frame_bytes: NonZeroU16,
}

impl Window {
    /// # Errors
    /// Requires a complete prefix and nonempty 14-bit frame length in
    /// a valid 40-bit DMA mapping. Streaming DMA need not have RXDMA's
    /// page alignment.
    pub const fn new(address: u64, mapped_bytes: u32, frame_bytes: u16) -> Result<Self, Error> {
        if address == 0
            || frame_bytes == 0
            || frame_bytes > 0x3fff
            || mapped_bytes < DESCRIPTOR_BYTES_U16 as u32 + frame_bytes as u32
            || address > (1u64 << 40) - mapped_bytes as u64
        {
            return Err(Error::InvalidExtent);
        }
        let Some(frame_bytes) = NonZeroU16::new(frame_bytes) else {
            return Err(Error::InvalidExtent);
        };
        Ok(Self {
            address,
            mapped_bytes,
            frame_bytes,
        })
    }

    /// Original device-visible streaming DMA address.
    #[must_use = "use the original streaming DMA address"]
    pub const fn address(self) -> u64 {
        self.address
    }
    /// Full original bidirectional mapping extent in bytes.
    #[must_use = "unmap/synchronize exactly the original bidirectional extent"]
    pub const fn mapped_bytes(self) -> u32 {
        self.mapped_bytes
    }
    /// Validated reassembled frame size excluding the compact RX prefix.
    #[must_use = "preserve the validated reassembled frame size"]
    pub const fn frame_bytes(self) -> u16 {
        self.frame_bytes.get()
    }
}

/// Both Wave 7 radios use the lookup-table form (patches 701 and 730).
/// Other hardware can use the live queue's physical DMA address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueueMode {
    /// Resolve the queue through the programmed REO lookup table.
    Lookup,
    /// Encode the live physical queue DMA address directly.
    Physical,
}

/// Pure wire values staged together before publication. Replace the
/// complete packet-entry area of the retained coherent link, leaving
/// its header, queue information and packet number intact.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Wire {
    /// Original coherent first-fragment link address.
    pub link: BufferAddress,
    /// Replacement packet-entry area of the retained coherent link.
    pub entries: [u8; 96],
    /// REO entrance ring descriptor to publish after staging the link.
    pub entrance: [u8; 32],
}

/// Retains both owners across unsuccessful staging attempts.
///
/// The
/// adapter supplies an authenticated reassembled frame with the RX TLV
/// length updated before mapping, and the original peer's queue identity.
/// No direct-delivery fallback is implied by a failed injection.
#[derive(Debug)]
#[must_use = "publish or explicitly recover the retained link and streaming owner"]
pub struct Request<T> {
    pub(crate) link: FragmentLink,
    pub(crate) owner: Option<T>,
    pub(crate) window: Window,
    expected: Allocation,
    sequence: u16,
    mode: QueueMode,
}

impl<T> Request<T> {
    pub(crate) const fn new(
        link: FragmentLink,
        owner: T,
        window: Window,
        expected: Allocation,
        sequence: u16,
        mode: QueueMode,
    ) -> Self {
        Self {
            link,
            owner: Some(owner),
            window,
            expected,
            sequence,
            mode,
        }
    }

    /// # Errors
    /// Rejects a retired or replaced queue, wrong device generation,
    /// or sequence outside the 12-bit field.
    pub fn check_queue<Q>(&self, queue: &Queue<Q>) -> Result<(), Error> {
        if self.sequence > 0x0fff {
            return Err(Error::InvalidSequence);
        }
        if queue.state() != State::Live
            || queue.allocation() != self.expected
            || self.expected.id().boot != self.link.origin().boot
        {
            return Err(Error::WrongQueue);
        }
        Ok(())
    }

    pub(crate) fn check_live<K>(&mut self, live: &Live<'_, '_, K>) -> Result<(), Error>
    where
        T: ReplayOwner,
    {
        let slot = self
            .owner
            .as_mut()
            .and_then(ReplayOwner::replay_slot)
            .ok_or(Error::MissingOwner)?;
        slot.check_live(
            live,
            (self.mode == QueueMode::Lookup).then_some(self.link.event().mpdu().metadata()),
        )
        .map_err(Error::Replay)
    }

    /// Borrow the original retained link claim.
    #[must_use = "select the origin bank for publication or idle return"]
    pub const fn link(&self) -> &FragmentLink {
        &self.link
    }

    /// Cancel an unpublished request and recover the streaming mapping
    /// and link return independently. The caller must unmap the original
    /// extent before recycling the packet.
    ///
    /// # Errors
    /// Rejects an internally incomplete request.
    pub fn cancel(mut self) -> Result<(ReturnRequest, Window, T), Error>
    where
        T: ReplayOwner,
    {
        let mut owner = self.owner.take().ok_or(Error::MissingOwner)?;
        if let Some(slot) = owner.replay_slot() {
            slot.discard();
        }
        Ok((self.link.return_idle(), self.window, owner))
    }

    pub(crate) fn encode(&self, cookie: Cookie, manager: u8) -> Result<Wire, Error> {
        if self.sequence > 0x0fff {
            return Err(Error::InvalidSequence);
        }
        let mut entries = [0; 96];
        let packet = BufferAddress {
            address: self.window.address(),
            cookie,
            manager,
        }
        .encode()
        .map_err(Error::Wire)?;
        entries[..8].copy_from_slice(&packet);
        let subframe_info =
            3u32 | (u32::from(self.window.frame_bytes()) << 3) | (1 << 18) | (1 << 19);
        entries[8..12].copy_from_slice(&subframe_info.to_le_bytes());
        entries[12..16].copy_from_slice(&self.link.extension().to_le_bytes());
        let link = self.link.address();
        let mut entrance = [0; 32];
        entrance[..8].copy_from_slice(&link.encode().map_err(Error::Wire)?);
        let tid = self.expected.tid();
        let mpdu_info = 1u32
            | (1 << 12)
            | (1 << 13)
            | if tid == Tid::NON_QOS {
                0
            } else {
                (1 << 27) | (u32::from(tid.get()) << 28)
            };
        entrance[8..12].copy_from_slice(&mpdu_info.to_le_bytes());
        let metadata = self.link.event().mpdu().metadata();
        entrance[12..16].copy_from_slice(&metadata.to_le_bytes());
        let address = match self.mode {
            QueueMode::Lookup => u64::from(metadata),
            QueueMode::Physical => self.expected.address(),
        };
        let address_bytes = address.to_le_bytes();
        entrance[16..20].copy_from_slice(&address_bytes[..4]);
        let destination = self.link.extension() & 31;
        let info0 = u32::from(address_bytes[4]) | (destination << 22);
        entrance[20..24].copy_from_slice(&info0.to_le_bytes());
        entrance[24..28].copy_from_slice(&(u32::from(self.sequence) << 19).to_le_bytes());
        // The extracted source-link value is already normalized. Encode
        // it into the entrance field, not get_bits() from that field
        // again (which zeroed nonzero link IDs in the C helper).
        let info2 = u32::from(self.link.event().source_link()) << 16;
        entrance[28..32].copy_from_slice(&info2.to_le_bytes());
        Ok(Wire {
            link,
            entries,
            entrance,
        })
    }
}
