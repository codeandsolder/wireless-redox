// SPDX-License-Identifier: GPL-2.0-only
//! Checked Wave 7 monitor status streams and PPDU fragment boundaries.
//!
//! The HAL uses eight-byte headers and eight-byte alignment. `PPDU_END` is
//! exceptional: its advertised length includes subsequent PHY TLVs, while
//! only a four-byte classification overview precedes those TLVs. Terminal
//! markers carry no consumed payload: their header terminates interpretation,
//! regardless of the advertised length or remaining alignment bytes. Both
//! legacy and MRV link-qualified header length layouts are supported.

use crate::{
    monitor::{End, ID_COUNT, Record},
    rx_wire::RX_DMA_BYTES,
};

/// RX PPDU end classification overview (nested PHY records follow).
pub const PPDU_END: u16 = 193;
/// Explicit end-of-buffer marker.
pub const DUMMY: u16 = 129;
/// Explicit PPDU completion marker.
pub const STATUS_DONE: u16 = 293;
/// Terminal capture-buffer cookie embedded in a status stream.
pub const BUFFER_ADDRESS: u16 = 442;
/// Reference capture-length adjustment (not the raw packet offset).
pub const DOT11_OFFSET: u16 = 5;
/// Prefix removed from each RXDMA1 capture buffer by the reference.
pub const PACKET_OFFSET: u16 = 8;

/// Invalid status or embedded buffer extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A partial status header.
    Header,
    /// The physical TLV payload extends beyond the valid status bytes.
    Value {
        /// Original header (including tag, length and link metadata).
        header: u64,
        /// Available bytes after this header.
        available: usize,
    },
    /// The capture reference lacks its cookie, DMA length or flags.
    Address,
    /// The capture reference exceeds the original DMA window.
    CaptureExtent(u16),
    /// The bytes do not match the terminal descriptor's status extent.
    StatusExtent,
    /// A failed PPDU cursor cannot be reused without retiring its epoch.
    Inactive,
}

/// One original little-endian HAL status TLV, with the original header retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tlv<'a> {
    /// Original 64-bit header, including bits not interpreted here.
    pub header: u64,
    /// Numeric HAL tag.
    pub tag: u16,
    /// Advertised length, excluding link IDs in the MRV header format.
    /// Classification overviews and terminal markers have special extents.
    pub declared: u16,
    /// Hardware user index.
    pub user: u8,
    /// Checked physical value, excluding alignment padding.
    pub value: &'a [u8],
}

impl Tlv<'_> {
    /// Interpret an embedded terminal capture reference if present.
    ///
    /// # Errors
    /// The embedded cookie/length is incomplete or its extent is invalid.
    pub fn packet(self) -> Result<Option<PacketAddress>, Error> {
        if self.tag != BUFFER_ADDRESS {
            return Ok(None);
        }
        let (cookie, tail) = self.value.split_first_chunk::<8>().ok_or(Error::Address)?;
        let (length, flags) = tail.split_first_chunk::<2>().ok_or(Error::Address)?;
        let [continuation, truncated, ..] = flags else {
            return Err(Error::Address);
        };
        let dma_length = u16::from_le_bytes(*length);
        if dma_length > RX_DMA_BYTES - DOT11_OFFSET {
            return Err(Error::CaptureExtent(dma_length));
        }
        let [a, b, c, d, ..] = *cookie;
        Ok(Some(PacketAddress {
            cookie: u64::from_le_bytes(*cookie),
            id: u32::from_le_bytes([a, b, c, d]) & (ID_COUNT - 1),
            dma_length,
            continuation: *continuation != 0,
            truncated: *truncated != 0,
        }))
    }
}

/// Checked embedded capture reference, distinct from a status-ring descriptor.
/// Retains the original cookie, length and continuation/truncation flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketAddress {
    cookie: u64,
    id: u32,
    dma_length: u16,
    continuation: bool,
    truncated: bool,
}

impl PacketAddress {
    /// Original firmware cookie, without interpreting it as an address.
    #[must_use = "retain the original capture metadata"]
    pub const fn cookie(self) -> u64 {
        self.cookie
    }

    /// Independent monitor pool ID.
    #[must_use = "claim the exact original monitor buffer"]
    pub const fn id(self) -> u32 {
        self.id
    }

    /// Original reported DMA length.
    #[must_use = "limit capture data to the declared DMA extent"]
    pub const fn dma_length(self) -> u16 {
        self.dma_length
    }

    /// Whether this capture is followed by another segment of the same MSDU.
    #[must_use = "retain capture continuation metadata"]
    pub const fn continuation(self) -> bool {
        self.continuation
    }

    /// Whether the hardware marked this capture truncated.
    #[must_use = "never present a truncated capture as complete"]
    pub const fn truncated(self) -> bool {
        self.truncated
    }

    /// Original capture payload, excluding the RXDMA1 prefix.
    #[must_use = "use only the synchronized packet payload"]
    pub fn payload(self, bytes: &[u8]) -> Option<&[u8]> {
        bytes.get(usize::from(PACKET_OFFSET)..usize::from(self.extent()))
    }

    /// Total synchronized bytes including the reference length adjustment.
    #[must_use = "bound the CPU-visible capture buffer"]
    pub const fn extent(self) -> u16 {
        self.dma_length + DOT11_OFFSET
    }
}

const fn terminal(tag: u16) -> bool {
    matches!(tag, 0 | DUMMY | STATUS_DONE)
}

fn split(bytes: &[u8]) -> Result<(Tlv<'_>, &[u8]), Error> {
    let (header, tail) = bytes.split_first_chunk::<8>().ok_or(Error::Header)?;
    let raw = u64::from_le_bytes(*header);
    let [a, b, c, d, ..] = *header;
    let tag = (u16::from_le_bytes([a, b]) >> 1) & 0x1ff;
    // QCA5332/QCN6432 tlv_hdr.h defines MRV at bit 25. In that
    // format bits 19..24 are link IDs, not payload length bits.
    let mask = if d & 2 == 0 { 0xfff } else { 0x1ff };
    let declared = (u16::from_le_bytes([b, c]) >> 2) & mask;
    let length = match tag {
        0 | DUMMY | STATUS_DONE => 0,
        PPDU_END => 4,
        _ => usize::from(declared),
    };
    let (value, _) = tail.split_at_checked(length).ok_or(Error::Value {
        header: raw,
        available: tail.len(),
    })?;
    let tlv = Tlv {
        header: raw,
        tag,
        declared,
        user: d >> 2,
        value,
    };
    // These tags are control markers, not data records. The reference
    // never consumes a marker value, even if its length extends beyond
    // the descriptor's end offset.
    let next = if terminal(tag) {
        &[]
    } else {
        tail.get(length.next_multiple_of(8)..).unwrap_or_default()
    };
    Ok((tlv, next))
}

/// Complete, structurally checked fragment. No unknown tags are discarded.
/// Bytes after a terminal marker or final TLV alignment padding are not records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment<'a> {
    bytes: &'a [u8],
    done: bool,
}

impl<'a> Fragment<'a> {
    /// Validate every record and capture reference before exposing the fragment.
    ///
    /// # Errors
    /// Truncated headers/values or invalid capture extents.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let mut tail = bytes;
        let mut done = false;
        while !tail.is_empty() {
            let (tlv, next) = split(tail)?;
            tlv.packet()?;
            done |= matches!(tlv.tag, 0 | STATUS_DONE);
            tail = next;
        }
        Ok(Self { bytes, done })
    }

    /// Whether a HAL marker ended the PPDU independently of the descriptor.
    #[must_use = "close the PPDU at either documented terminal marker"]
    pub const fn done(self) -> bool {
        self.done
    }

    /// Iterate the checked status records.
    #[must_use = "visit the original validated status stream"]
    pub const fn iter(self) -> Iter<'a> {
        Iter(self.bytes)
    }
}

/// Iterator over the validated original HAL records.
#[derive(Clone, Debug)]
pub struct Iter<'a>(&'a [u8]);

impl<'a> Iterator for Iter<'a> {
    type Item = Tlv<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let (tlv, tail) = split(self.0).ok()?;
        self.0 = tail;
        Some(tlv)
    }
}

impl core::iter::FusedIterator for Iter<'_> {}

/// Why an incomplete PPDU must be discarded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Discard {
    /// Firmware flushed the PPDU.
    Flush,
    /// Hardware truncated the PPDU.
    Truncated,
    /// A different PPDU arrived before the current one completed.
    Replaced,
}

/// Checked streaming status notifications. A consumer may retain decoded
/// state until completion, but not borrow the DMA page beyond the callback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// First fragment of this descriptor's PPDU.
    Begin(u32),
    /// A TLV belonging to the current PPDU.
    Tlv {
        /// Full destination descriptor PPDU identity.
        ppdu: u32,
        /// Checked original TLV.
        tlv: Tlv<'a>,
    },
    /// Terminal descriptor or HAL completion marker.
    Complete(u32),
    /// No complete PPDU may be delivered.
    Discard {
        /// Discarded descriptor PPDU identity.
        ppdu: u32,
        /// Discard reason.
        reason: Discard,
    },
}

/// Network delivery accounting for complete, assembled MPDUs. The sum
/// of these outcomes equals the complete MPDU count in the same PPDU.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NetworkSummary {
    /// Descriptor PPDU identity.
    pub ppdu: u32,
    /// Linux accepted the staged frame.
    pub delivered: usize,
    /// No matching live interface binding was admitted.
    pub no_route: usize,
    /// Capture format or FCS/layout policy was not qualified.
    pub unqualified: usize,
    /// Could not stage the complete skb or retain all page references.
    pub stage_failed: usize,
    /// Activation changed after staging; skb was retired locally.
    pub route_lost: usize,
    /// Linux consumed but rejected the submitted skb.
    pub stack_rejected: usize,
}

/// Upper-layer monitor input after every original DMA owner is synchronized.
///
/// Embedded address records retire their owners internally; complete MPDUs
/// are published only once the enclosing PPDU has completed.
#[derive(Clone, Copy, Debug)]
pub enum Delivery<'a> {
    /// Checked status record or PPDU boundary.
    Status(Event<'a>),
    /// Completed typed telemetry, independent of capture-cookie retirement.
    Telemetry(crate::monitor_telemetry::Completed<'a>),
    /// Complete original MPDU with scoped scattered payloads and format.
    Mpdu {
        /// Original MPDU metadata.
        frame: &'a crate::monitor_mpdu::Frame,
        /// Original synchronized payload slices (not a synthetic on-air frame).
        parts: &'a dyn crate::monitor_mpdu::Parts,
        /// Qualified radiotap/MAC view, independent of the original storage.
        /// The MAC view may restore original fields, never synthetic FCS.
        capture: Result<crate::monitor_output::Capture<'a>, crate::monitor_output::Error>,
    },
    /// Terminal capture accounting.
    Assembly(crate::monitor_mpdu::Summary),
    /// Terminal Linux network delivery results for the same PPDU.
    Network(NetworkSummary),
}

/// Status or delivery failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VisitError<E> {
    /// Malformed original status fragment.
    Wire(Error),
    /// Consumer could not process a checked record.
    Consume(E),
}

/// Stateful PPDU boundary tracking across destination polls.
#[derive(Debug, Default)]
pub struct Cursor {
    active: Option<u32>,
    poisoned: bool,
}

impl Cursor {
    /// Visit one terminal status buffer. Each data fragment is validated
    /// in full before any callback. Flush and truncation never parse payload.
    ///
    /// # Errors
    /// Malformed data or a callback failure; the caller must stop this
    /// ownership epoch before further publication.
    pub fn visit<E>(
        &mut self,
        record: Record,
        bytes: &[u8],
        consume: impl FnMut(Event<'_>) -> Result<(), E>,
    ) -> Result<(), VisitError<E>> {
        if self.poisoned {
            return Err(VisitError::Wire(Error::Inactive));
        }
        let result = self.visit_active(record, bytes, consume);
        self.poisoned = result.is_err();
        result
    }

    fn visit_active<E>(
        &mut self,
        record: Record,
        bytes: &[u8],
        mut consume: impl FnMut(Event<'_>) -> Result<(), E>,
    ) -> Result<(), VisitError<E>> {
        let fragment = if record.end.has_data() {
            if record.bytes > RX_DMA_BYTES || bytes.len() != usize::from(record.bytes) {
                return Err(VisitError::Wire(Error::StatusExtent));
            }
            Some(Fragment::parse(bytes).map_err(VisitError::Wire)?)
        } else {
            None
        };
        let mut emit = |event| consume(event).map_err(VisitError::Consume);
        if let Some(old) = self.active.filter(|&old| old != record.ppdu) {
            emit(Event::Discard {
                ppdu: old,
                reason: Discard::Replaced,
            })?;
            self.active = None;
        }
        let Some(fragment) = fragment else {
            let reason = if record.end == End::Flush {
                Discard::Flush
            } else {
                Discard::Truncated
            };
            emit(Event::Discard {
                ppdu: record.ppdu,
                reason,
            })?;
            self.active = None;
            return Ok(());
        };
        if self.active.is_none() {
            emit(Event::Begin(record.ppdu))?;
            self.active = Some(record.ppdu);
        }
        for tlv in fragment.iter() {
            emit(Event::Tlv {
                ppdu: record.ppdu,
                tlv,
            })?;
        }
        if record.end.completes_ppdu() || fragment.done() {
            emit(Event::Complete(record.ppdu))?;
            self.active = None;
        }
        Ok(())
    }
}
