// SPDX-License-Identifier: GPL-2.0-only
//! Checked reconstruction of native-Wi-Fi monitor captures.
//!
//! The original RXDMA1 buffers contain an eight-byte hardware prefix,
//! not a normal receive descriptor. Restore only header fields recovered
//! from the independent full MPDU-start status, without inventing FCS,
//! crypto bytes, LLC encapsulation or A-MSDU padding.

use core::num::NonZeroUsize;
use wireless_ieee80211::frame::FrameControl;

use crate::{
    monitor_mpdu::{Frame, MacHeader, Parts},
    monitor_output::Fcs,
    rx_decap::Format,
};

/// Hardware-qualified native-Wi-Fi monitor layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeLayout {
    /// Whether the original FCS survives decapsulation.
    pub fcs: Fcs,
    /// Whether the original MPDU length includes its four-byte FCS.
    pub advertised_includes_fcs: bool,
}

/// Why the original scatter cannot be represented as a qualified MAC frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Hardware layout has not been qualified.
    Unqualified,
    /// Original format has no reversible representation here.
    Format,
    /// Missing original or inconsistent MAC header.
    Header,
    /// Decapsulation could have changed body bytes.
    TransformedBody,
    /// Missing, inconsistent or truncated scatter data.
    Scatter,
    /// Original and reconstructed lengths disagree.
    Length,
}

/// A MAC frame view over the original CPU-owned scatter. Only a restored
/// fixed MAC header is stored separately; body bytes remain borrowed.
#[derive(Clone, Copy, Debug)]
pub struct Payload<'a> {
    parts: &'a dyn Parts,
    header: Option<MacHeader>,
    skip: usize,
    len: usize,
}

/// One surviving slice of an original capture segment, in payload order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span<'a> {
    /// Original scatter segment index.
    pub index: usize,
    /// Byte offset within the original capture payload (not its DMA prefix).
    pub offset: usize,
    /// Original unmodified bytes.
    pub bytes: &'a [u8],
}

/// Placement of a logical payload piece in a private scatter-backed skb.
///
/// Every original span retains its owner index and offset, even when only
/// the short raw MAC prefix is copied. A restored header has no page origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Piece<'a> {
    /// Original header reconstructed from status metadata.
    Restored(&'a [u8]),
    /// Original page bytes selected for the linear MAC prefix.
    Linear(Span<'a>),
    /// Original bytes attached as a page fragment. Group zero belongs to
    /// the head skb; subsequent groups are independent frag-list children.
    Page {
        /// Original DMA page span.
        span: Span<'a>,
        /// Zero-based fragment group.
        group: usize,
    },
}

/// Allocation-free scatter staging plan for a caller's fragment capacity.
/// No maximum fragment count is imposed on the logical capture.
#[derive(Clone, Copy, Debug)]
pub struct Layout<'a, 'p> {
    payload: &'a Payload<'p>,
    linear: usize,
    capacity: NonZeroUsize,
}

impl Layout<'_, '_> {
    /// Linear MAC prefix extent, excluding the separate radiotap prefix.
    #[must_use = "allocate the exact linear MAC extent"]
    pub fn linear_bytes(self) -> usize {
        self.payload
            .restored_header()
            .map_or(self.linear, <[u8]>::len)
    }

    /// Ordered pieces with exact original provenance and fragment grouping.
    /// No allocations, pointer search, or packet-body copying are needed.
    pub fn pieces(&self) -> impl Iterator<Item = Piece<'_>> + '_ {
        let mut linear = self.linear;
        let mut fragments = 0;
        self.payload
            .restored_header()
            .map(Piece::Restored)
            .into_iter()
            .chain(self.payload.spans().flat_map(move |span| {
                let copy = linear.min(span.bytes.len());
                linear -= copy;
                let prefix = (copy != 0).then(|| {
                    Piece::Linear(Span {
                        bytes: &span.bytes[..copy],
                        ..span
                    })
                });
                let page = (copy < span.bytes.len()).then(|| {
                    let group = fragments / self.capacity;
                    fragments += 1;
                    Piece::Page {
                        span: Span {
                            offset: span.offset + copy,
                            bytes: &span.bytes[copy..],
                            ..span
                        },
                        group,
                    }
                });
                [prefix, page].into_iter().flatten()
            }))
    }
}

impl<'a> Payload<'a> {
    /// Construct a raw view, preserving even malformed original MAC bytes.
    ///
    /// # Errors
    /// The frame and original scatter extent must agree.
    pub fn raw(frame: Frame, parts: &'a dyn Parts) -> Result<Self, Error> {
        if frame.format != Some(Format::Raw) {
            return Err(Error::Format);
        }
        validate_scatter(frame, parts, false)?;
        Ok(Self {
            parts,
            header: None,
            skip: 0,
            len: frame.bytes,
        })
    }

    /// Recover a non-transformed data MPDU with its original MAC header.
    ///
    /// # Errors
    /// Reconstruction requires qualified layout, complete original fields,
    /// unchanged payload and consistent original length and scatter evidence.
    pub fn native(frame: Frame, parts: &'a dyn Parts, layout: NativeLayout) -> Result<Self, Error> {
        if layout.fcs == Fcs::Unknown {
            return Err(Error::Unqualified);
        }
        if frame.format != Some(Format::NativeWifi) {
            return Err(Error::Format);
        }
        validate_scatter(frame, parts, true)?;
        let evidence = frame.start.header.ok_or(Error::Header)?;
        let header = evidence.data_header().ok_or(Error::Header)?;
        let original = header.bytes();
        let control = FrameControl::from_wire([original[0], original[1]]);
        let qos_aggregate = control.qos_data() && evidence.fields[30] & 0x80 != 0;
        // Protected or fragmented data may have lost cipher overhead or
        // undergone reassembly. An A-MSDU may have lost subframe padding.
        // VLAN transforms can change the body even at identical lengths.
        if control.protected()
            || control.more_fragments()
            || original[22] & 0xf != 0
            || qos_aggregate
            || evidence.validity & (1 << 18) != 0
            || evidence.routing & ((1 << 9) | 0xf000) != 0
            || evidence.classification & ((1 << 25) | (1 << 30)) != 0
            || frame.msdus != 1
            || frame.errors & !(1 << 31) != 0
        {
            return Err(Error::TransformedBody);
        }
        let skip = normalized_header(parts, original)?;
        let len = frame
            .bytes
            .checked_sub(skip)
            .and_then(|body| body.checked_add(original.len()))
            .ok_or(Error::Length)?;
        let without_fcs = len
            .checked_sub(if layout.fcs == Fcs::Included { 4 } else { 0 })
            .filter(|&n| n >= original.len())
            .ok_or(Error::Length)?;
        let advertised = without_fcs
            .checked_add(if layout.advertised_includes_fcs { 4 } else { 0 })
            .ok_or(Error::Length)?;
        if u32::try_from(advertised) != Ok(frame.start.advertised) {
            return Err(Error::Length);
        }
        Ok(Self {
            parts,
            header: Some(header),
            skip,
            len,
        })
    }

    /// Whether the view restores original MAC fields from status.
    #[must_use = "distinguish restored headers from original raw captures"]
    pub const fn reconstructed(self) -> bool {
        self.header.is_some()
    }

    /// Total logical frame extent, including FCS only when retained.
    #[must_use = "bound output to the checked logical capture length"]
    pub const fn len(self) -> usize {
        self.len
    }

    /// Whether the logical frame has no bytes.
    #[must_use = "distinguish an empty capture"]
    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Original MAC header restored from status, if reconstruction was needed.
    #[must_use = "keep restored bytes separate from original page spans"]
    pub fn restored_header(&self) -> Option<&[u8]> {
        self.header.as_ref().map(MacHeader::bytes)
    }

    /// Surviving original page spans after removal of the native header.
    /// The index and offset identify the owner without pointer comparison.
    pub fn spans(&self) -> impl Iterator<Item = Span<'_>> + '_ {
        (0..self.parts.count())
            .scan(self.skip, |skip, index| {
                let part = self.parts.part(index)?;
                let offset = (*skip).min(part.bytes.len());
                *skip -= offset;
                Some(Span {
                    index,
                    offset,
                    bytes: &part.bytes[offset..],
                })
            })
            .filter(|span| !span.bytes.is_empty())
    }

    /// Plan a short linear raw MAC prefix and all surviving page spans.
    /// For reconstructed captures the restored header alone is linear.
    #[must_use = "stage the complete qualified capture before publication"]
    pub fn layout(&self, raw_linear: usize, capacity: NonZeroUsize) -> Layout<'_, 'a> {
        Layout {
            payload: self,
            linear: if self.header.is_some() {
                0
            } else {
                raw_linear.min(self.len)
            },
            capacity,
        }
    }

    /// Visit the restored header, if any, and original scatter body bytes.
    /// No copying of packet bodies or allocation of a slice table.
    pub fn chunks(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.restored_header()
            .into_iter()
            .chain(self.spans().map(|span| span.bytes))
    }
}

fn validate_scatter(frame: Frame, parts: &dyn Parts, single_msdu: bool) -> Result<(), Error> {
    let count = parts.count();
    if count == 0 {
        return Err(Error::Scatter);
    }
    let mut total = 0usize;
    for index in 0..count {
        let part = parts.part(index).ok_or(Error::Scatter)?;
        if part.address.truncated()
            || part.bytes.is_empty()
            || (single_msdu && part.address.continuation() != (index + 1 < count))
        {
            return Err(Error::Scatter);
        }
        total = total.checked_add(part.bytes.len()).ok_or(Error::Scatter)?;
    }
    if total != frame.bytes
        || parts
            .part(count - 1)
            .ok_or(Error::Scatter)?
            .address
            .continuation()
    {
        return Err(Error::Scatter);
    }
    Ok(())
}

fn normalized_header(parts: &dyn Parts, original: &[u8]) -> Result<usize, Error> {
    // A header may cross a buffer boundary. Copy at most 36 bytes for
    // comparison; the actual scatter body is never copied.
    let mut captured = [0; 36];
    let mut read = 0;
    for index in 0..parts.count() {
        let bytes = parts.part(index).ok_or(Error::Scatter)?.bytes;
        let take = bytes.len().min(captured.len() - read);
        captured[read..read + take].copy_from_slice(&bytes[..take]);
        read += take;
        if read == captured.len() {
            break;
        }
    }
    if read < 2 {
        return Err(Error::Header);
    }
    let orig = u16::from_le_bytes([original[0], original[1]]);
    let native = u16::from_le_bytes([captured[0], captured[1]]);
    // The hardware can remove QoS and HT Control. No other change to
    // frame control, duration, addresses or sequence can be accepted.
    if native & !orig != 0 || (native ^ orig) & !0x8080 != 0 {
        return Err(Error::Header);
    }
    let control = FrameControl::from_wire(native.to_le_bytes());
    let len = control.fixed_header_len();
    let base = if control.four_address() { 30 } else { 24 };
    if len > original.len() || len > read || captured[2..base] != original[2..base] {
        return Err(Error::Header);
    }
    if control.qos_data() && captured[base..len] != original[base..len] {
        return Err(Error::Header);
    }
    Ok(len)
}
