// SPDX-License-Identifier: GPL-2.0-only
//! Checked reconstruction of native-Wi-Fi monitor captures.
//!
//! The original RXDMA1 buffers contain an eight-byte hardware prefix,
//! not a normal receive descriptor. Restore only header fields recovered
//! from the independent full MPDU-start status, without inventing FCS,
//! crypto bytes, LLC encapsulation or A-MSDU padding.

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

    /// Visit the restored header, if any, and original scatter body bytes.
    /// No copying of packet bodies or allocation of a slice table.
    pub fn chunks(&self) -> impl Iterator<Item = &[u8]> + '_ {
        self.header.iter().map(MacHeader::bytes).chain(
            (0..self.parts.count())
                .scan(self.skip, |skip, index| {
                    let part = self.parts.part(index)?;
                    let start = (*skip).min(part.bytes.len());
                    *skip -= start;
                    Some(&part.bytes[start..])
                })
                .filter(|bytes| !bytes.is_empty()),
        )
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
