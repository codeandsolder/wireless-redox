// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 RXDMA1 MPDU assembly.
//!
//! Original CPU-owned captures remain
//! scattered and are published only after the enclosing PPDU completes.
//! Non-raw hardware formats are explicitly identified, not represented
//! as reconstructed on-air bytes.

use core::fmt;
use wireless_ieee80211::frame::{FrameControl, FrameType};

use crate::{
    monitor_status::{Event, PacketAddress, Tlv},
    rx_decap::Format,
};

/// RX MPDU start.
pub const MPDU_START: u16 = 194;
/// RX MPDU end.
pub const MPDU_END: u16 = 195;
/// RX MSDU end.
pub const MSDU_END: u16 = 197;
/// Hardware dropped MPDU/MSDU status tags.
pub const DROPPED: core::ops::RangeInclusive<u16> = 323..=326;

/// Checked MPDU identity from the original start TLV.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    /// Hardware user index.
    pub user: u8,
    /// PHY PPDU ID (not the full descriptor ID).
    pub phy_ppdu: u32,
    /// Firmware peer ID.
    pub peer: u32,
    /// Firmware device ID.
    pub device: u32,
    /// Advertised MPDU length, independently of captured length.
    pub advertised: u32,
    /// Original full MPDU-start MAC field evidence, when present.
    pub header: Option<HeaderEvidence>,
}

/// Full-size QCN9274-family MPDU-start header fields. The monitor
/// structure names these words reserved; the generated RX MPDU info
/// and full normal RX descriptor establish their offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HeaderEvidence {
    /// Original per-field validity and frame flags.
    pub validity: u32,
    /// Original key, decapsulation and VLAN transform flags.
    pub routing: u32,
    /// Original length and classification flags.
    pub classification: u32,
    /// Hardware-order FC, duration, addresses, sequence, `QoS` and HT control.
    pub fields: [u8; 36],
}

/// A complete original data MAC header, in actual 802.11 field order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MacHeader {
    bytes: [u8; 36],
    len: usize,
}

impl MacHeader {
    /// Exact valid MAC header octets in on-air order.
    #[must_use = "preserve the captured MAC header"]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl HeaderEvidence {
    fn decode(tlv: Tlv<'_>) -> Option<Self> {
        Some(Self {
            validity: word(tlv, 11)?,
            routing: word(tlv, 12)?,
            classification: word(tlv, 13)?,
            fields: *tlv.value.get(56..92)?.first_chunk()?,
        })
    }

    /// Build the complete original version-zero data MAC header, only
    /// when every required field is valid. Invalid optional fields do not
    /// poison frames whose layout does not contain those fields.
    #[must_use = "only reconstruct a header with complete original evidence"]
    pub fn data_header(self) -> Option<MacHeader> {
        let control = FrameControl::from_wire([self.fields[0], self.fields[1]]);
        if control.version() != 0 || control.frame_type() != FrameType::Data {
            return None;
        }
        let mut required = 0x5f;
        if control.four_address() {
            required |= 1 << 5;
        }
        if control.qos_data() {
            required |= 1 << 7;
            if control.order() {
                required |= 1 << 8;
            }
        }
        if self.validity & required != required {
            return None;
        }
        let mut bytes = [0; 36];
        let base = if control.four_address() { 30 } else { 24 };
        bytes[..base].copy_from_slice(&self.fields[..base]);
        if control.qos_data() {
            bytes[base..base + 2].copy_from_slice(&self.fields[30..32]);
            if control.order() {
                bytes[base + 2..base + 6].copy_from_slice(&self.fields[32..36]);
            }
        }
        Some(MacHeader {
            bytes,
            len: control.fixed_header_len(),
        })
    }
}

fn word(tlv: Tlv<'_>, index: usize) -> Option<u32> {
    let (words, _) = tlv.value.as_chunks::<4>();
    words.get(index).copied().map(u32::from_le_bytes)
}

impl Start {
    /// Decode the exact original MPDU start words.
    #[must_use = "validate the original MPDU start"]
    pub fn decode(tlv: Tlv<'_>) -> Option<Self> {
        if tlv.tag != MPDU_START {
            return None;
        }
        let info0 = word(tlv, 9)?;
        let info1 = word(tlv, 10)?;
        let info2 = word(tlv, 13)?;
        Some(Self {
            user: tlv.user,
            phy_ppdu: info0 >> 16,
            peer: (info1 >> 16) & 0x3fff,
            device: info1 >> 30,
            advertised: info2 & 0x3fff,
            header: HeaderEvidence::decode(tlv),
        })
    }
}

/// Original RX MSDU completion metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsduEnd {
    /// Hardware decapsulation format.
    pub format: Format,
    /// Original seven error bits, in their hardware bit positions.
    pub errors: u32,
}

impl MsduEnd {
    /// All reference monitor errors, including failed FCS.
    pub const ERROR_MASK: u32 = (1 << 12) | (3 << 16) | (0xb << 28) | (1 << 27);

    /// Decode the actual Wi-Fi 7 structure, not the compact normal RX descriptor.
    #[must_use = "retain per-MPDU decapsulation and errors"]
    pub fn decode(tlv: Tlv<'_>) -> Option<Self> {
        if tlv.tag != MSDU_END {
            return None;
        }
        Some(Self {
            format: Format::from_code(word(tlv, 19)?.to_le_bytes()[1] & 3),
            errors: word(tlv, 30)? & Self::ERROR_MASK,
        })
    }
}

/// A returned, synchronized capture owner and its checked address metadata.
#[derive(Debug)]
pub struct Segment<T> {
    /// Original DMA capture reference.
    pub address: PacketAddress,
    /// Original CPU-owned packet storage.
    pub owner: T,
}

impl<T> Segment<T> {
    /// Associate the independently returned buffer with its original address.
    #[must_use = "retain the original capture owner"]
    pub const fn new(address: PacketAddress, owner: T) -> Self {
        Self { address, owner }
    }
}

/// One borrowed capture payload (not including its hardware prefix).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Part<'a> {
    /// Original address, length and continuation metadata.
    pub address: PacketAddress,
    /// Original captured bytes.
    pub bytes: &'a [u8],
}

/// An MSDU completion and its position in the original MPDU status stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MsduRecord {
    /// Number of capture references preceding this TLV within the MPDU.
    pub after_segments: usize,
    /// Original completion metadata, independently ordered from the captures.
    pub end: MsduEnd,
}

/// Object-safe borrowed view of the original scatter chain.
pub trait Parts: fmt::Debug {
    /// Number of capture segments.
    fn count(&self) -> usize;
    /// Read a checked original segment.
    fn part(&self, index: usize) -> Option<Part<'_>>;
    /// Read one MSDU completion in original status order.
    fn msdu(&self, index: usize) -> Option<MsduRecord>;
}

/// Fully bounded MPDU metadata. Hardware FCS failures are preserved.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame {
    /// Descriptor PPDU identity.
    pub ppdu: u32,
    /// Original MPDU start.
    pub start: Start,
    /// Uniform hardware format; None means the original MSDU formats differ.
    pub format: Option<Format>,
    /// Union of hardware error bits from this MPDU only.
    pub errors: u32,
    /// Number of observed MSDU completion records.
    pub msdus: usize,
    /// Total captured bytes after removing each hardware prefix.
    pub bytes: usize,
    first: usize,
    end: usize,
    first_msdu: usize,
    end_msdu: usize,
}

/// Terminal capture accounting, independent from PHY telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    /// Descriptor PPDU identity.
    pub ppdu: u32,
    /// Number of complete MPDUs.
    pub frames: usize,
    /// Number of incomplete or malformed MPDUs discarded.
    pub dropped: usize,
    /// Captures with no matching active MPDU, retired without publication.
    pub orphan_captures: usize,
    /// Host storage ran out before the PPDU completed.
    pub exhausted: bool,
}

#[derive(Debug)]
struct Pending {
    start: Start,
    first: usize,
    bytes: usize,
    first_msdu: usize,
    mixed: bool,
    format: Option<Format>,
    errors: u32,
    invalid: bool,
}

/// Preallocated per-ring capture owner. The three arrays bound the number of
/// retained segments, MPDUs and MSDU records; no poll-path allocation or copying.
#[derive(Debug)]
pub struct Assembly<T, S, F, M> {
    segments: S,
    frames: F,
    msdus: M,
    msdu_used: usize,
    used: usize,
    complete: usize,
    active: Option<u32>,
    pending: Option<Pending>,
    dropped: usize,
    orphan_captures: usize,
    exhausted: bool,
    bytes: fn(&T) -> &[u8],
}

/// Borrowed terminal PPDU, valid only during the synchronous callback.
#[derive(Debug)]
pub struct Report<'a, T> {
    /// Terminal accounting.
    pub summary: Summary,
    frames: &'a [Option<Frame>],
    segments: &'a [Option<Segment<T>>],
    msdus: &'a [Option<MsduRecord>],
    bytes: fn(&T) -> &[u8],
}

/// Borrowed per-MPDU scatter view.
pub struct FrameParts<'a, T> {
    segments: &'a [Option<Segment<T>>],
    msdus: &'a [Option<MsduRecord>],
    bytes: fn(&T) -> &[u8],
}

impl<T> fmt::Debug for FrameParts<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameParts")
            .field("count", &self.segments.len())
            .finish_non_exhaustive()
    }
}

impl<T> FrameParts<'_, T> {
    /// Resolve a checked original capture segment, including its owner.
    #[must_use = "bind page attachments to the original segment index"]
    pub fn segment(&self, index: usize) -> Option<&Segment<T>> {
        self.segments.get(index)?.as_ref()
    }
}

impl<T> Parts for FrameParts<'_, T> {
    fn count(&self) -> usize {
        self.segments.len()
    }

    fn part(&self, index: usize) -> Option<Part<'_>> {
        let segment = self.segment(index)?;
        Some(Part {
            address: segment.address,
            bytes: segment.address.payload((self.bytes)(&segment.owner))?,
        })
    }
    fn msdu(&self, index: usize) -> Option<MsduRecord> {
        self.msdus.get(index).copied().flatten()
    }
}

impl<'a, T> Report<'a, T> {
    /// Visit each complete MPDU with its original scattered capture bytes.
    pub fn frames(&self) -> impl Iterator<Item = (Frame, FrameParts<'a, T>)> + '_ {
        self.frames.iter().filter_map(move |frame| {
            let frame = (*frame)?;
            let segments = self.segments.get(frame.first..frame.end)?;
            let msdus = self.msdus.get(frame.first_msdu..frame.end_msdu)?;
            Some((
                frame,
                FrameParts {
                    segments,
                    msdus,
                    bytes: self.bytes,
                },
            ))
        })
    }
}

impl<T, S, F, M> Assembly<T, S, F, M>
where
    S: AsRef<[Option<Segment<T>>]> + AsMut<[Option<Segment<T>>]>,
    F: AsRef<[Option<Frame>]> + AsMut<[Option<Frame>]>,
    M: AsRef<[Option<MsduRecord>]> + AsMut<[Option<MsduRecord>]>,
{
    /// Initialize empty caller-owned storage, releasing any previous contents.
    #[must_use = "install the capture assembly owner"]
    pub fn new(mut segments: S, mut frames: F, mut msdus: M, bytes: fn(&T) -> &[u8]) -> Self {
        segments.as_mut().fill_with(|| None);
        frames.as_mut().fill(None);
        msdus.as_mut().fill(None);
        Self {
            segments,
            frames,
            msdus,
            msdu_used: 0,
            used: 0,
            complete: 0,
            active: None,
            pending: None,
            dropped: 0,
            orphan_captures: 0,
            exhausted: false,
            bytes,
        }
    }

    fn release_from(&mut self, first: usize) {
        for slot in &mut self.segments.as_mut()[first..self.used] {
            *slot = None;
        }
        self.used = first;
    }

    fn release_msdus_from(&mut self, first: usize) {
        self.msdus.as_mut()[first..self.msdu_used].fill(None);
        self.msdu_used = first;
    }

    fn abandon(&mut self) {
        if let Some(pending) = self.pending.take() {
            if self.used != pending.first || pending.invalid {
                self.dropped = self.dropped.saturating_add(1);
            }
            self.release_from(pending.first);
            self.release_msdus_from(pending.first_msdu);
        }
    }

    /// Retire every returned capture. No device-owned buffer is touched.
    pub fn reset(&mut self) {
        self.pending = None;
        self.release_from(0);
        self.release_msdus_from(0);
        self.frames.as_mut()[..self.complete].fill(None);
        self.complete = 0;
        self.active = None;
        self.dropped = 0;
        self.orphan_captures = 0;
        self.exhausted = false;
    }

    /// Accept a capture only after its independent DMA owner has been claimed
    /// and synchronized. Ownership is released even on malformed input.
    pub fn capture(&mut self, ppdu: u32, segment: Segment<T>) {
        let length = segment
            .address
            .payload((self.bytes)(&segment.owner))
            .map(<[u8]>::len);
        self.capture_checked(ppdu, segment, length);
    }

    fn capture_checked(&mut self, ppdu: u32, segment: Segment<T>, length: Option<usize>) {
        let Some(pending) = self.pending.as_mut().filter(|_| self.active == Some(ppdu)) else {
            self.orphan_captures = self.orphan_captures.saturating_add(1);
            return;
        };
        let Some(length) = length.filter(|&length| length != 0 && !segment.address.truncated())
        else {
            pending.invalid = true;
            return;
        };
        if pending.invalid {
            return;
        }
        let Some(slot) = self.segments.as_mut().get_mut(self.used) else {
            self.exhausted = true;
            pending.invalid = true;
            return;
        };
        let Some(total) = pending.bytes.checked_add(length) else {
            pending.invalid = true;
            return;
        };
        pending.bytes = total;
        *slot = Some(segment);
        self.used += 1;
    }

    fn msdu_end(&mut self, tlv: Tlv<'_>) {
        let Some(pending) = self.pending.as_mut() else {
            return;
        };
        let Some(end) = MsduEnd::decode(tlv) else {
            pending.invalid = true;
            return;
        };
        pending.mixed |= pending.format.is_some_and(|format| format != end.format);
        pending.format = Some(end.format);
        pending.errors |= end.errors;
        let Some(slot) = self.msdus.as_mut().get_mut(self.msdu_used) else {
            self.exhausted = true;
            pending.invalid = true;
            return;
        };
        *slot = Some(MsduRecord {
            after_segments: self.used - pending.first,
            end,
        });
        self.msdu_used += 1;
    }

    fn mpdu_end(&mut self, ppdu: u32) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        if self.used == pending.first && !pending.invalid {
            // PHY-only status is valid when capture is disabled.
            self.release_msdus_from(pending.first_msdu);
            return;
        }
        let continued = self.used > pending.first
            && self.segments.as_ref()[self.used - 1]
                .as_ref()
                .is_some_and(|segment| segment.address.continuation());
        if pending.format.is_some() && !pending.invalid && !continued {
            if let Some(slot) = self.frames.as_mut().get_mut(self.complete) {
                *slot = Some(Frame {
                    ppdu,
                    start: pending.start,
                    format: if pending.mixed { None } else { pending.format },
                    errors: pending.errors,
                    msdus: self.msdu_used - pending.first_msdu,
                    bytes: pending.bytes,
                    first: pending.first,
                    end: self.used,
                    first_msdu: pending.first_msdu,
                    end_msdu: self.msdu_used,
                });
                self.complete += 1;
                return;
            }
            self.exhausted = true;
        }
        self.dropped = self.dropped.saturating_add(1);
        self.release_from(pending.first);
        self.release_msdus_from(pending.first_msdu);
    }

    /// Observe validated status boundaries. Captures are supplied separately
    /// with their original owners; malformed MPDUs do not prevent DMA retirement
    /// or affect later independently delimited MPDUs.
    pub fn observe(&mut self, event: Event<'_>, deliver: impl FnOnce(Report<'_, T>)) {
        match event {
            Event::Begin(ppdu) => {
                self.reset();
                self.active = Some(ppdu);
            }
            Event::Discard { .. } => self.reset(),
            Event::Complete(ppdu) => {
                if self.active == Some(ppdu) {
                    self.abandon();
                    deliver(Report {
                        summary: Summary {
                            ppdu,
                            frames: self.complete,
                            dropped: self.dropped,
                            orphan_captures: self.orphan_captures,
                            exhausted: self.exhausted,
                        },
                        frames: &self.frames.as_ref()[..self.complete],
                        segments: &self.segments.as_ref()[..self.used],
                        msdus: &self.msdus.as_ref()[..self.msdu_used],
                        bytes: self.bytes,
                    });
                }
                self.reset();
            }
            Event::Tlv { ppdu, tlv } if self.active == Some(ppdu) => match tlv.tag {
                MPDU_START => {
                    self.abandon();
                    if let Some(start) = Start::decode(tlv) {
                        self.pending = Some(Pending {
                            start,
                            first: self.used,
                            bytes: 0,
                            first_msdu: self.msdu_used,
                            mixed: false,
                            format: None,
                            errors: 0,
                            invalid: false,
                        });
                    } else {
                        self.dropped = self.dropped.saturating_add(1);
                    }
                }
                MSDU_END => self.msdu_end(tlv),
                MPDU_END => self.mpdu_end(ppdu),
                tag if DROPPED.contains(&tag) => {
                    if let Some(pending) = self.pending.as_mut() {
                        pending.invalid = true;
                    }
                }
                _ => {}
            },
            Event::Tlv { .. } => {}
        }
    }
}
