// SPDX-License-Identifier: GPL-2.0-only
//! Original Wave 7 OEM response envelope and fragment ownership.
//!
//! All four recovered images produce ordinary WMI byte-array event 0x27004
//! containing an inclusive-length OEM header. The measurement payload
//! remains opaque: this is not a calibrated range or a capability grant.

use core::num::NonZeroU64;
use wireless_mac80211::telemetry::Stamp;

use super::{Error, word};
use crate::{
    transport::Radio,
    wmi::{Message, Tag},
};

/// Common response header, including the unqualified context words.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    /// Original response subtype.
    pub subtype: u32,
    /// Full original request/status word.
    pub request_word: u32,
    /// Full original fragment-control word.
    pub fragment_word: u32,
    /// Two remaining words, not inferred to identify the live host owner.
    pub context: [u32; 2],
}

impl Header {
    /// Original request identifier, low 16 bits of the packed word.
    #[must_use = "retain the original request identifier"]
    pub const fn request_id(self) -> u16 {
        let [a, b, _, _] = self.request_word.to_le_bytes();
        u16::from_le_bytes([a, b])
    }

    /// Raw code byte, a reason in the recovered error builder.
    #[must_use = "interpret the code only for the qualified response subtype"]
    pub const fn code(self) -> u8 {
        self.request_word.to_le_bytes()[2]
    }
}

/// Fixed original capability response words, with no inferred role grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capability {
    /// Tag 0x23, six original u32 words.
    pub base: [u32; 6],
    /// Tag 0x24, four original extension words.
    pub extension: [u32; 4],
}

/// Original response payload. Unknown variants remain opaque.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Body<'a> {
    /// Subtype 2, two exact inclusive-length capability records.
    Capability(Capability),
    /// Subtype 4, report bytes after the common header.
    /// No complete measurement or successful exchange is implied.
    Measurement(&'a [u8]),
    /// Subtype 5, original error-report record (tag 0x29).
    Error([u32; 4]),
    /// Subtype 21, original cancellation response record (tag 0x35).
    Cancel {
        /// Original canceled-request identifier word.
        target: u32,
        /// Raw cancellation status word, not a host fence.
        result: u32,
    },
    /// Other response subtype, retained without interpreting its body.
    Other(&'a [u8]),
}

/// Fully bounded OEM response, retaining its original outer WMI message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Response<'a> {
    original: Message<'a>,
    header: Header,
    body: Body<'a>,
}

fn fixed<const N: usize>(input: &mut &[u8], tag: u16) -> Result<[u32; N], Error> {
    let len = 4 + N * 4;
    let (record, rest) = input.split_at_checked(len).ok_or(Error::Geometry)?;
    let header = word(record)?;
    if header >> 16 != u32::from(tag)
        || usize::from(u16::from_le_bytes([record[0], record[1]])) != len
    {
        return Err(Error::Record);
    }
    let mut result = [0; N];
    for (dst, src) in result.iter_mut().zip(record[4..].as_chunks::<4>().0) {
        *dst = u32::from_le_bytes(*src);
    }
    *input = rest;
    Ok(result)
}

impl<'a> Response<'a> {
    /// Original WMI header and entire validated outer TLV sequence.
    #[must_use = "retain outer message provenance"]
    pub const fn original(self) -> Message<'a> {
        self.original
    }

    /// Original OEM response header.
    #[must_use = "retain original response identity"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// Payload classified by the response subtype.
    #[must_use = "inspect the original response body"]
    pub const fn body(self) -> Body<'a> {
        self.body
    }

    /// Decode the common response header and the recovered fixed variants.
    ///
    /// The ordinary outer WMI byte-array excludes its TLV header from its
    /// length; the inner OEM records include their four-byte headers.
    /// Preserve the original WMI upper byte (client-one path uses 1).
    /// Extra non-byte-array outer records are retained, not decoded as
    /// measurement bytes. Multiple byte arrays have no qualified layout.
    ///
    /// # Errors
    /// Wrong event, missing or ambiguous byte array, truncated/malformed
    /// OEM header or fixed body.
    pub fn parse(original: Message<'a>) -> Result<Self, Error> {
        if original.header.id.get() != 0x27004 {
            return Err(Error::Message);
        }
        let mut arrays = original.tlvs.iter().filter(|t| t.tag == Tag::ARRAY_BYTE);
        let mut input = arrays.next().ok_or(Error::Record)?.value;
        if arrays.next().is_some() {
            return Err(Error::Record);
        }
        let [subtype, request_word, fragment_word, a, b] = fixed(&mut input, 0x21)?;
        let header = Header {
            subtype,
            request_word,
            fragment_word,
            context: [a, b],
        };
        let body = match subtype {
            2 => Body::Capability(Capability {
                base: fixed(&mut input, 0x23)?,
                extension: fixed(&mut input, 0x24)?,
            }),
            4 => Body::Measurement(input),
            5 => Body::Error(fixed(&mut input, 0x29)?),
            21 => {
                let [target, result] = fixed(&mut input, 0x35)?;
                Body::Cancel { target, result }
            }
            _ => Body::Other(input),
        };
        if !matches!(body, Body::Measurement(_) | Body::Other(_)) && !input.is_empty() {
            return Err(Error::Geometry);
        }
        Ok(Self {
            original,
            header,
            body,
        })
    }

    /// Interpret a measurement report from the recovered fragment sender.
    ///
    /// Direct report producers may leave fragment metadata zero. A
    /// nonempty report with no matching length remains a raw measurement
    /// body, not an implicitly qualified fragment or complete report.
    ///
    /// # Errors
    /// Not a measurement, length mismatch, or impossible continuation.
    pub const fn fragment(self) -> Result<Fragment<'a>, Error> {
        let Body::Measurement(payload) = self.body else {
            return Err(Error::Message);
        };
        let bits = self.header.fragment_word;
        let index = ((bits >> 1) & 31) as u8;
        let token = ((bits >> 18) & 31) as u8;
        let length = ((bits >> 6) & 4095) as usize;
        let more = bits & 1 != 0;
        if payload.len() != length || (more && index == 31) {
            return Err(Error::Geometry);
        }
        Ok(Fragment {
            header: self.header,
            upper: self.original.header.upper,
            index,
            token,
            more,
            payload,
        })
    }
}

/// A structurally validated fragment from the recovered serializer.
/// Fields are private so arbitrary fragments cannot bypass the decoder.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fragment<'a> {
    header: Header,
    upper: u8,
    index: u8,
    token: u8,
    more: bool,
    payload: &'a [u8],
}

impl<'a> Fragment<'a> {
    /// Original complete response header.
    #[must_use = "retain the original wire metadata"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// Original WMI upper header byte (client-one route uses 1).
    #[must_use = "retain the original WMI route byte"]
    pub const fn upper(self) -> u8 {
        self.upper
    }

    /// Five-bit fragment index.
    #[must_use = "retain the original index"]
    pub const fn index(self) -> u8 {
        self.index
    }

    /// Five-bit firmware report token, not a host generation.
    #[must_use = "correlate within the original request and report"]
    pub const fn token(self) -> u8 {
        self.token
    }

    /// Firmware reports additional fragments.
    #[must_use = "do not treat a continuation as complete"]
    pub const fn more(self) -> bool {
        self.more
    }

    /// Original bytes, possibly a partial inner record.
    #[must_use = "retain the exact fragment contents"]
    pub const fn payload(self) -> &'a [u8] {
        self.payload
    }
}

/// Exact original request/report capture stream, allocated by the owner.
///
/// One request can contain multiple peers/reports; a wire request ID and
/// five-bit token alone cannot identify a live report incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Boot-qualified receiving radio.
    pub radio: Radio,
    /// Original host request incarnation.
    pub request: NonZeroU64,
    /// Original report incarnation within the request.
    pub report: NonZeroU64,
    /// Original capture stream incarnation.
    pub collector: NonZeroU64,
    /// Original 16-bit wire request ID.
    pub request_id: u16,
    /// Original qualified WMI route byte.
    pub upper: u8,
    /// Original five-bit wire report token, identified by the owner.
    pub token: u8,
    /// Original request start in a host monotonic clock.
    pub started: Stamp,
    /// Exclusive maximum lifetime in nanoseconds.
    pub timeout_ns: NonZeroU64,
}

/// Provenance retained by the original capture owner before deferred dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    /// Exact capture scope, not reconstructed from reused wire IDs.
    pub scope: Scope,
    /// Original receipt time.
    pub received: Stamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Slot {
    start: u32,
    header: Header,
    received_ticks: u64,
}

impl Slot {
    const EMPTY: Self = Self {
        start: 0,
        header: Header {
            subtype: 0,
            request_word: 0,
            fragment_word: 0,
            context: [0; 2],
        },
        received_ticks: 0,
    };

    const fn len(self) -> usize {
        ((self.header.fragment_word >> 6) & 4095) as usize
    }
}

/// Original admitted fragment receipt, independently of arrival order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    /// Original header from the fragment.
    pub header: Header,
    /// Original receive timestamp.
    pub received: Stamp,
}

/// Outcome of admitting an original fragment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Update {
    /// A new fragment; more indices are required.
    Pending,
    /// Byte-identical duplicate, not a second contribution.
    Duplicate,
    /// Every index through the original last fragment is present.
    /// The assembled bytes are still an unqualified measurement payload.
    Complete,
}

/// Bounded, caller-storage-backed, one-report assembly.
///
/// Accepts out-of-order delivery, records original headers, rejects
/// conflicting duplicate/terminal geometry, and never wraps the five-bit
/// index. An external capture loss or request cancellation is terminal.
/// Reusing wire IDs requires a real original RX/firmware fence.
#[derive(Debug)]
pub struct Assembly<'a> {
    scope: Scope,
    storage: &'a mut [u8],
    slots: [Slot; 32],
    present: u32,
    used: usize,
    last: Option<u8>,
    complete: bool,
    canceled: bool,
    taken: bool,
}

impl<'a> Assembly<'a> {
    /// Allocate no storage; borrow the original owner's bounded buffer.
    ///
    /// # Errors
    /// Token is outside its original five-bit wire representation.
    pub const fn new(scope: Scope, storage: &'a mut [u8]) -> Result<Self, Error> {
        if scope.token > 31 {
            return Err(Error::Identity);
        }
        Ok(Self {
            scope,
            storage,
            slots: [Slot::EMPTY; 32],
            present: 0,
            used: 0,
            last: None,
            complete: false,
            canceled: false,
            taken: false,
        })
    }

    /// Explicit cancellation or capture discontinuity. Discard all
    /// partially assembled and previously completed evidence.
    pub const fn cancel(&mut self) {
        self.canceled = true;
        self.complete = false;
    }

    /// Admit a fragment from the original capture owner.
    ///
    /// Duplicate bytes and header are idempotent. A contradictory duplicate
    /// or last index poisons the assembly; wrong scope or clock does not
    /// consume the current request. The buffer is unchanged on rejected
    /// fragments. Completion only denotes report framing, not success.
    ///
    /// # Errors
    /// Canceled/expired, wrong scope/clock, conflicting geometry or
    /// insufficient owner-provided storage.
    pub fn accept(
        &mut self,
        capture: Capture,
        now: Stamp,
        fragment: Fragment<'_>,
    ) -> Result<Update, Error> {
        if self.canceled {
            return Err(Error::Expired);
        }
        if capture.scope != self.scope
            || fragment.header.request_id() != self.scope.request_id
            || fragment.upper != self.scope.upper
            || fragment.token != self.scope.token
        {
            return Err(Error::Identity);
        }
        let age = now.elapsed_ns(self.scope.started).ok_or(Error::Time)?;
        capture
            .received
            .elapsed_ns(self.scope.started)
            .ok_or(Error::Time)?;
        now.elapsed_ns(capture.received).ok_or(Error::Time)?;
        if age >= self.scope.timeout_ns.get() {
            self.cancel();
            return Err(Error::Expired);
        }
        let index = usize::from(fragment.index);
        let bit = 1_u32 << fragment.index;
        if self.present & bit != 0 {
            let slot = self.slots[index];
            let start = slot.start as usize;
            if slot.header == fragment.header
                && self.storage[start..start + slot.len()] == *fragment.payload
            {
                return Ok(Update::Duplicate);
            }
            self.cancel();
            return Err(Error::Record);
        }
        if self.complete
            || self.last.is_some_and(|last| {
                fragment.index > last
                    || (fragment.index == last && fragment.more)
                    || (fragment.index != last && !fragment.more)
            })
            || (!fragment.more && (self.present & !through(fragment.index)) != 0)
        {
            self.cancel();
            return Err(Error::Record);
        }
        let end = self
            .used
            .checked_add(fragment.payload.len())
            .ok_or(Error::Output)?;
        let target = self.storage.get_mut(self.used..end).ok_or(Error::Output)?;
        let start = u32::try_from(self.used).map_err(|_| Error::Output)?;
        target.copy_from_slice(fragment.payload);
        self.slots[index] = Slot {
            start,
            header: fragment.header,
            received_ticks: capture.received.ticks,
        };
        self.present |= bit;
        self.used = end;
        if !fragment.more {
            self.last = Some(fragment.index);
        }
        let Some(last) = self.last else {
            return Ok(Update::Pending);
        };
        if self.present != through(last) {
            return Ok(Update::Pending);
        }
        self.order(last);
        self.complete = true;
        Ok(Update::Complete)
    }

    // Sort only once, using bounded in-place rotations. Slots retain their
    // original header and are adjusted to the new payload offsets.
    fn order(&mut self, last: u8) {
        let mut dest = 0_u32;
        for index in 0..=usize::from(last) {
            let slot = self.slots[index];
            // A fragment length is limited to 4095; a report to 32 fragments.
            let len = (slot.header.fragment_word >> 6) & 4095;
            let end = slot.start + len;
            if slot.start > dest && len != 0 {
                self.storage[dest as usize..end as usize].rotate_right(len as usize);
                for (other_index, other) in self.slots.iter_mut().enumerate() {
                    if self.present & (1_u32 << other_index) != 0
                        && (dest..slot.start).contains(&other.start)
                    {
                        other.start += len;
                    }
                }
            }
            self.slots[index].start = dest;
            dest += len;
        }
    }

    /// Consume a complete assembled payload once, for the exact still-live
    /// request. This is report framing, not a successful range measurement.
    ///
    /// # Errors
    /// Wrong live scope or clock, expired/canceled report or repeated take.
    pub fn take(&mut self, live: Scope, now: Stamp) -> Result<Option<&[u8]>, Error> {
        if self.canceled {
            return Err(Error::Expired);
        }
        if live != self.scope {
            return Err(Error::Identity);
        }
        let age = now.elapsed_ns(self.scope.started).ok_or(Error::Time)?;
        if age >= self.scope.timeout_ns.get() {
            self.cancel();
            return Err(Error::Expired);
        }
        if self.taken {
            return Err(Error::Duplicate);
        }
        if !self.complete {
            return Ok(None);
        }
        for (index, slot) in self.slots.iter().enumerate() {
            if self.present & (1_u32 << index) != 0 {
                let received = Stamp {
                    clock: self.scope.started.clock,
                    ticks: slot.received_ticks,
                };
                now.elapsed_ns(received).ok_or(Error::Time)?;
            }
        }
        self.taken = true;
        Ok(Some(&self.storage[..self.used]))
    }

    /// Original receipt for an admitted index, absent after cancellation.
    #[must_use = "retain per-fragment original wire and clock provenance"]
    pub fn receipt(&self, index: u8) -> Option<Receipt> {
        if self.canceled || index >= 32 || self.present & (1_u32 << index) == 0 {
            return None;
        }
        let slot = self.slots[usize::from(index)];
        Some(Receipt {
            header: slot.header,
            received: Stamp {
                clock: self.scope.started.clock,
                ticks: slot.received_ticks,
            },
        })
    }
}

// Includes every representable index through last, including 31.
const fn through(last: u8) -> u32 {
    u32::MAX >> (31 - last)
}
