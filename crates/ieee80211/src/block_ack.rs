// SPDX-License-Identifier: GPL-2.0-only
//! Block Ack negotiation action bodies and checked Block Ack Request frames.
//!
//! The wire layer does not decide which modes, buffer sizes or fragmentation
//! capabilities a peer may negotiate. Callers must also remove FCS and decrypt
//! protected action bodies before parsing. See docs/reference.md.

use crate::{
    element::{ElementError, ElementId, Elements},
    frame::{Frame, FrameType},
    qos::Tid,
    sequence::SequenceControl,
};

const CATEGORY: u8 = 3;
const EXTENSION_ID: u8 = 159;

/// Block Ack action encoding (normal or NDP).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Encoding {
    /// Standard Block Ack action code.
    Normal,
    /// NDP Block Ack action encoding with the high action-code bit set.
    Ndp,
}

impl Encoding {
    const fn action(self, code: u8) -> u8 {
        match self {
            Self::Normal => code,
            Self::Ndp => code | 0x80,
        }
    }
}

/// ADDBA acknowledgement policy, distinct from the per-frame `QoS` policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    /// Delayed Block Ack policy.
    Delayed,
    /// Immediate Block Ack policy.
    Immediate,
}

/// ADDBA Parameter Set, including the low ten bits of the buffer size.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters(u16);

impl Parameters {
    /// Encode the ADDBA parameter set; reject a buffer size beyond ten bits.
    #[must_use = "the returned parameter set is the encoded negotiation request"]
    pub const fn new(tid: Tid, policy: Policy, amsdu: bool, buffer_size_low: u16) -> Option<Self> {
        if buffer_size_low > 1023 {
            return None;
        }
        let policy_bit = if matches!(policy, Policy::Immediate) {
            2
        } else {
            0
        };
        Some(Self(
            (buffer_size_low << 6) | ((tid.get() as u16) << 2) | policy_bit | amsdu as u16,
        ))
    }

    /// Decode the complete little-endian parameter set, preserving reserved bits.
    #[must_use = "the decoded field preserves every negotiation bit"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Return the original parameter set in wire order.
    #[must_use = "the returned octets encode the parameter set"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    /// Traffic identifier of the proposed Block Ack session.
    #[must_use = "the TID identifies the session"]
    pub const fn tid(self) -> Tid {
        Tid::from_field(self.to_wire()[0] >> 2)
    }

    /// Delayed or immediate acknowledgement policy requested by the peer.
    #[must_use = "the policy controls session negotiation"]
    pub const fn policy(self) -> Policy {
        if self.0 & 2 == 0 {
            Policy::Delayed
        } else {
            Policy::Immediate
        }
    }

    /// Whether A-MSDU use is permitted by the parameter set.
    #[must_use = "A-MSDU support affects aggregation negotiation"]
    pub const fn amsdu(self) -> bool {
        self.0 & 1 != 0
    }

    /// Low ten bits of the negotiated reorder-buffer size.
    #[must_use = "the low field is combined with the extension when supported"]
    pub const fn buffer_size_low(self) -> u16 {
        self.0 >> 6
    }

    /// Compose the base and optional extension fields. The caller determines
    /// whether the peer's capability permits use of the extension.
    #[must_use = "the negotiated reorder width must be validated by the MAC"]
    pub const fn buffer_size(self, extension: Option<Extension>) -> u16 {
        self.buffer_size_low()
            | match extension {
                Some(ext) => (ext.buffer_size_high() as u16) << 10,
                None => 0,
            }
    }
}

/// ADDBA Extension IE's data octet. Reserved bits are preserved on decoding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Extension(u8);

impl Extension {
    /// Decode the extension octet without discarding reserved bits.
    #[must_use = "the extension preserves the complete wire octet"]
    pub const fn from_wire(data: u8) -> Self {
        Self(data)
    }

    /// Construct an extension, rejecting out-of-range fragmentation or size fields.
    #[must_use = "validate the fragmentation and high buffer-size fields"]
    pub const fn new(
        no_fragmentation: bool,
        fragmentation_level: u8,
        buffer_size_high: u8,
    ) -> Option<Self> {
        if fragmentation_level > 3 || buffer_size_high > 7 {
            return None;
        }
        Some(Self(
            (buffer_size_high << 5) | (fragmentation_level << 1) | no_fragmentation as u8,
        ))
    }

    /// Encode the three-byte ADDBA Extension information element.
    #[must_use = "the encoded information element can be appended without allocation"]
    pub const fn to_element(self) -> [u8; 3] {
        [EXTENSION_ID, 1, self.0]
    }

    /// Whether the extension requests no fragmentation.
    #[must_use = "fragmentation capability is part of BA negotiation"]
    pub const fn no_fragmentation(self) -> bool {
        self.0 & 1 != 0
    }

    /// Two-bit fragmentation capability level.
    #[must_use = "fragmentation capability is part of BA negotiation"]
    pub const fn fragmentation_level(self) -> u8 {
        (self.0 >> 1) & 3
    }

    /// High three bits of the negotiated buffer size.
    #[must_use = "the high bits extend the ten-bit buffer-size field"]
    pub const fn buffer_size_high(self) -> u8 {
        self.0 >> 5
    }

    /// Parse the ADDBA Extension IE from a complete, validated IE stream.
    ///
    /// # Errors
    /// Rejects malformed or duplicate extension elements, including malformed
    /// trailing IEs after an otherwise valid extension.
    pub fn parse(elements: &[u8]) -> Result<Option<Self>, Error> {
        let mut found = None;
        for element in Elements::new(elements) {
            let element = element.map_err(Error::MalformedElement)?;
            if element.id == ElementId::Standard(EXTENSION_ID) {
                if found.is_some() {
                    return Err(Error::DuplicateExtension);
                }
                found = Some(Self(
                    *element.payload.first().ok_or(Error::MissingExtensionData)?,
                ));
            }
        }
        Ok(found)
    }
}

/// DELBA Parameter Set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeleteParameters(u16);

impl DeleteParameters {
    /// Encode the DELBA session identifier and initiator bit.
    #[must_use = "the encoded parameters identify the session and direction"]
    pub const fn new(tid: Tid, initiator: bool) -> Self {
        Self(((tid.get() as u16) << 12) | ((initiator as u16) << 11))
    }

    /// Decode the little-endian DELBA parameter set without losing reserved bits.
    #[must_use = "the parameter set retains reserved wire bits"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Encode the parameter set in little-endian wire order.
    #[must_use = "the returned octets encode the DELBA field"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    /// Traffic identifier of the session being deleted.
    #[must_use = "the TID identifies the session"]
    pub const fn tid(self) -> Tid {
        Tid::from_field(self.to_wire()[1] >> 4)
    }

    /// Whether the DELBA sender is the initiator of the agreement.
    #[must_use = "the initiator bit identifies which side terminates the session"]
    pub const fn initiator(self) -> bool {
        self.0 & 0x0800 != 0
    }
}

/// Decoded ADDBA request, borrowing optional information elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddRequest<'a> {
    /// Normal or NDP action encoding.
    pub encoding: Encoding,
    /// Dialog token to be echoed in the response.
    pub dialog_token: u8,
    /// Requested policy, TID, aggregation, and low buffer-size bits.
    pub parameters: Parameters,
    /// Requested inactivity timeout in time units of 1024 microseconds.
    pub timeout_tu: u16,
    /// Starting sequence and fragment control.
    pub start: SequenceControl,
    /// Remaining information-element bytes.
    pub elements: &'a [u8],
}

/// Decoded ADDBA response, borrowing optional information elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddResponse<'a> {
    /// Normal or NDP action encoding.
    pub encoding: Encoding,
    /// Dialog token identifying the corresponding request.
    pub dialog_token: u8,
    /// Status code returned by the responding station.
    pub status: u16,
    /// Responding station's Block Ack parameter set.
    pub parameters: Parameters,
    /// Negotiated inactivity timeout in time units of 1024 microseconds.
    pub timeout_tu: u16,
    /// Remaining information-element bytes.
    pub elements: &'a [u8],
}

/// Decoded DELBA action body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delete<'a> {
    /// Normal or NDP action encoding.
    pub encoding: Encoding,
    /// Session TID and originator/recipient direction.
    pub parameters: DeleteParameters,
    /// Reason code for agreement termination.
    pub reason: u16,
    /// Preserve any trailing bytes rather than guessing their meaning.
    pub remainder: &'a [u8],
}

/// Block Ack action with borrowed optional information elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action<'a> {
    /// Request to establish a Block Ack agreement.
    AddRequest(AddRequest<'a>),
    /// Response to an ADDBA request.
    AddResponse(AddResponse<'a>),
    /// Request to delete an existing agreement.
    Delete(Delete<'a>),
}

/// Block Ack action or request encoding/decoding error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Frame type or subtype does not carry the required Block Ack body.
    WrongFrame,
    /// Management action belongs to another category.
    WrongCategory(u8),
    /// Unknown action code within the Block Ack category.
    UnsupportedAction(u8),
    /// BAR control selects an unsupported information format.
    UnsupportedBarType(u8),
    /// Fixed fields or variant-specific records are truncated.
    Truncated,
    /// Optional information-element stream is malformed.
    MalformedElement(ElementError),
    /// More than one ADDBA Extension element was present.
    DuplicateExtension,
    /// Extension information element lacks its data octet.
    MissingExtensionData,
    /// Destination cannot hold the encoded action body.
    BufferTooShort,
}

impl<'a> Action<'a> {
    /// Parse a decrypted management Action frame with the Block Ack category.
    ///
    /// # Errors
    /// Rejects another frame type, unsupported action code, or truncated fields.
    pub fn from_frame(frame: Frame<'a>) -> Result<Self, Error> {
        if frame.control().frame_type() != FrameType::Management || frame.control().subtype() != 13
        {
            return Err(Error::WrongFrame);
        }
        Self::parse_body(frame.body())
    }

    /// Parse an Action body, independent of the MAC header.
    ///
    /// # Errors
    /// Rejects another category, unsupported action code or truncated fields.
    /// The optional IE stream is validated separately by [`Extension::parse`].
    pub fn parse_body(body: &'a [u8]) -> Result<Self, Error> {
        let ([category, code], rest) = body.split_first_chunk::<2>().ok_or(Error::Truncated)?;
        if *category != CATEGORY {
            return Err(Error::WrongCategory(*category));
        }
        let encoding = if code & 0x80 == 0 {
            Encoding::Normal
        } else {
            Encoding::Ndp
        };
        match code & 0x7f {
            0 => {
                let ([dialog_token, p0, p1, t0, t1, s0, s1], elements) =
                    rest.split_first_chunk::<7>().ok_or(Error::Truncated)?;
                Ok(Self::AddRequest(AddRequest {
                    encoding,
                    dialog_token: *dialog_token,
                    parameters: Parameters::from_wire([*p0, *p1]),
                    timeout_tu: u16::from_le_bytes([*t0, *t1]),
                    start: SequenceControl::from_wire([*s0, *s1]),
                    elements,
                }))
            }
            1 => {
                let ([dialog_token, s0, s1, p0, p1, t0, t1], elements) =
                    rest.split_first_chunk::<7>().ok_or(Error::Truncated)?;
                Ok(Self::AddResponse(AddResponse {
                    encoding,
                    dialog_token: *dialog_token,
                    status: u16::from_le_bytes([*s0, *s1]),
                    parameters: Parameters::from_wire([*p0, *p1]),
                    timeout_tu: u16::from_le_bytes([*t0, *t1]),
                    elements,
                }))
            }
            2 => {
                let ([p0, p1, r0, r1], remainder) =
                    rest.split_first_chunk::<4>().ok_or(Error::Truncated)?;
                Ok(Self::Delete(Delete {
                    encoding,
                    parameters: DeleteParameters::from_wire([*p0, *p1]),
                    reason: u16::from_le_bytes([*r0, *r1]),
                    remainder,
                }))
            }
            _ => Err(Error::UnsupportedAction(*code)),
        }
    }

    /// Encode the action body into caller-provided storage.
    ///
    /// # Errors
    /// Returns an error without writing if the complete body does not fit.
    pub fn write_body(self, destination: &mut [u8]) -> Result<&mut [u8], Error> {
        fn write<'a>(
            fixed: &[u8],
            tail: &[u8],
            destination: &'a mut [u8],
        ) -> Result<&'a mut [u8], Error> {
            let length = fixed
                .len()
                .checked_add(tail.len())
                .ok_or(Error::BufferTooShort)?;
            let (output, _) = destination
                .split_at_mut_checked(length)
                .ok_or(Error::BufferTooShort)?;
            let (header, remainder) = output.split_at_mut(fixed.len());
            header.copy_from_slice(fixed);
            remainder.copy_from_slice(tail);
            Ok(output)
        }
        match self {
            Self::AddRequest(request) => {
                let [p0, p1] = request.parameters.to_wire();
                let [t0, t1] = request.timeout_tu.to_le_bytes();
                let [s0, s1] = request.start.to_wire();
                write(
                    &[
                        CATEGORY,
                        request.encoding.action(0),
                        request.dialog_token,
                        p0,
                        p1,
                        t0,
                        t1,
                        s0,
                        s1,
                    ],
                    request.elements,
                    destination,
                )
            }
            Self::AddResponse(response) => {
                let [s0, s1] = response.status.to_le_bytes();
                let [p0, p1] = response.parameters.to_wire();
                let [t0, t1] = response.timeout_tu.to_le_bytes();
                write(
                    &[
                        CATEGORY,
                        response.encoding.action(1),
                        response.dialog_token,
                        s0,
                        s1,
                        p0,
                        p1,
                        t0,
                        t1,
                    ],
                    response.elements,
                    destination,
                )
            }
            Self::Delete(delete) => {
                let [p0, p1] = delete.parameters.to_wire();
                let [r0, r1] = delete.reason.to_le_bytes();
                write(
                    &[CATEGORY, delete.encoding.action(2), p0, p1, r0, r1],
                    delete.remainder,
                    destination,
                )
            }
        }
    }
}

/// BAR Control preserves the four-bit variant, TID information and flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BarControl(u16);

impl BarControl {
    /// Decode the complete little-endian BAR Control field.
    #[must_use = "the decoded control determines the BAR information layout"]
    pub const fn from_wire(bytes: [u8; 2]) -> Self {
        Self(u16::from_le_bytes(bytes))
    }

    /// Encode the original control field in wire order.
    #[must_use = "the original control field can be re-encoded"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }

    /// Four-bit BAR variant code.
    #[must_use = "the variant controls the interpretation of the information field"]
    pub const fn type_code(self) -> u8 {
        (self.to_wire()[0] >> 1) & 15
    }

    /// TID for single-TID variants, count minus one for Multi-TID.
    #[must_use = "interpret this field in the context of the BAR variant"]
    pub const fn tid_info(self) -> u8 {
        self.to_wire()[1] >> 4
    }
}

/// Single-TID request information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TidRequest {
    /// Traffic identifier addressed by the request.
    pub tid: Tid,
    /// Starting sequence control of the requested receive window.
    pub start: SequenceControl,
}

/// The validated, borrowed list of Multi-TID BAR records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MultiTid<'a> {
    records: &'a [[u8; 4]],
}

impl<'a> MultiTid<'a> {
    /// Number of four-byte per-TID information records.
    #[must_use = "the number of records determines how many TID domains are addressed"]
    pub const fn len(self) -> usize {
        self.records.len()
    }

    /// Whether no per-TID records are present.
    #[must_use = "an empty record list has no addressed TIDs"]
    pub const fn is_empty(self) -> bool {
        self.records.is_empty()
    }

    /// Decode each validated per-TID record without copying the list.
    pub fn requests(&self) -> impl ExactSizeIterator<Item = TidRequest> + '_ {
        self.records.iter().map(|&[_, info, s0, s1]| TidRequest {
            tid: Tid::from_field(info >> 4),
            start: SequenceControl::from_wire([s0, s1]),
        })
    }

    /// Borrow raw records, including preserved reserved information bits.
    #[must_use = "raw records retain all Per-TID information bits"]
    pub const fn records(self) -> &'a [[u8; 4]] {
        self.records
    }
}

/// Decoded BAR information. Basic, extended compressed and compressed
/// requests share the same starting-sequence layout; type remains in control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BarInformation<'a> {
    /// One TID and starting-sequence request.
    Single(TidRequest),
    /// Multi-TID request with a borrowed record list.
    Multi(MultiTid<'a>),
    /// Groupcast with retries request, including the group address.
    Group {
        /// Traffic identifier and starting sequence.
        request: TidRequest,
        /// Group address associated with the request.
        group: [u8; 6],
    },
}

/// A checked Block Ack Request frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    /// Receiver address in the BAR control frame.
    pub receiver: [u8; 6],
    /// Transmitter address in the BAR control frame.
    pub transmitter: [u8; 6],
    /// Raw decoded BAR Control, including variant-specific bits.
    pub control: BarControl,
    /// Information decoded according to the control variant.
    pub information: BarInformation<'a>,
    /// Trailing bytes after the validated information field.
    pub remainder: &'a [u8],
}

impl<'a> Request<'a> {
    /// Decode BAR variants with single-TID, Multi-TID or GCR information.
    ///
    /// # Errors
    /// Rejects other frame types, truncated records, and unsupported variants
    /// rather than interpreting their fields as a single-TID request.
    pub fn from_frame(frame: Frame<'a>) -> Result<Self, Error> {
        if frame.control().frame_type() != FrameType::Control || frame.control().subtype() != 8 {
            return Err(Error::WrongFrame);
        }
        let receiver = *frame
            .header()
            .get(4..)
            .and_then(|b| b.first_chunk::<6>())
            .ok_or(Error::Truncated)?;
        let transmitter = *frame
            .header()
            .get(10..)
            .and_then(|b| b.first_chunk::<6>())
            .ok_or(Error::Truncated)?;
        let (control, body) = frame
            .body()
            .split_first_chunk::<2>()
            .ok_or(Error::Truncated)?;
        let control = BarControl::from_wire(*control);
        let (information, remainder) = match control.type_code() {
            0..=2 | 6 => {
                let (start, tail) = body.split_first_chunk::<2>().ok_or(Error::Truncated)?;
                let request = TidRequest {
                    tid: Tid::from_field(control.tid_info()),
                    start: SequenceControl::from_wire(*start),
                };
                if control.type_code() == 6 {
                    let (group, remainder) =
                        tail.split_first_chunk::<6>().ok_or(Error::Truncated)?;
                    (
                        BarInformation::Group {
                            request,
                            group: *group,
                        },
                        remainder,
                    )
                } else {
                    (BarInformation::Single(request), tail)
                }
            }
            3 => {
                let count = usize::from(control.tid_info()) + 1;
                let (records, remainder) =
                    body.split_at_checked(count * 4).ok_or(Error::Truncated)?;
                let (records, _) = records.as_chunks::<4>();
                (BarInformation::Multi(MultiTid { records }), remainder)
            }
            other => return Err(Error::UnsupportedBarType(other)),
        };
        Ok(Self {
            receiver,
            transmitter,
            control,
            information,
            remainder,
        })
    }
}
