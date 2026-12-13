// SPDX-License-Identifier: GPL-2.0-only
//! Classic IEEE 802.11 Fine Timing Measurement (FTM) action bodies and parameters.
//!
//! The fixed layout follows Linux include/linux/ieee80211.h, not the
//! different 802.11az Location Measurement Report (LMR) format. No session,
//! authentication, antenna calibration or clock-rate authority is inferred.

use core::num::{NonZeroU8, NonZeroU32};

use crate::{
    element::{self, ElementError, ElementId, Elements},
    frame::Frame,
    management::{self, Header},
};

/// Public Action category and classic FTM response code.
pub const FTM_ACTION: management::Action = management::Action {
    category: 4,
    code: 33,
};

/// Public Action category and classic FTM request code.
pub const FTM_REQUEST_ACTION: management::Action = management::Action {
    category: 4,
    code: 32,
};

/// Raw 48-bit FTM timestamp counter width.
pub const TIMESTAMP_BITS: u8 = 48;

/// FTM nominal reporting unit, in picoseconds.
pub const TICK_PS: u32 = 1;

/// Fixed body bytes including category and action code.
pub const FIXED_LEN: usize = 20;

/// Error decoding the fixed management frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not an unfragmented management Action header or not plaintext.
    Header,
    /// Fixed FTM fields are truncated.
    Truncated,
    /// Not the expected classic Public FTM action.
    Action,
}

/// Peer-declared maximum absolute timestamp error, not a local
/// calibration or a statistical confidence interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaximumError {
    /// The peer has not established an upper bound (exponent zero).
    Unknown,
    /// Finite reported upper bound in picoseconds.
    Bounded(NonZeroU32),
    /// Exponent 31: the error is at least 2^30 ps, with no upper bound.
    Saturated,
}

/// Timestamp role determines which error-word bits have meaning.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// Departure: bit 15 describes continuity relative to the preceding TOA.
    Tod,
    /// Arrival: bit 15 is reserved in the classic FTM format.
    Toa,
}

/// Original little-endian 16-bit classic FTM error word, with its role.
/// IEEE 802.11-2016 and 802.11-2020 equation (9-4).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ErrorField {
    raw: u16,
    kind: ErrorKind,
}

impl ErrorField {
    /// Decode both original octets in their actual timestamp role.
    #[must_use = "retain the peer-reported error field"]
    pub const fn from_wire(bytes: [u8; 2], kind: ErrorKind) -> Self {
        Self {
            raw: u16::from_le_bytes(bytes),
            kind,
        }
    }

    /// Original unmodified error field.
    #[must_use = "retain the original report, including reserved bits"]
    pub const fn to_wire(self) -> [u8; 2] {
        self.raw.to_le_bytes()
    }

    /// Five-bit maximum-error exponent.
    #[must_use = "preserve unknown and saturated exponents"]
    pub const fn exponent(self) -> u8 {
        (self.raw & 31) as u8
    }

    /// Reserved bits, in their original positions.
    #[must_use = "retain the original reserved bits"]
    pub const fn reserved_bits(self) -> u16 {
        self.raw
            & match self.kind {
                ErrorKind::Tod => 0x7fe0,
                ErrorKind::Toa => 0xffe0,
            }
    }

    /// TOD continuity relative to the last transmitted TOA, not the current
    /// pair. Classic TOA has no such field, so it returns None.
    #[must_use = "do not infer intra-pair continuity from this field"]
    pub const fn not_continuous(self) -> Option<bool> {
        match self.kind {
            ErrorKind::Tod => Some(self.raw & 0x8000 != 0),
            ErrorKind::Toa => None,
        }
    }

    /// Decode equation (9-4): exponent 0 unknown, 1..=30 gives
    /// 2^(F-1) ps, 31 saturated. The 2016 explanatory text agrees with
    /// the equation; the 2020 prose saying exponent 1 is unknown does not.
    #[must_use = "retain the distinction between bounded and unknown error"]
    pub const fn maximum(self) -> MaximumError {
        match self.exponent() {
            0 => MaximumError::Unknown,
            31 => MaximumError::Saturated,
            exponent => match NonZeroU32::new(1_u32 << (exponent - 1)) {
                Some(ps) => MaximumError::Bounded(ps),
                None => MaximumError::Unknown,
            },
        }
    }
}

/// One original peer-declared timestamp. Zero is a possible counter value,
/// not an independent validity indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportedTimestamp {
    bytes: [u8; 6],
    error: ErrorField,
}

impl ReportedTimestamp {
    /// Original six counter octets, in wire order.
    #[must_use = "retain the raw counter representation"]
    pub const fn to_wire(self) -> [u8; 6] {
        self.bytes
    }

    /// Nominal counter ticks, without unwrapping or timebase conversion.
    #[must_use = "do not compare directly with a local clock"]
    pub const fn ticks(self) -> u64 {
        let [byte0, byte1, byte2, byte3, byte4, byte5] = self.bytes;
        u64::from_le_bytes([byte0, byte1, byte2, byte3, byte4, byte5, 0, 0])
    }

    /// Original error and continuity report.
    #[must_use = "retain the peer's error and continuity evidence"]
    pub const fn error(self) -> ErrorField {
        self.error
    }
}

/// Feedback for the *previous* FTM/ACK exchange, identified by its
/// nonzero follow-up token rather than the current frame's dialog token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FollowUp {
    /// Dialog token of the previously transmitted FTM frame.
    pub token: NonZeroU8,
    /// Responder departure timestamp (T1).
    pub tod: ReportedTimestamp,
    /// Responder ACK arrival timestamp (T4).
    pub toa: ReportedTimestamp,
}

/// Information-element identifier of the classic FTM Parameters element.
pub const PARAMETERS_ID: ElementId = ElementId::Standard(206);

/// Errors finding a unique, complete FTM Parameters element.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParametersError {
    /// Malformed information-element stream, including unrelated elements.
    Element(ElementError),
    /// The parameters payload is not exactly nine octets.
    Length,
    /// More than one parameters element occurs in the same action.
    Duplicate,
}

/// Original nine-octet FTM Parameters payload. Field values are decoded
/// without granting negotiation, capability or session validity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters([u8; 9]);

impl Parameters {
    /// Retain the complete original payload, including reserved bits.
    #[must_use = "retain the original negotiation fields"]
    pub const fn from_wire(bytes: [u8; 9]) -> Self {
        Self(bytes)
    }

    /// Return the unmodified original payload.
    #[must_use = "preserve all negotiation fields"]
    pub const fn to_wire(self) -> [u8; 9] {
        self.0
    }

    /// Find a single parameters element and validate the entire IE stream.
    ///
    /// # Errors
    /// Malformed element, invalid parameter length, or duplicate parameters.
    pub fn find(elements: Elements<'_>) -> Result<Option<Self>, ParametersError> {
        let mut found = None;
        for result in elements {
            let item = result.map_err(ParametersError::Element)?;
            if item.id == PARAMETERS_ID {
                let bytes = item
                    .payload
                    .try_into()
                    .map_err(|_| ParametersError::Length)?;
                if found.replace(Self(bytes)).is_some() {
                    return Err(ParametersError::Duplicate);
                }
            }
        }
        Ok(found)
    }

    /// Write the complete parameters IE.
    ///
    /// # Errors
    /// Destination is too short.
    pub fn write(self, destination: &mut [u8]) -> Result<&mut [u8], element::WriteError> {
        element::write_element(PARAMETERS_ID, &self.0, destination)
    }

    /// Status indication, not independently established session state.
    #[must_use = "interpret status in the context of the exchange"]
    pub const fn status(self) -> u8 {
        self.0[0] & 3
    }

    /// Status-dependent value field.
    #[must_use = "interpret the value with its status"]
    pub const fn value(self) -> u8 {
        (self.0[0] >> 2) & 31
    }

    /// Number of Bursts Exponent; 15 denotes no preference.
    #[must_use = "retain the negotiated exponent"]
    pub const fn burst_exponent(self) -> u8 {
        self.0[1] & 15
    }

    /// Number of bursts for a specified exponent.
    #[must_use = "do not substitute a count for no preference"]
    pub const fn burst_count(self) -> Option<u16> {
        let exponent = self.burst_exponent();
        if exponent == 15 {
            None
        } else {
            Some(1_u16 << exponent)
        }
    }

    /// Raw Burst Duration code (including reserved and no-preference codes).
    #[must_use = "retain the original duration encoding"]
    pub const fn burst_duration_code(self) -> u8 {
        self.0[1] >> 4
    }

    /// Specified duration in microseconds (codes 2 through 11).
    #[must_use = "do not invent a duration for an unspecified code"]
    pub const fn burst_duration_us(self) -> Option<u32> {
        let code = self.burst_duration_code();
        if code >= 2 && code <= 11 {
            Some(250_u32 << (code - 2))
        } else {
            None
        }
    }

    /// Minimum FTM spacing in microseconds; zero retains the raw zero value.
    #[must_use = "use the requested spacing in its exchange context"]
    pub const fn min_delta_us(self) -> u16 {
        self.0[2] as u16 * 100
    }

    /// Partial TSF field; not an unwrapped timestamp.
    #[must_use = "retain the original partial TSF"]
    pub const fn partial_tsf(self) -> u16 {
        u16::from_le_bytes([self.0[3], self.0[4]])
    }

    /// Partial TSF Timer No Preference bit.
    #[must_use = "do not infer a scheduled time from an unspecified timer"]
    pub const fn partial_tsf_no_preference(self) -> bool {
        self.0[5] & 1 != 0
    }

    /// ASAP Capable bit.
    #[must_use = "retain the peer capability declaration"]
    pub const fn asap_capable(self) -> bool {
        self.0[5] & 2 != 0
    }

    /// ASAP bit.
    #[must_use = "retain the requested scheduling mode"]
    pub const fn asap(self) -> bool {
        self.0[5] & 4 != 0
    }

    /// Raw FTMs per Burst field; zero may denote no preference.
    #[must_use = "retain the requested count"]
    pub const fn ftms_per_burst(self) -> u8 {
        self.0[5] >> 3
    }

    /// Combined Format and Bandwidth code.
    #[must_use = "retain the original format and bandwidth code"]
    pub const fn format_bandwidth(self) -> u8 {
        self.0[6] >> 2
    }

    /// Raw Burst Period in units of 100 ms; meaningful for multiple bursts.
    #[must_use = "interpret the period in its exchange context"]
    pub const fn burst_period_100ms(self) -> u16 {
        u16::from_le_bytes([self.0[7], self.0[8]])
    }
}

/// Classic request trigger, excluding reserved values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trigger {
    /// Stop the ongoing exchange.
    Stop,
    /// Start or continue an exchange.
    StartOrContinue,
}

impl Trigger {
    /// Original request trigger octet.
    #[must_use = "retain the trigger operation"]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Stop => 0,
            Self::StartOrContinue => 1,
        }
    }

    /// Decode a defined trigger; preserve reserved bytes through the request.
    #[must_use = "reject reserved triggers before use"]
    pub const fn from_wire(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Stop),
            1 => Some(Self::StartOrContinue),
            _ => None,
        }
    }
}

fn action_body<const N: usize>(
    frame: Frame<'_>,
    action: management::Action,
) -> Result<(Header, &[u8; N], &[u8]), Error> {
    let header = Header::parse(frame).map_err(|_| Error::Header)?;
    if header.control.subtype() != 13 || header.control.protected() {
        return Err(Error::Header);
    }
    let (fixed, elements) = frame
        .body()
        .split_first_chunk::<N>()
        .ok_or(Error::Truncated)?;
    if fixed.first() != Some(&action.category) || fixed.get(1) != Some(&action.code) {
        return Err(Error::Action);
    }
    Ok((header, fixed, elements))
}

/// Borrowed classic FTM request, including subsequent triggers and stop.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    header: Header,
    fixed: &'a [u8; 3],
    elements: &'a [u8],
}

impl<'a> Request<'a> {
    /// Parse the original clear FTM request without assuming session validity.
    ///
    /// # Errors
    /// Invalid management header, truncated body or wrong action.
    pub fn parse(frame: Frame<'a>) -> Result<Self, Error> {
        let (header, fixed, elements) = action_body(frame, FTM_REQUEST_ACTION)?;
        Ok(Self {
            header,
            fixed,
            elements,
        })
    }

    /// Original address roles and management header.
    #[must_use = "verify the request addresses"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// Original fixed request bytes, including reserved trigger values.
    #[must_use = "retain the original fixed body"]
    pub const fn fixed(self) -> &'a [u8; 3] {
        self.fixed
    }

    /// Defined trigger operation, or none for a reserved encoding.
    #[must_use = "validate the trigger before acting"]
    pub const fn trigger(self) -> Option<Trigger> {
        Trigger::from_wire(self.fixed[2])
    }

    /// Original optional element bytes.
    #[must_use = "retain the original optional elements"]
    pub const fn element_bytes(self) -> &'a [u8] {
        self.elements
    }

    /// Validate the complete IE stream and find its unique parameters.
    ///
    /// # Errors
    /// Malformed element, invalid parameter length, or duplicate parameters.
    pub fn parameters(self) -> Result<Option<Parameters>, ParametersError> {
        Parameters::find(Elements::new(self.elements))
    }
}

/// Failure to encode a classic FTM request body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestWriteError {
    /// Malformed or ambiguous information-element stream.
    Elements(ParametersError),
    /// Destination is too short.
    BufferTooShort,
}

/// Encode a request body into caller storage, preserving optional elements.
/// Session policy determines whether parameters must be present or absent.
///
/// # Errors
/// Malformed or duplicate parameters, or insufficient destination.
pub fn write_request<'a>(
    trigger: Trigger,
    elements: &[u8],
    destination: &'a mut [u8],
) -> Result<&'a mut [u8], RequestWriteError> {
    Parameters::find(Elements::new(elements)).map_err(RequestWriteError::Elements)?;
    let len = elements
        .len()
        .checked_add(3)
        .ok_or(RequestWriteError::BufferTooShort)?;
    let (output, _) = destination
        .split_at_mut_checked(len)
        .ok_or(RequestWriteError::BufferTooShort)?;
    let (fixed, tail) = output
        .split_first_chunk_mut::<3>()
        .ok_or(RequestWriteError::BufferTooShort)?;
    *fixed = [
        FTM_REQUEST_ACTION.category,
        FTM_REQUEST_ACTION.code,
        trigger.to_wire(),
    ];
    tail.copy_from_slice(elements);
    Ok(output)
}

/// A length-checked classic public FTM response, retaining the entire
/// body and original address roles. FCS must already be stripped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ftm<'a> {
    header: Header,
    fixed: &'a [u8; FIXED_LEN],
    elements: &'a [u8],
}

impl<'a> Ftm<'a> {
    /// Parse the original clear FTM management frame. This checks syntax
    /// only; caller owns RX admission and exact session correlation.
    /// # Errors
    /// Invalid management header, protected/non-Action frame, wrong category
    /// or action, or truncated fixed fields.
    pub fn parse(frame: Frame<'a>) -> Result<Self, Error> {
        let (header, fixed, elements) = action_body(frame, FTM_ACTION)?;
        Ok(Self {
            header,
            fixed,
            elements,
        })
    }

    /// Original validated management header and address roles.
    #[must_use = "check the exact original peer and receiver"]
    pub const fn header(self) -> Header {
        self.header
    }

    /// All original fixed bytes, including reserved fields when no follow-up.
    #[must_use = "retain the original fixed body for diagnostics"]
    pub const fn fixed(self) -> &'a [u8; FIXED_LEN] {
        self.fixed
    }

    /// Token of the current FTM exchange; zero indicates that no later
    /// follow-up is expected for this frame.
    #[must_use = "do not use this token for the previous measurement"]
    pub const fn dialog(self) -> Option<NonZeroU8> {
        NonZeroU8::new(self.fixed[2])
    }

    /// The peer report is absent when the follow-up token is zero.
    /// Reserved timestamp/error bytes remain available through `fixed`.
    #[must_use = "correlate feedback with the previous exchange"]
    pub const fn feedback(self) -> Option<FollowUp> {
        let Some(token) = NonZeroU8::new(self.fixed[3]) else {
            return None;
        };
        let fixed = self.fixed;
        Some(FollowUp {
            token,
            tod: ReportedTimestamp {
                bytes: [fixed[4], fixed[5], fixed[6], fixed[7], fixed[8], fixed[9]],
                error: ErrorField::from_wire([fixed[16], fixed[17]], ErrorKind::Tod),
            },
            toa: ReportedTimestamp {
                bytes: [
                    fixed[10], fixed[11], fixed[12], fixed[13], fixed[14], fixed[15],
                ],
                error: ErrorField::from_wire([fixed[18], fixed[19]], ErrorKind::Toa),
            },
        })
    }

    /// Original variable element bytes, including any malformed tail.
    #[must_use = "retain original optional feedback elements"]
    pub const fn element_bytes(self) -> &'a [u8] {
        self.elements
    }

    /// Validate the complete IE stream and find its unique parameters.
    ///
    /// # Errors
    /// Malformed element, invalid parameter length, or duplicate parameters.
    pub fn parameters(self) -> Result<Option<Parameters>, ParametersError> {
        Parameters::find(self.elements())
    }

    /// Checked borrowed iteration over optional information elements.
    #[must_use = "inspect the original optional information elements"]
    pub const fn elements(self) -> Elements<'a> {
        Elements::new(self.elements)
    }
}
