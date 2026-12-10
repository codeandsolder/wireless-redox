// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed beacon/probe-response observations, independent of association.
//! Advertised capabilities and information elements are not authentication.

pub mod mbssid;

use crate::{
    element::{ElementError, ElementId, Elements},
    frame::Frame,
    management::Header,
};

/// Management subtype used to advertise a BSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// Periodically transmitted beacon.
    Beacon,
    /// Response to a probe request.
    ProbeResponse,
}

/// SSID presentation in the received information elements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ssid<'a> {
    /// No SSID information element was present.
    Missing,
    /// SSID element contains a hidden network representation.
    Hidden,
    /// Non-hidden SSID, borrowed as arbitrary octets.
    Named(&'a [u8]),
}

/// Failure to decode a BSS advertisement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not a supported beacon or probe response.
    InvalidFrame,
    /// Management address roles are invalid.
    InvalidAddress,
    /// Fixed advertisement fields are truncated.
    Truncated,
    /// SSID exceeds the permitted length.
    InvalidSsid,
    /// More than one SSID element was present.
    DuplicateSsid,
    /// Malformed information-element stream.
    Element(ElementError),
}

impl From<ElementError> for Error {
    fn from(error: ElementError) -> Self {
        Self::Element(error)
    }
}

/// An observed BSS frame and its exact transmitted IE stream.
///
/// Keep the transmitted IE stream alongside its interpreted fixed
/// fields. The BSS cache may later derive nontransmitted/MLO profiles
/// from the retained elements; this is only the actual observed frame.
#[derive(Clone, Copy, Debug)]
pub struct Observation<'a> {
    /// Advertisement subtype.
    pub kind: Kind,
    /// Advertised BSS identifier.
    pub bssid: [u8; 6],
    /// Transmitting station address.
    pub transmitter: [u8; 6],
    /// Receiving station or group address.
    pub receiver: [u8; 6],
    /// TSF timestamp from the advertisement.
    pub timestamp: u64,
    /// Beacon interval in time units of 1024 microseconds.
    pub interval_tu: u16,
    /// Raw capability information field.
    pub capability: u16,
    /// Decoded SSID presentation.
    pub ssid: Ssid<'a>,
    /// Original information-element bytes after the fixed fields.
    pub ies: &'a [u8],
}

impl<'a> Observation<'a> {
    /// Parse only an unfragmented, clear beacon or probe response.
    /// No peer, key, or associated BSSID is needed for discovery.
    ///
    /// # Errors
    /// Malformed frame, invalid source/BSSID, truncated IE or ambiguous SSID.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::parse(bytes).map_err(|_| Error::InvalidFrame)?;
        let header = Header::parse(frame).map_err(|_| Error::InvalidFrame)?;
        let kind = match header.control.subtype() {
            8 => Kind::Beacon,
            5 => Kind::ProbeResponse,
            _ => return Err(Error::InvalidFrame),
        };
        if header.control.protected() {
            return Err(Error::InvalidFrame);
        }
        let bssid = header.addresses.bssid.ok_or(Error::InvalidAddress)?;
        let transmitter = header.addresses.transmitter;
        if bssid[0] & 1 != 0 || transmitter[0] & 1 != 0 || bssid == [0; 6] || transmitter == [0; 6]
        {
            return Err(Error::InvalidAddress);
        }
        let (fixed, ies) = frame
            .body()
            .split_first_chunk::<12>()
            .ok_or(Error::Truncated)?;
        let [t0, t1, t2, t3, t4, t5, t6, t7, i0, i1, c0, c1] = *fixed;
        let ssid = parse_ssid(ies)?;
        Ok(Self {
            kind,
            bssid,
            transmitter,
            receiver: header.addresses.receiver,
            timestamp: u64::from_le_bytes([t0, t1, t2, t3, t4, t5, t6, t7]),
            interval_tu: u16::from_le_bytes([i0, i1]),
            capability: u16::from_le_bytes([c0, c1]),
            ssid,
            ies,
        })
    }
}

/// Decode the unique SSID in a checked advertisement IE stream.
///
/// # Errors
/// Malformed IE geometry, duplicate SSID or an oversized SSID.
pub fn parse_ssid(ies: &[u8]) -> Result<Ssid<'_>, Error> {
    let mut ssid = Ssid::Missing;
    for element in Elements::new(ies) {
        let element = element?;
        if element.id == ElementId::Standard(0) {
            if ssid != Ssid::Missing {
                return Err(Error::DuplicateSsid);
            }
            if element.payload.len() > 32 {
                return Err(Error::InvalidSsid);
            }
            ssid = if element.payload.iter().all(|&b| b == 0) {
                Ssid::Hidden
            } else {
                Ssid::Named(element.payload)
            };
        }
    }
    Ok(ssid)
}
