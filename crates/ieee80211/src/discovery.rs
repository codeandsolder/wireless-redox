// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed beacon/probe-response observations, independent of association.
//! Advertised capabilities and information elements are not authentication.

use crate::{
    element::{ElementError, ElementId, Elements},
    frame::Frame,
    management::Header,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Beacon,
    ProbeResponse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ssid<'a> {
    Missing,
    Hidden,
    Named(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidFrame,
    InvalidAddress,
    Truncated,
    InvalidSsid,
    DuplicateSsid,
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
    pub kind: Kind,
    pub bssid: [u8; 6],
    pub transmitter: [u8; 6],
    pub receiver: [u8; 6],
    pub timestamp: u64,
    pub interval_tu: u16,
    pub capability: u16,
    pub ssid: Ssid<'a>,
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
