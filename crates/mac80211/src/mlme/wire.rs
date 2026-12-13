// SPDX-License-Identifier: GPL-2.0-only
// Reference: OpenWrt backports 7.2 net/mac80211/mlme.c, util.c,
// include/linux/ieee80211.h and ieee80211-eht.h.
//! Checked management exchange wire layouts. The frame owner remains external.

use core::num::NonZeroU16;
use wireless_ieee80211::element::{ElementId, Elements, write_element};

use super::policy::{self, Algorithm};

/// Invalid or incomplete wire input/output.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Fixed field, element, or declared extent is truncated.
    Truncated,
    /// Invalid or duplicate singleton information element.
    Element,
    /// Caller-provided destination is too short.
    Capacity,
    /// Non-basic or malformed multi-link profile.
    MultiLink,
}

/// Checked authentication fields and original algorithm-specific payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Auth<'a> {
    /// Authentication algorithm.
    pub algorithm: Algorithm,
    /// Transaction sequence.
    pub transaction: u16,
    /// Original status.
    pub status: u16,
    /// Algorithm-specific data, deliberately not interpreted as generic IEs.
    pub data: &'a [u8],
}

impl<'a> Auth<'a> {
    /// Parse the fixed authentication body; the cryptographic owner handles
    /// the trailing data. 802.1X includes a checked encapsulation extent.
    ///
    /// # Errors
    /// Truncated fixed fields or encapsulated EAPOL.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let (fixed, data) = body.split_first_chunk::<6>().ok_or(Error::Truncated)?;
        let result = Self {
            algorithm: Algorithm::from_wire(u16::from_le_bytes([fixed[0], fixed[1]])),
            transaction: u16::from_le_bytes([fixed[2], fixed[3]]),
            status: u16::from_le_bytes([fixed[4], fixed[5]]),
            data,
        };
        result.encapsulated()?;
        Ok(result)
    }

    /// Whether the original extra data already supplies a Multi-Link element.
    #[must_use = "preserve the existing negotiated Multi-Link element"]
    pub fn has_multi_link(self) -> bool {
        has_multi_link(self.data)
    }

    /// Encapsulated EAPOL length for 802.1X; zero for other algorithms.
    ///
    /// # Errors
    /// Declared encapsulation extends beyond the body.
    pub fn encapsulated(self) -> Result<u16, Error> {
        if self.algorithm != Algorithm::IEEE8021X {
            return Ok(0);
        }
        let (length, rest) = self.data.split_first_chunk::<2>().ok_or(Error::Truncated)?;
        let length = u16::from_le_bytes(*length);
        if rest.len() < usize::from(length) {
            return Err(Error::Truncated);
        }
        Ok(length)
    }

    /// Write authentication body directly into caller-owned management frame.
    ///
    /// # Errors
    /// Destination too short or invalid 802.1X encapsulation.
    pub fn write(self, dst: &mut [u8]) -> Result<&mut [u8], Error> {
        self.encapsulated()?;
        let (fixed, rest) = dst.split_first_chunk_mut::<6>().ok_or(Error::Capacity)?;
        let (data, _) = rest
            .split_at_mut_checked(self.data.len())
            .ok_or(Error::Capacity)?;
        let a = self.algorithm.wire().to_le_bytes();
        let t = self.transaction.to_le_bytes();
        let s = self.status.to_le_bytes();
        *fixed = [a[0], a[1], t[0], t[1], s[0], s[1]];
        data.copy_from_slice(self.data);
        dst.get_mut(..6 + self.data.len()).ok_or(Error::Capacity)
    }
}

/// Whether a checked IE stream supplies a Multi-Link element.
#[must_use = "preserve the original negotiated Multi-Link element"]
pub fn has_multi_link(ies: &[u8]) -> bool {
    Elements::new(ies)
        .map_while(Result::ok)
        .any(|ie| ie.id == ElementId::Extension(107))
}

/// Association request's fixed fields, plus the already negotiated/configured
/// IE stream (including MLO profiles, security and PHY capabilities).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssocRequest<'a> {
    /// Requested capabilities.
    pub capability: u16,
    /// Listen interval, in beacon intervals.
    pub listen_interval: u16,
    /// Prior AP for reassociation, absent for ordinary association.
    pub previous_ap: Option<[u8; 6]>,
    /// Complete request IEs, in wire order.
    pub ies: &'a [u8],
}

impl AssocRequest<'_> {
    /// Write the fixed fields and checked IE stream directly into the frame.
    ///
    /// # Errors
    /// Invalid IE geometry or insufficient output capacity.
    pub fn write(self, dst: &mut [u8]) -> Result<&mut [u8], Error> {
        for ie in Elements::new(self.ies) {
            ie.map_err(|_| Error::Element)?;
        }
        let fixed_len = if self.previous_ap.is_some() { 10 } else { 4 };
        let (fixed, rest) = dst.split_at_mut_checked(fixed_len).ok_or(Error::Capacity)?;
        let (ies, _) = rest
            .split_at_mut_checked(self.ies.len())
            .ok_or(Error::Capacity)?;
        fixed[..2].copy_from_slice(&self.capability.to_le_bytes());
        fixed[2..4].copy_from_slice(&self.listen_interval.to_le_bytes());
        if let Some(previous) = self.previous_ap {
            fixed[4..].copy_from_slice(&previous);
        }
        ies.copy_from_slice(self.ies);
        dst.get_mut(..fixed_len + self.ies.len())
            .ok_or(Error::Capacity)
    }
}

/// Checked association response with its original borrowed information
/// elements. AID zero/out of range does not enable power-save.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssocResponse<'a> {
    /// Capability information.
    pub capability: u16,
    /// Original status.
    pub status: u16,
    /// Valid AID, if present.
    pub aid: Option<NonZeroU16>,
    /// Temporary rejection comeback interval, in TUs.
    pub comeback: Option<u32>,
    /// Original IE stream for capability/notification consumers.
    pub ies: &'a [u8],
}

impl<'a> AssocResponse<'a> {
    /// Parse the ordinary (non-S1G) association/reassociation response.
    ///
    /// # Errors
    /// Truncated fields, malformed IEs or duplicate singleton fields.
    pub fn parse(body: &'a [u8]) -> Result<Self, Error> {
        let (fixed, ies) = body.split_first_chunk::<6>().ok_or(Error::Truncated)?;
        let mut aid = u16::from_le_bytes([fixed[4], fixed[5]]);
        let mut aid_override = false;
        let mut comeback = None;
        let mut timeout_seen = false;
        for ie in Elements::new(ies) {
            let ie = ie.map_err(|_| Error::Element)?;
            match ie.id {
                ElementId::Standard(56) => {
                    let [kind, a, b, c, d] =
                        *ie.payload.first_chunk::<5>().ok_or(Error::Element)?;
                    if timeout_seen || ie.payload.len() != 5 {
                        return Err(Error::Element);
                    }
                    timeout_seen = true;
                    if kind == 3 {
                        comeback = Some(u32::from_le_bytes([a, b, c, d]));
                    }
                }
                ElementId::Standard(211) => {
                    if aid_override || ie.payload.len() != 5 {
                        return Err(Error::Element);
                    }
                    aid = u16::from_le_bytes(*ie.payload.first_chunk::<2>().ok_or(Error::Element)?);
                    aid_override = true;
                }
                _ => {}
            }
        }
        Ok(Self {
            capability: u16::from_le_bytes([fixed[0], fixed[1]]),
            status: u16::from_le_bytes([fixed[2], fixed[3]]),
            aid: policy::aid(aid),
            comeback,
            ies,
        })
    }
}

/// Write a standard management header with normalized logical station and
/// peer addresses. The kernel link adapter translates MLD addresses into
/// actual link addresses before protection/transmission.
///
/// # Errors
/// Insufficient header storage or invalid management subtype.
pub fn write_header(
    dst: &mut [u8],
    subtype: u8,
    station: [u8; 6],
    peer: [u8; 6],
) -> Result<&mut [u8], Error> {
    if subtype > 15 {
        return Err(Error::Element);
    }
    let header = dst.get_mut(..24).ok_or(Error::Capacity)?;
    header.fill(0);
    header[0] = subtype << 4;
    header[4..10].copy_from_slice(&peer);
    header[10..16].copy_from_slice(&station);
    header[16..22].copy_from_slice(&peer);
    Ok(header)
}

/// Parse the fixed deauthentication/disassociation reason code.
///
/// # Errors
/// Truncated reason code.
pub fn reason(body: &[u8]) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        *body.first_chunk::<2>().ok_or(Error::Truncated)?,
    ))
}

/// Management termination subtype.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisconnectKind {
    /// Disassociation (association state only).
    Disassociation,
    /// Deauthentication.
    Deauthentication,
}

impl DisconnectKind {
    /// On-air management subtype.
    #[must_use = "encode the exact termination subtype"]
    pub const fn subtype(self) -> u8 {
        match self {
            Self::Disassociation => 10,
            Self::Deauthentication => 12,
        }
    }
}

/// Construct a complete plaintext authentication frame.
///
/// Like Linux, append a Basic MLE with the local MLD address when the
/// supplied extra data does not already contain one. Shared-key
/// encryption and actual-link address translation are separate operations.
///
/// # Errors
/// Invalid authentication extent or insufficient frame storage.
pub fn auth_frame<'a>(
    target: &super::topology::Target,
    auth: Auth<'_>,
    dst: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    auth_frame_parts(target, auth, &[], dst)
}

/// Exact allocation extent of a complete authentication frame.
/// # Errors
/// Invalid authentication data or unrepresentable extent.
pub fn auth_frame_length(
    target: &super::topology::Target,
    auth: Auth<'_>,
    ies: &[u8],
) -> Result<usize, Error> {
    auth.encapsulated()?;
    let append = target.mld() && !auth.has_multi_link() && !has_multi_link(ies);
    30usize
        .checked_add(auth.data.len())
        .and_then(|n| n.checked_add(ies.len()))
        .and_then(|n| n.checked_add(if append { 12 } else { 0 }))
        .ok_or(Error::Capacity)
}

/// Construct authentication directly from separate original data and IEs.
///
/// The input portions are copied once, into the final frame owner. A
/// supplied Multi-Link element is preserved; otherwise append a Basic MLE.
/// # Errors
/// Invalid authentication extent or insufficient frame storage.
pub fn auth_frame_parts<'a>(
    target: &super::topology::Target,
    auth: Auth<'_>,
    ies: &[u8],
    dst: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    let append = target.mld() && !auth.has_multi_link() && !has_multi_link(ies);
    let length = auth_frame_length(target, auth, ies)?;
    let frame = dst.get_mut(..length).ok_or(Error::Capacity)?;
    let (header, body) = frame.split_at_mut(24);
    let used = auth.write(body)?.len();
    body[used..used + ies.len()].copy_from_slice(ies);
    if append {
        let mle = &mut body[used + ies.len()..];
        let mut payload = [0, 0, 7, 0, 0, 0, 0, 0, 0];
        payload[3..].copy_from_slice(&target.local().bytes());
        write_element(ElementId::Extension(107), &payload, mle).map_err(|_| Error::Capacity)?;
    }
    write_header(header, 11, target.local().bytes(), target.peer().bytes())?;
    Ok(frame)
}

/// Construct an association/reassociation frame with caller-negotiated IEs.
///
/// # Errors
/// Invalid IE stream or insufficient frame storage.
pub fn association_frame<'a>(
    target: &super::topology::Target,
    request: AssocRequest<'_>,
    dst: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    let (header, body) = dst.split_at_mut_checked(24).ok_or(Error::Capacity)?;
    let used = request.write(body)?.len();
    write_header(
        header,
        if request.previous_ap.is_some() { 2 } else { 0 },
        target.local().bytes(),
        target.peer().bytes(),
    )?;
    dst.get_mut(..24 + used).ok_or(Error::Capacity)
}

/// Construct a plaintext termination frame before PMF processing.
///
/// # Errors
/// Insufficient frame storage.
pub fn disconnect_frame<'a>(
    target: &super::topology::Target,
    kind: DisconnectKind,
    reason_code: u16,
    dst: &'a mut [u8],
) -> Result<&'a mut [u8], Error> {
    let frame = dst.get_mut(..26).ok_or(Error::Capacity)?;
    write_header(
        frame,
        kind.subtype(),
        target.local().bytes(),
        target.peer().bytes(),
    )?;
    frame[24..26].copy_from_slice(&reason_code.to_le_bytes());
    Ok(frame)
}
