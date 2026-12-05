// SPDX-License-Identifier: GPL-2.0-only
//! CCMP/GCMP authenticated header and nonce formation.
//!
//! Derived from Linux net/mac80211/wpa.c in the pinned wireless backports.

use crate::rx_fragments::PacketNumber;
use crate::rx_security::Algorithm;
use wireless_ieee80211::frame::{Frame, FrameType};

/// Kernel AEAD IV format, including CCM's L field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Nonce {
    /// Linux CCM IV: L-1, nonce and two reserved length octets.
    Ccm([u8; 16]),
    /// Standard 96-bit GCM nonce.
    Gcm([u8; 12]),
}

impl Nonce {
    /// Borrow the exact IV expected by the crypto transform.
    #[must_use = "pass the exact nonce to the selected transform"]
    pub const fn bytes(&self) -> &[u8] {
        match self {
            Self::Ccm(bytes) => bytes,
            Self::Gcm(bytes) => bytes,
        }
    }
}

/// Authenticated header and packet nonce, excluding the CCM length prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Input {
    aad: [u8; 30],
    len: usize,
    /// Algorithm-specific nonce.
    pub nonce: Nonce,
}

impl Input {
    /// Borrow the exact associated data passed to the crypto provider.
    #[must_use = "authenticate the complete associated header"]
    pub fn aad(&self) -> &[u8] {
        &self.aad[..self.len]
    }
}

/// Invalid cipher or header geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Invalid;

/// Authentication tag length for each negotiated AEAD cipher.
#[must_use = "reserve the negotiated authentication tag length"]
pub const fn tag_bytes(algorithm: Algorithm) -> Option<usize> {
    match algorithm {
        Algorithm::Tkip => None,
        Algorithm::Ccmp128 => Some(8),
        Algorithm::Ccmp256 | Algorithm::Gcmp128 | Algorithm::Gcmp256 => Some(16),
    }
}

/// Construct authenticated inputs from the original MPDU header.
///
/// For individually addressed management traffic, the link owner can supply
/// the actual link addresses used before MLD address translation. A group
/// management frame or data frame always authenticates its on-wire addresses.
///
/// # Errors
/// Rejects non-AEAD algorithms and unsupported or truncated MAC headers.
pub fn input(
    algorithm: Algorithm,
    frame: Frame<'_>,
    number: PacketNumber,
    spp_amsdu: bool,
    link_addresses: Option<[[u8; 6]; 3]>,
) -> Result<Input, Invalid> {
    let control = frame.control();
    let management = control.frame_type() == FrameType::Management;
    if tag_bytes(algorithm).is_none()
        || !matches!(
            control.frame_type(),
            FrameType::Management | FrameType::Data
        )
        || (management && (control.is_to_ds() || control.is_from_ds()))
    {
        return Err(Invalid);
    }
    let header = frame.header();
    let mut aad = [0; 30];
    let mut fc = u16::from_le_bytes(control.to_wire()) & !0x3800;
    fc |= 0x4000;
    if !management {
        fc &= !0x0070;
    }
    let qos = if control.qos_data() {
        fc &= !0x8000;
        let offset = if control.four_address() { 30 } else { 24 };
        let mask = if spp_amsdu { 0x8f } else { 0x0f };
        *header.get(offset).ok_or(Invalid)? & mask
    } else {
        0
    };
    aad[..2].copy_from_slice(&fc.to_le_bytes());
    if let Some(addresses) = link_addresses.filter(|_| management && header[4] & 1 == 0) {
        for (destination, source) in aad[2..20].as_chunks_mut::<6>().0.iter_mut().zip(addresses) {
            destination.copy_from_slice(&source);
        }
    } else {
        aad[2..20].copy_from_slice(header.get(4..22).ok_or(Invalid)?);
    }
    aad[20] = *header.get(22).ok_or(Invalid)? & 0x0f;
    let mut len = 22;
    if control.four_address() {
        aad[22..28].copy_from_slice(header.get(24..30).ok_or(Invalid)?);
        len += 6;
    }
    if control.qos_data() {
        aad[len] = qos;
        len += 2;
    }
    let mut pn = [0; 12];
    pn[..6].copy_from_slice(&aad[8..14]);
    pn[6..].copy_from_slice(&number.get().to_be_bytes()[2..]);
    let nonce = match algorithm {
        Algorithm::Ccmp128 | Algorithm::Ccmp256 => {
            let mut iv = [0; 16];
            iv[0] = 1;
            iv[1] = qos | (u8::from(management) << 4);
            iv[2..14].copy_from_slice(&pn);
            Nonce::Ccm(iv)
        }
        Algorithm::Gcmp128 | Algorithm::Gcmp256 => Nonce::Gcm(pn),
        Algorithm::Tkip => return Err(Invalid),
    };
    Ok(Input { aad, len, nonce })
}
