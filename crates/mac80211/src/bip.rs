// SPDX-License-Identifier: GPL-2.0-only
// BIP framing follows Linux net/mac80211/{wpa,aes_cmac,aes_gmac}.c.
// Copyright 2008, Jouni Malinen <j@w1.fi>
// Copyright 2015, Qualcomm Atheros, Inc.
// Copyright (C) 2020 Intel Corporation
//! Native broadcast integrity protection (IGTK and BIGTK).
//! AES is a kernel crypto service; this module owns the exact authenticated
//! byte stream, key lifetime, IPN allocation and replay commit.

use crate::{
    rx_fragments::PacketNumber,
    rx_security::{self, BipAlgorithm, BipKeys, Identity, Proof, Scope, Traffic},
};
use wireless_ieee80211::{
    frame::Frame,
    management::{Header, Kind},
};

const MMIE: u8 = 76;
const ZERO: [u8; 16] = [0; 16];
const HEADER: usize = 24;

/// Invalid broadcast-integrity frame, key or authentication evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Frame is not an eligible unprotected group management frame.
    Frame,
    /// Key scope, transmitter or BSSID does not match the live link.
    WrongScope,
    /// No live key matches the MMIE's key ID and protection class.
    WrongKey,
    /// Required management MIC information element is absent or invalid.
    MissingMmie,
    /// More than one live key and MIC layout matches the frame.
    AmbiguousMmie,
    /// Output cannot hold the complete protected frame and MMIE.
    ShortBuffer,
    /// Crypto provider failed or the received MIC did not match.
    Authentication,
    /// Key lifetime or replay admission rejected the operation.
    Key(rx_security::Error),
}

impl From<rx_security::Error> for Error {
    fn from(error: rx_security::Error) -> Self {
        Self::Key(error)
    }
}

/// The adapter binds this identity to a live link (and the correct local
/// or remote transmitter); a matching MAC address alone is insufficient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Live group security scope, including the link incarnation.
    pub scope: Scope,
    /// Actual transmitting MAC address for the management frame.
    pub transmitter: [u8; 6],
    /// BSSID expected in the original management header.
    pub bssid: [u8; 6],
}

/// Management integrity key class and corresponding key-index range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Robust group management using IGTK indices 4 and 5.
    Integrity,
    /// Beacon protection using BIGTK indices 6 and 7.
    Beacon,
}

impl Class {
    const fn accepts(self, index: u8) -> bool {
        match self {
            Self::Integrity => index >= 4 && index <= 5,
            Self::Beacon => index >= 6 && index <= 7,
        }
    }
    const fn minimum_body(self) -> usize {
        match self {
            Self::Integrity => 2,
            Self::Beacon => 12,
        }
    }
}

fn classify(bytes: &[u8], binding: Binding) -> Result<Class, Error> {
    let frame = Frame::parse(bytes).map_err(|_| Error::Frame)?;
    let header = Header::parse(frame).map_err(|_| Error::Frame)?;
    let addresses = header.addresses;
    if header.control.protected() || header.control.order() || !header.group() {
        return Err(Error::Frame);
    }
    if !matches!(binding.scope, Scope::Group { .. })
        || addresses.transmitter != binding.transmitter
        || addresses.bssid != Some(binding.bssid)
    {
        return Err(Error::WrongScope);
    }
    let kind = header.kind(frame.body()).map_err(|_| Error::Frame)?;
    let class = match kind {
        Kind::Beacon => Class::Beacon,
        kind if kind.robust() && !kind.group_privacy() => Class::Integrity,
        _ => return Err(Error::Frame),
    };
    if frame.body().len() < class.minimum_body() {
        return Err(Error::Frame);
    }
    Ok(class)
}

/// MMIE at the exact end of a complete management frame without FCS.
#[derive(Clone, Copy, Debug)]
pub struct Mmie<'a> {
    /// Integrity key ID from the terminal MMIE.
    pub index: u8,
    /// Received 48-bit integrity packet number in host order.
    pub ipn: PacketNumber,
    /// Transmitted MIC bytes of the selected algorithm's exact length.
    pub mic: &'a [u8],
    start: usize,
}

fn parse_mmie(bytes: &[u8], class: Class, mic_bytes: usize) -> Option<Mmie<'_>> {
    let start = bytes.len().checked_sub(10 + mic_bytes)?;
    if start < HEADER + class.minimum_body() {
        return None;
    }
    let mmie = bytes.get(start..)?;
    let [id, len, k0, k1, n0, n1, n2, n3, n4, n5] = *mmie.first_chunk::<10>()?;
    let index = u8::try_from(u16::from_le_bytes([k0, k1])).ok()?;
    if id != MMIE || usize::from(len) != 8 + mic_bytes || !class.accepts(index) {
        return None;
    }
    Some(Mmie {
        index,
        ipn: PacketNumber::new(u64::from_le_bytes([n0, n1, n2, n3, n4, n5, 0, 0]))?,
        mic: mmie.get(10..)?,
        start,
    })
}

/// Exact AES-CMAC or GMAC authenticated input. No frame copying is needed.
/// The timestamp (beacon only) and MIC field are authenticated as zeros.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    /// Masked frame control followed by addresses 1, 2 and 3.
    pub aad: [u8; 20],
    /// Transmitter and big-endian IPN for GMAC; absent for CMAC.
    pub nonce: Option<[u8; 12]>,
    /// Eight zero timestamp bytes for beacons, otherwise an empty span.
    pub timestamp: &'static [u8],
    /// Body excluding any substituted timestamp and the MIC itself.
    pub body: &'a [u8],
    /// Zero bytes replacing the MIC during authentication.
    pub zero_mic: &'static [u8],
}

impl Input<'_> {
    /// Ordered authenticated byte spans, excluding the GMAC nonce.
    #[must_use = "submit these four spans in order to the crypto provider"]
    pub const fn spans(&self) -> [&[u8]; 4] {
        [&self.aad, self.timestamp, self.body, self.zero_mic]
    }
}

fn input<'a>(
    bytes: &'a [u8],
    class: Class,
    algorithm: BipAlgorithm,
    mmie: Mmie<'_>,
) -> Result<Input<'a>, Error> {
    let header = bytes.first_chunk::<HEADER>().ok_or(Error::Frame)?;
    let mut aad = [0; 20];
    aad[..2].copy_from_slice(&(u16::from_le_bytes([header[0], header[1]]) & !0x3800).to_le_bytes());
    aad[2..].copy_from_slice(&header[4..22]);
    let nonce = if algorithm.gmac() {
        let mut nonce = [0; 12];
        nonce[..6].copy_from_slice(&header[10..16]);
        nonce[6..].copy_from_slice(&mmie.ipn.get().to_be_bytes()[2..]);
        Some(nonce)
    } else {
        None
    };
    let (timestamp, start) = if class == Class::Beacon {
        (&ZERO[..8], HEADER + 8)
    } else {
        (&ZERO[..0], HEADER)
    };
    Ok(Input {
        aad,
        nonce,
        timestamp,
        body: bytes.get(start..mmie.start + 10).ok_or(Error::Frame)?,
        zero_mic: &ZERO[..algorithm.mic_bytes()],
    })
}

/// Trusted synchronous crypto service.
///
/// A prepared key owner can carry a kernel CMAC or GMAC transform. GMAC authenticates the spans as AAD with
/// no plaintext, using the supplied 96-bit nonce; return the full 16-byte tag.
pub trait Crypto<K> {
    /// Provider-specific failure type; any error rejects authentication.
    type Error;
    /// # Errors
    /// A failed cryptographic operation never authenticates the packet.
    fn tag(
        &mut self,
        algorithm: BipAlgorithm,
        key: &K,
        input: Input<'_>,
    ) -> Result<[u8; 16], Self::Error>;
}

/// Verify a complete frame and commit the exact IPN only after MIC success.
/// The returned frame excludes the MMIE but retains the original MAC header.
/// # Errors
/// Invalid group frame, absent/stale key, replay, malformed MMIE or crypto
/// failure. No replay floor is advanced on rejection.
pub fn verify<'a, K>(
    keys: &mut BipKeys<K>,
    binding: Binding,
    bytes: &'a [u8],
    crypto: &mut impl Crypto<K>,
) -> Result<(&'a [u8], Proof), Error> {
    if keys.scope() != binding.scope || !keys.receive_only() {
        return Err(Error::WrongScope);
    }
    let class = classify(bytes, binding)?;
    let mut found = None;
    for width in [8, 16] {
        let Some(mmie) = parse_mmie(bytes, class, width) else {
            continue;
        };
        let Some(epoch) = keys.epoch(mmie.index) else {
            continue;
        };
        if epoch.algorithm().mic_bytes() != width {
            continue;
        }
        if found.is_some() {
            return Err(Error::AmbiguousMmie);
        }
        found = Some((mmie, epoch));
    }
    let (mmie, epoch) = found.ok_or(Error::MissingMmie)?;
    let identity = epoch.identity();
    let ticket = keys.preflight(identity, Traffic::Management, &[mmie.ipn])?;
    let expected = crypto
        .tag(
            epoch.algorithm(),
            keys.material(identity)?,
            input(bytes, class, epoch.algorithm(), mmie)?,
        )
        .map_err(|_| Error::Authentication)?;
    let difference = mmie
        .mic
        .iter()
        .zip(expected)
        .fold(0u8, |diff, (a, b)| diff | (a ^ b));
    if difference != 0 {
        return Err(Error::Authentication);
    }
    let proof = keys.commit_authenticated(ticket)?;
    Ok((&bytes[..mmie.start], proof))
}

/// Append and authenticate an MMIE in caller-owned tailroom.
///
/// IPN is burned even if the crypto service fails. The frame must not be published until
/// this function succeeds; no firmware IPN generator may share this key.
/// # Errors
/// Wrong direction/link/class, invalid frame, insufficient tailroom,
/// exhausted IPN or failed authentication.
pub fn protect<K>(
    keys: &mut BipKeys<K>,
    binding: Binding,
    identity: Identity,
    buffer: &mut [u8],
    frame_bytes: usize,
    crypto: &mut impl Crypto<K>,
) -> Result<usize, Error> {
    if keys.scope() != binding.scope || keys.receive_only() {
        return Err(Error::WrongScope);
    }
    let class = classify(
        buffer.get(..frame_bytes).ok_or(Error::ShortBuffer)?,
        binding,
    )?;
    let epoch = keys
        .epoch(identity.index)
        .filter(|epoch| epoch.identity() == identity)
        .ok_or(Error::WrongKey)?;
    if !class.accepts(identity.index) {
        return Err(Error::WrongKey);
    }
    let algorithm = epoch.algorithm();
    let mic_bytes = algorithm.mic_bytes();
    let total = frame_bytes
        .checked_add(10 + mic_bytes)
        .ok_or(Error::ShortBuffer)?;
    let out = buffer.get_mut(..total).ok_or(Error::ShortBuffer)?;
    let number = keys.reserve_ipn(identity)?;
    let mmie = &mut out[frame_bytes..];
    mmie.fill(0);
    mmie[0] = MMIE;
    mmie[1] = if mic_bytes == 8 { 16 } else { 24 };
    mmie[2..4].copy_from_slice(&u16::from(identity.index).to_le_bytes());
    mmie[4..10].copy_from_slice(&number.get().to_le_bytes()[..6]);
    let parsed = parse_mmie(out, class, mic_bytes).ok_or(Error::Frame)?;
    let Ok(tag) = crypto.tag(
        algorithm,
        keys.material(identity)?,
        input(out, class, algorithm, parsed)?,
    ) else {
        out[frame_bytes..].fill(0);
        return Err(Error::Authentication);
    };
    out[frame_bytes + 10..].copy_from_slice(&tag[..mic_bytes]);
    Ok(total)
}
