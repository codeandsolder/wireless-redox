// SPDX-License-Identifier: GPL-2.0-only
// Receive policy follows net/mac80211/rx.c.
// Copyright (C) 2023 Intel Corporation
//! Native management protection admission.
//!
//! Association policy is independent of installed key availability. A
//! blocked or reprogramming key must never reopen cleartext admission.

use crate::{
    bip::{self, Binding, Crypto},
    rx_fragments::PacketNumber,
    rx_security::{self, Algorithm, BipKeys, Keys, Proof, Scope, Traffic},
};
use wireless_ieee80211::{
    frame::Frame,
    management::{self, Header, Kind},
};

/// Association state selected by the native VIF/peer owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Peer {
    Unknown,
    Known {
        associated: bool,
        pmf: bool,
        pairwise_required: bool,
        beacon_required: bool,
        encrypted_association: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    Clear,
    Bip,
    Encrypted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unprotected {
    Disconnect,
    Beacon,
    Robust,
    ProtectedDual,
    PublicAction,
    GroupPrivacy,
    EncryptedAssociation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Header(management::Error),
    Unprotected(Unprotected),
    BeforeAssociation,
    WrongScope,
    MissingKey,
    InvalidCrypto,
    Authentication,
    Key(rx_security::Error),
    Bip(bip::Error),
}

/// Only these PMF rejections reach the userspace MLME notification path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoticeKind {
    Deauthentication,
    Disassociation,
    Beacon,
}

/// The exact rejected frame, not an accepted management operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Notice<'a> {
    kind: NoticeKind,
    bytes: &'a [u8],
}

impl<'a> Notice<'a> {
    /// Select a notification from the rejection of these exact bytes.
    /// The caller must pass the error returned by the live admission path;
    /// arbitrary crypto or radio failures are not notification evidence.
    #[must_use = "forward only the exact reportable rejected frame"]
    pub fn from_rejection(bytes: &'a [u8], error: Error) -> Option<Self> {
        let frame = Frame::parse(bytes).ok()?;
        let header = Header::parse(frame).ok()?;
        if header.control.protected() {
            return None;
        }
        let kind = match (
            error,
            header.kind(frame.body()).ok()?,
            header.control.subtype(),
        ) {
            (Error::Unprotected(Unprotected::Disconnect), Kind::Disconnect, 12) => {
                NoticeKind::Deauthentication
            }
            (Error::Unprotected(Unprotected::Disconnect), Kind::Disconnect, 10) => {
                NoticeKind::Disassociation
            }
            (Error::Unprotected(Unprotected::Beacon), Kind::Beacon, 8) => NoticeKind::Beacon,
            _ => return None,
        };
        Some(Self { kind, bytes })
    }

    #[must_use = "select the exact nl80211 command"]
    pub const fn kind(self) -> NoticeKind {
        self.kind
    }

    #[must_use = "report the original rejected frame including its MAC header"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

impl From<management::Error> for Error {
    fn from(error: management::Error) -> Self {
        Self::Header(error)
    }
}
impl From<rx_security::Error> for Error {
    fn from(error: rx_security::Error) -> Self {
        Self::Key(error)
    }
}
impl From<bip::Error> for Error {
    fn from(error: bip::Error) -> Self {
        Self::Bip(error)
    }
}

impl Peer {
    const fn associated(self) -> bool {
        matches!(
            self,
            Self::Known {
                associated: true,
                ..
            }
        )
    }
    const fn pmf(self) -> bool {
        matches!(self, Self::Known { pmf: true, .. })
    }
    const fn pairwise_required(self) -> bool {
        matches!(
            self,
            Self::Known {
                pairwise_required: true,
                ..
            }
        )
    }
    const fn beacon_required(self) -> bool {
        matches!(
            self,
            Self::Known {
                beacon_required: true,
                ..
            }
        )
    }
    const fn encrypted_association(self) -> bool {
        matches!(
            self,
            Self::Known {
                encrypted_association: true,
                ..
            }
        )
    }
}

/// Choose the protection path without interpreting an encrypted action
/// category as plaintext. No caller-supplied "decrypted" flag is accepted.
/// # Errors
/// Invalid management geometry, a clear frame requiring protection, or
/// a robust action received before association.
pub fn plan(frame: Frame<'_>, peer: Peer) -> Result<Plan, Error> {
    let header = Header::parse(frame)?;
    if header.control.protected() {
        if matches!(peer, Peer::Unknown) {
            return Err(Error::MissingKey);
        }
        return Ok(Plan::Encrypted);
    }
    let kind = header.kind(frame.body())?;
    if matches!(kind, Kind::Action(_)) && kind.robust() && !peer.associated() {
        return Err(Error::BeforeAssociation);
    }
    if header.group() && (kind.robust() || kind == Kind::Beacon) {
        if kind.group_privacy() && peer.pmf() {
            return Err(Error::Unprotected(Unprotected::GroupPrivacy));
        }
        if !kind.group_privacy() && management::has_mmie(kind, frame.body()) {
            return Ok(Plan::Bip);
        }
        if kind == Kind::Beacon && peer.beacon_required() {
            return Err(Error::Unprotected(Unprotected::Beacon));
        }
        if kind.robust() && peer.pmf() {
            return Err(Error::Unprotected(if kind == Kind::Disconnect {
                Unprotected::Disconnect
            } else {
                Unprotected::Robust
            }));
        }
    }
    if let Kind::Action(action) = kind {
        if action.protected_dual() {
            return Err(Error::Unprotected(Unprotected::ProtectedDual));
        }
        if peer.pmf() && !header.group() && action.public_has_protected_dual() {
            return Err(Error::Unprotected(Unprotected::PublicAction));
        }
    }
    if peer.pmf()
        && !header.group()
        && kind.robust()
        && (kind != Kind::Disconnect || peer.pairwise_required())
    {
        return Err(Error::Unprotected(if kind == Kind::Disconnect {
            Unprotected::Disconnect
        } else {
            Unprotected::Robust
        }));
    }
    if kind == Kind::Association && peer.encrypted_association() {
        return Err(Error::Unprotected(Unprotected::EncryptedAssociation));
    }
    Ok(Plan::Clear)
}

/// A successfully admitted management frame. The body excludes the IV,
/// encryption trailer or MMIE. The original MAC header remains borrowed.
#[derive(Debug)]
pub struct Admitted<'a> {
    pub header: Header,
    pub wire_header: &'a [u8],
    pub body: &'a [u8],
    pub proof: Option<Proof>,
}

/// Exact protected management frame and replay metadata supplied to a
/// synchronous trusted AEAD provider. For MLO, the provider must use the
/// actual link addresses for AAD and nonce computation.
#[derive(Clone, Copy, Debug)]
pub struct EncryptedInput<'a> {
    pub frame: Frame<'a>,
    pub algorithm: Algorithm,
    pub number: PacketNumber,
    pub link_addresses: [[u8; 6]; 3],
}

pub trait Decrypt<K> {
    type Error;
    /// Return authenticated plaintext excluding the extended IV and tag.
    /// It may borrow qualified firmware plaintext or caller-owned scratch.
    /// # Errors
    /// Invalid AEAD tag, unqualified hardware evidence or missing extent.
    fn authenticate<'a>(
        &mut self,
        input: EncryptedInput<'a>,
        key: &K,
        scratch: &'a mut [u8],
    ) -> Result<&'a [u8], Self::Error>;
}

/// Verify a protected management frame with its live PTK/GTK, then commit
/// the separate management replay domain. The provider may not claim
/// authentication solely from the protected frame-control bit.
/// # Errors
/// Invalid scope/key/IV/tag, replay, invalid plaintext management class.
pub fn encrypted<'a, K>(
    frame: Frame<'a>,
    peer: Peer,
    scope: Scope,
    keys: &mut Keys<K>,
    crypto: &mut impl Decrypt<K>,
    scratch: &'a mut [u8],
) -> Result<Admitted<'a>, Error> {
    if plan(frame, peer)? != Plan::Encrypted {
        return Err(Error::InvalidCrypto);
    }
    let header = Header::parse(frame)?;
    if keys.scope() != scope || header.group() != matches!(scope, Scope::Group { .. }) {
        return Err(Error::WrongScope);
    }
    let iv = frame
        .body()
        .first_chunk::<8>()
        .ok_or(Error::InvalidCrypto)?;
    let index = iv[3] >> 6;
    let key = keys.epoch(index).ok_or(Error::MissingKey)?;
    let algorithm = key.algorithm();
    if algorithm == Algorithm::Tkip {
        return Err(Error::InvalidCrypto);
    }
    let number = algorithm.packet_number(iv, index)?;
    let tag_bytes = if algorithm == Algorithm::Ccmp128 {
        8
    } else {
        16
    };
    let body_bytes = frame
        .body()
        .len()
        .checked_sub(8 + tag_bytes)
        .ok_or(Error::InvalidCrypto)?;
    let ticket = keys.preflight(key.identity(), Traffic::Management, &[number])?;
    let body = crypto
        .authenticate(
            EncryptedInput {
                frame,
                algorithm,
                number,
                link_addresses: [
                    header.addresses.receiver,
                    header.addresses.transmitter,
                    header.addresses.bssid.ok_or(Error::WrongScope)?,
                ],
            },
            keys.material(key.identity())?,
            scratch,
        )
        .map_err(|_| Error::Authentication)?;
    if body.len() != body_bytes {
        return Err(Error::InvalidCrypto);
    }
    let kind = header.kind(body)?;
    let allowed = if header.group() {
        kind.group_privacy()
    } else {
        kind.robust() || (kind == Kind::Association && peer.encrypted_association())
    };
    if !allowed || (matches!(kind, Kind::Action(_)) && !peer.associated()) {
        return Err(Error::InvalidCrypto);
    }
    let proof = keys.commit_authenticated(ticket)?;
    Ok(Admitted {
        header,
        wire_header: frame.header(),
        body,
        proof: Some(proof),
    })
}

/// Verify a clear or BIP frame. The key table is optional only for frames
/// whose negotiated policy does not require BIP authentication.
/// # Errors
/// Rejects invalid clear management frames, missing BIP key and failed
/// BIP authentication. Protected frames use the encrypted admission path.
pub fn clear_or_bip<'a, K>(
    bytes: &'a [u8],
    peer: Peer,
    binding: Binding,
    keys: Option<&mut BipKeys<K>>,
    crypto: &mut impl Crypto<K>,
) -> Result<Admitted<'a>, Error> {
    let frame = Frame::parse(bytes).map_err(|_| Error::Header(management::Error::Frame))?;
    let header = Header::parse(frame)?;
    if header.addresses.transmitter != binding.transmitter
        || header.addresses.bssid != Some(binding.bssid)
    {
        return Err(Error::WrongScope);
    }
    let beacon_required = peer.beacon_required()
        || keys
            .as_ref()
            .is_some_and(|table| table.beacon_protection_required());
    // A table belongs to exactly this association, including for clear frames.
    if keys
        .as_ref()
        .is_some_and(|table| table.scope() != binding.scope || !table.receive_only())
    {
        return Err(Error::WrongScope);
    }
    if !header.control.protected()
        && header.control.subtype() == 8
        && beacon_required
        && !management::has_mmie(Kind::Beacon, frame.body())
    {
        return Err(Error::Unprotected(Unprotected::Beacon));
    }
    match plan(frame, peer)? {
        Plan::Clear => Ok(Admitted {
            header,
            wire_header: frame.header(),
            body: frame.body(),
            proof: None,
        }),
        Plan::Encrypted => Err(Error::InvalidCrypto),
        Plan::Bip => {
            // The Linux beacon notification also covers an invalid BIGTK
            // key class. A valid discovery MMIE before BIGTK installation
            // is not evidence that the beacon was authenticated.
            if header.kind(frame.body())? == Kind::Beacon {
                if !management::mmie_candidates(Kind::Beacon, frame.body())
                    .any(|index| (6..=7).contains(&index))
                {
                    return Err(Error::Unprotected(Unprotected::Beacon));
                }
                if !beacon_required {
                    return Ok(Admitted {
                        header,
                        wire_header: frame.header(),
                        body: frame.body(),
                        proof: None,
                    });
                }
            }
            let keys = keys.ok_or(Error::MissingKey)?;
            let (stripped, proof) = bip::verify(keys, binding, bytes, crypto)?;
            Ok(Admitted {
                header,
                wire_header: frame.header(),
                body: &stripped[frame.header().len()..],
                proof: Some(proof),
            })
        }
    }
}
