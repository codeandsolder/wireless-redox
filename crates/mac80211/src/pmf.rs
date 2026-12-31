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
    rx_security::{self, Algorithm, BipKeys, CapturedKey, Keys, Proof, Scope, Traffic},
};
use wireless_ieee80211::{
    frame::Frame,
    management::{self, Header, Kind},
};

/// Association state selected by the native VIF/peer owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Peer {
    /// No live peer association or installed security context is known.
    Unknown,
    /// Association policy from the current peer incarnation.
    Known {
        /// The peer completed MAC association.
        associated: bool,
        /// Protected management frames were negotiated.
        pmf: bool,
        /// Unicast disconnect frames require pairwise protection.
        pairwise_required: bool,
        /// Beacons require integrity protection, including during rekey.
        beacon_required: bool,
        /// Association frames require encrypted association protection.
        encrypted_association: bool,
    },
}

/// Protection processing required before interpreting the management body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    /// Frame may be admitted in plaintext under current policy.
    Clear,
    /// Verify the terminal management MIC information element.
    Bip,
    /// Authenticate and decrypt the protected management frame.
    Encrypted,
}

/// Management frame class rejected because required protection is absent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unprotected {
    /// Unprotected deauthentication or disassociation.
    Disconnect,
    /// Beacon lacks required integrity protection.
    Beacon,
    /// Robust management frame lacks required protection.
    Robust,
    /// Protected-dual action category was received in cleartext.
    ProtectedDual,
    /// Public action has a protected-dual form required for this peer.
    PublicAction,
    /// Group privacy action was received without encryption.
    GroupPrivacy,
    /// Association frame lacks required encrypted association protection.
    EncryptedAssociation,
}

/// Management-frame classification, protection or authentication failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid management header or frame body classification.
    Header(management::Error),
    /// Frame class requires protection absent from this frame.
    Unprotected(Unprotected),
    /// Robust action received before peer association.
    BeforeAssociation,
    /// Key table does not belong to the selected peer or group scope.
    WrongScope,
    /// No usable key for the protected frame.
    MissingKey,
    /// Invalid cipher, IV or decrypted-frame geometry.
    InvalidCrypto,
    /// Authentication provider rejected the frame.
    Authentication,
    /// Key incarnation or replay validation failure.
    Key(rx_security::Error),
    /// Broadcast integrity verification failure.
    Bip(bip::Error),
}

/// Only these PMF rejections reach the userspace MLME notification path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoticeKind {
    /// Reportable unprotected deauthentication frame.
    Deauthentication,
    /// Reportable unprotected disassociation frame.
    Disassociation,
    /// Reportable unprotected beacon frame.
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

    /// Notification class selected from the exact rejected frame.
    #[must_use = "select the exact nl80211 command"]
    pub const fn kind(self) -> NoticeKind {
        self.kind
    }

    /// Original rejected management frame including its wire header.
    #[must_use = "report the original rejected frame including its MAC header"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// Per-interface rate gate for reportable PMF rejections.
/// Retain through ordinary interface activity; reset on connection result
/// or roam, not on every received beacon or link change.
#[derive(Debug, Default)]
pub struct NoticeGate {
    last_beacon_ms: Option<u64>,
}

impl NoticeGate {
    /// A fresh interface has never reported an unprotected beacon.
    #[must_use = "retain the notification gate for the interface lifetime"]
    pub const fn new() -> Self {
        Self {
            last_beacon_ms: None,
        }
    }

    /// Reset at a real connection-result or roam transition.
    pub const fn reset(&mut self) {
        self.last_beacon_ms = None;
    }

    /// Admit an exact rejection. Beacon reports are limited to one per ten
    /// seconds; disconnect reports are independent of the beacon gate.
    /// Monotonic millisecond timestamps may wrap.
    #[must_use = "only emit the report if the gate admits it"]
    pub fn admit(&mut self, notice: Notice<'_>, now_ms: u64) -> bool {
        if notice.kind() != NoticeKind::Beacon {
            return true;
        }
        if self.last_beacon_ms.is_some_and(|last| {
            let elapsed = now_ms.wrapping_sub(last);
            !(10_000..(1_u64 << 63)).contains(&elapsed)
        }) {
            return false;
        }
        self.last_beacon_ms = Some(now_ms);
        true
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
    /// Validated management header and address roles.
    pub header: Header,
    /// Borrowed original header bytes, before body normalization.
    pub wire_header: &'a [u8],
    /// Authenticated or policy-admitted management body.
    pub body: &'a [u8],
    /// Replay-commit evidence when cryptographic protection was used.
    pub proof: Option<Proof>,
}

impl Admitted<'_> {
    /// Copy the original MAC header and admitted body for management delivery.
    /// Host MLME uses the unchanged Protected bit to recognize authenticated
    /// unicast robust management frames after removal of the IV and tag.
    #[must_use = "publish only the complete admitted frame"]
    pub fn copy_frame<'a>(&self, output: &'a mut [u8]) -> Option<&'a [u8]> {
        let length = self.wire_header.len().checked_add(self.body.len())?;
        let frame = output.get_mut(..length)?;
        let (header, body) = frame.split_at_mut_checked(self.wire_header.len())?;
        header.copy_from_slice(self.wire_header);
        body.copy_from_slice(self.body);
        Some(frame)
    }
}

/// Exact protected management frame and replay metadata supplied to a
/// synchronous trusted AEAD provider. For MLO, the provider must use the
/// actual link addresses for AAD and nonce computation.
#[derive(Clone, Copy, Debug)]
pub struct EncryptedInput<'a> {
    /// Original protected frame, including its extended IV and tag.
    pub frame: Frame<'a>,
    /// Installed encryption algorithm selected by the key owner.
    pub algorithm: Algorithm,
    /// Packet number validated against the current replay domain.
    pub number: PacketNumber,
    /// Actual link address triplet for cryptographic nonce and AAD.
    pub link_addresses: [[u8; 6]; 3],
}

/// Trusted synchronous provider of authenticated management plaintext.
pub trait Decrypt<K> {
    /// Provider-specific error; no plaintext is admitted on failure.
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
    protected_body(header, body, peer)?;
    let proof = keys.commit_authenticated(ticket)?;
    Ok(Admitted {
        header,
        wire_header: frame.header(),
        body,
        proof: Some(proof),
    })
}

fn protected_body(header: Header, body: &[u8], peer: Peer) -> Result<(), Error> {
    let kind = header.kind(body)?;
    let allowed = if header.group() {
        kind.group_privacy()
    } else {
        kind.robust() || (kind == Kind::Association && peer.encrypted_association())
    };
    if !allowed || (matches!(kind, Kind::Action(_)) && !peer.associated()) {
        return Err(Error::InvalidCrypto);
    }
    Ok(())
}

/// Admit authenticated plaintext from a hardware receive engine which has
/// already verified the cipher tag and stripped the IV and tag.
///
/// The driver
/// must qualify the original descriptor and capture the live key epoch at
/// arrival; this function checks that epoch again and applies the same
/// plaintext policy and replay domain as software decryption.
///
/// # Errors
/// Wrong scope, stale key epoch, replay or invalid protected frame class.
pub fn hardware_decrypted<'a, K>(
    frame: Frame<'a>,
    peer: Peer,
    scope: Scope,
    keys: &mut Keys<K>,
    captured: CapturedKey,
) -> Result<Admitted<'a>, Error> {
    if plan(frame, peer)? != Plan::Encrypted {
        return Err(Error::InvalidCrypto);
    }
    let header = Header::parse(frame)?;
    if keys.scope() != scope || header.group() != matches!(scope, Scope::Group { .. }) {
        return Err(Error::WrongScope);
    }
    let key = captured.epoch();
    if key.algorithm() == Algorithm::Tkip {
        return Err(Error::InvalidCrypto);
    }
    if keys.epoch(key.identity().index) != Some(key) {
        return Err(Error::MissingKey);
    }
    protected_body(header, frame.body(), peer)?;
    let ticket = keys.preflight(key.identity(), Traffic::Management, &[captured.number()])?;
    let proof = keys.commit_authenticated(ticket)?;
    Ok(Admitted {
        header,
        wire_header: frame.header(),
        body: frame.body(),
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
