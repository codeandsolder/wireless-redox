// SPDX-License-Identifier: GPL-2.0-only
//! Capture management ingress before DMA reuse and bind it to the original
//! native station, activation revision, association link and host MLME.
//!
//! A reusable WCID or a matching BSSID alone is never a routing authority.

use core::num::NonZeroU64;
use wireless_ieee80211::{channel::Channel, frame::Frame, management::Header};
use wireless_mac80211::{
    bip, mlme,
    pmf::{self, Admitted},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipKeys, CapturedKey, KeyTables, Proof, Scope, Traffic},
};

use crate::{
    mac_rx::{Aggregate, Metadata},
    rx_admission::{self, Link},
    rx_normalize::Format,
    session::Epoch,
    station::{Kind, Registry},
    status::Station,
};

/// An original, active peer/link receipt captured under native serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    interface: Station,
    interface_activation: NonZeroU64,
    station_activation: NonZeroU64,
    link: Link,
}

/// Management receive qualification failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Native station or host connection changed or was never qualified.
    Stale,
    /// Corrupt hardware receive evidence or incompatible packet framing.
    Hardware,
    /// Malformed management header or mismatched retained header.
    Header,
    /// Actual receive channel does not match the selected MLME link.
    Channel,
    /// Protected management frame has no cryptographic admission receipt.
    Protection,
    /// Exact PMF admission failure, including reportable cleartext rejection.
    Pmf(pmf::Error),
    /// Shared native MLME rejected the original event.
    Mlme(mlme::Error),
}

impl Source {
    /// Capture the exact active station and parent BSS revisions.
    ///
    /// The caller obtains the link from the actual open RX association.
    /// # Errors
    /// Foreign, closed or changed station or parent.
    pub fn new(registry: &Registry, link: Link) -> Result<Self, Error> {
        let record = registry
            .active(link.station.epoch, link.station.wlan)
            .ok_or(Error::Stale)?;
        let Kind::Peer {
            interface,
            peer,
            link: id,
            lifetime,
        } = record.kind
        else {
            return Err(Error::Stale);
        };
        if record.station != link.station
            || peer != link.peer
            || id != link.id
            || lifetime != link.lifetime
        {
            return Err(Error::Stale);
        }
        if interface.wlan != link.interface_wlan {
            return Err(Error::Stale);
        }
        let parent = registry
            .active(interface.epoch, interface.wlan)
            .ok_or(Error::Stale)?;
        if parent.station != interface || !matches!(parent.kind, Kind::Interface { .. }) {
            return Err(Error::Stale);
        }
        Ok(Self {
            interface,
            interface_activation: parent.activation().ok_or(Error::Stale)?,
            station_activation: record.activation().ok_or(Error::Stale)?,
            link,
        })
    }

    /// Resolve a directly transmitted AP beacon carrying the original
    /// active parent-interface WCID, not the peer WCID. The candidate
    /// inventory belongs to the serialized association owner; the caller
    /// must still borrow the exact open link/key tables before capture.
    /// No unmapped WCID, address-only fallback, or ambiguous peer is used.
    ///
    /// # Errors
    /// Invalid beacon classification, inactive/foreign parent, or no
    /// unique exact live native link.
    pub fn interface_beacon(
        registry: &Registry,
        epoch: Epoch,
        metadata: &Metadata,
        bytes: &[u8],
        links: impl Iterator<Item = Link>,
    ) -> Result<Self, Error> {
        let header = Header::parse(Frame::parse(bytes).map_err(|_| Error::Header)?)
            .map_err(|_| Error::Header)?;
        let bssid = interface_beacon_bssid(metadata, header)?;
        let parent = registry.active(epoch, metadata.wlan).ok_or(Error::Stale)?;
        if !matches!(parent.kind, Kind::Interface { .. }) {
            return Err(Error::Stale);
        }
        let mut matches = links.filter_map(|link| {
            if link.addresses.peer != bssid || link.addresses.bssid != bssid {
                return None;
            }
            Self::new(registry, link)
                .ok()
                .filter(|source| source.interface == parent.station)
        });
        let source = matches.next().ok_or(Error::Stale)?;
        if matches.next().is_some() {
            return Err(Error::Stale);
        }
        Ok(source)
    }

    /// Owning physical interface incarnation.
    #[must_use = "route only to the original interface"]
    pub const fn interface(self) -> Station {
        self.interface
    }

    /// Original association link and RX admission revision.
    #[must_use = "retain the original native link"]
    pub const fn link(self) -> Link {
        self.link
    }

    /// Check the exact native owner again before consuming deferred work.
    /// # Errors
    /// Either station, parent, or association admission changed.
    pub fn check(self, registry: &Registry, current: Link) -> Result<(), Error> {
        if Self::new(registry, current)? != self {
            return Err(Error::Stale);
        }
        Ok(())
    }
}

/// Exact BIP key revisions from the original link at arrival.
/// An empty slot must stay empty for an old integrity-protected frame;
/// installing a key cannot retroactively qualify queued packets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IntegrityEpochs([Option<NonZeroU64>; 4]);

impl IntegrityEpochs {
    /// Capture all current IGTK/BIGTK programming revisions.
    /// # Errors
    /// Foreign or transmit-owned security scope.
    pub fn capture<K>(scope: Scope, keys: &BipKeys<K>) -> Result<Self, Error> {
        if keys.scope() != scope || !keys.receive_only() {
            return Err(Error::Protection);
        }
        Ok(Self([4, 5, 6, 7].map(|index| {
            keys.epoch(index)
                .map(wireless_mac80211::rx_security::KeyEpoch::revision)
        })))
    }

    fn proof(self, scope: Scope, proof: &Proof) -> bool {
        let identity = proof.identity();
        identity.scope == scope
            && proof.traffic() == Traffic::Management
            && proof.range().0 == proof.range().1
            && identity
                .index
                .checked_sub(4)
                .and_then(|index| self.0.get(usize::from(index)))
                .copied()
                .flatten()
                == Some(proof.revision())
    }

    fn current<K>(self, scope: Scope, keys: &BipKeys<K>) -> Result<(), Error> {
        if Self::capture(scope, keys)? != self {
            return Err(Error::Protection);
        }
        Ok(())
    }
}

/// The qualified stock MT7925 parent-interface beacon descriptor class.
/// Do not extend this route to other management subtypes or encrypted
/// frames: BIP-protected beacons remain clear on the wire and use the
/// original software integrity owner.
fn interface_beacon_bssid(metadata: &Metadata, header: Header) -> Result<[u8; 6], Error> {
    if metadata.address_type != 3
        || metadata.security.cipher != 0
        || metadata.security.decrypted
        || metadata.fcs_error()
        || metadata.security.icv_error
        || metadata.security.tkip_mic_error
        || metadata.aggregate != Aggregate::None
        || !matches!(
            metadata.payload,
            crate::mac_rx::Payload::Native {
                pad: None,
                ccmp_iv: false
            }
        )
        || header.control.subtype() != 8
        || header.control.protected()
        || header.addresses.receiver != [255; 6]
        || header.addresses.bssid != Some(header.addresses.transmitter)
    {
        return Err(Error::Hardware);
    }
    Ok(header.addresses.transmitter)
}

/// Arrival-time source and normalized management header. The original
/// frame allocation and security metadata stay with the receive owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    source: Source,
    from_parent: bool,
    channel: Channel,
    header: [u8; 28],
    length: u8,
    hardware_key: Option<CapturedKey>,
    integrity: IntegrityEpochs,
}

impl Capture {
    /// Capture a complete unfragmented management header. Hardware cipher
    /// flags alone never constitute authenticated management plaintext.
    /// # Errors
    /// Corrupt descriptor, foreign source, translated or malformed frame.
    pub fn new<K>(
        source: Source,
        epoch: Epoch,
        metadata: &Metadata,
        format: Format,
        bytes: &[u8],
        keys: &KeyTables<'_, K>,
        integrity: IntegrityEpochs,
    ) -> Result<Self, Error> {
        if source.link.station.epoch != epoch {
            return Err(Error::Stale);
        }
        if !matches!(format, Format::Native { .. })
            || metadata.fcs_error()
            || metadata.security.icv_error
            || metadata.security.tkip_mic_error
            || metadata.aggregate != Aggregate::None
        {
            return Err(Error::Hardware);
        }
        let frame = Frame::parse(bytes).map_err(|_| Error::Header)?;
        let parsed = Header::parse(frame).map_err(|_| Error::Header)?;
        if frame.header().len() != bytes.len() {
            return Err(Error::Header);
        }
        let from_parent = if source.link.station.wlan == metadata.wlan {
            false
        } else if source.interface.wlan == metadata.wlan {
            if format != (Format::Native { restored_iv: false }) {
                return Err(Error::Hardware);
            }
            let bssid = interface_beacon_bssid(metadata, parsed)?;
            if bssid != source.link.addresses.peer || bssid != source.link.addresses.bssid {
                return Err(Error::Stale);
            }
            true
        } else {
            return Err(Error::Stale);
        };
        // MT7925 strips IV and tag after successful cipher processing.
        // Capture the exact installed epoch under the native RX owner.
        let hardware_key = if metadata.security.decrypted {
            if !parsed.control.protected()
                || !matches!(format, Format::Native { restored_iv: false })
                || parsed.group() == metadata.unicast()
                || parsed.addresses.transmitter != source.link.addresses.peer
                || parsed.addresses.bssid != Some(source.link.addresses.bssid)
                || (!parsed.group() && parsed.addresses.receiver != source.link.addresses.local)
            {
                return Err(Error::Protection);
            }
            let algorithm = rx_admission::algorithm(metadata.security.cipher)
                .map_err(|_| Error::Protection)?
                .filter(|algorithm| *algorithm != Algorithm::Tkip)
                .ok_or(Error::Protection)?;
            let number =
                PacketNumber::from_be_octets(metadata.security.pn.ok_or(Error::Protection)?);
            let scope = Scope::for_receiver(
                source.link.peer,
                source.link.lifetime,
                parsed.addresses.receiver,
            );
            Some(
                CapturedKey::capture(
                    keys.get(scope).map_err(|_| Error::Protection)?,
                    metadata.security.key,
                    algorithm,
                    number,
                )
                .map_err(|_| Error::Protection)?,
            )
        } else {
            None
        };
        let mut header = [0; 28];
        header
            .get_mut(..bytes.len())
            .ok_or(Error::Header)?
            .copy_from_slice(bytes);
        Ok(Self {
            source,
            from_parent,
            channel: metadata.channel,
            header,
            length: u8::try_from(bytes.len()).map_err(|_| Error::Header)?,
            hardware_key,
            integrity,
        })
    }

    /// Arrival-time source, to be revalidated against live native ownership.
    #[must_use = "check the exact original native source before deferred delivery"]
    pub const fn source(self) -> Source {
        self.source
    }

    /// Original descriptor's exact registry incarnation. A parent-owned
    /// beacon is distinct from a peer-owned receive even when both join
    /// the same native link and the same original PMF owner.
    #[must_use = "retain the original descriptor identity"]
    pub const fn descriptor(self) -> Station {
        if self.from_parent {
            self.source.interface
        } else {
            self.source.link.station
        }
    }

    /// Actual receive channel, independent of addresses or RX descriptor WCID.
    #[must_use = "check the actual selected operating channel"]
    pub const fn channel(self) -> Channel {
        self.channel
    }

    /// Whether the original validated header is an authentication frame.
    #[must_use = "authentication precedes association policy qualification"]
    pub const fn authentication(self) -> bool {
        self.header[0] >> 4 == 11
    }

    /// Original descriptor proved authenticated hardware plaintext.
    #[must_use = "do not infer hardware authentication from a protected bit"]
    pub const fn hardware_protected(self) -> bool {
        self.hardware_key.is_some()
    }

    /// Admit the exact original clear or BIP frame using the negotiated
    /// policy and the original link's software integrity key owner.
    /// Check arrival-time integrity epochs before the cryptographic
    /// operation can commit replay. The native gate must still be held.
    /// # Errors
    /// Foreign header/channel/address, unqualified protection, stale
    /// key epoch, invalid integrity tag or replay.
    pub fn admit_integrity<'a, K>(
        self,
        bytes: &'a [u8],
        peer: pmf::Peer,
        channel: Channel,
        keys: &mut BipKeys<K>,
        crypto: &mut impl bip::Crypto<K>,
    ) -> Result<Admitted<'a>, Error> {
        let frame = self.check_frame(bytes, channel)?;
        let header = Header::parse(frame).map_err(|_| Error::Header)?;
        let link = self.source.link;
        let scope = Scope::Group {
            peer: link.peer,
            link: link.lifetime,
        };
        if self.hardware_key.is_some() || header.control.protected() {
            return Err(Error::Protection);
        }
        let plan = pmf::plan(frame, peer).map_err(Error::Pmf)?;
        if plan == pmf::Plan::Bip {
            self.integrity.current(scope, keys)?;
        }
        pmf::clear_or_bip(
            bytes,
            peer,
            bip::Binding {
                scope,
                transmitter: link.addresses.peer,
                bssid: link.addresses.bssid,
            },
            Some(keys),
            crypto,
        )
        .map_err(Error::Pmf)
    }

    fn check_frame(self, bytes: &[u8], channel: Channel) -> Result<Frame<'_>, Error> {
        if channel != self.channel {
            return Err(Error::Channel);
        }
        let frame = Frame::parse(bytes).map_err(|_| Error::Header)?;
        if frame.header() != &self.header[..usize::from(self.length)] {
            return Err(Error::Header);
        }
        let header = Header::parse(frame).map_err(|_| Error::Header)?;
        let link = self.source.link;
        if header.addresses.transmitter != link.addresses.peer
            || header.addresses.bssid != Some(link.addresses.bssid)
            || (!header.group() && header.addresses.receiver != link.addresses.local)
        {
            return Err(Error::Stale);
        }
        Ok(frame)
    }

    /// Admit hardware-authenticated management plaintext after the caller
    /// revalidates the original source under the native delivery gate.
    /// The current connection supplies its negotiated policy and channel.
    /// Replay is committed only for the captured key programming epoch.
    ///
    /// # Errors
    /// Foreign channel/header, missing hardware evidence, stale key or replay.
    pub fn admit_hardware<'a, K>(
        self,
        bytes: &'a [u8],
        peer: pmf::Peer,
        channel: Channel,
        keys: &mut KeyTables<'_, K>,
    ) -> Result<Admitted<'a>, Error> {
        let frame = self.check_frame(bytes, channel)?;
        let captured = self.hardware_key.ok_or(Error::Protection)?;
        let scope = captured.epoch().identity().scope;
        pmf::hardware_decrypted(
            frame,
            peer,
            scope,
            keys.get_mut(scope).map_err(|_| Error::Protection)?,
            captured,
        )
        .map_err(|_| Error::Protection)
    }
}

/// Bind the actual acknowledged native RX link to a single MLME attempt.
/// This is an identity receipt, not a second station or key owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    source: Source,
    rx: mlme::RxLink,
}

impl Binding {
    /// Join the original physical parent and native peer/link to the
    /// current shared connection and its actual inventory link lifetime.
    /// # Errors
    /// Stale connection or foreign parent/peer/link addresses.
    pub fn new(source: Source, interface: Station, station: &mlme::Station) -> Result<Self, Error> {
        let connection = station.current().ok_or(Error::Stale)?;
        let original = station.request(connection).ok_or(Error::Stale)?;
        let native = source.link;
        let link = original.target.link(native.id).ok_or(Error::Stale)?;
        if source.interface != interface
            || native.peer != original.peer_lifetime
            || native.lifetime != link.lifetime
            || native.addresses.local != link.local.bytes()
            || native.addresses.peer != link.peer.bytes()
            || native.addresses.bssid != link.peer.bytes()
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            source,
            rx: mlme::RxLink {
                connection,
                id: native.id,
                lifetime: link.lifetime,
            },
        })
    }

    /// Original captured native source.
    #[must_use = "reject replacement revisions before deferred delivery"]
    pub const fn source(self) -> Source {
        self.source
    }

    /// Original shared connection and link incarnation.
    #[must_use = "route the original management operation"]
    pub const fn rx(self) -> mlme::RxLink {
        self.rx
    }

    /// Apply a management frame already admitted by the actual PMF/security
    /// owner, after revalidating the native source under its delivery gate.
    ///
    /// # Errors
    /// Foreign source, changed topology, wrong channel, missing protection
    /// evidence, mismatched header or native MLME rejection.
    pub fn receive(
        self,
        capture: Capture,
        station: &mut mlme::Station,
        frame: &Admitted<'_>,
        scratch: &mut mlme::topology::Scratch<'_>,
        now: u64,
    ) -> Result<mlme::Effect, Error> {
        if self.source != capture.source
            || Self::new(self.source, self.source.interface, station)? != self
        {
            return Err(Error::Stale);
        }
        let original = station.request(self.rx.connection).ok_or(Error::Stale)?;
        let link = original.target.link(self.rx.id).ok_or(Error::Stale)?;
        if capture.channel != link.channel {
            return Err(Error::Channel);
        }
        if frame.wire_header != &capture.header[..usize::from(capture.length)]
            || Header::parse(Frame::parse(frame.wire_header).map_err(|_| Error::Header)?)
                .map_err(|_| Error::Header)?
                != frame.header
        {
            return Err(Error::Header);
        }
        if capture.hardware_key.is_some_and(|key| {
            frame.proof.as_ref().is_none_or(|proof| {
                !proof.matches_epoch(key.epoch())
                    || proof.traffic() != Traffic::Management
                    || proof.range() != (key.number(), key.number())
            })
        }) || (frame.header.control.protected() && frame.proof.is_none())
        {
            return Err(Error::Protection);
        }
        if frame.proof.as_ref().is_some_and(|proof| {
            proof.identity().index >= 4
                && !capture.integrity.proof(
                    Scope::Group {
                        peer: self.source.link.peer,
                        link: self.rx.lifetime,
                    },
                    proof,
                )
        }) {
            return Err(Error::Protection);
        }
        station
            .receive(self.rx, frame, scratch, now)
            .map_err(Error::Mlme)
    }
}
