// SPDX-License-Identifier: GPL-2.0-only
//! Capture management ingress before DMA reuse and bind it to the original
//! native station, activation revision, association link and host MLME.
//!
//! A reusable WCID or a matching BSSID alone is never a routing authority.

use core::num::NonZeroU64;
use wireless_ieee80211::{channel::Channel, frame::Frame, management::Header};
use wireless_mac80211::{
    mlme,
    pmf::{self, Admitted},
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, CapturedKey, KeyTables, Scope, Traffic},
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

/// Arrival-time source and normalized management header. The original
/// frame allocation and security metadata stay with the receive owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capture {
    source: Source,
    channel: Channel,
    header: [u8; 28],
    length: u8,
    hardware_key: Option<CapturedKey>,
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
    ) -> Result<Self, Error> {
        if source.link.station.epoch != epoch || source.link.station.wlan != metadata.wlan {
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
            channel: metadata.channel,
            header,
            length: u8::try_from(bytes.len()).map_err(|_| Error::Header)?,
            hardware_key,
        })
    }

    /// Arrival-time source, to be revalidated against live native ownership.
    #[must_use = "check the exact original native source before deferred delivery"]
    pub const fn source(self) -> Source {
        self.source
    }

    /// Actual receive channel, independent of addresses or RX descriptor WCID.
    #[must_use = "check the actual selected operating channel"]
    pub const fn channel(self) -> Channel {
        self.channel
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
        if channel != self.channel {
            return Err(Error::Channel);
        }
        let frame = Frame::parse(bytes).map_err(|_| Error::Header)?;
        if frame.header() != &self.header[..usize::from(self.length)] {
            return Err(Error::Header);
        }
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
        station
            .receive(self.rx, frame, scratch, now)
            .map_err(Error::Mlme)
    }
}
