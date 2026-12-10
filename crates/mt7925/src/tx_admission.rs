// SPDX-License-Identifier: GPL-2.0-only
//! Retain exact acknowledged station, BSS and RF authority through TX
//! staging and the WFDMA producer update. No DMA address is needed here.
//!
//! The caller serializes the live registry, association and radio owners
//! across each admission/publication and fences already published traffic
//! before changing firmware or regulatory state.

use core::num::NonZeroU64;
use wireless_ieee80211::{
    channel::{Band, Channel},
    frame::{FrameControl, FrameType},
    msdu,
    qos::QosControl,
    scatter::Span,
};
use wireless_mac80211::{
    rx_data::Role,
    rx_security::{KeyEpoch, Scope},
};

use crate::{
    control::{
        Bandwidth, BssMembership, BssMode, BssProfile, BssState, ChannelContext, Cipher,
        Connection, EncryptionStatus, TxBss,
    },
    key::local,
    mac_tx::{Descriptor, Flags, Format, Protection, Queue, Request, Timing},
    regulatory::{self, Generation, Permit, Phy, Regulatory, Usage},
    rx_admission::{Link, Policy},
    station::{BSS_COUNT, Kind, Phase, Record, Registry},
    status::Station,
    tx_status_telemetry::Matched,
};

/// Resolved host network authority for an original interface incarnation.
/// The caller supplies the actual 6 GHz power class rather than guessing
/// it from channel frequency or a PHY mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Grant {
    /// The exact BSS interface being authorized.
    pub interface: Station,
    /// Host-resolved network access class.
    pub usage: Usage,
}

/// One possible physical emission selected by firmware rate/width fallback.
///
/// The original host RF authority must cover each waveform and BSS, not
/// just the first selected WCID or the nominal negotiated channel width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Waveform {
    /// Exact firmware BSS interface incarnation.
    pub interface: Station,
    /// Actual selected egress WCID, not necessarily the primary BSS.
    pub station: Station,
    /// Original associated peer/link incarnation and addresses.
    pub peer: Option<Link>,
    /// Actual geometry the firmware may use for this emission.
    pub channel: ChannelContext,
    /// Original host-resolved operation and power class.
    pub usage: Usage,
    /// Actual modulation class.
    pub phy: Phy,
}

/// Exact active primary BSS owning a Linux data interface. Secondary
/// links and peer WCIDs must resolve to this same acknowledged MLD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceRoute {
    primary: Station,
    activation: NonZeroU64,
    membership: BssMembership,
}

impl InterfaceRoute {
    /// Capture the current primary interface activation.
    /// # Errors
    /// The interface is inactive, not a primary, or lacks acknowledged membership.
    pub fn new(registry: &Registry, primary: Station) -> Result<Self, Error> {
        let record = active(registry, primary)?;
        let membership = registry
            .tx_bss_ref(primary)
            .map_err(|_| Error::Bss)?
            .and_then(|bss| bss.membership)
            .ok_or(Error::Topology)?;
        if group(membership.mode).is_some_and(|owner| owner != primary) {
            return Err(Error::Topology);
        }
        Ok(Self {
            primary,
            activation: record.activation().ok_or(Error::Station)?,
            membership,
        })
    }

    /// Original primary native interface for the endpoint activation.
    #[must_use = "qualify the original physical interface and epoch"]
    pub const fn primary(self) -> Station {
        self.primary
    }

    /// Check that a live station belongs to the original data interface.
    /// # Errors
    /// The primary activation or acknowledged membership changed, or
    /// the selected station belongs to another interface.
    pub fn check(self, registry: &Registry, station: Station) -> Result<(), Error> {
        if Self::new(registry, self.primary)? != self {
            return Err(Error::Station);
        }
        active(registry, station)?;
        let (interface, _) = registry.interface(station).map_err(|_| Error::Bss)?;
        if interface == self.primary {
            return Ok(());
        }
        let membership = registry
            .tx_bss_ref(interface)
            .map_err(|_| Error::Bss)?
            .and_then(|bss| bss.membership)
            .ok_or(Error::Topology)?;
        if group(self.membership.mode) != Some(self.primary)
            || group(membership.mode) != Some(self.primary)
            || membership.mac != self.membership.mac
        {
            return Err(Error::Topology);
        }
        Ok(())
    }
}

/// Exact original association context, including its admission revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerContext {
    /// Live association link.
    pub link: Link,
    /// Negotiated framing, cleartext and controlled-port policy.
    pub policy: Policy,
    /// Exact fully programmed pairwise data key, if installed.
    pub key: Option<KeyEpoch>,
}

/// Live host key/association ownership, independent of the firmware WCID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerContext {
    /// Station-wide pairwise owner and exact link context.
    Peer(PeerContext),
    /// Original interface's local transmit group-key owner.
    Group {
        /// Exact local interface incarnation.
        interface: Station,
        /// Current transmitting data key.
        key: Option<KeyEpoch>,
    },
}

/// Original packet request and exact key selected by the MAC.
#[derive(Clone, Copy, Debug)]
pub struct Intent<'a> {
    /// Original firmware station.
    pub station: Station,
    /// Descriptor inputs, including exact link selectors.
    pub request: Request,
    /// Original data-key incarnation, if using hardware encryption.
    pub key: Option<KeyEpoch>,
    /// Complete RF authority inventory for possible firmware egress links.
    pub grants: &'a [Grant],
}

/// Admission rejected before descriptor publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown, closed or replaced station/association.
    Station,
    /// Missing, stale or incompatible acknowledged BSS configuration.
    Bss,
    /// Incomplete or ambiguous multi-link inventory.
    Topology,
    /// Incorrect descriptor context or unsupported frame/queue.
    Descriptor,
    /// Key is missing, stale or not a transmitting key for this station.
    Key,
    /// Controlled port, receiver, framing or cleartext policy rejected TX.
    Port,
    /// Current regulatory policy does not cover the possible transmission.
    Radio,
    /// This packet requires a separate off-channel/global authority.
    OffChannel,
}

/// Exact original RF-permitted modulation/contiguous-width combinations.
/// Constructed only from successful qualification, not a reported rate.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Waveforms(u16);

impl Waveforms {
    const fn bit(phy: Phy, width_mhz: u32) -> Option<u16> {
        let modulation = match phy {
            Phy::Cck => 0,
            Phy::Ofdm => 1,
            Phy::He => 2,
            Phy::Eht => 3,
        };
        let width = match width_mhz {
            20 => 0,
            40 => 1,
            80 => 2,
            160 => 3,
            _ => return None,
        };
        Some(1 << (modulation * 4 + width))
    }

    fn insert(&mut self, phy: Phy, width: Bandwidth) -> Result<(), Error> {
        let mhz = match width {
            Bandwidth::Mhz20 => 20,
            Bandwidth::Mhz40 => 40,
            Bandwidth::Mhz80 => 80,
            Bandwidth::Mhz160 => 160,
            _ => return Err(Error::Radio),
        };
        self.0 |= Self::bit(phy, mhz).ok_or(Error::Radio)?;
        Ok(())
    }

    /// Whether this reported PHY class and width were covered by the
    /// original packet's exact egress authorization.
    #[must_use = "Qualify the reported waveform against the original egress authorization"]
    pub const fn contains(self, phy: Phy, width_mhz: u32) -> bool {
        match Self::bit(phy, width_mhz) {
            Some(bit) => self.0 & bit != 0,
            None => false,
        }
    }
}

/// Actual egress link resolved from the original authorized inventory.
///
/// The report's hardware band index is not an IEEE frequency band. The
/// resolved identities are scoped to the original status ticket's epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PacketEgress {
    /// Original firmware BSS incarnation.
    pub interface: NonZeroU64,
    /// Original shared peer link incarnation.
    pub link: NonZeroU64,
    /// Original station-wide peer incarnation.
    pub peer: NonZeroU64,
    /// Original acknowledged association admission revision.
    pub association_revision: NonZeroU64,
    /// Exact primary channel of the acknowledged BSS.
    pub primary: Channel,
    /// Acknowledged RLM TX and RX stream envelope, not physical chains.
    pub streams: [u8; 2],
    /// Exactly qualified original RF waveform combinations for this BSS.
    pub waveforms: Waveforms,
    /// Actual programmed BSS revision, not an antenna-chain generation.
    pub bss_revision: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Egress {
    incarnation: NonZeroU64,
    wlan: u16,
    interface: NonZeroU64,
    link: Option<NonZeroU64>,
    radio: Option<u8>,
    primary: Channel,
    streams: [u8; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Revision {
    station: NonZeroU64,
    interface: NonZeroU64,
    bss: NonZeroU64,
    association: Option<NonZeroU64>,
    egress: Egress,
}

type Revisions = [Option<Revision>; BSS_COUNT as usize];

/// Immutable evidence retained with the original prepared TX owner.
/// A station close/reopen, BSS update, key change, link revision, MLD
/// topology change or regulatory revocation invalidates it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Authority {
    station: Station,
    key: Option<KeyEpoch>,
    generation: Generation,
    peer: Option<NonZeroU64>,
    revisions: Revisions,
    waveforms: [Waveforms; BSS_COUNT as usize],
}

impl Authority {
    /// Original authorized WCID incarnation named by a TX-free pair.
    /// Includes firmware-permitted MLD fallback siblings, but never a
    /// later station registry lookup or inference from a physical band.
    #[must_use = "Attribute a paired report only to an original qualified station lifetime"]
    pub fn pair_station(&self, wlan: u16) -> Option<Station> {
        let mut candidates = self
            .revisions
            .iter()
            .flatten()
            .filter(|revision| revision.egress.wlan == wlan);
        let revision = candidates.next()?;
        if candidates.next().is_some() {
            return None;
        }
        Some(Station {
            epoch: self.station.epoch,
            wlan,
            incarnation: revision.egress.incarnation,
        })
    }

    /// Resolve a matched packet report against the original egress inventory.
    ///
    /// The firmware may translate a selected MLD WCID to another link.
    /// Automatic selectors are possible on every valid hardware band.
    /// Attribute only a unique compatible candidate, including the
    /// single-link automatic case. Duplicate/ambiguous candidates and
    /// unsupported band indices cannot establish a link. An old receipt
    /// cannot be interpreted with a different station's authorization.
    #[must_use = "do not infer the selected link from WCID or IEEE band"]
    pub fn packet_egress(&self, report: Matched<'_>) -> Option<PacketEgress> {
        if report.ticket().station() != self.station {
            return None;
        }
        let radio = report.report().status().band;
        if radio >= 3 {
            return None;
        }
        let mut matched = None;
        for (revision, waveforms) in self.revisions.iter().zip(self.waveforms) {
            let Some(revision) = revision else {
                continue;
            };
            if revision
                .egress
                .radio
                .is_none_or(|selected| selected == radio)
            {
                if matched.is_some() {
                    return None;
                }
                matched = Some((revision, waveforms));
            }
        }
        let (revision, waveforms) = matched?;
        Some(PacketEgress {
            interface: revision.egress.interface,
            link: revision.egress.link?,
            peer: self.peer?,
            association_revision: revision.association?,
            primary: revision.egress.primary,
            streams: revision.egress.streams,
            waveforms,
            bss_revision: revision.bss,
        })
    }

    /// Revalidate the exact original authority before any producer update.
    /// No new permission is minted for a packet already mapped/staged.
    /// # Errors
    /// One or more original authorities are no longer current.
    pub fn check(
        &self,
        registry: &Registry,
        radio: &Regulatory,
        mut peer: impl FnMut(Station) -> Option<OwnerContext>,
    ) -> Result<(), Error> {
        if radio.generation() != Some(self.generation) {
            return Err(Error::Radio);
        }
        let current = inventory(registry, self.station, self.key, &mut peer, |_, _| Ok(()))?;
        if current != self.revisions {
            return Err(Error::Station);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Candidate<'a> {
    record: &'a Record,
    interface: &'a Record,
    revision: Revision,
    bss: &'a TxBss,
    membership: &'a BssMembership,
    profile: &'a BssProfile,
    peer: Option<PeerContext>,
    index: u8,
}

fn active(registry: &Registry, station: Station) -> Result<&Record, Error> {
    registry
        .active_ref(station.epoch, station.wlan)
        .filter(|record| record.station == station)
        .ok_or(Error::Station)
}

#[inline(never)]
fn candidate<'a>(
    registry: &'a Registry,
    station: Station,
    key: Option<KeyEpoch>,
    peer: &mut impl FnMut(Station) -> Option<OwnerContext>,
) -> Result<Candidate<'a>, Error> {
    let record = active(registry, station)?;
    let (interface, index) = registry.interface(station).map_err(|_| Error::Bss)?;
    let interface = active(registry, interface)?;
    let bss = registry
        .tx_bss_ref(interface.station)
        .map_err(|_| Error::Bss)?
        .ok_or(Error::Bss)?;
    let profile = interface
        .bss_profile_ref()
        .filter(|profile| profile.state != BssState::Inactive)
        .ok_or(Error::Bss)?;
    let channel = bss.channel.ok_or(Error::Bss)?;
    let membership = bss.membership.as_ref().ok_or(Error::Topology)?;
    if let BssMode::Multi { primary, link, .. } = membership.mode {
        active(registry, primary)?;
        let primary_bss = registry
            .tx_bss_ref(primary)
            .map_err(|_| Error::Bss)?
            .ok_or(Error::Topology)?;
        let primary_membership = primary_bss.membership.as_ref().ok_or(Error::Topology)?;
        if group(primary_membership.mode) != Some(primary)
            || primary_membership.mac != membership.mac
            || matches!(record.kind, Kind::Peer { link: id, .. } if id != link)
        {
            return Err(Error::Topology);
        }
    }
    let link = match record.kind {
        Kind::Peer {
            peer: id,
            link,
            lifetime,
            ..
        } => {
            let Some(OwnerContext::Peer(context)) = peer(station) else {
                return Err(Error::Station);
            };
            if context.link.station != station
                || context.link.peer != id
                || context.link.id != link
                || context.link.lifetime != lifetime
            {
                return Err(Error::Station);
            }
            if key.is_some_and(|identity| {
                identity.identity().scope != (Scope::Pairwise { peer: id })
                    || context.key != Some(identity)
            }) {
                return Err(Error::Key);
            }
            Some(context)
        }
        Kind::Interface { .. } | Kind::Broadcast { .. } => {
            // A receive-only GTK is scoped to the remote transmitter, not
            // the local interface. It can never authorize a local group TX.
            if let Some(identity) = key
                && (identity.identity().scope != local::scope(interface.station)
                    || peer(interface.station)
                        != Some(OwnerContext::Group {
                            interface: interface.station,
                            key: Some(identity),
                        }))
            {
                return Err(Error::Key);
            }
            None
        }
        Kind::Global => return Err(Error::OffChannel),
    };
    if key.is_some()
        && (record.data_key() != key.map(KeyEpoch::identity)
            || key.is_some_and(|epoch| epoch.identity().index >= 4))
    {
        return Err(Error::Key);
    }
    Ok(Candidate {
        record,
        interface,
        revision: Revision {
            station: record.activation().ok_or(Error::Station)?,
            interface: interface.activation().ok_or(Error::Station)?,
            bss: bss.revision().serial(),
            association: link.map(|peer| peer.link.revision),
            egress: Egress {
                incarnation: record.station.incarnation,
                wlan: record.station.wlan,
                interface: interface.station.incarnation,
                link: link.map(|peer| peer.link.lifetime),
                radio: bss.selectors.radio,
                primary: channel.control,
                streams: channel.streams,
            },
        },
        bss,
        membership,
        profile,
        peer: link,
        index,
    })
}

const fn group(mode: BssMode) -> Option<Station> {
    match mode {
        BssMode::Single => None,
        BssMode::Multi { primary, .. } => Some(primary),
    }
}

fn save(revisions: &mut Revisions, candidate: &Candidate<'_>) -> Result<(), Error> {
    let slot = revisions
        .get_mut(usize::from(candidate.index))
        .ok_or(Error::Topology)?;
    if slot.replace(candidate.revision).is_some() {
        return Err(Error::Topology);
    }
    Ok(())
}

#[inline(never)]
fn inventory(
    registry: &Registry,
    station: Station,
    key: Option<KeyEpoch>,
    peer: &mut impl FnMut(Station) -> Option<OwnerContext>,
    mut visit: impl FnMut(&Candidate<'_>, bool) -> Result<(), Error>,
) -> Result<Revisions, Error> {
    let selected = candidate(registry, station, key, peer)?;
    let mut revisions = [None; BSS_COUNT as usize];
    save(&mut revisions, &selected)?;
    visit(&selected, true)?;
    let mld = group(selected.membership.mode);
    if let Kind::Peer { peer: id, .. } = selected.record.kind {
        // Firmware may perform MLD link/address translation. The DIS_MAT
        // bit alone is not proof of fixed egress. Qualify every retained
        // firmware-programmed sibling rather than assuming a selected WCID
        // constrains autonomous rate/link selection.
        for record in registry.records_ref().filter(|record| {
            record.station != station
                && !matches!(record.phase, Phase::Reserved | Phase::Retired)
                && matches!(record.kind, Kind::Peer { peer, .. } if peer == id)
        }) {
            let sibling = candidate(registry, record.station, key, peer)?;
            if mld.is_none()
                || group(sibling.membership.mode) != mld
                || sibling.membership.mac != selected.membership.mac
            {
                return Err(Error::Topology);
            }
            save(&mut revisions, &sibling)?;
            visit(&sibling, false)?;
        }
    } else if let Some(primary) = mld {
        // Interface/group traffic may be routed via another MLD link.
        // Validate that inventory too. A link-local GTK must not be used
        // across another link with a different key identity.
        for record in registry.records_ref().filter(|record| {
            matches!(record.kind, Kind::Interface { .. })
                && record.station != selected.interface.station
                && !matches!(record.phase, Phase::Reserved | Phase::Retired)
        }) {
            let bss = registry
                .tx_bss_ref(record.station)
                .map_err(|_| Error::Bss)?
                .ok_or(Error::Topology)?;
            let membership = bss.membership.as_ref().ok_or(Error::Topology)?;
            if group(membership.mode) == Some(primary) {
                let target = if matches!(selected.record.kind, Kind::Broadcast { .. }) {
                    bss.broadcast
                } else {
                    record.station
                };
                let sibling = candidate(registry, target, key, peer)?;
                save(&mut revisions, &sibling)?;
                visit(&sibling, false)?;
            }
        }
    }
    Ok(revisions)
}

#[derive(Clone, Copy)]
struct Frame {
    data: bool,
    native: bool,
    receiver: [u8; 6],
    protocol: Option<u16>,
    fixed: Option<u8>,
}

fn frame(packet: Span<'_>, request: Request) -> Result<Frame, Error> {
    let descriptor = Descriptor::encode(packet, request).map_err(|_| Error::Descriptor)?;
    let fixed =
        (descriptor.0[1] & (1 << 31) != 0).then_some(((descriptor.0[6] >> 16) & 0x3f) as u8);
    match request.format {
        Format::Ethernet { .. } => {
            let ethernet = msdu::Ethernet::from_wire(packet).map_err(|_| Error::Descriptor)?;
            Ok(Frame {
                data: true,
                native: false,
                receiver: ethernet.header.destination,
                protocol: Some(ethernet.header.protocol),
                fixed,
            })
        }
        Format::Native => {
            let fc = FrameControl::from_wire(packet.read(0).map_err(|_| Error::Descriptor)?);
            if fc.protected() && request.protection == Protection::None {
                return Err(Error::Key);
            }
            let data = fc.frame_type() == FrameType::Data;
            let aggregate = fc.qos_data()
                && QosControl::from_wire(
                    packet
                        .read(if fc.four_address() { 30 } else { 24 })
                        .map_err(|_| Error::Descriptor)?,
                )
                .amsdu_present();
            let protocol = if data
                && fc.subtype() & 4 == 0
                && !fc.more_fragments()
                && !aggregate
                && packet
                    .read::<1>(22)
                    .is_ok_and(|seq| seq[0].trailing_zeros() >= 4)
            {
                packet
                    .suffix(fc.fixed_header_len())
                    .ok()
                    .and_then(msdu::tunnel)
                    .map(|(protocol, _)| protocol)
            } else {
                None
            };
            Ok(Frame {
                data,
                native: true,
                receiver: packet.read(4).map_err(|_| Error::Descriptor)?,
                protocol,
                fixed,
            })
        }
    }
}

const fn client(profile: &BssProfile) -> bool {
    matches!(
        profile.connection,
        Connection::InfrastructureStation | Connection::P2pClient
    )
}

const fn role_matches(role: Role, connection: Connection) -> bool {
    matches!(
        (role, connection),
        (Role::Station, Connection::InfrastructureStation)
            | (Role::P2pClient, Connection::P2pClient)
            | (
                Role::AccessPoint | Role::ApVlan,
                Connection::InfrastructureAp
            )
            | (Role::P2pGo, Connection::P2pGo)
            | (Role::AdHoc, Connection::AdHoc)
            | (Role::NanData, Connection::Nan)
    )
}

#[inline(never)]
fn qualify_packet(
    candidate: &Candidate<'_>,
    frame: Frame,
    intent: Intent<'_>,
    selected: bool,
) -> Result<(), Error> {
    let request = intent.request;
    if selected {
        let link = request.link.ok_or(Error::Descriptor)?;
        let selectors = candidate.bss.selectors;
        let radio = selectors.radio;
        if link.own_mac != selectors.own_mac
            || link.wmm != selectors.wmm
            || link.band != radio
            || link.mld != group(candidate.membership.mode).is_some()
        {
            return Err(Error::Descriptor);
        }
    }
    if frame.data && candidate.profile.state != BssState::Connected {
        return Err(Error::Port);
    }
    let multicast = frame.receiver[0] & 1 != 0;
    if let Some(peer) = candidate.peer {
        if !role_matches(peer.policy.role, candidate.profile.connection) {
            return Err(Error::Port);
        }
        if selected
            && (frame.native
                || (!client(candidate.profile) || peer.policy.direct_link_peer)
                    && !peer.policy.four_address)
            && frame.receiver != peer.link.addresses.peer
        {
            return Err(Error::Port);
        }
        if frame.data {
            let port = peer
                .policy
                .cleartext
                .admit(
                    intent.key.is_some(),
                    peer.policy.port().map_err(|_| Error::Port)?,
                )
                .map_err(|_| Error::Port)?;
            let control_port = frame
                .protocol
                .is_some_and(|protocol| port.control(protocol));
            if !port.authorized && !control_port {
                return Err(Error::Port);
            }
            // Native fragmented or aggregate EAPOL cannot use the plain
            // control-port exception to smuggle ordinary data.
            if control_port && request.flags.has(Flags::AMSDU) && !port.authorized {
                return Err(Error::Port);
            }
            if !frame.native && !peer.policy.offload.translation {
                return Err(Error::Port);
            }
        }
    } else if frame.data {
        if client(candidate.profile)
            || !multicast
            || candidate.record.station != candidate.bss.broadcast
        {
            return Err(Error::Port);
        }
        let security = candidate.bss.security.ok_or(Error::Port)?;
        let open = security.status == EncryptionStatus::None && security.cipher == Cipher::None;
        if open == intent.key.is_some() {
            return Err(Error::Key);
        }
    } else if intent.key.is_some() && !multicast {
        return Err(Error::Key);
    }
    Ok(())
}

/// PHY classes that the acknowledged BASIC mode bytes permit on this band.
/// Other-band bits are irrelevant; legacy fallback for HT/VHT/HE/EHT is
/// included on 2.4/5 GHz. 6 GHz is governed by HE/EHT authority.
const fn modes([base, ext]: [u8; 2], channel: ChannelContext) -> [bool; 4] {
    match channel.control.band {
        Band::Ghz2 => [
            base & 2 != 0,
            base & (4 | 8 | 64) != 0 || ext & 2 != 0,
            base & 64 != 0 || ext & 2 != 0,
            ext & 2 != 0,
        ],
        Band::Ghz5 => [
            false,
            base & (1 | 16 | 32 | 128) != 0 || ext & 4 != 0,
            base & 128 != 0 || ext & 4 != 0,
            ext & 4 != 0,
        ],
        Band::Ghz6 => [false, false, ext & 9 != 0, ext & 8 != 0],
        _ => [false; 4],
    }
}

/// Next narrower contiguous primary-containing emission. The native
/// programmed RLM context uses exact center channels, not a band index.
/// All supported MT7925 widths are powers of two from 20 through 160 MHz.
fn narrower(channel: ChannelContext) -> Option<ChannelContext> {
    let (width, quarter) = match channel.width {
        Bandwidth::Mhz160 => (Bandwidth::Mhz80, 40_000),
        Bandwidth::Mhz80 => (Bandwidth::Mhz40, 20_000),
        Bandwidth::Mhz40 => (Bandwidth::Mhz20, 10_000),
        _ => return None,
    };
    let primary = channel.control.frequency_khz()?;
    let center = channel.center.frequency_khz()?;
    let center = if primary > center {
        center.checked_add(quarter)?
    } else {
        center.checked_sub(quarter)?
    };
    Some(ChannelContext {
        center: wireless_ieee80211::channel::Channel::from_frequency_khz(
            channel.control.band,
            center,
        )?,
        second: None,
        width,
        ..channel
    })
}

/// Widths that a programmed fixed-rate waveform can occupy. Legacy
/// modulation always uses the primary 20 MHz; HE uses the same
/// primary-aligned width possibilities as native rate fallback.
pub fn fixed_geometries(channel: ChannelContext, phy: Phy) -> impl Iterator<Item = ChannelContext> {
    let first = if matches!(phy, Phy::Cck | Phy::Ofdm) {
        ChannelContext {
            center: channel.control,
            second: None,
            width: Bandwidth::Mhz20,
            ..channel
        }
    } else {
        channel
    };
    core::iter::successors(Some(first), |channel| narrower(*channel))
}

/// Enumerate every waveform that acknowledged BASIC modes can emit,
/// including autonomous rate fallback and primary-aligned bandwidth fallback.
///
/// A fixed-rate frame narrows the PHY set to its actual programmed slot.
/// This is shared by RF reservation and packet admission.
/// # Errors
/// Invalid or unsupported channel geometry, no eligible PHY, or an
/// unsupported fixed-rate slot.
pub fn required_waveforms(
    channel: ChannelContext,
    phy_mode: [u8; 2],
    fixed: Option<u8>,
) -> Result<impl Iterator<Item = (ChannelContext, Phy)>, Error> {
    channel.body().map_err(|_| Error::Radio)?;
    if !matches!(
        channel.width,
        Bandwidth::Mhz20 | Bandwidth::Mhz40 | Bandwidth::Mhz80 | Bandwidth::Mhz160
    ) {
        return Err(Error::Radio);
    }
    let allowed = modes(phy_mode, channel);
    let required = if let Some(rate) = fixed {
        // A fixed slot is admissible only when native boot programmed
        // that exact waveform. 6 GHz uses HE rather than legacy OFDM.
        let index = match crate::legacy::fixed_phy(rate).ok_or(Error::Radio)? {
            Phy::Cck => 0,
            Phy::Ofdm => 1,
            Phy::He => 2,
            Phy::Eht => 3,
        };
        if !allowed[index] {
            return Err(Error::Radio);
        }
        core::array::from_fn(|i| i == index)
    } else {
        allowed
    };
    if !required.iter().any(|mode| *mode) {
        return Err(Error::Radio);
    }
    // Validate the entire geometry chain before providing an iterator.
    let mut geometry = channel;
    while geometry.width != Bandwidth::Mhz20 {
        geometry = narrower(geometry).ok_or(Error::Radio)?;
        geometry.body().map_err(|_| Error::Radio)?;
    }
    Ok([Phy::Cck, Phy::Ofdm, Phy::He, Phy::Eht]
        .into_iter()
        .zip(required)
        .filter(|&(_, enabled)| enabled)
        .flat_map(move |(phy, _)| {
            let first = if matches!(phy, Phy::Cck) || (phy == Phy::Ofdm && fixed.is_some()) {
                ChannelContext {
                    center: channel.control,
                    second: None,
                    width: Bandwidth::Mhz20,
                    ..channel
                }
            } else {
                channel
            };
            core::iter::successors(Some(first), |channel| narrower(*channel))
                .map(move |geometry| (geometry, phy))
        }))
}

#[inline(never)]
fn qualify_rf(
    candidate: &Candidate<'_>,
    frame: Frame,
    grant: Grant,
    radio: &Regulatory,
    permit: &mut impl FnMut(Waveform) -> Result<Permit, regulatory::Error>,
) -> Result<Waveforms, Error> {
    if grant.interface != candidate.interface.station
        || matches!(grant.usage, Usage::Listen)
        || !client(candidate.profile) && grant.usage != Usage::Initiate
        || client(candidate.profile) && frame.data && !matches!(grant.usage, Usage::Client(_))
    {
        return Err(Error::Radio);
    }
    let channel = candidate.bss.channel.ok_or(Error::Bss)?;
    let mut waveforms = Waveforms::default();
    for (geometry, phy) in required_waveforms(channel, candidate.bss.phy_mode, frame.fixed)? {
        let requirement = Waveform {
            interface: grant.interface,
            station: candidate.record.station,
            peer: candidate.peer.map(|peer| peer.link),
            channel: geometry,
            usage: grant.usage,
            phy,
        };
        let permit = permit(requirement).map_err(|_| Error::Radio)?;
        if !radio.current(permit)
            || permit.channel() != geometry
            || permit.usage() != grant.usage
            || permit.phy() != phy
            || permit.limit().is_none()
        {
            return Err(Error::Radio);
        }
        waveforms.insert(phy, geometry.width)?;
    }
    Ok(waveforms)
}

/// Admit the original logical frame against the actual acknowledged BSS
/// and exact key/peer state, then qualify every possible egress link and
/// modulation.
///
/// The permit callback uses the original committed channel
/// table and original shared RF authority; it cannot substitute a permit
/// for another BSS, geometry, width, or PHY.
/// # Errors
/// Invalid original packet, unavailable authority or incomplete link inventory.
#[inline(never)]
pub fn authorize(
    registry: &Registry,
    radio: &Regulatory,
    intent: Intent<'_>,
    packet: Span<'_>,
    mut peer: impl FnMut(Station) -> Option<OwnerContext>,
    mut permit: impl FnMut(Waveform) -> Result<Permit, regulatory::Error>,
) -> Result<Authority, Error> {
    let request = intent.request;
    if request.timing != Timing::Normal
        || request.flags.has(Flags::INJECTED)
        || matches!(request.queue, Queue::Beacon | Queue::Discovery)
    {
        return Err(Error::OffChannel);
    }
    if request.wlan != intent.station.wlan
        || request.protection == Protection::BipCmac
        || (request.protection == Protection::Encrypt) != intent.key.is_some()
    {
        return Err(Error::Key);
    }
    let generation = radio.generation().ok_or(Error::Radio)?;
    if generation.epoch() != intent.station.epoch {
        return Err(Error::Radio);
    }
    let frame = frame(packet, request)?;
    let mut original_peer = None;
    let mut waveforms = [Waveforms::default(); BSS_COUNT as usize];
    let revisions = inventory(
        registry,
        intent.station,
        intent.key,
        &mut peer,
        |candidate, selected| {
            if selected {
                original_peer = candidate.peer.map(|peer| peer.link.peer);
            }
            qualify_packet(candidate, frame, intent, selected)?;
            let mut grants = intent
                .grants
                .iter()
                .filter(|grant| grant.interface == candidate.interface.station);
            let grant = *grants.next().ok_or(Error::Radio)?;
            if grants.next().is_some() {
                return Err(Error::Radio);
            }
            let admitted = qualify_rf(candidate, frame, grant, radio, &mut permit)?;
            *waveforms
                .get_mut(usize::from(candidate.index))
                .ok_or(Error::Topology)? = admitted;
            Ok(())
        },
    )?;
    if revisions.iter().flatten().count() != intent.grants.len() {
        return Err(Error::Topology);
    }
    Ok(Authority {
        station: intent.station,
        key: intent.key,
        generation,
        peer: original_peer,
        revisions,
        waveforms,
    })
}
