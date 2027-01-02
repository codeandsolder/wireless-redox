// SPDX-License-Identifier: GPL-2.0-only
//! Connac3 per-link device, BSS and station-record commands.
//!
//! The request target includes the exact registry reservation, not merely
//! a reusable WCID. Typed records use the reference's packed wire layout.

use crate::{
    mcu::{Command, Operation as McuOperation, Response, UNIFIED_HEADER_LEN},
    session::{Epoch, Reply},
    station::{self, Kind, Operation, Outcome, Phase, Registry, Target, Ticket},
    status::Station,
    tlv,
    transport::{self, Link, Publication, SessionTransport},
};
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ieee80211::{
    channel::{Band, Channel},
    qos::Tid,
    sequence::Sequence,
};

/// Unified device information command.
pub const DEVICE: Command = Command::Unified {
    id: 1,
    operation: McuOperation::Set,
};
/// Unified BSS information command.
pub const BSS: Command = Command::Unified {
    id: 2,
    operation: McuOperation::Set,
};
/// Unified station-record command.
pub const STATION: Command = Command::Unified {
    id: 3,
    operation: McuOperation::Set,
};

const MAX_PAYLOAD: usize = u16::MAX as usize - UNIFIED_HEADER_LEN;

/// Invalid command construction or transaction geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong target role or transaction kind.
    Target,
    /// Invalid wire field or inconsistent link geometry.
    Geometry,
    /// Missing, duplicated or incorrectly ordered record.
    Records,
    /// Output storage or firmware wire extent is insufficient.
    Storage,
    /// Registry identity validation failed.
    Registry(station::Error),
}

impl From<station::Error> for Error {
    fn from(error: station::Error) -> Self {
        Self::Registry(error)
    }
}

/// Firmware connection type, distinct from host controlled-port policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Connection {
    /// Infrastructure client.
    InfrastructureStation = 0x1_0001,
    /// Infrastructure AP.
    InfrastructureAp = 0x1_0002,
    /// P2P client.
    P2pClient = 0x2_0001,
    /// P2P group owner.
    P2pGo = 0x2_0002,
    /// Independent BSS.
    AdHoc = 0x4_0004,
    /// Interface broadcast station.
    Broadcast = 0x1_0020,
    /// Neighbor awareness networking.
    Nan = 0x40_0000,
}

/// Firmware MAC/radio selectors for one BSS.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Selectors {
    /// Own-MAC index.
    pub own_mac: u8,
    /// Hardware radio index, or automatic firmware selection.
    pub radio: Option<u8>,
    /// WMM set.
    pub wmm: u8,
    /// Firmware link index (not IEEE link ID).
    pub firmware_link: u8,
}

impl Selectors {
    const fn validate(self) -> Result<(), Error> {
        if self.own_mac >= 64
            || self.wmm >= 4
            || self.firmware_link >= station::BSS_COUNT
            || matches!(self.radio, Some(radio) if radio >= 3)
        {
            return Err(Error::Geometry);
        }
        Ok(())
    }

    const fn radio(self) -> u8 {
        match self.radio {
            Some(radio) => radio,
            None => 0xff,
        }
    }

    const fn hardware_bss(self) -> u8 {
        if self.own_mac > 0x10 { 0 } else { self.own_mac }
    }
}

fn unicast(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BeaconChange {
    Enable(crate::pm::Timing),
    Disable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Form {
    Device(bool),
    Bss(Option<BssState>),
    InterfaceBasic(BssState),
    RestoreClient,
    Offload,
    Edca,
    Station,
}

/// Complete encoded command bound to its original target.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    target: Target,
    form: Form,
    selectors: Selectors,
    references: [Option<Station>; 3],
    channel: Option<ChannelContext>,
    role: Option<Connection>,
    phy_mode: Option<[u8; 2]>,
    membership: Option<BssMembership>,
    security: Option<Security>,
    required_profile: Option<BssProfile>,
    beacon_change: Option<BeaconChange>,
    edca: Option<crate::edca::Queues>,
    enables_rf: bool,
    bytes: &'a [u8],
}

impl<'a> Request<'a> {
    /// Original host operation reservation.
    #[must_use = "retain the original transaction through publication"]
    pub const fn ticket(self) -> Ticket {
        self.target.ticket()
    }

    /// Firmware command dialect.
    #[must_use = "send using the command matching this payload"]
    pub const fn command(self) -> Command {
        match self.form {
            Form::Device(_) => DEVICE,
            Form::Bss(_) | Form::InterfaceBasic(_) | Form::RestoreClient => BSS,
            Form::Station => STATION,
            Form::Offload => crate::pm::OFFLOAD,
            Form::Edca => crate::edca::COMMAND,
        }
    }

    const fn basic_profile(self) -> Option<BssProfile> {
        match (self.form, self.role) {
            (Form::Bss(Some(state)) | Form::InterfaceBasic(state), Some(connection)) => {
                Some(BssProfile {
                    connection,
                    state,
                    revision: self.target.ticket(),
                })
            }
            (Form::RestoreClient, Some(connection)) => Some(BssProfile {
                connection,
                state: BssState::Disconnected,
                revision: self.target.ticket(),
            }),
            _ => None,
        }
    }

    // The immutable payload comes from the typed writers in this module.
    fn record(self, tag: u16) -> Option<&'a [u8]> {
        let mut bytes = self.bytes.get(match self.form {
            Form::Station => 8..,
            Form::Bss(_) => 4..,
            _ => return None,
        })?;
        while !bytes.is_empty() {
            let (record, rest) = tlv::split(bytes).ok()?;
            if record.tag == tag {
                return Some(record.body);
            }
            bytes = rest;
        }
        None
    }

    fn mld_primary(self) -> Option<NonZeroU64> {
        let body = self.record(0x20)?;
        let primary = u16::from_le_bytes(body.get(6..8)?.try_into().ok()?);
        self.references
            .into_iter()
            .flatten()
            .find(|station| station.wlan == primary)
            .map(|station| station.incarnation)
    }

    fn peer_program(self, previous: Option<PeerProgram>) -> Option<PeerProgram> {
        if self.form != Form::Station {
            return previous;
        }
        let basic = self.record(0);
        let state = match self.record(7).and_then(|state| state.first()).copied() {
            Some(0) => StationState::None,
            Some(1) => StationState::Authenticated,
            Some(2) => StationState::Associated,
            Some(_) => return None,
            None => previous?.state,
        };
        let (connection, address) = if let Some(basic) = basic {
            (
                u32::from_le_bytes(basic.get(..4)?.try_into().ok()?),
                basic.get(8..14)?.try_into().ok()?,
            )
        } else {
            let original = previous?;
            (original.connection, original.address)
        };
        Some(PeerProgram {
            connection,
            address,
            state,
            vht_opmode: self
                .record(7)
                .and_then(|body| body.get(8).copied())
                .or_else(|| previous.and_then(|original| original.vht_opmode))
                .filter(|&value| value != 0),
            translation: self
                .record(0x2b)
                .and_then(|body| body.get(2))
                .map(|disabled| *disabled == 0)
                .or_else(|| previous.and_then(|original| original.translation)),
            aid: self
                .association_id()
                .or_else(|| previous.map(|original| original.aid))?,
        })
    }

    /// AID in the original encoded peer BASIC record. Zero represents
    /// an AP which did not supply a valid AID, not a synthetic assignment.
    #[must_use = "the association ID must come from the peer response"]
    pub fn association_id(self) -> Option<u16> {
        if self.form != Form::Station {
            return None;
        }
        Some(u16::from_le_bytes(
            self.record(0)?.get(6..8)?.try_into().ok()?,
        ))
    }

    /// Exact firmware payload bytes.
    #[must_use = "retain the validated command extent"]
    pub const fn bytes(self) -> &'a [u8] {
        self.bytes
    }
}

/// Encode the interface `DEV_INFO_ACTIVE` record.
///
/// # Errors
/// Wrong station role, operation, selectors or output extent.
pub fn device(
    target: Target,
    selectors: Selectors,
    mac: [u8; 6],
    enable: bool,
    output: &mut [u8],
) -> Result<Request<'_>, Error> {
    if !matches!(target.kind(), Kind::Interface { .. })
        || !matches!(
            (target.ticket().operation(), enable),
            (Operation::Install, true) | (Operation::Remove, false)
        )
    {
        return Err(Error::Target);
    }
    selectors.validate()?;
    if !unicast(mac) {
        return Err(Error::Geometry);
    }
    let bytes = output.get_mut(..16).ok_or(Error::Storage)?;
    bytes.fill(0);
    bytes[0] = selectors.own_mac;
    bytes[1] = selectors.radio();
    bytes[6] = 12;
    bytes[8] = u8::from(enable);
    bytes[9] = selectors.firmware_link;
    bytes[10..16].copy_from_slice(&mac);
    Ok(Request {
        target,
        form: Form::Device(enable),
        selectors,
        references: [None; 3],
        channel: None,
        role: None,
        phy_mode: None,
        membership: None,
        security: None,
        required_profile: None,
        edca: None,
        beacon_change: None,
        enables_rf: enable,
        bytes,
    })
}

/// Encode the BSS BASIC companion of `DEV_INFO_ACTIVE`.
///
/// Unlike association BASIC, removal clears active even
/// for an infrastructure client, and the final byte is the firmware
/// link index rather than the device-wide BSS index.
///
/// # Errors
/// Wrong interface operation, invalid role, selectors, alias or extent.
pub fn interface_basic<'a>(
    registry: &Registry,
    target: Target,
    selectors: Selectors,
    connection: Connection,
    broadcast: Station,
    output: &'a mut [u8],
) -> Result<Request<'a>, Error> {
    let enable = match target.ticket().operation() {
        Operation::Install => true,
        Operation::Remove => false,
        Operation::Update => return Err(Error::Target),
    };
    if registry.target(target.ticket())? != target
        || !matches!(target.kind(), Kind::Interface { .. })
        || matches!(connection, Connection::Broadcast | Connection::P2pClient)
        || broadcast
            != registry
                .grouped_broadcast(target.ticket())?
                .unwrap_or_else(|| target.station())
    {
        return Err(Error::Target);
    }
    selectors.validate()?;
    let bytes = encode_interface_basic(target, selectors, connection, broadcast, enable, output)?;
    Ok(Request {
        target,
        form: Form::InterfaceBasic(if enable {
            BssState::Disconnected
        } else {
            BssState::Inactive
        }),
        selectors,
        references: [Some(broadcast), Some(target.station()), None],
        channel: None,
        role: Some(connection),
        phy_mode: Some([0; 2]),
        membership: None,
        security: None,
        required_profile: None,
        edca: None,
        beacon_change: None,
        enables_rf: enable,
        bytes,
    })
}

fn encode_interface_basic(
    target: Target,
    selectors: Selectors,
    connection: Connection,
    broadcast: Station,
    enable: bool,
    output: &mut [u8],
) -> Result<&[u8], Error> {
    let bytes = output.get_mut(..36).ok_or(Error::Storage)?;
    bytes.fill(0);
    bytes[0] = target.bss();
    bytes[6] = 32;
    bytes[8] = u8::from(enable);
    bytes[9] = selectors.own_mac;
    bytes[10] = selectors.hardware_bss();
    bytes[11] = selectors.radio();
    bytes[12..16].copy_from_slice(&(connection as u32).to_le_bytes());
    bytes[16] = u8::from(connection != Connection::Nan || !enable);
    bytes[17] = selectors.wmm;
    bytes[24..26].copy_from_slice(&broadcast.wlan.to_le_bytes());
    bytes[30..32].copy_from_slice(&target.station().wlan.to_le_bytes());
    bytes[35] = selectors.firmware_link;
    Ok(bytes)
}

/// Original confirmed disconnected interface installation geometry.
/// Association BASIC updates may select other physical radio/link
/// selectors, but cannot overwrite this original interface identity.
#[derive(Clone, Copy, Debug)]
pub(crate) struct InitialClient {
    pub(crate) selectors: Selectors,
    pub(crate) connection: Connection,
}

/// Restore the original disconnected BASIC after all peer WCIDs have
/// been released.
///
/// The current, retained broadcast alias is authoritative;
/// the old peer's BSSID, channel, PHY, key and MLD metadata are not reused.
///
/// # Errors
/// Wrong restoration reservation, retained peer or invalid output extent.
pub fn restore_client<'a>(
    registry: &Registry,
    ticket: Ticket,
    output: &'a mut [u8],
) -> Result<Request<'a>, Error> {
    let target = registry.target(ticket)?;
    let (initial, profile, broadcast) = registry.client_restore(ticket)?;
    let bytes = encode_interface_basic(
        target,
        initial.selectors,
        initial.connection,
        broadcast,
        true,
        output,
    )?;
    Ok(Request {
        target,
        form: Form::RestoreClient,
        selectors: initial.selectors,
        references: [Some(broadcast), Some(target.station()), None],
        channel: None,
        role: Some(initial.connection),
        phy_mode: Some([0; 2]),
        membership: None,
        security: None,
        required_profile: Some(profile),
        edca: None,
        beacon_change: None,
        enables_rf: true,
        bytes,
    })
}

/// BSS activation and connection state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BssState {
    /// Inactive/disconnected (including interface deletion).
    Inactive,
    /// Active interface, not yet associated.
    Disconnected,
    /// Active and connected.
    Connected,
}

/// Last firmware-acknowledged BSS BASIC role and connection state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BssProfile {
    /// Firmware connection type.
    pub connection: Connection,
    /// Last confirmed activation/association state.
    pub state: BssState,
    revision: Ticket,
}

impl BssProfile {
    /// Original acknowledged BASIC transaction, changing even when the
    /// new role and connection state happen to match the previous ones.
    #[must_use = "do not carry prepared autonomous policy across a BSS revision"]
    pub const fn revision(self) -> Ticket {
        self.revision
    }
}

/// Last acknowledged TX-relevant BSS configuration.
///
/// A channel-only update preserves the BASIC selectors and PHY modes, while every
/// accepted BSS update renews the revision. No channel is inferred from
/// the band or WCID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxBss {
    /// Actual BASIC MAC/radio selectors.
    pub selectors: Selectors,
    /// Firmware `PHY_MODE` and `PHY_MODE_EXT` bytes.
    pub phy_mode: [u8; 2],
    /// Firmware broadcast/multicast route from the BASIC record.
    pub broadcast: Station,
    // Preserve the actual BASIC station reference and wire body so a
    // disconnect can use the original firmware link, timing and address.
    basic_station: Station,
    basic_body: [u8; 28],
    /// Last acknowledged BSS RLM geometry.
    pub channel: Option<ChannelContext>,
    /// Last acknowledged MLD membership.
    pub membership: Option<BssMembership>,
    /// Acknowledged firmware BSS security configuration.
    pub security: Option<Security>,
    /// Acknowledged contention parameters for this BSS.
    pub edca: Option<crate::edca::Queues>,
    revision: Ticket,
}

impl TxBss {
    /// Exact configuration transaction revision.
    #[must_use = "invalidate queued TX on an acknowledged BSS change"]
    pub const fn revision(self) -> Ticket {
        self.revision
    }

    /// Exact peer or interface WCID named by the acknowledged BASIC.
    #[must_use = "retain the exact firmware BASIC peer reference"]
    pub const fn basic_station(&self) -> Station {
        self.basic_station
    }

    fn apply(previous: Option<Self>, request: &Request<'_>) -> Option<Self> {
        let previous = if request.form == Form::RestoreClient {
            None
        } else {
            previous
        };
        let mut state = if let Some(phy_mode) = request.phy_mode {
            Self {
                selectors: request.selectors,
                phy_mode,
                broadcast: request.references[0]?,
                basic_station: request.references[1]?,
                basic_body: request.bytes.get(8..36)?.try_into().ok()?,
                channel: previous
                    .filter(|state| {
                        state.selectors.radio == request.selectors.radio
                            && state.selectors.own_mac == request.selectors.own_mac
                    })
                    .and_then(|state| state.channel),
                membership: previous.and_then(|state| state.membership),
                security: previous.and_then(|state| state.security),
                edca: previous
                    .filter(|state| state.selectors == request.selectors)
                    .and_then(|state| state.edca),
                revision: request.ticket(),
            }
        } else {
            previous?
        };
        if let Some(channel) = request.channel {
            state.channel = Some(channel);
        }
        if let Some(membership) = request.membership {
            state.membership = Some(membership);
        }
        if let Some(security) = request.security {
            state.security = Some(security);
        }
        if let Some(edca) = request.edca {
            state.edca = Some(edca);
        }
        state.revision = request.ticket();
        Some(state)
    }
}

/// Deactivate the original closed client BSS without changing its identity.
///
/// Preserve channel, MAC selectors, beacon timing and peer WCID. Unlike
/// ordinary disconnect, clear BASIC active to retire autonomous BSS work.
/// Neither this ACK nor station removal releases the independent event fence.
///
/// # Errors
/// Wrong interface update reservation, foreign peer, unacknowledged
/// BASIC record, remaining active peer or insufficient output.
pub fn deactivate_client<'a>(
    registry: &Registry,
    ticket: Ticket,
    peer: Station,
    output: &'a mut [u8],
) -> Result<Request<'a>, Error> {
    let target = registry.target(ticket)?;
    let owner = registry.record_ref(target.interface())?;
    let profile = owner.bss_profile().ok_or(Error::Target)?;
    let bss = registry
        .tx_bss_ref(target.interface())?
        .ok_or(Error::Target)?;
    let member = registry.record_ref(peer)?;
    if ticket.operation() != Operation::Update
        || !matches!(target.kind(), Kind::Interface { .. })
        || owner.phase != Phase::Updating
        || !matches!(
            profile.connection,
            Connection::InfrastructureStation | Connection::P2pClient
        )
        || profile.state == BssState::Inactive
        || bss.basic_station != peer
        || !matches!(member.kind, Kind::Peer { interface, .. } if interface == target.interface())
        || member.phase != Phase::Closing
        || member.programming()
        || owner.data_key().is_some()
        || member.data_key().is_some()
        || registry.records_ref().any(|r| {
            r.kind.parent() == Some(target.interface())
                && (!matches!(r.phase, Phase::Closing | Phase::Retired) || r.data_key().is_some())
        })
    {
        return Err(Error::Target);
    }
    let bytes = output.get_mut(..36).ok_or(Error::Storage)?;
    bytes[..8].copy_from_slice(&[target.bss(), 0, 0, 0, 0, 0, 32, 0]);
    bytes[8..].copy_from_slice(&bss.basic_body);
    bytes[8] = 0;
    bytes[16] = 1;
    Ok(Request {
        target,
        form: Form::Bss(Some(BssState::Inactive)),
        selectors: bss.selectors,
        references: [Some(bss.broadcast), Some(peer), None],
        channel: None,
        role: Some(profile.connection),
        phy_mode: Some(bss.phy_mode),
        membership: None,
        security: None,
        required_profile: Some(profile),
        edca: None,
        beacon_change: None,
        enables_rf: false,
        bytes,
    })
}

/// Last acknowledged beacon-timing programming for a retained BSS.
/// BASIC changes invalidate this evidence, even if the role is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BeaconTiming {
    /// Firmware-acknowledged beacon/DTIM timing.
    pub timing: crate::pm::Timing,
    /// Exact station transaction that installed this timing.
    pub revision: Ticket,
}

/// Basic BSS configuration. Peer WCID is the command target; the
/// broadcast WCID must resolve to the same interface incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicBss {
    /// Local firmware connection type.
    pub connection: Connection,
    /// Desired firmware BSS state.
    pub state: BssState,
    /// Original broadcast station.
    pub broadcast: Station,
    /// Original peer (or interface station when unassociated).
    pub station: Station,
    /// BSS address (zero permitted for an unassociated interface).
    pub bssid: [u8; 6],
    /// Beacon interval in time units.
    pub beacon_interval: u16,
    /// DTIM period.
    pub dtim_period: u8,
    /// Legacy PHY mode bitset and extended mode bits.
    pub phy_mode: [u8; 2],
    /// Non-HT basic PHY enumeration.
    pub non_ht_phy: u16,
}

/// Construct a per-BSS power/offload update for the exact owning interface.
///
/// Only acknowledged BASIC state qualifies the request; an arbitrary host
/// role or a reusable numeric BSS index does not establish that authority.
///
/// # Errors
/// Wrong target, inactive/unknown BSS, unsupported role, invalid selectors,
/// address geometry or output extent.
pub fn bss_power<'a>(
    registry: &Registry,
    target: Target,
    selectors: Selectors,
    command: crate::pm::BssCommand<'_>,
    output: &'a mut [u8],
) -> Result<Request<'a>, Error> {
    use crate::pm::{BssCommand, EncodeError, Mode};
    selectors.validate()?;
    if registry.target(target.ticket())? != target
        || !matches!(target.kind(), Kind::Interface { .. })
        || target.ticket().operation() != Operation::Update
    {
        return Err(Error::Target);
    }
    let profile = registry
        .record(target.interface())?
        .bss_profile()
        .ok_or(Error::Target)?;
    let client = matches!(
        profile.connection,
        Connection::InfrastructureStation | Connection::P2pClient
    );
    let allowed = match command {
        BssCommand::PowerSave(Mode::Dynamic) => client && profile.state == BssState::Connected,
        BssCommand::PowerSave(Mode::Awake) => client && profile.state != BssState::Inactive,
        BssCommand::BeaconTiming(_) => {
            (client
                || matches!(
                    profile.connection,
                    Connection::InfrastructureAp | Connection::P2pGo
                ))
                && profile.state != BssState::Inactive
        }
        BssCommand::Disable => profile.state != BssState::Inactive,
        BssCommand::Arp(addresses) => {
            client
                && (profile.state == BssState::Connected
                    || addresses.is_empty() && profile.state == BssState::Disconnected)
        }
    };
    if !allowed {
        return Err(Error::Target);
    }
    let len = command
        .encode(target.bss(), output)
        .map_err(|error| match error {
            EncodeError::Geometry => Error::Geometry,
            EncodeError::Storage => Error::Storage,
        })?;
    Ok(Request {
        target,
        form: if matches!(command, BssCommand::Arp(_)) {
            Form::Offload
        } else {
            Form::Bss(None)
        },
        selectors,
        references: [None; 3],
        channel: None,
        role: None,
        phy_mode: None,
        membership: None,
        security: None,
        required_profile: Some(profile),
        edca: None,
        beacon_change: match command {
            BssCommand::BeaconTiming(timing) => Some(BeaconChange::Enable(timing)),
            BssCommand::Disable => Some(BeaconChange::Disable),
            _ => None,
        },
        enables_rf: match command {
            BssCommand::Disable => false,
            BssCommand::Arp(addresses) => !addresses.is_empty(),
            _ => true,
        },
        bytes: &output[..len],
    })
}

/// Encode the complete per-link EDCA configuration for interface installation
/// or update.
///
/// The batch validates the active BSS profile at the position of
/// this command, so initial or changed BSS configuration can precede it.
///
/// # Errors
/// Wrong target, invalid selectors/window, or insufficient output.
pub fn edca(
    target: Target,
    selectors: Selectors,
    queues: crate::edca::Queues,
    output: &mut [u8],
) -> Result<Request<'_>, Error> {
    selectors.validate()?;
    if !matches!(
        (
            target.kind(),
            target.ticket().operation(),
            target.ticket().advance()
        ),
        (
            Kind::Interface { .. },
            Operation::Install | Operation::Update,
            None
        ) | (Kind::Peer { .. }, Operation::Install, None)
            | (
                Kind::Peer { .. },
                Operation::Update,
                Some(StationState::Associated)
            )
    ) {
        return Err(Error::Target);
    }
    let queues = queues.normalized().map_err(|_| Error::Geometry)?;
    let encoded = queues.encode(target.bss()).map_err(|error| match error {
        crate::edca::Error::Target => Error::Target,
        crate::edca::Error::Window | crate::edca::Error::Element => Error::Geometry,
    })?;
    let bytes = output.get_mut(..encoded.len()).ok_or(Error::Storage)?;
    bytes.copy_from_slice(&encoded);
    Ok(Request {
        target,
        form: Form::Edca,
        selectors,
        references: [None; 3],
        channel: None,
        role: None,
        phy_mode: None,
        membership: None,
        security: None,
        required_profile: None,
        edca: Some(queues),
        beacon_change: None,
        enables_rf: false,
        bytes,
    })
}

/// A reusable bounded TLV writer; each tag occurs at most once.
struct Writer<'a> {
    output: &'a mut [u8],
    length: usize,
    count: u16,
    tags: u128,
}

impl<'a> Writer<'a> {
    fn new(output: &'a mut [u8], header: &[u8]) -> Result<Self, Error> {
        output
            .get_mut(..header.len())
            .ok_or(Error::Storage)?
            .copy_from_slice(header);
        Ok(Self {
            output,
            length: header.len(),
            count: 0,
            tags: 0,
        })
    }

    fn append(&mut self, tag: u16, body: &[u8]) -> Result<(), Error> {
        let mask = 1u128.checked_shl(u32::from(tag)).ok_or(Error::Records)?;
        if self.tags & mask != 0 {
            return Err(Error::Records);
        }
        let count = self.count.checked_add(1).ok_or(Error::Records)?;
        let end = self
            .length
            .checked_add(4)
            .and_then(|n| n.checked_add(body.len()))
            .filter(|&n| n <= MAX_PAYLOAD)
            .ok_or(Error::Storage)?;
        tlv::encode(
            tag,
            body,
            self.output
                .get_mut(self.length..end)
                .ok_or(Error::Storage)?,
        )
        .map_err(|_| Error::Storage)?;
        self.tags |= mask;
        self.count = count;
        self.length = end;
        Ok(())
    }

    const fn has(&self, tag: u16) -> bool {
        self.tags & (1u128 << tag) != 0
    }
}

impl core::fmt::Debug for Writer<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("Writer")
            .field("length", &self.length)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// BSS information TLV encoder with caller-owned storage.
#[derive(Debug)]
pub struct Bss<'a> {
    target: Target,
    selectors: Selectors,
    writer: Writer<'a>,
    state: Option<BssState>,
    references: [Option<Station>; 3],
    channel: Option<ChannelContext>,
    role: Option<Connection>,
    phy_mode: Option<[u8; 2]>,
    membership: Option<BssMembership>,
    security: Option<Security>,
}

impl<'a> Bss<'a> {
    /// Initialize a BSS information payload for this exact target.
    ///
    /// # Errors
    /// Invalid selectors or storage.
    #[inline(never)]
    pub fn new(target: Target, selectors: Selectors, output: &'a mut [u8]) -> Result<Self, Error> {
        selectors.validate()?;
        Ok(Self {
            target,
            selectors,
            writer: Writer::new(output, &[target.bss(), 0, 0, 0])?,
            state: None,
            references: [None; 3],
            channel: None,
            role: None,
            phy_mode: None,
            membership: None,
            security: None,
        })
    }

    /// Encode BASIC as the first record.
    ///
    /// # Errors
    /// Wrong broadcast owner, operation, BSS state or record order.
    #[inline(never)]
    pub fn basic(&mut self, registry: &Registry, basic: BasicBss) -> Result<(), Error> {
        if registry.target(self.target.ticket())? != self.target
            || !(basic.broadcast == self.target.interface()
                || registry.record(basic.broadcast)?.kind
                    == Kind::Broadcast {
                        interface: self.target.interface(),
                    })
            || registry.interface(basic.station)?.0 != self.target.interface()
            || matches!(self.target.kind(), Kind::Peer { .. })
                && basic.station != self.target.station()
        {
            return Err(Error::Target);
        }
        if self.writer.count != 0 {
            return Err(Error::Records);
        }
        if basic.state == BssState::Connected && !unicast(basic.bssid)
            || self.target.ticket().operation() == Operation::Remove
                && !matches!(self.target.kind(), Kind::Broadcast { .. })
                && basic.state != BssState::Inactive
            || matches!(self.target.kind(), Kind::Broadcast { .. })
                && (basic.state == BssState::Inactive
                    || (basic.broadcast == self.target.station())
                        == (self.target.ticket().operation() == Operation::Remove))
            || basic.connection == Connection::Broadcast
            || self.target.ticket().operation() == Operation::Install
                && basic.state == BssState::Inactive
        {
            return Err(Error::Geometry);
        }
        let mut body = [0; 28];
        // The client/IBSS firmware BSS remains active during disconnect;
        // DEV_INFO deactivation completes interface deletion.
        body[0] = u8::from(
            basic.state != BssState::Inactive
                || matches!(
                    basic.connection,
                    Connection::InfrastructureStation | Connection::P2pClient | Connection::AdHoc
                ),
        );
        body[1] = self.selectors.own_mac;
        body[2] = self.selectors.hardware_bss();
        body[3] = self.selectors.radio();
        body[4..8].copy_from_slice(&(basic.connection as u32).to_le_bytes());
        body[8] = u8::from(basic.state != BssState::Connected);
        body[9] = self.selectors.wmm;
        body[10..16].copy_from_slice(&basic.bssid);
        body[16..18].copy_from_slice(&basic.broadcast.wlan.to_le_bytes());
        body[18..20].copy_from_slice(&basic.beacon_interval.to_le_bytes());
        body[20] = basic.dtim_period;
        body[21] = basic.phy_mode[0];
        body[22..24].copy_from_slice(&basic.station.wlan.to_le_bytes());
        body[24..26].copy_from_slice(&basic.non_ht_phy.to_le_bytes());
        body[26] = basic.phy_mode[1];
        body[27] = self.target.bss();
        self.writer.append(0, &body)?;
        self.state = Some(basic.state);
        self.role = Some(basic.connection);
        self.phy_mode = Some(basic.phy_mode);
        self.references[0] = Some(basic.broadcast);
        self.references[1] = Some(basic.station);
        Ok(())
    }

    /// Encode the negotiated WMM/QoS enable flag.
    ///
    /// # Errors
    /// Duplicate record or insufficient storage.
    pub fn qos(&mut self, enabled: bool) -> Result<(), Error> {
        self.writer.append(15, &[u8::from(enabled), 0, 0, 0])
    }

    /// Encode the reference BSS security mode/status/cipher fields.
    /// These are firmware enums, not authorization of a controlled port.
    ///
    /// # Errors
    /// Unsupported cipher/mode or duplicate record.
    pub fn security(&mut self, security: Security) -> Result<(), Error> {
        self.writer.append(16, &security.body())?;
        self.security = Some(security);
        Ok(())
    }

    /// Encode the broadcast/multicast rate table and basic-rate bitmap.
    ///
    /// # Errors
    /// Invalid RF band or duplicate record.
    pub fn rates(&mut self, band: Band, fixed: u8) -> Result<(), Error> {
        let (basic, short) = match band {
            Band::Ghz2 => (0x000f_u16, 1),
            Band::Ghz5 | Band::Ghz6 => (0x0540_u16, 0),
            _ => return Err(Error::Geometry),
        };
        let mut body = [0; 12];
        body[2..4].copy_from_slice(&basic.to_le_bytes());
        body[8..11].copy_from_slice(&[short, fixed, fixed]);
        self.writer.append(11, &body)
    }

    /// Encode the slot time (microseconds) without overriding other IFS values.
    ///
    /// # Errors
    /// Invalid slot time or duplicate record.
    pub fn slot_time(&mut self, microseconds: u16) -> Result<(), Error> {
        if !matches!(microseconds, 9 | 20) {
            return Err(Error::Geometry);
        }
        let mut body = [0; 16];
        body[0] = 1;
        body[4..6].copy_from_slice(&microseconds.to_le_bytes());
        self.writer.append(23, &body)
    }

    /// Encode the resolved operating channel context. Host regulatory
    /// permission must have been established separately.
    ///
    /// # Errors
    /// Invalid channel geometry, duplicate record or insufficient storage.
    pub fn channel(&mut self, channel: ChannelContext) -> Result<(), Error> {
        self.writer.append(2, &channel.body()?)?;
        self.channel = Some(channel);
        Ok(())
    }

    /// Encode single-link or MLD BSS membership.
    ///
    /// # Errors
    /// Invalid link membership or duplicate record.
    pub fn mld(&mut self, registry: &Registry, membership: BssMembership) -> Result<(), Error> {
        let (group, link, eml) = match membership.mode {
            BssMode::Single => (0xff, 0xff, false),
            BssMode::Multi { primary, link, eml } => {
                if link >= 16 || !matches!(registry.record(primary)?.kind, Kind::Interface { .. }) {
                    return Err(Error::Geometry);
                }
                (registry.interface(primary)?.1, link, eml)
            }
        };
        if !unicast(membership.mac) {
            return Err(Error::Geometry);
        }
        let mut body = [0; 16];
        body[0] = group;
        body[1] = self.target.bss() + 32;
        body[2..8].copy_from_slice(&membership.mac);
        body[8] = 0xff;
        body[9] = link;
        body[10] = u8::from(eml);
        self.writer.append(26, &body)?;
        self.membership = Some(membership);
        self.references[2] = match membership.mode {
            BssMode::Single => None,
            BssMode::Multi { primary, .. } => Some(primary),
        };
        Ok(())
    }

    /// Encode HE basic operation, retaining the negotiated TX MCS maps.
    ///
    /// # Errors
    /// Invalid packet extension or RTS threshold, duplicate record.
    pub fn he(&mut self, rts: u16, packet_extension: u8, tx_mcs: [u16; 3]) -> Result<(), Error> {
        if rts > 1023 || packet_extension > 4 {
            return Err(Error::Geometry);
        }
        let mut body = [0; 12];
        body[..2].copy_from_slice(&if rts == 0 { 1023u16 } else { rts }.to_le_bytes());
        body[2] = if packet_extension == 0 {
            4
        } else {
            packet_extension
        };
        for (out, map) in body[4..10].as_chunks_mut::<2>().0.iter_mut().zip(tx_mcs) {
            *out = map.to_le_bytes();
        }
        self.writer.append(5, &body)
    }

    /// Encode optional HE BSS color.
    ///
    /// # Errors
    /// Invalid color or duplicate record.
    pub fn color(&mut self, color: Option<u8>) -> Result<(), Error> {
        if color.is_some_and(|color| color == 0 || color >= 64) {
            return Err(Error::Geometry);
        }
        self.writer
            .append(4, &[u8::from(color.is_some()), color.unwrap_or(0), 0, 0])
    }

    /// Encode multi-BSSID indicator and index.
    ///
    /// # Errors
    /// Index lies outside the advertised group or duplicate record.
    pub fn mbssid(&mut self, indicator: u8, index: u8, transmitter_omac: u8) -> Result<(), Error> {
        if indicator > 8 || u16::from(index) >= (1u16 << indicator) || transmitter_omac >= 64 {
            return Err(Error::Geometry);
        }
        self.writer
            .append(6, &[indicator, index, transmitter_omac, 0])
    }

    /// Finish an encoded BSS request. Initial or removal transactions need
    /// the first BASIC TLV; update transactions may target a single TLV.
    ///
    /// # Errors
    /// Missing required records or incompatible removal state.
    #[inline(never)]
    pub fn finish(self) -> Result<Request<'a>, Error> {
        if self.writer.count == 0
            || self.target.ticket().operation() != Operation::Update && self.state.is_none()
        {
            return Err(Error::Records);
        }
        Ok(Request {
            target: self.target,
            form: Form::Bss(self.state),
            selectors: self.selectors,
            references: self.references,
            channel: self.channel,
            role: self.role,
            phy_mode: self.phy_mode,
            membership: self.membership,
            security: self.security,
            required_profile: None,
            edca: None,
            beacon_change: None,
            enables_rf: self.channel.is_some()
                || !matches!(
                    (self.state, self.role),
                    (Some(BssState::Inactive), _)
                        | (
                            Some(BssState::Disconnected),
                            Some(Connection::InfrastructureStation | Connection::P2pClient)
                        )
                ),
            bytes: &self.writer.output[..self.writer.length],
        })
    }
}

/// Firmware authentication mode, independent of the cipher and host port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Authentication {
    /// Open system.
    Open = 0,
    /// Shared key.
    Shared = 1,
    /// WPA enterprise.
    Wpa = 3,
    /// WPA PSK.
    WpaPsk = 4,
    /// WPA without authentication.
    WpaNone = 5,
    /// WPA2 enterprise.
    Wpa2 = 6,
    /// WPA2 PSK.
    Wpa2Psk = 7,
    /// WPA3 SAE.
    Wpa3Sae = 11,
}

/// Connac3 firmware cipher identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Cipher {
    /// Unprotected.
    None = 0,
    /// WEP-40.
    Wep40 = 1,
    /// TKIP.
    Tkip = 2,
    /// CCMP-128.
    Ccmp = 4,
    /// WEP-104.
    Wep104 = 5,
    /// CCMP-256.
    Ccmp256 = 10,
    /// GCMP-128.
    Gcmp = 11,
    /// GCMP-256.
    Gcmp256 = 12,
}

/// Firmware BSS encryption status. This is not controlled-port state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum EncryptionStatus {
    /// WEP.
    Wep = 0,
    /// No encryption.
    None = 1,
    /// TKIP.
    Tkip = 4,
    /// CCMP.
    Ccmp = 6,
    /// GCMP.
    Gcmp = 8,
}

/// Exact negotiated firmware security fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Security {
    /// Authentication mode.
    pub authentication: Authentication,
    /// Encryption status chosen by the firmware policy owner.
    pub status: EncryptionStatus,
    /// Data cipher.
    pub cipher: Cipher,
}
impl Security {
    const fn body(self) -> [u8; 4] {
        [
            self.authentication as u8,
            self.status as u8,
            self.cipher as u8,
            0,
        ]
    }
}

/// Operating bandwidth as encoded by the BSS RLM command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Bandwidth {
    /// 20 MHz.
    Mhz20 = 0,
    /// 40 MHz.
    Mhz40 = 1,
    /// 80 MHz.
    Mhz80 = 2,
    /// 160 MHz.
    Mhz160 = 3,
    /// 10 MHz.
    Mhz10 = 4,
    /// 5 MHz.
    Mhz5 = 5,
    /// Noncontiguous 80+80 MHz.
    Mhz80P80 = 6,
    /// 320 MHz.
    Mhz320 = 7,
}

impl Bandwidth {
    const fn primary_width(self) -> u32 {
        match self {
            Self::Mhz5 => 5,
            Self::Mhz10 => 10,
            Self::Mhz20 => 20,
            Self::Mhz40 => 40,
            Self::Mhz80 | Self::Mhz80P80 => 80,
            Self::Mhz160 => 160,
            Self::Mhz320 => 320,
        }
    }
}

/// Validated channel geometry and RF stream inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelContext {
    /// Primary channel.
    pub control: Channel,
    /// First center channel.
    pub center: Channel,
    /// Secondary center for noncontiguous 80+80 MHz (if present).
    pub second: Option<Channel>,
    /// Operating width.
    pub width: Bandwidth,
    /// TX and RX stream counts.
    pub streams: [u8; 2],
}

impl ChannelContext {
    pub(crate) fn body(self) -> Result<[u8; 12], Error> {
        let band = match self.control.band {
            Band::Ghz2 => 1,
            Band::Ghz5 => 2,
            Band::Ghz6 => 3,
            _ => return Err(Error::Geometry),
        };
        let control = self.control.frequency_khz().ok_or(Error::Geometry)?;
        let center = self.center.frequency_khz().ok_or(Error::Geometry)?;
        let width = self.width.primary_width();
        if self.center.band != self.control.band
            || self.streams.iter().any(|&n| !(1..=8).contains(&n))
            || band == 1 && width > 40
            || band != 3 && self.width == Bandwidth::Mhz320
        {
            return Err(Error::Geometry);
        }
        let offset = control.abs_diff(center);
        // Primary 20 MHz centers occupy odd 10 MHz offsets within wider
        // contiguous segments. Narrow channels share the center.
        if if width <= 20 {
            offset != 0
        } else {
            offset >= width * 500 || offset % 20_000 != 10_000
        } {
            return Err(Error::Geometry);
        }
        let second = match (self.width, self.second) {
            (Bandwidth::Mhz80P80, Some(second)) => {
                let frequency = second.frequency_khz().ok_or(Error::Geometry)?;
                if second.band != self.control.band || frequency.abs_diff(center) <= 80_000 {
                    return Err(Error::Geometry);
                }
                u8::try_from(second.number).map_err(|_| Error::Geometry)?
            }
            (_, None) if self.width != Bandwidth::Mhz80P80 => 0,
            _ => return Err(Error::Geometry),
        };
        let primary = u8::try_from(self.control.number).map_err(|_| Error::Geometry)?;
        let central = u8::try_from(self.center.number).map_err(|_| Error::Geometry)?;
        let sco = match primary.cmp(&central) {
            core::cmp::Ordering::Less => 1,
            core::cmp::Ordering::Greater => 3,
            core::cmp::Ordering::Equal => 0,
        };
        Ok([
            primary,
            central,
            second,
            self.width as u8,
            self.streams[0],
            self.streams[1],
            if self.width == Bandwidth::Mhz20 { 0 } else { 4 },
            sco,
            band,
            0,
            0,
            0,
        ])
    }
}

/// BSS MLD group identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BssMode {
    /// Single link.
    Single,
    /// Member of a multi-link device.
    Multi {
        /// Exact primary interface/BSS owner.
        primary: Station,
        /// IEEE link identifier.
        link: u8,
        /// Negotiated EMLSR enable.
        eml: bool,
    },
}

/// Local BSS membership and MLD address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BssMembership {
    /// Single-link or MLD mode.
    pub mode: BssMode,
    /// Device address.
    pub mac: [u8; 6],
}

mod peer_phy;
pub use peer_phy::{AssociationOffer, InitialPhy, OfferRequest};

/// The exact initial BSS/peer configuration for a client association.
/// The BSS stays disconnected and data admission is closed. Only
/// management framing uses the newly prepared WCID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InitialPeer {
    /// Selected AP link address.
    pub address: [u8; 6],
    /// Observed beacon interval in TU.
    pub interval: u16,
    /// Observed DTIM period; zero if the beacon was not observed.
    pub dtim: u8,
    /// Qualified operating channel.
    pub channel: ChannelContext,
    /// Original peer capability evidence.
    pub phy: InitialPhy,
    /// Exact constrained contention parameters for this stage.
    pub edca: crate::edca::Negotiated,
}

impl InitialPeer {
    fn selectors(
        self,
        registry: &Registry,
        target: Target,
        associated: bool,
    ) -> Result<Selectors, Error> {
        let ticket = target.ticket();
        let phase = if associated {
            ticket.advance() == Some(StationState::Associated)
                && registry
                    .record_ref(target.station())?
                    .peer_program()
                    .is_some_and(|program| {
                        program.state == StationState::Authenticated
                            && program.address == self.address
                    })
        } else {
            ticket.operation() == Operation::Install && ticket.advance().is_none()
        };
        if !phase
            || !matches!(target.kind(), Kind::Peer { .. })
            || registry.target(ticket)? != target
            || !unicast(self.address)
            || self.interval == 0
            || self.channel.control.band != self.phy.peer.band
            || self.phy.modes == [0, 0]
            || registry
                .record_ref(target.interface())?
                .bss_profile()
                .is_none_or(|profile| {
                    profile.connection != Connection::InfrastructureStation
                        || profile.state != BssState::Disconnected
                })
        {
            return Err(Error::Target);
        }
        let bss = registry
            .tx_bss_ref(target.interface())?
            .ok_or(Error::Target)?;
        if associated
            && bss
                .channel
                .is_none_or(|old| old.control != self.channel.control)
        {
            return Err(Error::Target);
        }
        Ok(bss.selectors)
    }

    /// Encode the BSS update before the original peer install. The MLD
    /// record uses the local interface address even for a single link.
    /// # Errors
    /// Invalid or stale client link configuration.
    #[inline(never)]
    pub fn bss<'a>(
        self,
        registry: &Registry,
        target: Target,
        local: [u8; 6],
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        if local == self.address {
            return Err(Error::Target);
        }
        let membership = BssMembership {
            mode: BssMode::Single,
            mac: local,
        };
        self.encode_bss(registry, target, false, membership, output)
    }

    /// Encode the accepted association on the original authenticated peer.
    /// # Errors
    /// Stale peer, incorrect phase, or invalid configuration.
    #[inline(never)]
    pub fn associated_bss<'a>(
        self,
        registry: &Registry,
        target: Target,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        let membership = registry
            .tx_bss_ref(target.interface())?
            .and_then(|bss| bss.membership)
            .ok_or(Error::Target)?;
        self.encode_bss(registry, target, true, membership, output)
    }

    /// Program the complete contention table on the same BSS transaction.
    /// # Errors
    /// Stale peer, invalid contention parameters or insufficient output.
    pub fn contention<'a>(
        self,
        registry: &Registry,
        target: Target,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        let associated = target.ticket().advance() == Some(StationState::Associated);
        edca(
            target,
            self.selectors(registry, target, associated)?,
            self.edca.queues,
            output,
        )
    }

    #[inline(never)]
    fn encode_bss<'a>(
        self,
        registry: &Registry,
        target: Target,
        associated: bool,
        membership: BssMembership,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        let selectors = self.selectors(registry, target, associated)?;
        let broadcast = registry
            .tx_bss_ref(target.interface())?
            .ok_or(Error::Target)?
            .broadcast;
        let mut bss = Bss::new(target, selectors, output)?;
        bss.basic(
            registry,
            BasicBss {
                connection: Connection::InfrastructureStation,
                state: if associated {
                    BssState::Connected
                } else {
                    BssState::Disconnected
                },
                broadcast,
                station: target.station(),
                bssid: self.address,
                beacon_interval: self.interval,
                dtim_period: self.dtim,
                phy_mode: self.phy.modes,
                non_ht_phy: match self.channel.control.band {
                    Band::Ghz2 => 1,
                    Band::Ghz5 | Band::Ghz6 => 3,
                    _ => return Err(Error::Target),
                },
            },
        )?;
        bss.qos(self.phy.qos)?;
        bss.mld(registry, membership)?;
        bss.channel(self.channel)?;
        bss.finish()
    }

    /// Install the initial peer state on this same reserved WCID.
    /// # Errors
    /// Invalid or stale client link configuration.
    #[inline(never)]
    pub fn station<'a>(
        self,
        registry: &Registry,
        target: Target,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        self.encode_station(registry, target, None, output)
    }

    /// Update the original authenticated WCID using the accepted AID and PHY.
    /// Zero AID represents an AP with a broken AID, not a new identity.
    /// # Errors
    /// Stale peer, incorrect phase, or invalid configuration.
    #[inline(never)]
    pub fn associated_station<'a>(
        self,
        registry: &Registry,
        target: Target,
        aid: u16,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        self.encode_station(registry, target, Some(aid), output)
    }

    #[inline(never)]
    fn encode_station<'a>(
        self,
        registry: &Registry,
        target: Target,
        aid: Option<u16>,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        let mut sta = Sta::new(
            target,
            self.selectors(registry, target, aid.is_some())?,
            output,
        )?;
        sta.basic(BasicStation {
            connection: Connection::InfrastructureAp,
            address: self.address,
            aid: aid.unwrap_or(0),
            qos: self.phy.qos,
            newly: aid.is_none(),
        })?;
        self.phy.encode(&mut sta)?;
        sta.state(
            if aid.is_some() {
                StationState::Associated
            } else {
                StationState::None
            },
            self.phy.vht_opmode(self.channel)?,
        )?;
        if aid.is_none() {
            sta.translation(Distribution::ToDs, true)?;
        }
        sta.finish()
    }
}

/// Basic STAREC payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BasicStation {
    /// Peer connection type, not the local BSS role.
    pub connection: Connection,
    /// Peer link address.
    pub address: [u8; 6],
    /// Association identifier.
    pub aid: u16,
    /// Peer WMM support.
    pub qos: bool,
    /// Firmware considers the station newly created.
    pub newly: bool,
}

/// Header translation direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Distribution {
    /// Direct-link peer.
    Direct,
    /// Local client sends towards the distribution system.
    ToDs,
    /// Local AP sends from the distribution system.
    FromDs,
    /// Four-address operation.
    FourAddress,
}

/// Firmware station state enumeration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StationState {
    /// Initial link state.
    None = 0,
    /// Authenticated.
    Authenticated = 1,
    /// Associated.
    Associated = 2,
}

/// Acknowledged identity and state of the original firmware peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerProgram {
    /// Firmware connection type.
    pub connection: u32,
    /// Original peer link MAC.
    pub address: [u8; 6],
    /// Last acknowledged `STA_REC_STATE`.
    pub state: StationState,
    /// Acknowledged firmware VHT bandwidth and peer receive stream count.
    pub vht_opmode: Option<u8>,
    /// Original acknowledged peer association identifier.
    pub aid: u16,
    /// Last acknowledged header-translation state, if explicitly programmed.
    pub translation: Option<bool>,
}

/// Block Ack direction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum BaDirection {
    /// TX originator.
    Originator = 1,
    /// RX recipient.
    Recipient = 2,
}

/// One negotiated Block Ack agreement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockAck {
    /// Traffic identifier.
    pub tid: Tid,
    /// Agreement direction.
    pub direction: BaDirection,
    /// Starting sequence.
    pub start: Sequence,
    /// Negotiated window.
    pub window: NonZeroU16,
    /// Allow A-MSDU within the agreement.
    pub amsdu: bool,
    /// Enable or disable the agreement.
    pub enabled: bool,
}

impl BlockAck {
    fn body(self) -> Result<[u8; 12], Error> {
        let tid = self.tid.get();
        if tid >= 8 {
            return Err(Error::Geometry);
        }
        let mut body = [0; 12];
        body[0] = tid;
        body[1] = self.direction as u8;
        body[2] = u8::from(self.amsdu);
        body[3] = u8::from(self.enabled) << tid;
        body[4..6].copy_from_slice(&self.start.get().to_le_bytes());
        body[6..8].copy_from_slice(&self.window.get().to_le_bytes());
        Ok(body)
    }
}

/// Exact firmware binding for one currently active BA link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaLink {
    /// Original active peer WCID.
    pub station: Station,
    /// Firmware own-MAC selector of the parent BSS.
    pub own_mac: u8,
}

const BA_PAYLOAD: usize = 24;

/// Firmware BA programming for every active link of one peer. Unlike
/// station reconfiguration, this updates one traffic agreement without
/// tearing down unrelated RX/TX lanes.
#[derive(Debug)]
pub struct BaBatch {
    epoch: Epoch,
    payloads: [Option<[u8; BA_PAYLOAD]>; crate::rx_dispatch::peer::LINKS],
}

impl BaBatch {
    /// Preflight the complete peer link inventory, in IEEE link-ID order.
    /// The caller retains topology serialization until execution finishes.
    /// # Errors
    /// Missing, duplicate, stale or nonactive link, invalid selector or TID.
    pub fn new(
        registry: &Registry,
        peer: NonZeroU64,
        agreement: BlockAck,
        links: &[BaLink],
    ) -> Result<Self, Error> {
        let body = agreement.body()?;
        let mut payloads = [None; crate::rx_dispatch::peer::LINKS];
        let mut count = 0;
        for record in registry
            .records()
            .filter(|record| matches!(record.kind, Kind::Peer { peer: id, .. } if id == peer))
        {
            if record.phase == Phase::Retired {
                continue;
            }
            if registry.active(record.station.epoch, record.station.wlan) != Some(record) {
                return Err(Error::Target);
            }
            let Kind::Peer { link, .. } = record.kind else {
                return Err(Error::Target);
            };
            let mut candidates = links.iter().filter(|link| link.station == record.station);
            let binding = candidates.next().ok_or(Error::Target)?;
            if candidates.next().is_some() || binding.own_mac >= 64 {
                return Err(Error::Geometry);
            }
            let (_, bss) = registry.interface(record.station)?;
            let [lo, hi] = record.station.wlan.to_le_bytes();
            let mut bytes = [0; BA_PAYLOAD];
            bytes[..8].copy_from_slice(&[bss, lo, 1, 0, 1, binding.own_mac, hi, 0]);
            bytes[8..12].copy_from_slice(&[6, 0, 16, 0]);
            bytes[12..].copy_from_slice(&body);
            let slot = payloads.get_mut(usize::from(link)).ok_or(Error::Geometry)?;
            if slot.replace(bytes).is_some() {
                return Err(Error::Geometry);
            }
            count += 1;
        }
        if count == 0 || count != links.len() {
            return Err(Error::Target);
        }
        Ok(Self {
            epoch: registry.epoch(),
            payloads,
        })
    }

    /// Execute the exact complete link inventory under one MCU owner.
    /// Keep the host BA lane closed on any failure, including partial
    /// acknowledgement. No station lifecycle state is changed here.
    /// # Errors
    /// Wrong epoch, transport failure, or rejected firmware status.
    pub fn execute<L: Link>(
        &self,
        transport: &mut SessionTransport<'_, L>,
    ) -> Result<(), Failure<L::Error>> {
        execute_requests(
            self.epoch,
            self.payloads
                .iter()
                .flatten()
                .map(|bytes| (STATION, bytes.as_slice())),
            transport,
        )
    }
}

/// Resolved PHY and A-MPDU inventory for one peer link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerPhy {
    /// Link RF band.
    pub band: Band,
    /// Firmware PHY bitset.
    pub modes: u8,
    /// Basic legacy rates, in the local band inventory order.
    pub basic_rates: u16,
    /// Negotiated A-MPDU maximum exponent.
    pub ampdu_exponent: u8,
    /// Negotiated A-MPDU density.
    pub ampdu_density: u8,
}

/// Peer VHT capability and RX/TX MCS maps.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Vht {
    /// VHT capability bits.
    pub capability: u32,
    /// Receive MCS map.
    pub receive: u16,
    /// Transmit MCS map.
    pub transmit: u16,
}

/// Exact per-link HE capabilities and receive MCS maps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct He {
    /// HE MAC capability octets.
    pub mac: [u8; 6],
    /// HE PHY capability octets.
    pub phy: [u8; 11],
    /// RX MCS map for up to 80 MHz.
    pub mcs80: u16,
    /// RX MCS map for 160 MHz when supported and negotiated.
    pub mcs160: Option<u16>,
    /// RX MCS map for 80+80 MHz when supported and negotiated.
    pub mcs80p80: Option<u16>,
    /// Nominal packet padding wire value.
    pub packet_extension: u8,
}

/// Per-link EHT capability inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Eht {
    /// EHT MAC capability octets.
    pub mac: [u8; 2],
    /// EHT PHY capability octets.
    pub phy: [u8; 9],
    /// MCS/NSS map for a 20 MHz-only peer.
    pub mcs20: Option<[u8; 4]>,
    /// Up to 80 MHz MCS/NSS map.
    pub mcs80: [u8; 3],
    /// 160 MHz MCS/NSS map, if supported.
    pub mcs160: Option<[u8; 3]>,
    /// 320 MHz MCS/NSS map, if supported.
    pub mcs320: Option<[u8; 3]>,
}

/// Negotiated maximum MPDU class for hardware A-MSDU.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum MpduSize {
    /// 3895-byte class.
    Bytes3895 = 0,
    /// 7991-byte class (including the HT 7935-byte limit).
    Bytes7991 = 1,
    /// 11454-byte class.
    Bytes11454 = 2,
}

/// Peer power-save delivery capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Uapsd {
    /// Delivery-enabled access categories, firmware bit order.
    pub delivery: u8,
    /// Trigger-enabled access categories, firmware bit order.
    pub trigger: u8,
    /// Maximum service period code.
    pub service_period: u8,
}

/// Counted station-record TLV writer.
#[derive(Debug)]
pub struct Sta<'a> {
    target: Target,
    selectors: Selectors,
    references: [Option<Station>; 3],
    writer: Writer<'a>,
    quiescent_records: u16,
}

impl<'a> Sta<'a> {
    /// Begin a station request with exact WCID/BSS and MUAR selector.
    ///
    /// # Errors
    /// Invalid selectors or insufficient storage.
    #[inline(never)]
    pub fn new(target: Target, selectors: Selectors, output: &'a mut [u8]) -> Result<Self, Error> {
        if matches!(target.kind(), Kind::Broadcast { .. }) {
            return Err(Error::Target);
        }
        selectors.validate()?;
        let wlan = target.station().wlan.to_le_bytes();
        let muar = if matches!(target.kind(), Kind::Interface { .. }) {
            0xe
        } else {
            selectors.own_mac
        };
        Ok(Self {
            target,
            selectors,
            references: [None; 3],
            quiescent_records: 0,
            writer: Writer::new(output, &[target.bss(), wlan[0], 0, 0, 1, muar, wlan[1], 0])?,
        })
    }

    /// Encode initial/basic peer identity. Firmware's `PORT_SECURE` field
    /// does not authorize the host controlled port.
    ///
    /// # Errors
    /// Wrong role, invalid peer address/AID or duplicate record.
    #[inline(never)]
    pub fn basic(&mut self, basic: BasicStation) -> Result<(), Error> {
        if !matches!(self.target.kind(), Kind::Peer { .. })
            || self.target.ticket().operation() == Operation::Remove
            || !unicast(basic.address)
            || basic.aid > 2007
            || basic.connection == Connection::Broadcast
        {
            return Err(Error::Geometry);
        }
        if self.writer.count != 0 {
            return Err(Error::Records);
        }
        let mut body = [0; 16];
        body[..4].copy_from_slice(&(basic.connection as u32).to_le_bytes());
        body[4] = 2;
        body[5] = u8::from(basic.qos);
        body[6..8].copy_from_slice(&basic.aid.to_le_bytes());
        body[8..14].copy_from_slice(&basic.address);
        body[14] = if basic.newly { 3 } else { 1 };
        self.writer.append(0, &body)
    }

    /// Encode link PHY mode and negotiated aggregate constraints.
    ///
    /// # Errors
    /// Invalid RF band or A-MPDU limits, duplicate record.
    #[inline(never)]
    pub fn phy(&mut self, phy: PeerPhy) -> Result<(), Error> {
        let mask = match phy.band {
            Band::Ghz2 => 0x0fff_u16,
            Band::Ghz5 | Band::Ghz6 => 0x00ff_u16,
            _ => return Err(Error::Geometry),
        };
        if phy.ampdu_exponent > 7 || phy.ampdu_density > 7 || phy.modes == 0 {
            return Err(Error::Geometry);
        }
        if phy.basic_rates == 0 || phy.basic_rates & !mask != 0 {
            return Err(Error::Geometry);
        }
        let [lo, hi] = phy.basic_rates.to_le_bytes();
        self.writer.append(
            0x15,
            &[
                lo,
                hi,
                phy.modes,
                (phy.ampdu_exponent & 3) | (phy.ampdu_density << 2),
                0,
                0,
                phy.ampdu_exponent,
                0,
            ],
        )
    }

    /// Encode the negotiated HT capability bits.
    ///
    /// # Errors
    /// Duplicate record or insufficient storage.
    pub fn ht(&mut self, capability: u16) -> Result<(), Error> {
        let [lo, hi] = capability.to_le_bytes();
        self.writer.append(9, &[lo, hi, 0, 0])
    }

    /// Encode VHT capability, including the zero VHT record required for
    /// a 6 GHz-only HE peer when VHT itself was not negotiated.
    ///
    /// # Errors
    /// Duplicate record or insufficient storage.
    pub fn vht(&mut self, vht: Vht) -> Result<(), Error> {
        let mut body = [0; 12];
        body[..4].copy_from_slice(&vht.capability.to_le_bytes());
        body[4..6].copy_from_slice(&vht.receive.to_le_bytes());
        body[6..8].copy_from_slice(&vht.transmit.to_le_bytes());
        self.writer.append(10, &body)
    }

    /// Encode the peer's U-APSD configuration.
    ///
    /// # Errors
    /// Invalid category bitmap/service period or duplicate record.
    pub fn uapsd(&mut self, uapsd: Uapsd) -> Result<(), Error> {
        if (uapsd.delivery | uapsd.trigger) & !0xf != 0 || uapsd.service_period > 3 {
            return Err(Error::Geometry);
        }
        self.writer.append(
            11,
            &[
                uapsd.delivery,
                uapsd.trigger,
                uapsd.service_period,
                0,
                0,
                0,
                0,
                0,
            ],
        )
    }

    /// Encode or disable negotiated hardware A-MSDU.
    ///
    /// # Errors
    /// Duplicate record or insufficient storage.
    pub fn amsdu(&mut self, size: Option<MpduSize>) -> Result<(), Error> {
        let body = size.map_or([0; 4], |size| [8, size as u8, 1, 0]);
        self.writer.append(15, &body)
    }

    /// Encode the selected link's HE capability bytes, not the primary
    /// link's capabilities borrowed for every MLO peer.
    ///
    /// # Errors
    /// Duplicate record or invalid optional-map relationship.
    pub fn he(&mut self, he: He) -> Result<(), Error> {
        if he.mcs80p80.is_some() && he.mcs160.is_none() {
            return Err(Error::Geometry);
        }
        let mut body = [0; 24];
        body[..6].copy_from_slice(&he.mac);
        body[6..17].copy_from_slice(&he.phy);
        body[17] = he.packet_extension;
        body[18..20].copy_from_slice(&he.mcs80.to_le_bytes());
        body[20..22].copy_from_slice(&he.mcs160.unwrap_or(0).to_le_bytes());
        body[22..24].copy_from_slice(&he.mcs80p80.unwrap_or(0).to_le_bytes());
        self.writer.append(0x19, &body)
    }

    /// Encode HE 6 GHz capability; the mandatory VHT record must precede it.
    ///
    /// # Errors
    /// Missing VHT/HE record, invalid capability or duplicate record.
    pub fn he_6ghz(&mut self, capability: u16) -> Result<(), Error> {
        if !self.writer.has(10) || !self.writer.has(0x19) || capability == 0 {
            return Err(Error::Records);
        }
        let [lo, hi] = capability.to_le_bytes();
        self.writer.append(0x17, &[lo, hi, 0, 0])
    }

    /// Encode EHT per-link capabilities and negotiated MCS/NSS maps.
    ///
    /// # Errors
    /// Missing HE or duplicate record.
    pub fn eht(&mut self, eht: Eht) -> Result<(), Error> {
        if !self.writer.has(0x19) {
            return Err(Error::Records);
        }
        let mut body = [0; 36];
        body[0] = 0xff;
        body[2..4].copy_from_slice(&eht.mac);
        body[4..13].copy_from_slice(&eht.phy);
        body[20..24].copy_from_slice(&eht.mcs20.unwrap_or([0; 4]));
        body[24..27].copy_from_slice(&eht.mcs80);
        body[27..30].copy_from_slice(&eht.mcs160.unwrap_or([0; 3]));
        body[30..33].copy_from_slice(&eht.mcs320.unwrap_or([0; 3]));
        self.writer.append(0x22, &body)
    }

    /// Encode band-relative legacy rate bits and optional HT RX MCS mask.
    ///
    /// # Errors
    /// Unsupported band, invalid rate bitmap or duplicate record.
    pub fn rates(&mut self, band: Band, legacy: u16, ht_rx: Option<[u8; 10]>) -> Result<(), Error> {
        let legacy = match band {
            Band::Ghz2 if legacy <= 0xfff => (legacy & 0xf) | ((legacy >> 4) << 6),
            Band::Ghz5 | Band::Ghz6 if legacy <= 0xff => legacy << 6,
            _ => return Err(Error::Geometry),
        };
        if ht_rx.is_some() && !self.writer.has(9) {
            return Err(Error::Records);
        }
        let mut body = [0; 12];
        body[..2].copy_from_slice(&legacy.to_le_bytes());
        body[2..].copy_from_slice(&ht_rx.unwrap_or([0; 10]));
        self.writer.append(1, &body)
    }

    /// Encode native/translated RX framing policy.
    ///
    /// # Errors
    /// Duplicate record or insufficient storage.
    pub fn translation(&mut self, direction: Distribution, enabled: bool) -> Result<(), Error> {
        let (from, to) = match direction {
            Distribution::Direct => (0, 0),
            Distribution::ToDs => (0, 1),
            Distribution::FromDs => (1, 0),
            Distribution::FourAddress => (1, 1),
        };
        self.writer.append(0x2b, &[from, to, u8::from(!enabled), 0])
    }

    /// Encode firmware association state and optional VHT operating mode.
    ///
    /// # Errors
    /// Duplicate record or insufficient storage.
    pub fn state(&mut self, state: StationState, vht_opmode: Option<u8>) -> Result<(), Error> {
        let mut body = [0; 12];
        body[0] = state as u8;
        body[8] = vht_opmode.unwrap_or(0);
        self.writer.append(7, &body)?;
        self.quiescent_records += u16::from(state == StationState::None && vht_opmode.is_none());
        Ok(())
    }

    /// Encode one per-link Block Ack agreement.
    ///
    /// # Errors
    /// TID outside the eight-bit enable mask or duplicate record.
    pub fn block_ack(&mut self, agreement: BlockAck) -> Result<(), Error> {
        self.writer.append(6, &agreement.body()?)?;
        self.quiescent_records += u16::from(!agreement.enabled);
        Ok(())
    }

    /// Encode the complete MLD membership using exact peer and interface
    /// incarnations, sorted by firmware BSS index.
    ///
    /// # Errors
    /// Incompatible, stale, duplicate or incomplete link membership.
    pub fn mld(
        &mut self,
        registry: &Registry,
        mac: [u8; 6],
        primary: Station,
        links: &[Station],
    ) -> Result<(), Error> {
        let Kind::Peer { peer, .. } = self.target.kind() else {
            return Err(Error::Target);
        };
        if !(1..=3).contains(&links.len())
            || !links.contains(&primary)
            || !links.contains(&self.target.station())
            || !unicast(mac)
        {
            return Err(Error::Geometry);
        }
        let mut ordered = [(0u8, 0u16); 3];
        let mut mask = 0u8;
        for (index, &station) in links.iter().enumerate() {
            let record = registry.record(station)?;
            if !matches!(record.kind,Kind::Peer { peer:p,.. } if p == peer)
                || matches!(
                    record.phase,
                    Phase::Retired | Phase::Faulted | Phase::Removing
                )
            {
                return Err(Error::Target);
            }
            let (_, bss) = registry.interface(station)?;
            let bit = 1 << bss;
            if mask & bit != 0 {
                return Err(Error::Geometry);
            }
            mask |= bit;
            ordered[index] = (bss, station.wlan);
        }
        ordered[..links.len()].sort_unstable();
        let primary = primary.wlan;
        let secondary = ordered[..links.len()]
            .iter()
            .find(|(_, wlan)| *wlan != primary)
            .map_or(primary, |(_, wlan)| *wlan);
        let mut body = [0; 28];
        body[..6].copy_from_slice(&mac);
        body[6..8].copy_from_slice(&primary.to_le_bytes());
        body[8..10].copy_from_slice(&secondary.to_le_bytes());
        body[10..12].copy_from_slice(&primary.to_le_bytes());
        body[12] = u8::try_from(links.len()).map_err(|_| Error::Geometry)?;
        for (entry, &(bss, wlan)) in body[16..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(&ordered[..links.len()])
        {
            entry[..2].copy_from_slice(&wlan.to_le_bytes());
            entry[2] = bss;
        }
        self.writer.append(0x20, &body)?;
        for (slot, &link) in self.references.iter_mut().zip(links) {
            *slot = Some(link);
        }
        Ok(())
    }

    /// Encode EHT MLD capabilities with explicit STR or EML fields.
    ///
    /// # Errors
    /// Duplicate record or missing MLD membership.
    pub fn eht_mld(&mut self, capabilities: MldCapabilities) -> Result<(), Error> {
        if !self.writer.has(0x20) {
            return Err(Error::Records);
        }
        let mut body = [0; 12];
        body[1] = 0xff;
        match capabilities {
            MldCapabilities::Str(bits) => body[3..6].copy_from_slice(&bits),
            MldCapabilities::Eml(bits) => body[6..8].copy_from_slice(&bits.to_le_bytes()),
        }
        self.writer.append(0x21, &body)
    }

    /// Encode an original peer removal using the actual acknowledged BSS
    /// selectors rather than a new caller-supplied MUAR. The registry
    /// retains all affected MLD members through this transaction.
    ///
    /// # Errors
    /// Wrong original transaction, missing acknowledged BSS, or storage.
    pub fn peer_removal(
        registry: &Registry,
        ticket: Ticket,
        output: &'a mut [u8],
    ) -> Result<Request<'a>, Error> {
        let target = registry.target(ticket)?;
        if !matches!(target.kind(), Kind::Peer { .. }) || ticket.operation() != Operation::Remove {
            return Err(Error::Target);
        }
        let bss = registry
            .tx_bss_ref(target.interface())?
            .ok_or(Error::Target)?;
        let mut writer = Self::new(target, bss.selectors, output)?;
        writer.remove()?;
        writer.finish()
    }

    /// Encode station removal plus MLD detach in the reference order.
    ///
    /// # Errors
    /// Wrong transaction, nonempty writer, or insufficient storage.
    pub fn remove(&mut self) -> Result<(), Error> {
        if self.target.ticket().operation() != Operation::Remove || self.writer.count != 0 {
            return Err(Error::Target);
        }
        if self.writer.output.len() < self.writer.length + 12 {
            return Err(Error::Storage);
        }
        self.writer.append(0x25, &[0; 4])?;
        self.writer.append(0x23, &[])
    }

    /// Finish and populate the actual station TLV count.
    ///
    /// # Errors
    /// Empty command or missing lifecycle records.
    #[inline(never)]
    pub fn finish(self) -> Result<Request<'a>, Error> {
        let operation = self.target.ticket().operation();
        if self.writer.count == 0
            || operation == Operation::Remove
                && (self.writer.count != 2 || !self.writer.has(0x25) || !self.writer.has(0x23))
            || operation == Operation::Install
                && (!self.writer.has(0x2b)
                    || matches!(self.target.kind(), Kind::Peer { .. })
                        && !(self.writer.has(0)
                            && self.writer.has(0x15)
                            && self.writer.has(1)
                            && self.writer.has(7)))
        {
            return Err(Error::Records);
        }
        self.writer.output[2..4].copy_from_slice(&self.writer.count.to_le_bytes());
        Ok(Request {
            target: self.target,
            form: Form::Station,
            selectors: self.selectors,
            references: self.references,
            channel: None,
            role: None,
            phy_mode: None,
            membership: None,
            security: None,
            required_profile: None,
            edca: None,
            beacon_change: None,
            enables_rf: operation == Operation::Install
                || (operation == Operation::Update && self.writer.count != self.quiescent_records),
            bytes: &self.writer.output[..self.writer.length],
        })
    }
}

/// Explicit firmware MLD capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MldCapabilities {
    /// STR capability bytes.
    Str([u8; 3]),
    /// EML capability field.
    Eml(u16),
}

/// A checked ordered batch, executed under one serialized MCU owner.
#[derive(Debug)]
pub struct Plan<'a> {
    target: Target,
    requests: &'a [Request<'a>],
}

impl<'a> Plan<'a> {
    /// Check operation identity and ordering before any command is published.
    ///
    /// # Errors
    /// Missing required device/BSS/STA records or mismatched tickets.
    pub fn new(
        registry: &Registry,
        ticket: Ticket,
        requests: &'a [Request<'a>],
    ) -> Result<Self, Error> {
        let target = registry.target(ticket)?;
        if requests.is_empty()
            || requests.iter().any(|request| {
                request.target != target || request.selectors != requests[0].selectors
            })
        {
            return Err(Error::Target);
        }
        Self::validate_order(target, ticket, requests)?;
        let plan = Self { target, requests };
        plan.validate(registry)?;
        Ok(plan)
    }

    fn validate_order(
        target: Target,
        ticket: Ticket,
        requests: &[Request<'_>],
    ) -> Result<(), Error> {
        let first = requests.first().ok_or(Error::Records)?.form;
        let last = requests.last().ok_or(Error::Records)?.form;
        let edca = last == Form::Edca;
        let core_end = requests.len() - usize::from(edca);
        if requests[..core_end]
            .iter()
            .any(|request| request.form == Form::Edca)
            || edca
                && !matches!(
                    (target.kind(), ticket.operation(), ticket.advance()),
                    (
                        Kind::Interface { .. },
                        Operation::Install | Operation::Update,
                        None
                    ) | (Kind::Peer { .. }, Operation::Install, None)
                        | (
                            Kind::Peer { .. },
                            Operation::Update,
                            Some(StationState::Associated)
                        )
                )
        {
            return Err(Error::Records);
        }
        let valid = if ticket.restores_client() {
            requests.len() == 1 && first == Form::RestoreClient
        } else {
            match (target.kind(), ticket.operation()) {
                (Kind::Interface { .. }, Operation::Install) => {
                    matches!(core_end, 2 | 3)
                        && first == Form::Device(true)
                        && requests.get(1).is_some_and(|request| {
                            matches!(
                                request.form,
                                Form::Bss(Some(BssState::Disconnected | BssState::Connected))
                                    | Form::InterfaceBasic(BssState::Disconnected)
                            )
                        })
                        && requests[2..core_end]
                            .iter()
                            .all(|request| request.form == Form::Station)
                }
                (Kind::Interface { .. }, Operation::Remove) => {
                    last == Form::Device(false)
                        && matches!(requests.len(), 2 | 3)
                        && matches!(
                            requests[requests.len() - 2].form,
                            Form::Bss(Some(BssState::Inactive))
                                | Form::InterfaceBasic(BssState::Inactive)
                        )
                        && requests[..requests.len() - 2]
                            .iter()
                            .all(|request| request.form == Form::Station)
                }
                (Kind::Broadcast { .. }, Operation::Install | Operation::Remove) => {
                    requests.len() == 1
                        && matches!(
                            first,
                            Form::Bss(Some(BssState::Connected | BssState::Disconnected))
                        )
                }
                (Kind::Peer { .. }, Operation::Install) => {
                    let core = &requests[..core_end];
                    !core.is_empty()
                        && core.len() <= 2
                        && core
                            .last()
                            .is_some_and(|request| request.form == Form::Station)
                        && core
                            .iter()
                            .skip(1)
                            .all(|request| request.form == Form::Station)
                        && matches!(
                            first,
                            Form::Station
                                | Form::Bss(Some(BssState::Disconnected | BssState::Connected))
                        )
                        && (!edca
                            || (core.len() == 2
                                && first == Form::Bss(Some(BssState::Disconnected))))
                }
                (Kind::Peer { .. }, Operation::Remove) => {
                    requests.len() == 1 && first == Form::Station
                }
                (_, Operation::Update) => requests.iter().all(|request| {
                    matches!(
                        request.form,
                        Form::Bss(_) | Form::Station | Form::Offload | Form::Edca
                    )
                }),
                _ => false,
            }
        };
        if !valid {
            return Err(Error::Records);
        }
        Ok(())
    }

    /// Original reserved operation.
    #[must_use = "complete the same registry ticket after execution"]
    pub const fn ticket(&self) -> Ticket {
        self.target.ticket()
    }

    /// Revalidate the reservation immediately before serialized execution.
    ///
    /// # Errors
    /// The plan no longer owns its original station operation.
    pub fn validate(&self, registry: &Registry) -> Result<(), Error> {
        if registry.target(self.ticket())? != self.target {
            return Err(Error::Target);
        }
        if self.ticket().restores_client() {
            registry.client_restore(self.ticket())?;
        }
        if let Some(next) = self.ticket().advance() {
            self.validate_advance(registry, next)?;
        }
        let alias = registry.grouped_broadcast(self.ticket())?;
        if let Some(alias) = alias
            && (self.requests.len() != 2
                || !self.requests.iter().any(|r| {
                    matches!(r.form, Form::InterfaceBasic(_)) && r.references[0] == Some(alias)
                }))
        {
            return Err(Error::Target);
        }
        let mut profile = registry.record(self.target.interface())?.bss_profile();
        let mut mld_primary = registry.record(self.target.station())?.mld_primary();
        for request in self.requests {
            if let Some(primary) = request.mld_primary() {
                // A primary change requires retiring the original group;
                // do not silently migrate a live firmware membership.
                if mld_primary.is_some_and(|old| old != primary)
                    || request.references.iter().flatten().any(|station| {
                        !registry.record(*station).is_ok_and(|record| {
                            record.mld_primary().is_none_or(|old| old == primary)
                        })
                    })
                    || registry.records_ref().any(|record| {
                        record.station != self.target.station()
                            && (record.mld_primary() == Some(primary)
                                || request.references.contains(&Some(record.station)))
                            && (record.programming()
                                || !matches!(
                                    record.phase,
                                    Phase::Prepared
                                        | Phase::Active
                                        | Phase::Closing
                                        | Phase::Reconfigured
                                ))
                    })
                {
                    return Err(Error::Target);
                }
                mld_primary = Some(primary);
            }
            if request.form == Form::Edca
                && profile.is_none_or(|profile| profile.state == BssState::Inactive)
            {
                return Err(Error::Target);
            }
            if let Some(required) = request.required_profile
                && profile != Some(required)
            {
                return Err(Error::Target);
            }
            if let Some(basic) = request.basic_profile() {
                profile = Some(basic);
            }
            for reference in request.references.iter().flatten() {
                if *reference != self.target.station()
                    && Some(*reference) != alias
                    && !matches!(
                        registry.record(*reference)?.phase,
                        Phase::Prepared | Phase::Active | Phase::Closing | Phase::Reconfigured
                    )
                {
                    return Err(Error::Target);
                }
            }
        }
        Ok(())
    }

    fn validate_advance(&self, registry: &Registry, next: StationState) -> Result<(), Error> {
        let original = registry
            .record(self.target.station())?
            .peer_program()
            .ok_or(Error::Target)?;
        let bss = registry
            .tx_bss_ref(self.target.interface())?
            .ok_or(Error::Target)?;
        let sta = match (next, self.requests) {
            (StationState::Authenticated, [sta]) => sta,
            (StationState::Associated, [_, sta, edca]) if edca.form == Form::Edca => sta,
            _ => return Err(Error::Records),
        };
        if sta.form != Form::Station {
            return Err(Error::Records);
        }
        if sta.record(7).is_none()
            || sta.peer_program(Some(original)).is_none_or(|program| {
                program.connection != original.connection
                    || program.address != original.address
                    || program.state != next
                    || (next == StationState::Authenticated
                        && program.vht_opmode != original.vht_opmode)
                    || program.translation != original.translation
            })
            || sta.record(0).is_some_and(|body| body.get(14) != Some(&1))
            || sta.record(6).is_some()
            || sta.selectors != bss.selectors
        {
            return Err(Error::Target);
        }
        match (next, self.requests) {
            (StationState::Authenticated, [_]) if sta.bytes.len() == 24 => Ok(()),
            (StationState::Associated, [update, _, _])
                if update.form == Form::Bss(Some(BssState::Connected))
                    && update.role == Some(Connection::InfrastructureStation)
                    && update.references[..2]
                        == [Some(bss.broadcast), Some(self.target.station())]
                    && update.record(0).and_then(|body| body.get(10..16))
                        == Some(&original.address[..])
                    && update
                        .membership
                        .is_none_or(|member| Some(member) == bss.membership)
                    && update.channel.is_some_and(|channel| {
                        bss.channel
                            .is_some_and(|old| channel.control == old.control)
                    })
                    && sta.record(0).is_some()
                    && sta.record(0x15).is_some()
                    && sta.record(1).is_some() =>
            {
                Ok(())
            }
            _ => Err(Error::Records),
        }
    }

    /// Whether the plan rewrites firmware MLD routing, including shared
    /// WTBL link selection for the explicitly referenced peer records.
    #[must_use = "drain shared MLD transmit owners before programming"]
    pub fn changes_mld(&self) -> bool {
        self.requests
            .iter()
            .any(|request| request.mld_primary().is_some())
    }

    /// The exact stations affected by a membership rewrite, not all
    /// links of the logical peer. A referenced link can participate in
    /// routing before it has installed its own `STA_REC_MLD`.
    #[must_use = "fault the affected firmware routing owners on uncertainty"]
    pub fn affects_mld(&self, record: &station::Record) -> bool {
        self.requests.iter().any(|request| {
            request.mld_primary().is_some_and(|primary| {
                record.mld_primary() == Some(primary)
                    || request.references.contains(&Some(record.station))
            })
        })
    }

    /// Whether this batch can change shared BSS transmission authority.
    #[must_use = "drain affected BSS transmit owners before programming"]
    pub fn changes_bss(&self) -> bool {
        self.requests.iter().any(|request| {
            matches!(
                request.form,
                Form::Bss(_)
                    | Form::InterfaceBasic(_)
                    | Form::RestoreClient
                    | Form::Offload
                    | Form::Edca
            )
        })
    }

    /// Whether this plan can enable a new RF operation or autonomous BSS
    /// activity. The revoked gate still allows explicit disconnect, removal
    /// and offload disable commands needed to drain the old policy.
    #[must_use = "do not reenable transmitters during policy drain"]
    pub fn requires_rf_admission(&self) -> bool {
        self.requests.iter().any(|request| request.enables_rf)
    }

    /// Complete the exact reservation and update the acknowledged BSS
    /// profile. An uncertain BSS operation removes role authority even
    /// if the transaction was issued through a dependent peer WCID.
    ///
    /// # Errors
    /// Stale reservation or original interface no longer retained.
    pub fn complete(&self, registry: &mut Registry, outcome: Outcome) -> Result<(), Error> {
        if registry.target(self.ticket())? != self.target {
            return Err(Error::Target);
        }
        let interface = self.target.interface();
        let record = registry.record(interface)?;
        let mut profile = record.bss_profile();
        let mut beacon = record.beacon_timing();
        let mut tx = registry.tx_bss(interface)?;
        let touched = self.changes_bss();
        if outcome == Outcome::Accepted {
            for request in self.requests {
                if matches!(
                    request.form,
                    Form::Bss(_)
                        | Form::InterfaceBasic(_)
                        | Form::RestoreClient
                        | Form::Offload
                        | Form::Edca
                ) {
                    tx = TxBss::apply(tx, request);
                }
                if let Some(basic) = request.basic_profile() {
                    profile = Some(basic);
                    beacon = None;
                }
                match request.beacon_change {
                    Some(BeaconChange::Enable(timing)) => {
                        beacon = Some(BeaconTiming {
                            timing,
                            revision: self.ticket(),
                        });
                    }
                    Some(BeaconChange::Disable) => beacon = None,
                    None => {}
                }
            }
        } else if outcome == Outcome::Failed && touched {
            profile = None;
            beacon = None;
            tx = None;
        }
        if self.ticket().operation() == Operation::Remove
            && self.target.station() == interface
            && outcome == Outcome::Accepted
        {
            profile = None;
            beacon = None;
            tx = None;
        }
        let peer_program = if outcome == Outcome::Accepted
            && self.ticket().operation() != Operation::Remove
            && matches!(self.target.kind(), Kind::Peer { .. })
        {
            self.requests.iter().fold(
                registry.record(self.target.station())?.peer_program(),
                |previous, request| request.peer_program(previous),
            )
        } else {
            None
        };
        let mld_primary = if outcome == Outcome::Unpublished {
            None
        } else {
            self.requests
                .iter()
                .filter_map(|request| request.mld_primary())
                .next_back()
        };
        registry.complete(self.ticket(), outcome)?;
        if outcome == Outcome::Accepted
            && self.ticket().operation() == Operation::Install
            && matches!(self.target.kind(), Kind::Interface { .. })
            && let Some(request) = self
                .requests
                .iter()
                .find(|request| request.form == Form::InterfaceBasic(BssState::Disconnected))
            && let Some(connection @ (Connection::InfrastructureStation | Connection::P2pClient)) =
                request.role
        {
            registry.retain_initial_client(
                interface,
                InitialClient {
                    selectors: request.selectors,
                    connection,
                },
            )?;
        }
        // An ambiguous membership change must retain its primary reference
        // too: the firmware may have created the group before failing.
        if let Some(primary) = mld_primary {
            registry.set_mld_primary(self.target.station(), primary)?;
            if outcome == Outcome::Failed {
                registry.fault_mld_members(|record| self.affects_mld(record));
            }
        }
        if let Some(program) = peer_program {
            registry.set_peer_program(self.target.station(), program)?;
        }
        if outcome != Outcome::Unpublished && touched {
            registry.set_bss_state(interface, profile, beacon, tx)?;
        }
        Ok(())
    }

    /// Qualify any BSS channel tuning records against a current RF
    /// permit. The live association owner must additionally retain
    /// that permit for all subsequent TX and off-channel activity.
    ///
    /// # Errors
    /// Missing, stale, wrong-channel or insufficient-access permit.
    pub fn qualify_channel(
        &self,
        regulatory: &crate::regulatory::Regulatory,
        permit: Option<crate::regulatory::Permit>,
    ) -> Result<(), crate::regulatory::Error> {
        use crate::regulatory::{Access, Error};
        for request in self.requests {
            let Some(channel) = request.channel else {
                continue;
            };
            let permit = permit.ok_or(Error::Denied)?;
            let access = match (request.role, request.form) {
                (_, Form::Bss(Some(BssState::Inactive)))
                | (
                    Some(Connection::InfrastructureStation | Connection::P2pClient),
                    Form::Bss(Some(BssState::Disconnected)),
                ) => Access::Listen,
                (Some(Connection::InfrastructureStation | Connection::P2pClient), _) => {
                    Access::Client
                }
                // A context-only update has no role evidence. Require
                // initiation authority rather than guessing client mode.
                _ => Access::Initiate,
            };
            if !regulatory.current(permit)
                || permit.generation().epoch() != self.target.station().epoch
                || permit.channel() != channel
                || permit.access() < access
            {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }

    /// Execute each command, requiring exact unified result/CID matching.
    /// Partial completion is always retained as a failed operation.
    ///
    /// # Errors
    /// Wrong device epoch, transport failure, or rejected firmware status.
    pub fn execute<L: Link>(
        &self,
        transport: &mut SessionTransport<'_, L>,
    ) -> Result<(), Failure<L::Error>> {
        execute_requests(
            self.target.station().epoch,
            self.requests
                .iter()
                .map(|request| (request.command(), request.bytes())),
            transport,
        )
    }
}

fn execute_requests<'a, L: Link>(
    epoch: Epoch,
    requests: impl IntoIterator<Item = (Command, &'a [u8])>,
    transport: &mut SessionTransport<'_, L>,
) -> Result<(), Failure<L::Error>> {
    if transport.epoch() != epoch || !transport.is_idle() {
        return Err(Failure {
            outcome: Outcome::Unpublished,
            index: 0,
            reason: FailureReason::Epoch,
        });
    }
    for (index, (command, bytes)) in requests.into_iter().enumerate() {
        let (outcome, reason) = match transport.transact(command, Reply::UnifiedResult, bytes) {
            Ok(Response::Status(0)) => continue,
            Ok(Response::Status(status)) => (Outcome::Failed, FailureReason::Status(status)),
            Ok(_) => (Outcome::Failed, FailureReason::Response),
            Err(error) => {
                let outcome = if index == 0
                    && matches!(
                        error,
                        transport::Error::Publication(Publication::Unpublished(_))
                            | transport::Error::ClockOverflow
                    ) {
                    Outcome::Unpublished
                } else {
                    Outcome::Failed
                };
                (outcome, FailureReason::Transport(error))
            }
        };
        return Err(Failure {
            outcome,
            index,
            reason,
        });
    }
    Ok(())
}

/// Detailed batch execution failure.
#[derive(Debug, Eq, PartialEq)]
pub struct Failure<E> {
    /// Safe registry completion classification.
    pub outcome: Outcome,
    /// First failed command index.
    pub index: usize,
    /// Specific failure.
    pub reason: FailureReason<E>,
}

/// Firmware transaction failure detail.
#[derive(Debug, Eq, PartialEq)]
pub enum FailureReason<E> {
    /// Wrong epoch or non-idle command session.
    Epoch,
    /// Transport failed.
    Transport(transport::Error<E>),
    /// Firmware status was nonzero.
    Status(u32),
    /// Unexpected response dialect.
    Response,
}
