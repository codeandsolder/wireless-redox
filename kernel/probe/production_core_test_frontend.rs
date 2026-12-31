// SPDX-License-Identifier: GPL-2.0-only
//! Isolated endpoint and diagnostics owner used by production-core tests.
//!
//! No RF, firmware, data-plane or physical wireless capability is exercised.
//! The guest may bind a simulated station view to its existing loopback
//! ifindex solely to exercise unmodified iw's netdev selector.

use core::num::{NonZeroU32, NonZeroU64};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, DiscoveryNetdev, Error, InterfaceState, Limits, LinkTarget, Operation,
        Policy, ScanChannel, Socket, Target, replies,
    },
    inventory::{
        FrequencyRange, InterfaceId, InterfaceRegistration, InterfaceView, Namespace,
        ProfileSource, Radio, Registry, Selector, WiphyId,
        capability::{Combination, Common, Role},
    },
    nl80211::uapi as u,
    regulatory::{DfsRegion, Environment},
    runtime::{
        production::{
            Accepted, Control, Frontend, Phase, Reservation, Response, StationRecord,
            StationSelection, WiphyReport,
        },
        regulatory::{self, Change, CountryCompletion, CountryDomain, CountryWork, RadioPolicy},
    },
};

const FREQ: [FrequencyRange; 1] = [FrequencyRange {
    low: 2_400_000,
    high: 2_500_000,
}];
const CHANNEL: replies::Frequency = replies::Frequency {
    khz: 2_412_000,
    power: 0,
    flags: replies::FrequencyFlags::DISABLED,
    psd_dbm_mhz: None,
    dfs_state: None,
    cac_ms: None,
};

const FREQ6: [FrequencyRange; 1] = [FrequencyRange {
    low: 5_955_000,
    high: 7_115_000,
}];
const CHANNELS6: [replies::Frequency; 1] = [replies::Frequency {
    khz: 5_955_000,
    ..CHANNEL
}];

#[derive(Debug)]
pub(super) struct Profile(NonZeroU64, Option<NonZeroU64>, u16);
impl Profile {
    pub(super) const fn new(radio: NonZeroU64, secondary: Option<NonZeroU64>) -> Self {
        Self(
            radio,
            secondary,
            Role::P2pDevice.bit() | Role::Station.bit() | Role::Nan.bit(),
        )
    }

    pub(super) const fn discovery(radio: NonZeroU64) -> Self {
        Self(radio, None, 0)
    }
}
impl ProfileSource for Profile {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        let common = Common {
            roles: self.2,
            features: 0,
            extended: [0; 4],
            mlo_roles: if self.1.is_some() {
                Role::Station.bit()
            } else {
                0
            },
            max_links: if self.1.is_some() { 15 } else { 1 },
            netns: false,
        };
        core::iter::once(Radio {
            id: self.0,
            common,
            frequencies: &FREQ,
            combinations: &[],
        })
        .chain(self.1.map(|id| Radio {
            id,
            common,
            frequencies: &FREQ6,
            combinations: &[],
        }))
    }
    fn combinations(&self) -> &[Combination] {
        &[]
    }
    fn software_roles(&self) -> u16 {
        self.2 & Role::P2pDevice.bit()
    }
}

#[derive(Debug)]
pub(super) struct Endpoint(InterfaceId);

#[derive(Debug)]
enum State {
    Creating,
    Live(Endpoint),
    Deleting,
}
#[derive(Debug)]
struct Record {
    namespace: Namespace,
    id: InterfaceId,
    socket: Option<Socket>,
    state: State,
    closing: bool,
}

const RULES: [replies::RegRule; 1] = [replies::RegRule {
    flags: 0,
    start_khz: 2_400_000,
    end_khz: 2_500_000,
    bandwidth: replies::RegBandwidth::Explicit(NonZeroU32::MIN.saturating_add(19_999)),
    gain_mbi: 0,
    eirp_mbm: 0,
    cac_ms: 0,
    psd_dbm_mhz: None,
}];

#[derive(Clone, Copy, Debug)]
pub(super) struct Domain {
    alpha2: [u8; 2],
    scope: replies::RegScope,
}
impl CountryDomain for Domain {
    fn alpha2(&self) -> [u8; 2] {
        self.alpha2
    }
    fn report(&self, scope: replies::RegScope) -> replies::RegDomain<'_> {
        replies::RegDomain {
            alpha2: self.alpha2,
            scope,
            rules: &RULES,
            dfs_region: DfsRegion::Unset,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Loader;

impl regulatory::Loader for Loader {
    type Domain = Domain;

    fn country(&self, alpha2: [u8; 2]) -> dispatch::Result<Domain> {
        if !matches!(&alpha2, b"00" | b"PL" | b"US" | b"JP") {
            return Err(Error::NO_ENTRY);
        }
        Ok(Domain {
            alpha2,
            scope: replies::RegScope::Global { cell_hint: false },
        })
    }
}

pub(super) type Global = regulatory::Controller<Loader>;
#[derive(Clone, Copy, Debug)]
struct Peer {
    id: NonZeroU64,
    address: [u8; 6],
    rx_bytes: u64,
}

impl replies::StationLinks for Peer {
    fn link(&self, id: u8) -> Option<replies::StationLink> {
        use wireless_mac80211::mlme::topology::Address;
        let mut address = self.address;
        address[4] = id.checked_add(1)?;
        Some(replies::StationLink {
            address: Address::new(address)?,
            info: replies::LinkStationInfo {
                counters: replies::Counters {
                    rx_packets: Some(u32::from(id)),
                    ..replies::Counters::default()
                },
                ..replies::LinkStationInfo::default()
            },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CellularHints {
    Unsupported,
    Supported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrontendKind {
    Station,
    Discovery,
}

#[derive(Debug)]
pub(super) struct Device {
    radio: NonZeroU64,
    secondary: Option<NonZeroU64>,
    channel: replies::Frequency,
    records: [Option<Record>; 4],
    closing: bool,
    private_worker: Option<NonZeroU64>,
    fail_next: bool,
    regulatory: Option<Domain>,
    policy_revision: u64,
    policy_country: [u8; 2],
    environment: Environment,
    cellular: CellularHints,
    self_managed_unavailable: bool,
    kind: FrontendKind,
    station: Option<InterfaceId>,
    station_revision: u64,
    peers: [Option<Peer>; 2],
}

#[derive(Debug)]
pub(super) enum Work {
    Create { id: InterfaceId, fail: bool },
    Delete(Endpoint),
    Country(CountryWork<Loader>),
}

#[derive(Debug)]
pub(super) enum Completion {
    Created(InterfaceId, dispatch::Result<Endpoint>),
    Deleted(InterfaceId),
    Country(CountryCompletion<Domain>),
}

impl Work {
    pub(super) fn run(self) -> Completion {
        match self {
            Self::Create { id, fail } => Completion::Created(
                id,
                if fail {
                    Err(Error::NO_DEVICE)
                } else {
                    Ok(Endpoint(id))
                },
            ),
            Self::Delete(endpoint) => Completion::Deleted(endpoint.0),
            Self::Country(work) => Completion::Country(work.run()),
        }
    }
}

impl From<CountryWork<Loader>> for Work {
    fn from(work: CountryWork<Loader>) -> Self {
        Self::Country(work)
    }
}

impl TryFrom<Completion> for CountryCompletion<Domain> {
    type Error = Completion;

    fn try_from(completion: Completion) -> Result<Self, Self::Error> {
        match completion {
            Completion::Country(country) => Ok(country),
            other => Err(other),
        }
    }
}

impl RadioPolicy<Profile, Domain> for Device {
    fn cellular_hints(&self) -> bool {
        self.cellular == CellularHints::Supported
    }

    fn regulatory_changed(
        &mut self,
        _: &mut Registry<'_, Profile>,
        _: WiphyId,
        _: Phase,
        change: &Change<'_, Domain>,
    ) {
        // This fixture has no RF permission. Model the original software
        // admission being invalidated and preserve its private report.
        self.channel.flags = self.channel.flags.union(replies::FrequencyFlags::DISABLED);
        self.policy_revision = change.next.revision;
        self.policy_country = change.next.domain.alpha2();
        self.environment = change.next.environment;
    }
}

impl Device {
    pub(super) const fn prepare_worker(&mut self, worker: NonZeroU64) {
        self.private_worker = Some(worker);
    }

    pub(super) const fn join_worker(&mut self) -> Option<NonZeroU64> {
        if self.closing {
            self.private_worker.take()
        } else {
            None
        }
    }

    #[cfg(test)]
    pub(super) fn policy(&self) -> (u64, [u8; 2], Environment, bool) {
        (
            self.policy_revision,
            self.policy_country,
            self.environment,
            self.channel
                .flags
                .attributes()
                .any(|flag| flag == u::NL80211_FREQUENCY_ATTR_DISABLED),
        )
    }

    #[cfg(test)]
    pub(super) const fn enable_cellular(&mut self) {
        self.cellular = CellularHints::Supported;
    }

    pub(super) const fn new(radio: NonZeroU64) -> Self {
        Self {
            radio,
            secondary: None,
            channel: CHANNEL,
            records: [const { None }; 4],
            closing: false,
            private_worker: None,
            fail_next: false,
            regulatory: None,
            policy_revision: 0,
            policy_country: *b"00",
            environment: Environment::Unknown,
            cellular: CellularHints::Unsupported,
            self_managed_unavailable: false,
            kind: FrontendKind::Station,
            station: None,
            station_revision: 0,
            peers: [None; 2],
        }
    }
    pub(super) const fn discovery(radio: NonZeroU64) -> Self {
        let mut device = Self::new(radio);
        device.kind = FrontendKind::Discovery;
        device.self_managed_unavailable = true;
        device
    }

    #[cfg(not(test))]
    pub(super) const fn with_secondary(mut self, secondary: NonZeroU64) -> Self {
        self.secondary = Some(secondary);
        self
    }

    pub(super) const fn set_channel(&mut self, channel: replies::Frequency) {
        self.channel = channel;
    }

    pub(super) const fn set_domain(&mut self, alpha2: [u8; 2], scope: replies::RegScope) {
        self.regulatory = Some(Domain { alpha2, scope });
        self.self_managed_unavailable = false;
    }

    fn domain(&self) -> Option<replies::RegDomain<'_>> {
        self.regulatory.map(|domain| replies::RegDomain {
            alpha2: domain.alpha2,
            scope: domain.scope,
            rules: &RULES,
            dfs_region: wireless_cfg80211::regulatory::DfsRegion::Unset,
        })
    }

    #[cfg(test)]
    pub(super) const fn set_self_managed_unavailable(&mut self) {
        self.regulatory = None;
        self.self_managed_unavailable = true;
    }

    pub(super) fn install_station(
        &mut self,
        reg: &mut Registry<'_, Profile>,
        wiphy: WiphyId,
        ns: Namespace,
        ifindex: Option<NonZeroU32>,
    ) -> dispatch::Result<InterfaceId> {
        let slot = self
            .records
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(Error::NO_SPACE)?;
        let id = reg.reserve_interface(
            wiphy,
            InterfaceRegistration {
                role: if ifindex.is_some() {
                    Role::Station
                } else {
                    Role::Nan
                },
                address: [2, 0, 0, 0, 0, 9],
                radio: self.radio,
            },
        )?;
        if let Some(ifindex) = ifindex {
            reg.bind_ifindex(ns, id, ifindex)?;
        }
        reg.publish_interface(id)?;
        *slot = Some(Record {
            namespace: ns,
            id,
            socket: None,
            state: State::Live(Endpoint(id)),
            closing: false,
        });
        self.station = Some(id);
        self.station_revision = 1;
        self.peers = [
            Some(Peer {
                id: NonZeroU64::MIN,
                address: [2, 0, 0, 0, 0, 0x21],
                rx_bytes: 0x1_0000_0001,
            }),
            Some(Peer {
                id: NonZeroU64::MIN.saturating_add(1),
                address: [2, 0, 0, 0, 0, 0x22],
                rx_bytes: 23,
            }),
        ];
        Ok(id)
    }

    #[cfg(test)]
    pub(super) const fn update_counter(&mut self) {
        if let Some(peer) = self.peers[0].as_mut() {
            peer.rx_bytes = peer.rx_bytes.saturating_add(1);
        }
    }

    #[cfg(test)]
    pub(super) const fn remove_peers(&mut self) {
        self.peers = [None; 2];
        self.station_revision = self.station_revision.saturating_add(1);
    }

    const fn station_info<'a>(&self, view: InterfaceView, peer: &'a Peer) -> replies::Station<'a> {
        let [a, b, c, d, _, _, _, _] = self.station_revision.to_le_bytes();
        replies::Station {
            interface: view,
            peer: peer.address,
            mlo: if view.valid_links == 0 {
                None
            } else {
                Some(replies::StationMlo {
                    association_link: 2,
                    valid_links: view.valid_links,
                    links: peer,
                })
            },
            generation: u32::from_le_bytes([a, b, c, d]),
            info: replies::StationInfo {
                inactive_ms: Some(10),
                connected_seconds: Some(5),
                assoc_at: None,
                signal_dbm: Some(-42),
                signal_avg_dbm: None,
                expected_throughput: None,
                flags: None,
                tx_rate: None,
                rx_rate: None,
                counters: replies::Counters {
                    rx_bytes: Some(replies::ByteCount::Wide(peer.rx_bytes)),
                    tx_bytes: None,
                    rx_packets: None,
                    tx_packets: None,
                    tx_retries: None,
                    tx_failed: None,
                    rx_dropped: None,
                    rx_duration: None,
                    tx_duration: None,
                },
            },
        }
    }

    #[cfg(test)]
    pub(super) const fn fail_next(&mut self) {
        self.fail_next = true;
    }
    fn index(&self, id: InterfaceId) -> dispatch::Result<usize> {
        self.records
            .iter()
            .position(|r| r.as_ref().is_some_and(|r| r.id == id))
            .ok_or(Error::STALE)
    }
    const fn report(view: InterfaceView, generation: u32) -> replies::Interface<'static> {
        replies::Interface {
            view,
            name: if view.spec.ifindex.is_some() {
                Some(b"lo")
            } else {
                None
            },
            generation,
            four_addr: false,
            radio_mask: 1,
            ssid: None,
            channel: None,
            power: None,
            links: &[],
        }
    }
    fn close_matching(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        matches: impl Fn(&Record) -> bool,
    ) {
        for slot in &mut self.records {
            let Some(r) = slot.as_mut().filter(|r| matches(r)) else {
                continue;
            };
            r.closing = true;
            if matches!(r.state, State::Live(_)) && registry.close_interface(r.id).is_ok() {
                // Management-only test endpoint has no external producers.
                // Its owner is retired here, unlike physical driver teardown.
                r.state = State::Deleting;
                if registry.retire_interface_drained(r.id).is_ok() {
                    *slot = None;
                }
            }
        }
    }
}

impl Policy for Device {
    fn discovery_netdev(&self, _: Namespace, _: NonZeroU32) -> DiscoveryNetdev {
        DiscoveryNetdev::Missing
    }
    fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
        if self.kind == FrontendKind::Discovery {
            return matches!(
                command,
                u::NL80211_CMD_GET_WIPHY | u::NL80211_CMD_GET_INTERFACE
            );
        }
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_DEL_INTERFACE
                | u::NL80211_CMD_GET_REG
                | u::NL80211_CMD_GET_STATION
        )
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits::default()
    }
    fn self_managed_regulatory(&self, _: WiphyId) -> bool {
        self.self_managed_unavailable
            || self.domain().is_some_and(|domain| {
                matches!(
                    domain.scope,
                    replies::RegScope::Private(device) if device.self_managed
                )
            })
    }
    fn antenna_masks(&self, _: WiphyId) -> Option<replies::AntennaMasks> {
        self.secondary
            .is_some()
            .then_some(replies::AntennaMasks { tx: 5, rx: 15 })
    }

    fn radio_details(&self, _: WiphyId, id: NonZeroU64) -> replies::RadioDetails {
        if self.secondary.is_some() && (id == self.radio || self.secondary == Some(id)) {
            replies::RadioDetails {
                antenna_mask: NonZeroU32::new(if id == self.radio { 3 } else { 12 }),
                rts_threshold: NonZeroU32::new(u32::MAX),
            }
        } else {
            replies::RadioDetails::default()
        }
    }

    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState::default()
    }
    fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        core::iter::empty()
    }
}

impl<B> Control<Profile, B> for Device {
    type Work = Work;
    type Completion = Completion;
    fn reserve(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        request: Reservation<'_, '_, B>,
    ) -> dispatch::Result<Accepted<Work>> {
        if self.closing {
            return Err(Error::NO_DEVICE);
        }
        if self.kind == FrontendKind::Discovery {
            return Err(Error::UNSUPPORTED);
        }
        match request.command().operation {
            Operation::NewInterface(wiphy, cfg) if cfg.role == Role::P2pDevice => {
                let slot = self
                    .records
                    .iter_mut()
                    .find(|r| r.is_none())
                    .ok_or(Error::NO_SPACE)?;
                let id = registry.reserve_interface(
                    wiphy,
                    InterfaceRegistration {
                        role: cfg.role,
                        address: cfg.address.unwrap_or([2, 0, 0, 0, 0, 1]),
                        radio: self.radio,
                    },
                )?;
                *slot = Some(Record {
                    namespace: request.transport().context.socket.namespace,
                    id,
                    socket: cfg
                        .socket_owner
                        .then_some(request.transport().context.socket),
                    state: State::Creating,
                    closing: false,
                });
                Ok(Accepted::Execute(Work::Create {
                    id,
                    fail: core::mem::take(&mut self.fail_next),
                }))
            }
            Operation::DeleteInterface(target) => {
                let i = self.index(target.interface.id)?;
                let r = self.records[i].as_mut().ok_or(Error::STALE)?;
                if !matches!(r.state, State::Live(_)) {
                    return Err(Error::BUSY);
                }
                registry.close_interface(r.id)?;
                let State::Live(endpoint) = core::mem::replace(&mut r.state, State::Deleting)
                else {
                    return Err(Error::STALE);
                };
                Ok(Accepted::Execute(Work::Delete(endpoint)))
            }
            _ => Err(Error::UNSUPPORTED),
        }
    }
    fn complete(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        completion: Completion,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<Response> {
        match completion {
            Completion::Created(id, outcome) => {
                let i = self.index(id)?;
                let r = self.records[i].as_mut().ok_or(Error::STALE)?;
                if !matches!(r.state, State::Creating) {
                    return Err(Error::STALE);
                }
                let endpoint = match outcome {
                    Ok(endpoint) if !r.closing && !self.closing => endpoint,
                    result => {
                        registry.cancel_interface(id)?;
                        self.records[i] = None;
                        return Err(result.err().unwrap_or(Error::NO_DEVICE));
                    }
                };
                if let Err(e) = registry.publish_interface(id) {
                    registry.cancel_interface(id)?;
                    self.records[i] = None;
                    return Err(e.into());
                }
                r.state = State::Live(endpoint);
                let view = registry.resolve(
                    r.namespace,
                    Selector {
                        wdev: Some(id.wire().get()),
                        ..Selector::default()
                    },
                )?;
                Ok(Response::Reply(
                    Self::report(
                        view,
                        u32::try_from(registry.discovery_revision() & u64::from(u32::MAX))
                            .map_err(|_| Error::INVALID)?,
                    )
                    .encode(output)?,
                ))
            }
            Completion::Deleted(id) => {
                let i = self.index(id)?;
                if !self.records[i]
                    .as_ref()
                    .is_some_and(|r| matches!(r.state, State::Deleting))
                {
                    return Err(Error::STALE);
                }
                registry.retire_interface_drained(id)?;
                self.records[i] = None;
                Ok(Response::Ack)
            }
            Completion::Country(_) => Err(Error::STALE),
        }
    }
    fn socket_closed(&mut self, registry: &mut Registry<'_, Profile>, socket: Socket) {
        self.close_matching(registry, |r| r.socket == Some(socket));
    }
}

impl<B> Frontend<Profile, B> for Device {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        let cap_bytes = [0x34, 0x12];
        let capabilities = [replies::Capability {
            kind: u::NL80211_BAND_ATTR_HT_CAPA,
            bytes: &cap_bytes,
        }];
        let bands = [
            replies::Band {
                index: u::NL80211_BAND_2GHZ,
                frequencies: core::slice::from_ref(&self.channel),
                rates: &[],
                capabilities: &capabilities,
                roles: &[],
            },
            replies::Band {
                index: u::NL80211_BAND_6GHZ,
                frequencies: &CHANNELS6,
                rates: &[],
                capabilities: &[],
                roles: &[],
            },
        ];
        let count = if self.secondary.is_some() { 2 } else { 1 };
        consume(WiphyReport {
            bands: &bands[..count],
        })
    }
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> dispatch::Result<replies::Interface<'_>> {
        if !self.records[self.index(view.id)?]
            .as_ref()
            .is_some_and(|r| matches!(r.state, State::Live(_)))
        {
            return Err(Error::STALE);
        }
        Ok(Self::report(view, generation))
    }
    fn scan_generation(&self) -> Option<u32> {
        None
    }
    fn next_bss(
        &self,
        _: InterfaceView,
        _: Option<dispatch::bss::Id>,
        _: u64,
    ) -> dispatch::Result<Option<replies::ScanResult<'_>>> {
        Err(Error::UNSUPPORTED)
    }
    fn private_regulatory_domain(
        &self,
    ) -> dispatch::Result<wireless_cfg80211::runtime::production::PrivateRegulatory<'_>> {
        use wireless_cfg80211::runtime::production::PrivateRegulatory;
        if self.self_managed_unavailable {
            return Ok(PrivateRegulatory::SelfManagedUnavailable);
        }
        Ok(self
            .domain()
            .filter(|d| matches!(d.scope, replies::RegScope::Private(_)))
            .map_or(PrivateRegulatory::Inherited, PrivateRegulatory::Private))
    }
    fn station_revision(&self, view: InterfaceView) -> Option<u64> {
        (self.station == Some(view.id)).then_some(self.station_revision)
    }
    fn with_station<R>(
        &self,
        view: InterfaceView,
        selection: StationSelection,
        consume: impl FnOnce(Option<StationRecord<'_>>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        if self.station != Some(view.id) {
            return Err(Error::UNSUPPORTED);
        }
        consume(
            self.peers
                .iter()
                .flatten()
                .filter(|peer| selection.matches(peer.id, peer.address))
                .min_by_key(|peer| peer.id)
                .map(|peer| StationRecord {
                    incarnation: peer.id,
                    report: self.station_info(view, peer),
                }),
        )
    }
    fn close(&mut self, registry: &mut Registry<'_, Profile>, _: WiphyId) {
        self.closing = true;
        self.close_matching(registry, |_| true);
    }
    fn drained(&self) -> bool {
        if self.private_worker.is_some() {
            return false;
        }
        self.records.iter().all(Option::is_none)
    }
}
