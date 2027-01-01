// SPDX-License-Identifier: GPL-2.0-only
//! Process-context regulatory publication owner. All passes are serialized
//! with monitor VDEV transitions; no firmware wait holds RTNL or HIF locks.

use kernel::prelude::*;
use wireless_ath12k::{
    htc_ingress,
    monitor_channel::Request,
    monitor_control::Tuning,
    radio_profile::{self, BandProfile, BootBands},
    regulatory::{self, CountryState, HostRevision, Program},
    regulatory_policy::{
        Environment, Policy, SixGhz,
        native::{
            Candidate as NativeScan, Evidence as NativeEvidence, Projection as NativeProjection,
        },
    },
    transport::{self, ControlTicket, RetirementError},
    wmi_regulatory::{
        self, ChannelList, Country, MAX_SCAN_BYTES, Modulation, PowerClass as FirmwarePowerClass,
        ScanChannel,
    },
};
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{Frequency, FrequencyFlags, RegDevice, RegDomain, RegRule, RegScope},
    },
    inventory::WiphyId,
    regulatory as rf,
};
use wireless_ieee80211::channel::{Band, Channel};

use super::{
    hif_start::Runtime,
    htc,
    monitor_control::now_ms,
    wiphy,
    wireless_core::{self, Arena, Rf, RfPolicy},
};

const RESPONSE_MS: u64 = 5_000;
const RETRY_MS: u32 = 10;

struct Channels(KVVec<ScanChannel>);
impl AsRef<[ScanChannel]> for Channels {
    fn as_ref(&self) -> &[ScanChannel] {
        self.0.as_slice()
    }
}

/// Value-only request which remains unapproved while policy changes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Candidate {
    pub request: Request,
    pub profile: BandProfile,
    pub modulation: Modulation,
    pub eht: bool,
    pub initiating: bool,
}

type NativeHost = rf::OwnedHostScanPolicy<Arena<rf::RadioChannel>, Arena<rf::Rule>>;

enum HostChannels {
    Legacy(Channels),
    Native {
        radio: transport::Radio,
        host: KBox<NativeHost>,
        candidates: KVVec<NativeScan>,
    },
}

impl HostChannels {
    fn capacity(&self) -> usize {
        match self {
            Self::Legacy(rows) => rows.0.len(),
            Self::Native { candidates, .. } => candidates.len(),
        }
    }

    fn radio(&self) -> Option<transport::Radio> {
        match self {
            Self::Legacy(_) => None,
            Self::Native { radio, .. } => Some(*radio),
        }
    }

    fn project(
        &self,
        event: wmi_regulatory::Event<'_>,
        policy: Policy,
        upper_5g: bool,
        output: &mut KVVec<ScanChannel>,
    ) -> Result {
        let eligible = |channel: Channel| {
            channel.frequency_khz().is_some_and(|khz| {
                radio_profile::permits_region(
                    channel.band,
                    upper_5g,
                    khz / 1000,
                    20,
                    event.linux_dfs_region(),
                )
            })
        };
        match self {
            Self::Legacy(rows) => {
                for &channel in rows.as_ref() {
                    if eligible(channel.channel)
                        && let Some(row) = policy.restrict_scan(event, channel)
                    {
                        output.push(row, GFP_ATOMIC)?;
                    }
                }
            }
            Self::Native { candidates, .. } => {
                for group in candidates
                    .as_slice()
                    .chunk_by(|a, b| a.channel() == b.channel())
                {
                    if eligible(group[0].channel())
                        && let Some(projection) = NativeScan::project(group, event)
                    {
                        output.push(projection.row(), GFP_ATOMIC)?;
                    }
                }
            }
        }
        Ok(())
    }
}

pub(super) struct Input {
    country: Option<Country>,
    policy: Policy,
    channels: HostChannels,
    expires_ms: Option<u64>,
}

fn modulation(profile: &BandProfile, flags: u32) -> Modulation {
    if flags & (1 << 6) != 0 {
        Modulation::Cck
    } else if flags & (1 << 13) == 0 && profile.he.is_some() {
        Modulation::He
    } else if profile.vht.is_some() {
        Modulation::Vht
    } else if profile.ht.is_some() {
        Modulation::Ht
    } else {
        Modulation::Legacy
    }
}

impl Candidate {
    pub(super) fn from_channel(
        request: Request,
        profile: BandProfile,
        flags: u32,
        noht: bool,
    ) -> Self {
        Self {
            request,
            profile,
            modulation: if noht {
                modulation(&profile, flags).min(Modulation::Legacy)
            } else {
                modulation(&profile, flags)
            },
            eht: !noht && flags & (1 << 20) == 0,
            initiating: false,
        }
    }
}

impl Input {
    /// Snapshot is copied under cfg80211's lock, with board limits already
    /// applied to the original registered channel inventory.
    pub(super) fn new(change: wiphy::RegulatoryChange, profiles: &[BandProfile]) -> Result<Self> {
        let environment = match change.environment {
            1 => Environment::Indoor,
            2 => Environment::Outdoor,
            _ => Environment::Unknown,
        };
        // Only an explicit user country selection programs a new country;
        // other hints intersect the current firmware domain.
        let country = if change.initiator == 1 {
            change
                .country
                .map(Country::new)
                .transpose()
                .map_err(|_| EINVAL)?
        } else {
            None
        };
        let rows = change.channels?;
        let mut channels = KVVec::with_capacity(rows.len(), GFP_KERNEL)?;
        for row in rows.iter() {
            let channel = row.channel.channel()?;
            let flags = row.channel.flags;
            let Some(profile) = profiles.iter().find(|p| p.band() == channel.band) else {
                continue;
            };
            if flags & ((1 << 0) | (1 << 11)) != 0
                || !profile.permits_region(row.channel.frequency / 1000, 20, change.dfs_region)
            {
                continue;
            }
            let modulation = modulation(profile, flags);
            if channel.band == Band::Ghz6 && modulation != Modulation::He {
                continue;
            }
            let psd = if flags & (1 << 2) != 0 {
                i32::from(row.psd) * 2 + 26
            } else {
                i32::MAX
            };
            let reg_power = row.max_reg_power.saturating_mul(2).min(psd);
            let max_power = row.channel.power.saturating_mul(2).min(reg_power);
            let (Ok(reg_power), Ok(max_power), Ok(antenna_gain)) = (
                i8::try_from(reg_power.min(i32::from(i8::MAX))),
                i8::try_from(max_power.min(i32::from(i8::MAX))),
                u8::try_from(row.antenna_gain.saturating_mul(2).min(i32::from(u8::MAX))),
            ) else {
                continue;
            };
            let radar = flags & (1 << 3) != 0;
            channels.push(
                ScanChannel {
                    channel,
                    modulation,
                    passive: radar
                        || flags & (1 << 1) != 0
                        || (flags & (1 << 9) != 0 && environment != Environment::Indoor),
                    radar,
                    max_power,
                    reg_power,
                    antenna_gain,
                },
                GFP_KERNEL,
            )?;
        }
        Ok(Self {
            country,
            policy: Policy {
                environment,
                ..Policy::MONITOR
            },
            channels: HostChannels::Legacy(Channels(channels)),
            expires_ms: None,
        })
    }
    /// Native host/board input for the exact acknowledged radio. Retain
    /// the waveform-specific ceilings until the firmware has accepted
    /// the requested country and supplied its original rules.
    pub(crate) fn native(
        bands: &BootBands,
        host: rf::HostScanPolicy<'_>,
        country: Option<Country>,
        policy: Policy,
        expires_ms: u64,
        mut power: impl FnMut(Channel, Modulation) -> Option<NativeEvidence>,
    ) -> Result<Self> {
        let mut qualified = KVVec::with_capacity(host.channels.len(), GFP_KERNEL)?;
        for &channel in host.channels {
            if let Some(channel) = bands
                .band(channel.channel.band)
                .and_then(|band| band.qualify_channel(channel))
            {
                qualified.push(channel, GFP_KERNEL)?;
            }
        }
        let host = rf::HostScanPolicy {
            channels: qualified.as_slice(),
            ..host
        };
        // Retain the same immutable host and board sources used for the
        // original scan candidates, including their selection semantics.
        let host = KBox::new(
            rf::OwnedHostScanPolicy::try_copy(host, Arena::copy_from, Arena::copy_from)?,
            GFP_KERNEL,
        )?;
        // A primary absent from the qualified host inventory cannot
        // supply a ceiling for even the first candidate. Keep firmware
        // order and visit a physical primary at most once, even if the
        // host table repeats a row. A v1 profile needs at most five slots.
        drop(qualified);
        let channels = host.view().channels;
        let mut candidates = KVVec::with_capacity(channels.len().saturating_mul(5), GFP_KERNEL)?;
        for band in bands.bands() {
            for channel in band.channels() {
                if !channels.iter().any(|entry| entry.channel == channel) {
                    continue;
                }
                for candidate in
                    NativeScan::for_channel(band, host.view(), policy, channel, |mode| {
                        power(channel, mode)
                    })
                {
                    candidates.push(candidate, GFP_KERNEL)?;
                }
            }
        }
        Ok(Self {
            country,
            policy,
            expires_ms: Some(expires_ms),
            channels: HostChannels::Native {
                radio: bands.radio(),
                host,
                candidates,
            },
        })
    }
    fn expired(&self, now: u64) -> bool {
        self.expires_ms.is_some_and(|deadline| deadline <= now)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Progress {
    Ready,
    Blocked,
    Retry(u32),
}

struct Mapped {
    packet: htc::Pending,
    country: bool,
    superseded: bool,
}

/// Materialized selected firmware rules for one complete scan program.
///
/// This is a source for the shared RF owner, not a second authority.
/// Consumers must retain the matching program identity and revoke their
/// grants when it ceases to be current.
pub(crate) struct FirmwareDomain {
    identity: regulatory::ProgramIdentity,
    alpha2: [u8; 2],
    dfs_region: rf::DfsRegion,
    rules: KVVec<rf::Rule>,
    report: KVVec<RegRule>,
    channels: KVVec<ScanChannel>,
}

impl FirmwareDomain {
    pub(crate) fn source(&self) -> rf::Source<'_> {
        rf::Source::ordered(self.rules.as_slice())
    }

    pub(crate) fn radio(&self) -> transport::Radio {
        self.identity.radio()
    }

    pub(crate) fn alpha2(&self) -> [u8; 2] {
        self.alpha2
    }

    pub(crate) fn dfs_region(&self) -> rf::DfsRegion {
        self.dfs_region
    }

    /// Discovery of the same selected firmware rule collection. Only the
    /// original frontend may supply its wiphy, after checking domain_current
    /// and installing this exact snapshot under its shared policy gate.
    pub(crate) fn report(&self, wiphy: WiphyId) -> RegDomain<'_> {
        RegDomain {
            alpha2: self.alpha2,
            dfs_region: self.dfs_region,
            rules: self.report.as_slice(),
            scope: RegScope::Private(RegDevice {
                wiphy,
                self_managed: true,
            }),
        }
    }

    pub(crate) fn channels(&self) -> &[ScanChannel] {
        self.channels.as_slice()
    }
}

/// The actual installed policy retains the original completed firmware
/// program, the independent host and board sources, and the same domain
/// report. A frontend cannot substitute unrelated rules or scan rows.
pub(crate) struct NativePolicy {
    domain: FirmwareDomain,
    policy: RfPolicy,
    selection: Policy,
    waveforms: KVVec<NativeProjection>,
}

impl rf::PolicyProvider for NativePolicy {
    fn policy(&self) -> rf::Policy<'_> {
        rf::PolicyProvider::policy(&self.policy)
    }
}

impl NativePolicy {
    pub(crate) fn domain(&self) -> &FirmwareDomain {
        &self.domain
    }

    pub(crate) fn current<P: htc::Protocol>(&self, controller: &htc::Controller<P>) -> bool {
        controller.rf_current(self.domain().identity)
    }

    pub(crate) fn class(&self, band: Band) -> Option<rf::PowerClass> {
        self.selection.power_class(band)
    }

    /// The frontend retains this single physical authority. Check the
    /// original HIF program before exposing either RF or discovery state.
    pub(crate) fn current_policy<'a, P: htc::Protocol>(
        authority: &'a Rf<Self>,
        controller: &htc::Controller<P>,
        radio: transport::Radio,
        now: u64,
    ) -> dispatch::Result<Option<&'a Self>> {
        let policy = authority
            .current_policy(now)
            .map_err(|_| dispatch::Error::STALE)?;
        match policy {
            Some(policy) if policy.domain.radio() != radio => Err(dispatch::Error::STALE),
            Some(policy) if policy.current(controller) => Ok(Some(policy)),
            _ => Ok(None),
        }
    }

    /// Prepare a request from the original programmed 20 MHz waveform
    /// evidence. The common RF owner must still resolve and reserve it.
    /// A scan-list row alone, wider geometry, or EHT (not represented by
    /// the scan-list modulation) cannot supply board power evidence.
    pub(crate) fn ap_request<P: htc::Protocol>(
        &self,
        controller: &htc::Controller<P>,
        channel: rf::ChannelDef,
        phy: rf::Phy,
        now: u64,
    ) -> dispatch::Result<rf::Request> {
        let expires_ms = rf::PolicyProvider::policy(self).expires_ms;
        if now >= expires_ms || !self.current(controller) {
            return Err(dispatch::Error::STALE);
        }
        let evidence = self
            .waveforms
            .iter()
            .copied()
            .find(|proof| proof.row().channel == channel.primary())
            .ok_or(dispatch::Error::PERMISSION)?;
        let request = evidence
            .ap_request(channel, phy, expires_ms)
            .ok_or(dispatch::Error::PERMISSION)?;
        if !self.current(controller) {
            return Err(dispatch::Error::STALE);
        }
        Ok(request)
    }

    /// Derive the channel row from the exact policy and program retained
    /// by the original RF authority, not a separately supplied row array.
    /// The caller checks current_policy before and after the projection.
    #[inline(never)]
    pub(crate) fn frequency(
        authority: &Rf<Self>,
        channel: Channel,
        closed: Frequency,
        now: u64,
    ) -> dispatch::Result<Frequency> {
        let Some(policy) = authority
            .current_policy(now)
            .map_err(|_| dispatch::Error::STALE)?
        else {
            return Ok(closed);
        };
        let Some(row) = policy
            .domain
            .channels()
            .iter()
            .find(|row| row.channel == channel)
        else {
            return Ok(closed);
        };
        let Some(class) = policy.class(channel.band) else {
            return Ok(closed);
        };
        let Some(status) = authority
            .channel_status(channel, class, now)
            .map_err(|_| dispatch::Error::STALE)?
        else {
            return Ok(closed);
        };
        let mut frequency = closed.with_status(status, i32::from(row.max_power) * 50)?;
        // Standard-power initiation is unavailable without an actual AFC
        // provider; LPI AP initiation is indoor-only. Keep raw DFS and
        // indoor restrictions distinct from the scan-list passive bit.
        if channel.band == Band::Ghz6 {
            match policy.selection.six_ghz {
                SixGhz::Ap(FirmwarePowerClass::Standard) => {
                    frequency.flags = frequency.flags.union(FrequencyFlags::NO_IR);
                }
                SixGhz::Ap(FirmwarePowerClass::Indoor) => {
                    frequency.flags = frequency.flags.union(FrequencyFlags::INDOOR_ONLY);
                }
                _ => {}
            }
        }
        Ok(frequency)
    }
}

// This is outside the ingress lock. Retain the original rule order and
// selected class; never combine two unrelated 6 GHz power categories.
#[inline(never)]
fn domain_report(rules: &[rf::Rule]) -> Result<KVVec<RegRule>> {
    let source = rf::Source::ordered(rules);
    let mut report = KVVec::with_capacity(rules.len(), GFP_KERNEL)?;
    for (index, rule) in rules.iter().enumerate() {
        let class = [
            rf::PowerClass::Legacy,
            rf::PowerClass::Lpi,
            rf::PowerClass::Vlp,
            rf::PowerClass::Standard,
        ]
        .into_iter()
        .find(|&class| rule.classes == rf::Classes::one(class))
        .ok_or(EINVAL)?;
        if let Some(row) = RegRule::from_source(source, index, class)
            .map_err(|error| Error::from_errno(error.linux()))?
        {
            report.push(row, GFP_KERNEL)?;
        }
    }
    Ok(report)
}

/// Own all unpublished mappings until cancellation or a real HIF fence.
pub(super) struct Owner {
    input: Option<(HostRevision, Input)>,
    program: Option<Program<Channels>>,
    mapped: Option<Mapped>,
    awaiting: Option<(ControlTicket, u64)>,
    unmapped: Option<RetirementError>,
    scratch: KVVec<u8>,
}

impl Owner {
    pub(super) fn new() -> Result<Self> {
        let mut scratch = KVVec::with_capacity(MAX_SCAN_BYTES, GFP_KERNEL)?;
        scratch.resize(MAX_SCAN_BYTES, 0, GFP_KERNEL)?;
        Ok(Self {
            input: None,
            program: None,
            mapped: None,
            awaiting: None,
            unmapped: None,
            scratch,
        })
    }

    pub(super) fn revoke<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result {
        runtime
            .controller
            .revoke_regulatory(None)
            .map_err(|_| EIO)?;
        self.input = None;
        self.program = None;
        if let Some(mapped) = &mut self.mapped {
            mapped.superseded = true;
        }
        Ok(())
    }

    pub(super) fn replace<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        input: Input,
    ) -> Result {
        if let Some(expected) = input.channels.radio() {
            let radio = runtime
                .controller
                .radio_ready()
                .map_err(|_| EIO)?
                .ok_or(ENODEV)?
                .radio();
            if radio != expected {
                return Err(EINVAL);
            }
        }
        if input.expired(now_ms()) {
            self.revoke(runtime)?;
            return Err(EINVAL);
        }
        let host = runtime
            .controller
            .revoke_regulatory(input.country)
            .map_err(|_| EIO)?;
        self.input = Some((host, input));
        self.program = None;
        if let Some(mapped) = &mut self.mapped {
            mapped.superseded = true;
        }
        Ok(())
    }

    /// The process worker must schedule this deadline even when no
    /// country/scan-list command is outstanding. The common RF owner
    /// independently expires and retires all original operation grants.
    pub(crate) fn deadline(&self) -> Option<u64> {
        self.input.as_ref().and_then(|(_, input)| input.expires_ms)
    }

    pub(super) fn outstanding(&self) -> bool {
        self.mapped.is_some() || self.awaiting.is_some() || self.unmapped.is_some()
    }

    pub(super) fn retire_fenced(&mut self) {
        self.input = None;
        self.program = None;
        self.mapped = None;
        self.awaiting = None;
        self.unmapped = None;
    }

    fn prepare(
        &mut self,
        packet: core::result::Result<Option<htc::Pending>, htc::PrepareError>,
        country: bool,
    ) -> Result<Progress> {
        match packet {
            Ok(Some(packet)) => {
                self.mapped = Some(Mapped {
                    packet,
                    country,
                    superseded: false,
                });
                Ok(Progress::Retry(0))
            }
            Ok(None) => Ok(Progress::Ready),
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                if reason == ENOMEM && self.unmapped.is_none() {
                    Ok(Progress::Retry(RETRY_MS))
                } else {
                    Err(reason)
                }
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::NoCredits { .. }
                | transport::Error::RegulatoryState(regulatory::Error::Busy),
            ))) => Ok(Progress::Retry(RETRY_MS)),
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::RegulatoryState(
                    regulatory::Error::Stale | regulatory::Error::Program,
                ),
            ))) => {
                self.program = None;
                Ok(Progress::Retry(0))
            }
            Err(_) => Err(EIO),
        }
    }

    fn publish<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result<Progress> {
        let mapped = self.mapped.as_mut().ok_or(EINVAL)?;
        if mapped.superseded {
            runtime
                .controller
                .cancel(&mut mapped.packet)
                .map_err(|_| EIO)?;
            self.mapped = None;
            return Ok(Progress::Retry(0));
        }
        let Some(htc::Ticket::Regulatory(ticket)) = mapped.packet.ticket() else {
            return Err(EINVAL);
        };
        match runtime.controller.publish(runtime.hif, &mut mapped.packet) {
            Ok(false) => Ok(Progress::Retry(RETRY_MS)),
            Ok(true) => {
                self.awaiting = mapped
                    .country
                    .then(|| (ticket, now_ms().saturating_add(RESPONSE_MS)));
                self.mapped = None;
                Ok(Progress::Retry(0))
            }
            // A new firmware rule event can supersede an unpublished batch.
            Err(htc::PublishError::Ring(wireless_ath12k::ce_owner::IoError::Owner(
                wireless_ath12k::ce_owner::Error::Transport(transport::Error::RegulatoryState(
                    regulatory::Error::Stale | regulatory::Error::Program,
                )),
            ))) => {
                runtime
                    .controller
                    .cancel(&mut mapped.packet)
                    .map_err(|_| EIO)?;
                self.mapped = None;
                self.program = None;
                Ok(Progress::Retry(0))
            }
            Err(_) => Err(EIO),
        }
    }

    /// Drive only after the monitor session is paused/retired. The sole
    /// outstanding country command must resolve even if superseded.
    #[inline(never)]
    pub(super) fn advance<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Progress> {
        if self
            .input
            .as_ref()
            .is_some_and(|(_, input)| input.expired(now_ms()))
        {
            // Invalidate before any unpublished batch can reach CE.
            // Retain the original mapped/awaiting command for cancellation
            // or its matching terminal response.
            self.revoke(runtime)?;
        }
        if let Some(failed) = self.unmapped.take() {
            if let Err(failed) = runtime.controller.cancel_unmapped(failed.reservation) {
                self.unmapped = Some(failed);
                return Err(EIO);
            }
        }
        if self.mapped.is_some() {
            return self.publish(runtime);
        }
        if let Some((ticket, deadline)) = self.awaiting {
            match runtime.controller.country_state(ticket).map_err(|_| EIO)? {
                CountryState::Accepted => self.awaiting = None,
                CountryState::Awaiting => {
                    let delay = deadline.saturating_sub(now_ms());
                    if delay == 0 {
                        if runtime
                            .controller
                            .country_timeout(ticket)
                            .map_err(|_| EIO)?
                        {
                            return Err(ETIMEDOUT);
                        }
                        return Ok(Progress::Retry(0));
                    }
                    return Ok(Progress::Retry(u32::try_from(delay).unwrap_or(u32::MAX)));
                }
                _ => return Err(EIO),
            }
        }
        let Some((host, input)) = &self.input else {
            return Ok(Progress::Blocked);
        };
        if let Some(program) = &self.program {
            match runtime.controller.scan_progress(program) {
                Ok(progress) if progress.next == progress.total => {
                    return if runtime
                        .controller
                        .regulatory_programmed()
                        .map_err(|_| EIO)?
                    {
                        Ok(Progress::Ready)
                    } else {
                        Err(EIO)
                    };
                }
                Ok(_) => {
                    let packet = runtime
                        .controller
                        .prepare_scan_batch(program, self.scratch.as_mut_slice());
                    return self.prepare(packet, false);
                }
                Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                    transport::Error::RegulatoryState(
                        regulatory::Error::Stale | regulatory::Error::Program,
                    ),
                ))) => {
                    self.program = None;
                    return Ok(Progress::Retry(0));
                }
                Err(_) => return Err(EIO),
            }
        }
        let host = *host;
        match runtime.controller.prepare_country(host) {
            Ok(None) => {}
            packet => return self.prepare(packet, true),
        }
        let radio = runtime
            .controller
            .radio_ready()
            .map_err(|_| EIO)?
            .ok_or(ENODEV)?
            .radio();
        let upper_5g = runtime
            .controller
            .phy_service(radio_profile::UPPER_5G_SERVICE)
            .map_err(|_| EIO)?;
        let policy = input.policy;
        let mut channels = KVVec::with_capacity(input.channels.capacity(), GFP_KERNEL)?;
        let revision = runtime
            .controller
            .regulatory_rules(|rules| -> Result<_> {
                let Some(rules) = rules else { return Ok(None) };
                // Capacity was allocated before entering the IRQ-save lock.
                input
                    .channels
                    .project(rules.event, policy, upper_5g, &mut channels)?;
                Ok(Some(rules.revision))
            })
            .map_err(|_| EIO)??;
        let Some(revision) = revision else {
            return Ok(Progress::Blocked);
        };
        if channels.is_empty() {
            return Ok(Progress::Blocked);
        }
        let list = ChannelList::new(radio, Channels(channels)).map_err(|_| EINVAL)?;
        match runtime
            .controller
            .begin_scan_program(host, revision, policy, list)
        {
            Ok(program) => {
                self.program = Some(program);
                Ok(Progress::Retry(0))
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                transport::Error::RegulatoryState(
                    regulatory::Error::Stale | regulatory::Error::Busy,
                ),
            ))) => Ok(Progress::Retry(RETRY_MS)),
            Err(_) => Err(EIO),
        }
    }

    /// Materialize the exact completed program and its original firmware
    /// rules. Allocate outside the ingress lock, then verify the program
    /// again before copying the selected domain.
    pub(crate) fn firmware_domain<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Option<FirmwareDomain>> {
        let (Some((_, input)), Some(program)) = (&self.input, &self.program) else {
            return Ok(None);
        };
        if input.expired(now_ms()) {
            return Ok(None);
        }
        let policy = input.policy;
        let expected = runtime
            .controller
            .programmed_rules(program, |rules| {
                rules.map(|rules| (rules.revision, policy.rules(rules.event).count()))
            })
            .map_err(|_| EIO)?;
        let Some((revision, count)) = expected else {
            return Ok(None);
        };
        let mut selected = KVVec::with_capacity(count, GFP_KERNEL)?;
        let mut channels = KVVec::with_capacity(program.channels().len(), GFP_KERNEL)?;
        for &channel in program.channels() {
            channels.push(channel, GFP_KERNEL)?;
        }
        let metadata = runtime
            .controller
            .programmed_rules(program, |rules| -> Result<_> {
                let Some(rules) = rules.filter(|rules| rules.revision == revision) else {
                    return Ok(None);
                };
                for rule in policy.rules(rules.event) {
                    selected.push(rule, GFP_ATOMIC)?;
                }
                let dfs_region = match rules.event.linux_dfs_region() {
                    1 => rf::DfsRegion::Fcc,
                    2 => rf::DfsRegion::Etsi,
                    3 => rf::DfsRegion::Jp,
                    _ => rf::DfsRegion::Unset,
                };
                Ok(Some((rules.event.alpha2(), dfs_region)))
            })
            .map_err(|_| EIO)??;
        let Some((alpha2, dfs_region)) = metadata else {
            return Ok(None);
        };
        Ok(Some(FirmwareDomain {
            identity: program.identity(),
            alpha2,
            dfs_region,
            report: domain_report(selected.as_slice())?,
            rules: selected,
            channels,
        }))
    }

    /// Validate a snapshot before consuming it or retaining its grants.
    pub(crate) fn domain_current<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        domain: &FirmwareDomain,
    ) -> Result<bool> {
        let (Some((_, input)), Some(program)) = (&self.input, &self.program) else {
            return Ok(false);
        };
        Ok(!input.expired(now_ms())
            && program.identity() == domain.identity
            && runtime.controller.regulatory_current(domain.identity))
    }

    #[inline(never)]
    fn capture_waveforms<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        program: &Program<Channels>,
        candidates: &[NativeScan],
        channels: &[ScanChannel],
    ) -> Result<Option<KVVec<NativeProjection>>> {
        // Reconstruct waveform evidence only from the same immutable host
        // candidates and actual acknowledged firmware rules. The programmed
        // row sequence, including the conservative wire values, must match.
        let mut waveforms = KVVec::with_capacity(channels.len(), GFP_KERNEL)?;
        let captured = runtime
            .controller
            .programmed_rules(program, |rules| -> Result<_> {
                let Some(rules) = rules else { return Ok(false) };
                let mut groups = candidates.chunk_by(|a, b| a.channel() == b.channel());
                for expected in channels {
                    let group = groups
                        .find(|group| group[0].channel() == expected.channel)
                        .ok_or(EINVAL)?;
                    let projection = NativeScan::project(group, rules.event).ok_or(EINVAL)?;
                    if projection.row() != *expected {
                        return Err(EINVAL);
                    }
                    waveforms.push(projection, GFP_ATOMIC)?;
                }
                Ok(true)
            })
            .map_err(|_| EIO)??;
        Ok(captured.then_some(waveforms))
    }

    /// Materialize the exact current native RF policy from the original
    /// immutable host inputs and completed firmware list. The frontend
    /// installs this policy in its single shared RF authority, and can
    /// query its identity under ingress serialization at every publication.
    #[inline(never)]
    pub(crate) fn native_policy<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Option<NativePolicy>> {
        let Some((_, input)) = &self.input else {
            return Ok(None);
        };
        let HostChannels::Native {
            host, candidates, ..
        } = &input.channels
        else {
            return Err(EINVAL);
        };
        let Some(domain) = self.firmware_domain(runtime)? else {
            return Ok(None);
        };
        let program = self.program.as_ref().ok_or(EINVAL)?;
        let Some(waveforms) =
            Self::capture_waveforms(runtime, program, candidates, domain.channels())?
        else {
            return Ok(None);
        };
        let host = host.view();
        // Keep only physical primaries admitted to this exact original list.
        let mut channels = KVVec::with_capacity(domain.channels().len(), GFP_KERNEL)?;
        for entry in host.channels {
            if domain
                .channels()
                .iter()
                .any(|row| row.channel == entry.channel)
            {
                channels.push(*entry, GFP_KERNEL)?;
            }
        }
        if channels.len() != domain.channels().len() {
            return Err(EINVAL);
        }
        let dfs_region = match host.kernel {
            rf::HostDomain::SelfManaged => domain.dfs_region(),
            rf::HostDomain::Managed(_) => host.dfs_region.intersection(domain.dfs_region()),
        };
        let policy = wireless_core::capture_rf(rf::Policy {
            channels: channels.as_slice(),
            kernel: host.kernel,
            firmware: domain.source(),
            board: host.board,
            environment: host.environment,
            expires_ms: input.expires_ms.ok_or(EINVAL)?,
            dfs_region,
            // Pinned Linux cfg80211 NOP and non-ETSI pre-CAC grace.
            nop_ms: 1_800_000,
            pre_cac_ms: 2_000,
            afc: None,
        })?;
        // A replacement may have arrived while copying allocations.
        if !self.domain_current(runtime, &domain)? {
            return Ok(None);
        }
        Ok(Some(NativePolicy {
            domain,
            policy,
            selection: input.policy,
            waveforms,
        }))
    }

    /// Prepare a scan using this owner's original committed regulatory program.
    /// A caller retains the mapped command through CE publication or cancellation.
    pub(super) fn prepare_scan_start<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        target: transport::VifTarget,
        request: wireless_ath12k::scan::Request<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<htc::Pending, htc::PrepareError> {
        if self
            .input
            .as_ref()
            .is_none_or(|(_, input)| input.expired(now_ms()))
        {
            return Err(transport::Error::RegulatoryState(regulatory::Error::NotProgrammed).into());
        }
        let program = self
            .program
            .as_ref()
            .ok_or(transport::Error::RegulatoryState(
                regulatory::Error::NotProgrammed,
            ))?;
        runtime
            .controller
            .prepare_scan_start(target, program, request, scratch)
    }

    /// Requalify all occupied 20 MHz channels against the published
    /// inventory, then compute the full-width firmware power/mode limit.
    pub(super) fn tuning<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        candidate: Candidate,
    ) -> Result<Option<Tuning>> {
        let (Some((_, input)), Some(program)) = (&self.input, &self.program) else {
            return Ok(None);
        };
        if input.expired(now_ms()) {
            return Ok(None);
        }
        if !runtime
            .controller
            .regulatory_programmed()
            .map_err(|_| EIO)?
        {
            return Ok(None);
        }
        let radio = runtime
            .controller
            .radio_ready()
            .map_err(|_| EIO)?
            .ok_or(ENODEV)?
            .plan()
            .radio();
        let mut request = candidate.request;
        let edge = u32::from(request.width_mhz / 2).saturating_sub(10);
        let Some(first) = request.center_mhz.checked_sub(edge) else {
            return Ok(None);
        };
        let Some(last) = request.center_mhz.checked_add(edge) else {
            return Ok(None);
        };
        let mut modulation = candidate.modulation;
        for mhz in (first..=last).step_by(20) {
            let Some(channel) = program.channels().iter().find(|c| {
                c.channel.band == request.primary.band
                    && c.channel.frequency_khz() == Some(mhz * 1000)
            }) else {
                return Ok(None);
            };
            request.max_power = request
                .max_power
                .min(i32::from(channel.max_power).div_euclid(2));
            request.max_reg_power = request
                .max_reg_power
                .min(i32::from(channel.reg_power).div_euclid(2));
            request.max_antenna_gain = request
                .max_antenna_gain
                .min(i32::from(channel.antenna_gain).div_euclid(2));
            modulation = modulation.min(channel.modulation);
            if candidate.initiating && channel.passive && !channel.radar {
                return Ok(None);
            }
            request.passive |= channel.passive;
            request.radar |= channel.radar;
        }
        runtime
            .controller
            .programmed_rules(program, |rules| {
                let rules = rules?;
                if !candidate.profile.permits_region(
                    request.center_mhz,
                    request.width_mhz,
                    rules.event.linux_dfs_region(),
                ) {
                    return None;
                }
                let limits = input.policy.limits(
                    rules.event,
                    request.primary.band,
                    request.center_mhz,
                    request.width_mhz,
                )?;
                if candidate.initiating && limits.access.initiation_forbidden() {
                    return None;
                }
                request
                    .qualified_tuning(radio, &candidate.profile, limits, modulation, candidate.eht)
                    .ok()
            })
            .map_err(|_| EIO)
    }
}

// The PHY capability snapshot is large and is no longer needed during
// rule resolution. Keep it out of the nested AP and station tuning frames.
#[inline(never)]
pub(crate) fn ap_band_profile<P: htc::Protocol>(
    runtime: &Runtime<'_, P>,
    band: Band,
    eht: bool,
) -> Result<BandProfile> {
    let capabilities = runtime
        .controller
        .phy_capabilities()
        .map_err(|_| EIO)?
        .ok_or(ENODEV)?;
    BandProfile::new(&capabilities, band, eht)
        .map_err(|_| EINVAL)?
        .ok_or(ENODEV)
}

/// The immutable result of qualifying one START_AP. This is not a grant.
/// The AP link owns the original configuration and checks the live grant
/// against it (including expiry-only renewal) before every data admission.
pub(crate) struct ApTuning {
    program: regulatory::ProgramIdentity,
    ticket: rf::Ticket,
    pub(crate) profile: wireless_ath12k::wmi_vdev::StartProfile,
}

impl Owner {
    pub(crate) fn ap_start_tuning<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        grant: &rf::Grant,
    ) -> Result<ApTuning> {
        let tuning = self.ap_tuning(runtime, grant)?;
        Ok(ApTuning {
            program: self.program.as_ref().ok_or(EBUSY)?.identity(),
            ticket: grant.ticket,
            profile: tuning.profile,
        })
    }

    /// The published channel list, original rule revision, boot PHY and
    /// host policy are immutable for this program. Check their owner under
    /// ingress serialization, including the pending radar gate. A replacement
    /// list for the same channel cannot inherit the original qualification.
    pub(crate) fn ap_tuning_current<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        tuning: &ApTuning,
        live: &rf::Grant,
    ) -> bool {
        let (Some((_, input)), Some(program)) = (&self.input, &self.program) else {
            return false;
        };
        tuning.ticket == live.ticket
            && tuning.program == program.identity()
            && !input.expired(now_ms())
            && runtime.controller.rf_current(tuning.program)
    }

    /// Translate the original shared, live AP RF grant into
    /// the actual firmware's programmed rule and PHY intersection. The
    /// caller must retain and serialize the RF authority through publication.
    pub(crate) fn ap_tuning<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        grant: &wireless_cfg80211::regulatory::Grant,
    ) -> Result<Tuning> {
        use wireless_cfg80211::regulatory::{Operation, Phy, PowerClass, Restrictions, Width};
        let def = grant.request.channel;
        let Operation::Initiate(class) = grant.request.operation else {
            return Err(EINVAL);
        };
        if def.second_khz().is_some() || !def.center_khz().is_multiple_of(1000) {
            return Err(EINVAL);
        }
        if def.primary().band == Band::Ghz6 {
            let firmware_class = match class {
                PowerClass::Lpi => FirmwarePowerClass::Indoor,
                PowerClass::Vlp => FirmwarePowerClass::VeryLow,
                PowerClass::Standard => FirmwarePowerClass::Standard,
                PowerClass::Legacy => return Err(EINVAL),
            };
            if self.input.as_ref().map(|(_, input)| input.policy.six_ghz)
                != Some(SixGhz::Ap(firmware_class))
            {
                return Err(EBUSY);
            }
        }
        let phy = grant.request.phy;
        let profile = ap_band_profile(runtime, def.primary().band, phy == Phy::Eht)?;
        let conducted = grant.admission.conducted_mbm.ok_or(EINVAL)?;
        let power = grant.request.power.ok_or(EINVAL)?;
        let limits = grant.admission.limits;
        let requested = match phy {
            Phy::Cck => Modulation::Cck,
            Phy::Ofdm if def.width() == Width::Legacy20 => Modulation::Legacy,
            Phy::Ofdm if def.width() == Width::Mhz20 => Modulation::Ht,
            Phy::Ofdm => Modulation::Vht,
            Phy::He | Phy::Eht => Modulation::He,
        };
        let request = Request {
            primary: def.primary(),
            center_mhz: def.center_khz() / 1000,
            width_mhz: u16::try_from(def.width().segment_khz() / 1000).map_err(|_| EINVAL)?,
            max_power: conducted.div_euclid(100),
            max_reg_power: limits.eirp_mbm.unwrap_or(conducted).div_euclid(100),
            max_antenna_gain: power.antenna_setting(limits).div_euclid(100),
            passive: grant
                .admission
                .restrictions
                .intersects(Restrictions::NO_IR.union(Restrictions::DFS)),
            radar: grant.admission.restrictions.intersects(Restrictions::DFS),
        };
        let mut tuning = self
            .tuning(
                runtime,
                Candidate {
                    request,
                    profile,
                    modulation: requested,
                    eht: phy == Phy::Eht,
                    initiating: true,
                },
            )?
            .ok_or(EBUSY)?;
        let mode = tuning.profile.channel.mode;
        let exact_phy = match phy {
            Phy::Cck => mode == 2,
            Phy::Ofdm => mode < 16 && mode != 2,
            Phy::He => (16..=23).contains(&mode),
            Phy::Eht => (24..=32).contains(&mode),
        };
        if !exact_phy {
            return Err(Error::from_errno(-(kernel::bindings::EOPNOTSUPP as i32)));
        }
        if tuning.profile.channel.flags & (1 << 10) != 0 {
            // An AP grant must already have qualified radar monitoring.
            // Do not infer this from an additional firmware-only DFS rule.
            if !grant.admission.restrictions.intersects(Restrictions::DFS)
                || grant.admission.dfs_region == wireless_cfg80211::regulatory::DfsRegion::Unset
            {
                return Err(EINVAL);
            }
            tuning.profile.channel.flags |= 1 << 16;
        }
        tuning.profile.regdomain = grant.admission.dfs_region as u32;
        tuning.profile.punct_bitmap = !u32::from(def.punctured());
        Ok(tuning)
    }
}
