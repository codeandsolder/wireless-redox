// SPDX-License-Identifier: GPL-2.0-only
//! Process-context regulatory publication owner. All passes are serialized
//! with monitor VDEV transitions; no firmware wait holds RTNL or HIF locks.

use kernel::prelude::*;
use wireless_ath12k::{
    htc_ingress,
    monitor_channel::Request,
    monitor_control::Tuning,
    radio_profile::{self, BandProfile},
    regulatory::{self, CountryState, HostRevision, Program},
    regulatory_policy::{Environment, Policy},
    transport::{self, ControlTicket, RetirementError},
    wmi_regulatory::{ChannelList, Country, MAX_SCAN_BYTES, Modulation, ScanChannel},
};
use wireless_ieee80211::channel::Band;

use super::{hif_start::Runtime, htc, monitor_control::now_ms, wiphy};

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
}

pub(super) struct Input {
    country: Option<Country>,
    policy: Policy,
    channels: Channels,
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
                || (environment == Environment::Outdoor && flags & (1 << 9) != 0)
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
            channels: Channels(channels),
        })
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
    pub(super) fn advance<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Progress> {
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
            .phy_capabilities()
            .map_err(|_| EIO)?
            .is_some_and(|caps| caps.services.contains(radio_profile::UPPER_5G_SERVICE));
        let policy = input.policy;
        let mut channels = KVVec::with_capacity(input.channels.0.len(), GFP_KERNEL)?;
        let revision = runtime
            .controller
            .regulatory_rules(|rules| -> Result<_> {
                let Some(rules) = rules else { return Ok(None) };
                for &channel in input.channels.as_ref() {
                    let mhz = channel.channel.frequency_khz().ok_or(EINVAL)? / 1000;
                    if radio_profile::permits_region(
                        channel.channel.band,
                        upper_5g,
                        mhz,
                        20,
                        rules.event.linux_dfs_region(),
                    ) && let Some(channel) = policy.restrict_scan(rules.event, channel)
                    {
                        // Capacity was allocated before entering the IRQ-save lock.
                        channels.push(channel, GFP_ATOMIC)?;
                    }
                }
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

    /// Prepare a scan using this owner's original committed regulatory program.
    /// A caller retains the mapped command through CE publication or cancellation.
    pub(super) fn prepare_scan_start<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
        target: transport::VifTarget,
        request: wireless_ath12k::scan::Request<'_>,
        scratch: &mut [u8],
    ) -> core::result::Result<htc::Pending, htc::PrepareError> {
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
            modulation = modulation.min(channel.modulation);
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
                request
                    .qualified_tuning(radio, &candidate.profile, limits, modulation, candidate.eht)
                    .ok()
            })
            .map_err(|_| EIO)
    }
}
