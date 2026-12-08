// SPDX-License-Identifier: GPL-2.0-only
//! Native scan-list projection. Preserve separate verified host, board and
//! actual firmware inputs. A scan-list entry is not an RF grant.

use super::{Environment, Policy, SixGhz};
use crate::{
    radio_profile::BandProfile,
    wmi_regulatory::{Event, Modulation, PowerClass, ScanChannel},
};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};

/// One host/board-qualified 20 MHz waveform.
///
/// Retain the actual evidence until the new country firmware event
/// has arrived, so its independent
/// raw EIRP/PSD/gain constraints are applied before WMI serialization.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    channel: Channel,
    ordinal: usize,
    modulation: Modulation,
    host: rf::ScanCeiling,
    power: rf::PowerEvidence,
    policy: Policy,
}

fn class(policy: Policy, band: Band) -> Option<rf::PowerClass> {
    match band {
        Band::Ghz2 | Band::Ghz5 => Some(rf::PowerClass::Legacy),
        Band::Ghz6 => {
            let power = match policy.six_ghz {
                SixGhz::Disabled => return None,
                SixGhz::Ap(power) | SixGhz::Client(power, _) => power,
            };
            Some(match power {
                PowerClass::Indoor => rf::PowerClass::Lpi,
                PowerClass::Standard => rf::PowerClass::Standard,
                PowerClass::VeryLow => rf::PowerClass::Vlp,
            })
        }
        _ => None,
    }
}

fn environment(host: rf::Environment) -> Environment {
    match host {
        rf::Environment::Unknown => Environment::Unknown,
        rf::Environment::Indoor => Environment::Indoor,
        rf::Environment::Outdoor => Environment::Outdoor,
    }
}

fn supported(profile: &BandProfile, modulation: Modulation) -> bool {
    match modulation {
        Modulation::He => profile.he.is_some(),
        Modulation::Vht => profile.vht.is_some(),
        Modulation::Ht => profile.ht.is_some(),
        Modulation::Legacy => profile.band() != Band::Ghz6,
        Modulation::Cck => profile.band() == Band::Ghz2,
    }
}

fn phy(modulation: Modulation) -> rf::Phy {
    match modulation {
        Modulation::He => rf::Phy::He,
        Modulation::Vht | Modulation::Ht | Modulation::Legacy => rf::Phy::Ofdm,
        Modulation::Cck => rf::Phy::Cck,
    }
}

impl Candidate {
    /// Enumerate host/board-qualified waveforms in ascending order.
    /// The scan-list power field applies to every waveform enabled by
    /// the advertised maximum modulation, not only that maximum.
    /// Stop at the first missing lower-waveform authority/evidence.
    pub fn for_channel<'a>(
        profile: &'a BandProfile,
        host: rf::HostScanPolicy<'a>,
        policy: Policy,
        channel: Channel,
        mut evidence: impl FnMut(Modulation) -> Option<rf::PowerEvidence> + 'a,
    ) -> impl Iterator<Item = Self> + 'a {
        let eligible = profile.band() == channel.band
            && profile.channels().any(|original| original == channel)
            && channel.frequency_khz().is_some_and(|center| {
                profile.permits_region(center / 1000, 20, host.dfs_region as u8)
            })
            && policy.environment == environment(host.environment);
        [
            Modulation::Cck,
            Modulation::Legacy,
            Modulation::Ht,
            Modulation::Vht,
            Modulation::He,
        ]
        .into_iter()
        .filter(move |&modulation| eligible && supported(profile, modulation))
        .enumerate()
        .map_while(move |(ordinal, modulation)| {
            let host = host
                .ceiling(channel, class(policy, channel.band)?, phy(modulation))
                .ok()?;
            let mut power = evidence(modulation)?;
            // No 20 MHz waveform can supply more than nominal 20 MHz
            // spreading credit. Keep smaller qualified values exactly.
            power.spectral_spreading = power.spectral_spreading.min(1300);
            host.limits.conducted(power).ok()?;
            Some(Self {
                channel,
                ordinal,
                modulation,
                host,
                power,
                policy,
            })
        })
        .fuse()
    }

    /// The original physical primary.
    #[must_use]
    pub const fn channel(self) -> Channel {
        self.channel
    }

    /// Project the original ordered candidates for one physical primary
    /// against a successful firmware event. Every enabled waveform
    /// contributes its real power and antenna evidence. A rejected
    /// lower waveform forbids advertising a higher maximum modulation.
    /// The caller correlates boot, country and firmware rule revision
    /// through the existing transport owner before publishing the list.
    #[must_use]
    pub fn project(candidates: &[Self], event: Event<'_>) -> Option<ScanChannel> {
        let first = candidates.first()?;
        let raw = first.policy.resolve(
            event,
            first.channel.band,
            first.channel.frequency_khz()? / 1000,
            20,
        )?;
        let mut row: Option<ScanChannel> = None;
        for (ordinal, &candidate) in candidates.iter().enumerate() {
            if candidate.ordinal != ordinal
                || candidate.channel != first.channel
                || candidate.policy != first.policy
            {
                return None;
            }
            if row.is_some_and(|old| old.modulation >= candidate.modulation) {
                return None;
            }
            let Some(next) = candidate.restrict(&raw) else {
                break;
            };
            row = Some(match row {
                None => next,
                Some(old) => ScanChannel {
                    max_power: next.max_power.min(old.max_power),
                    reg_power: next.reg_power.min(old.reg_power),
                    antenna_gain: next.antenna_gain.min(old.antenna_gain),
                    passive: next.passive || old.passive,
                    radar: next.radar || old.radar,
                    ..next
                },
            });
        }
        row
    }

    fn restrict(self, raw: &super::RawLimits) -> Option<ScanChannel> {
        if self.modulation > raw.modulation {
            return None;
        }
        let limits = self.host.limits.intersection(raw.ceilings);
        let reg_power = limits.eirp_ceiling(self.power.spectral_spreading).ok()?;
        let max_power = limits.conducted(self.power).ok()?.min(reg_power);
        let gain = limits.antenna_gain_mbi.unwrap_or(self.power.antenna_gain);
        Some(ScanChannel {
            channel: self.channel,
            modulation: self.modulation,
            passive: self.host.passive || raw.access.passive(),
            radar: self.host.radar || raw.access.radar(),
            max_power: i8::try_from(max_power.div_euclid(50).min(i32::from(i8::MAX))).ok()?,
            reg_power: i8::try_from(reg_power.div_euclid(50).min(i32::from(i8::MAX))).ok()?,
            antenna_gain: u8::try_from(gain.div_euclid(50).min(i32::from(u8::MAX))).ok()?,
        })
    }
}
