// SPDX-License-Identifier: GPL-2.0-only
//! Native scan-list projection. Preserve separate verified host, board and
//! actual firmware inputs. A scan-list entry is not an RF grant.

use super::{Environment, Policy, SixGhz};
use crate::{
    radio_profile::BandProfile,
    wmi_regulatory::{Event, Modulation, ScanChannel},
};
use wireless_cfg80211::regulatory as rf;
use wireless_ieee80211::channel::{Band, Channel};

/// Evidence scope is explicit: a measured active-scan waveform does not
/// automatically bound every data/management rate and antenna state of an AP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// Applies to the scan waveform only.
    ScanOnly(rf::PowerEvidence),
    /// Bounds all transmit configurations of this modulation at 20 MHz.
    AllTx(rf::PowerEvidence),
}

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
    all_tx: bool,
    policy: Policy,
}

/// The exact projected 20 MHz firmware row and evidence of every
/// waveform admitted by that row. The row alone cannot authorize an AP.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Projection {
    row: ScanChannel,
    ap_power: Option<rf::PowerEvidence>,
    policy: Policy,
}

impl Projection {
    /// Original programmed wire row.
    #[must_use = "publish the exact intersected firmware row"]
    pub const fn row(self) -> ScanChannel {
        self.row
    }

    /// Common conservative AP power evidence, if every enabled waveform
    /// has an all-TX qualification.
    /// No PSD credit or antenna value is inferred from nominal bandwidth.
    #[must_use = "retain the qualified waveform bounds"]
    pub const fn ap_power(self) -> Option<rf::PowerEvidence> {
        self.ap_power
    }

    /// Combine the HE80 constituent rows of one acknowledged scan program.
    /// A single primary-channel observation cannot qualify the wider BSS.
    /// The caller still needs a live admission for the full channel.
    #[must_use = "reserve the request with the original live RF owner"]
    pub fn ap_request_from(
        rows: &[Self],
        channel: rf::ChannelDef,
        phy: rf::Phy,
        expires_ms: u64,
    ) -> Option<rf::Request> {
        let primary = rows
            .iter()
            .find(|row| row.row.channel == channel.primary())?;
        if channel.width() != rf::Width::Mhz80 {
            return primary.ap_request(channel, phy, expires_ms);
        }
        if channel.primary().band != Band::Ghz5
            || phy != rf::Phy::He
            || channel.punctured() != 0
            || channel.second_khz().is_some()
            || expires_ms == 0
        {
            return None;
        }
        let mut power = primary.ap_power?;
        for component in channel.subchannels() {
            let mut matching = rows.iter().filter(|row| {
                row.row.channel.band == Band::Ghz5
                    && row.row.channel.frequency_khz() == Some(component.center_khz)
            });
            let row = matching.next()?;
            if matching.next().is_some()
                || row.policy != primary.policy
                || row.row.modulation < Modulation::He
                || row.row.passive
                || row.row.radar
            {
                return None;
            }
            power = common_power(power, row.ap_power?)?;
        }
        Some(rf::Request {
            channel,
            operation: rf::Operation::Initiate(primary.policy.power_class(Band::Ghz5)?),
            phy,
            power: Some(power),
            expires_ms,
        })
    }

    /// Derive a 20 MHz initiating request from this exact projection.
    /// The caller still needs the original common RF authority; no
    /// publication or DFS permission follows from a scan projection.
    #[must_use = "reserve the request with the original live RF owner"]
    pub fn ap_request(
        self,
        channel: rf::ChannelDef,
        phy: rf::Phy,
        expires_ms: u64,
    ) -> Option<rf::Request> {
        let band = channel.primary().band;
        let class = self.policy.power_class(band)?;
        if band == Band::Ghz6
            && (!matches!(self.policy.six_ghz, SixGhz::Ap(_)) || phy != rf::Phy::He)
            || phy == rf::Phy::Cck && band != Band::Ghz2
        {
            return None;
        }
        let required = match (phy, channel.width()) {
            (rf::Phy::Cck, rf::Width::Legacy20) => Modulation::Cck,
            (rf::Phy::Ofdm, rf::Width::Legacy20) => Modulation::Legacy,
            (rf::Phy::Ofdm, rf::Width::Mhz20) => Modulation::Ht,
            (rf::Phy::He, rf::Width::Mhz20) => Modulation::He,
            _ => return None,
        };
        if channel.primary() != self.row.channel
            || required > self.row.modulation
            || self.row.passive && !self.row.radar
            || expires_ms == 0
        {
            return None;
        }
        Some(rf::Request {
            channel,
            operation: rf::Operation::Initiate(class),
            phy,
            power: Some(self.ap_power?),
            expires_ms,
        })
    }
}

const fn environment(host: rf::Environment) -> Environment {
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

const fn phy(modulation: Modulation) -> rf::Phy {
    match modulation {
        Modulation::He => rf::Phy::He,
        Modulation::Vht | Modulation::Ht | Modulation::Legacy => rf::Phy::Ofdm,
        Modulation::Cck => rf::Phy::Cck,
    }
}

// A firmware reference has no standalone gain bounds to mix with another
// reference or with measurements for a different waveform.
fn common_power(a: rf::PowerEvidence, b: rf::PowerEvidence) -> Option<rf::PowerEvidence> {
    use rf::PowerEvidence::Measured;
    match (a, b) {
        (
            Measured {
                eirp_gain,
                antenna_gain,
                spectral_spreading,
            },
            Measured {
                eirp_gain: eirp,
                antenna_gain: antenna,
                spectral_spreading: spread,
            },
        ) => Some(Measured {
            eirp_gain: eirp_gain.max(eirp),
            antenna_gain: antenna_gain.max(antenna),
            spectral_spreading: spectral_spreading.min(spread),
        }),
        _ => (a == b).then_some(a),
    }
}

impl Candidate {
    /// Enumerate host/board-qualified waveforms in ascending order.
    /// The scan-list power field applies to every waveform enabled by
    /// the advertised maximum modulation, not only that maximum.
    /// Stop at the first missing lower-waveform authority/evidence. The
    /// evidence source must bound every rate, chain and antenna configuration
    /// of that modulation if the projection is reused for AP operation;
    /// active-scan-only measurements are not sufficient.
    pub fn for_channel<'a>(
        profile: &'a BandProfile,
        host: rf::HostScanPolicy<'a>,
        policy: Policy,
        channel: Channel,
        mut evidence: impl FnMut(Modulation) -> Option<Evidence> + 'a,
    ) -> impl Iterator<Item = Self> + 'a {
        let eligible = profile.band() == channel.band
            && profile.channels().any(|original| original == channel)
            && (matches!(host.kernel, rf::HostDomain::SelfManaged)
                || channel.frequency_khz().is_some_and(|center| {
                    profile.permits_region(center / 1000, 20, host.dfs_region as u8)
                }))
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
                .ceiling(channel, policy.power_class(channel.band)?, phy(modulation))
                .ok()?;
            let (mut power, all_tx) = match evidence(modulation)? {
                Evidence::ScanOnly(power) => (power, false),
                Evidence::AllTx(power) => (power, true),
            };
            // No 20 MHz waveform can supply more than nominal 20 MHz
            // spreading credit. Keep smaller qualified values exactly.
            match &mut power {
                rf::PowerEvidence::Measured {
                    spectral_spreading, ..
                } => {
                    *spectral_spreading = (*spectral_spreading).min(1300);
                }
                rf::PowerEvidence::Calibrated { reference_mbm, .. } => {
                    // The firmware antenna field cannot qualify a separate
                    // host antenna constraint. Check the original host
                    // domain before combining it with the firmware event.
                    if host.limits.antenna_gain_mbi.is_some()
                        || host.limits.eirp_mbm != Some(*reference_mbm)
                        || host.limits.psd_mbm_mhz.is_some()
                    {
                        return None;
                    }
                }
            }
            Some(Self {
                channel,
                ordinal,
                modulation,
                host,
                power,
                all_tx,
                policy,
            })
        })
        .fuse()
    }

    /// The original physical primary.
    #[must_use = "use the original physical primary channel"]
    pub const fn channel(self) -> Channel {
        self.channel
    }

    /// Project the original ordered candidates for one physical primary
    /// against a successful firmware event. Every enabled waveform
    /// contributes its real power and antenna evidence. A rejected
    /// lower waveform forbids advertising a higher maximum modulation.
    /// The caller correlates boot, country and firmware rule revision
    /// through the existing transport owner before publishing the list.
    #[must_use = "retain the qualified intersection of firmware channel rules"]
    pub fn project(candidates: &[Self], event: Event<'_>) -> Option<Projection> {
        let first = candidates.first()?;
        let raw = first.policy.resolve(
            event,
            first.channel.band,
            first.channel.frequency_khz()? / 1000,
            20,
        )?;
        let mut projection: Option<Projection> = None;
        for (ordinal, &candidate) in candidates.iter().enumerate() {
            if candidate.ordinal != ordinal
                || candidate.channel != first.channel
                || candidate.policy != first.policy
            {
                return None;
            }
            if projection.is_some_and(|old| old.row.modulation >= candidate.modulation) {
                return None;
            }
            let Some(next) = candidate.restrict(&raw) else {
                break;
            };
            projection = Some(projection.map_or_else(
                || Projection {
                    row: next,
                    ap_power: candidate.all_tx.then_some(candidate.power),
                    policy: candidate.policy,
                },
                |old| {
                    Projection {
                        row: ScanChannel {
                            max_power: next.max_power.min(old.row.max_power),
                            reg_power: next.reg_power.min(old.row.reg_power),
                            antenna_gain: next.antenna_gain.min(old.row.antenna_gain),
                            passive: next.passive || old.row.passive,
                            radar: next.radar || old.row.radar,
                            ..next
                        },
                        policy: old.policy,
                        ap_power: old
                            .ap_power
                            .zip(candidate.all_tx.then_some(candidate.power))
                            .and_then(|(a, b)| common_power(a, b)),
                    }
                },
            ));
        }
        projection
    }

    fn restrict(self, raw: &super::RawLimits) -> Option<ScanChannel> {
        if self.modulation > raw.modulation {
            return None;
        }
        let limits = self.host.limits.intersection(raw.ceilings);
        let reg_power = limits.eirp_ceiling(self.power.spreading()).ok()?;
        let max_power = limits.conducted(self.power).ok()?.min(reg_power);
        let gain = self.power.antenna_setting(limits);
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
