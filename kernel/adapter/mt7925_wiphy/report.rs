// SPDX-License-Identifier: GPL-2.0-only
//! Build discovery views from the original immutable boot profile and
//! acknowledged firmware domain/SKU. No self-referential buffers, no RF
//! authority inferred from the presentation, no allocation of static data.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{
        self,
        replies::{self, Frequency, FrequencyFlags as Flags},
    },
    inventory::capability::Role as SharedRole,
    nl80211::uapi as u,
    runtime::production::WiphyReport,
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    host_regulatory::ChannelSnapshot,
    legacy::Modulation,
    profile::{BandProfile, Profile, Role},
    regulatory::{self, flags as f},
    regulatory_gate::{Gate, Ticket as Revision},
};

use super::super::mt7925_setup::Context;

fn flags(bits: u32) -> Flags {
    let mut result = Flags::EMPTY;
    for (native, wire) in [
        (f::DISABLED, Flags::DISABLED),
        (f::NO_IR, Flags::NO_IR),
        (f::RADAR, Flags::RADAR),
        (f::NO_HT40_MINUS, Flags::NO_HT40_MINUS),
        (f::NO_HT40_PLUS, Flags::NO_HT40_PLUS),
        (f::NO_80, Flags::NO_80),
        (f::NO_160, Flags::NO_160),
        (f::INDOOR_ONLY, Flags::INDOOR_ONLY),
        (f::NO_20, Flags::NO_20),
        (f::NO_HE, Flags::NO_HE),
        (f::NO_320, Flags::NO_320),
        (f::NO_EHT, Flags::NO_EHT),
        (f::NO_VLP_CLIENT, Flags::NO_VLP_CLIENT),
        (f::NO_AFC_CLIENT, Flags::NO_AFC_CLIENT),
    ] {
        if bits & native != 0 {
            result = result.union(wire);
        }
    }
    result
}

fn closed(channel: Channel, profile: BandProfile) -> Result<Frequency> {
    Ok(Frequency {
        khz: channel.frequency_khz().ok_or(EINVAL)?,
        power: 0,
        flags: flags(profile.flags()).union(Flags::DISABLED),
        psd_dbm_mhz: None,
        dfs_state: None,
        cac_ms: None,
    })
}

/// The actual programmed channel report, scoped to the original live
/// host revision. Retained after supersession only as inert metadata.
pub(crate) struct Channels {
    gate: Arc<Gate>,
    revision: Revision,
    generation: regulatory::Generation,
    profile: Profile,
    bands: KVVec<KVVec<Frequency>>,
}

impl Channels {
    /// Capture after the original domain/SKU transaction has acknowledged.
    /// Snapshot is the exact input of that transaction, never a later
    /// regulatory observation. No DFS CAC receipt is inferred.
    #[inline(never)]
    pub(crate) fn capture(
        context: &Context,
        profile: Profile,
        revision: Revision,
        snapshot: &[ChannelSnapshot],
    ) -> Result<Self> {
        let gate = context.host_gate();
        let generation = context.regulatory().generation().ok_or(EAGAIN)?;
        if !gate.current(revision) {
            return Err(EAGAIN);
        }
        let mut bands = KVVec::new();
        for band in profile.bands() {
            let mut rows = KVVec::new();
            for channel in band.channels() {
                let original = snapshot
                    .iter()
                    .find(|row| row.channel == channel)
                    .ok_or(EINVAL)?;
                let mut row = closed(channel, band)?;
                if let Some(native) = context.channel_advertisement(channel) {
                    let bits = native.flags | band.flags();
                    row.flags = flags(bits);
                    row.power = native.conducted.map_or(0, |limit| i32::from(limit) * 50);
                    // PSD is a signed value attribute, never a zero-byte
                    // flag. Retain the original regulatory density only
                    // when the original input actually had one.
                    if bits & f::PSD != 0 && original.flags & f::PSD != 0 {
                        row.psd_dbm_mhz = Some(original.psd_dbm_mhz);
                    }
                    if bits & f::RADAR != 0 && original.flags & f::RADAR != 0 {
                        row.dfs_state = Some(original.dfs_state);
                    }
                }
                rows.push(row, GFP_KERNEL)?;
            }
            bands.push(rows, GFP_KERNEL)?;
        }
        if !gate.current(revision) || context.regulatory().generation() != Some(generation) {
            return Err(EAGAIN);
        }
        Ok(Self {
            gate,
            revision,
            generation,
            profile,
            bands,
        })
    }

    pub(crate) const fn generation(&self) -> regulatory::Generation {
        self.generation
    }

    pub(crate) fn profile(&self) -> Profile {
        self.profile
    }

    /// Current acknowledged row, never retained stale regulatory metadata.
    pub(crate) fn frequency(&self, khz: u32) -> Option<Frequency> {
        if !self.current() {
            return None;
        }
        self.bands
            .iter()
            .flat_map(|band| band.iter())
            .find(|row| row.khz == khz)
            .copied()
    }

    fn current(&self) -> bool {
        self.gate.current(self.revision)
    }
}

#[path = "../wiphy_report.rs"]
mod shared;
use shared::{BandData, RoleData};

impl RoleData {
    #[inline(never)]
    fn prepare(profile: BandProfile, role: Role, shared: SharedRole) -> Result<Option<Self>> {
        let Some(he) = profile.he(role) else {
            return Ok(None);
        };
        Ok(Some(Self::new(
            shared,
            profile.band(),
            &he,
            profile.eht(role).as_ref(),
        )?))
    }
}

impl BandData {
    #[inline(never)]
    fn prepare(profile: BandProfile, roles: u16) -> Result<Self> {
        let index = match profile.band() {
            Band::Ghz2 => u::NL80211_BAND_2GHZ,
            Band::Ghz5 => u::NL80211_BAND_5GHZ,
            Band::Ghz6 => u::NL80211_BAND_6GHZ,
            _ => return Err(EINVAL),
        };
        let mut frequencies = KVVec::new();
        for channel in profile.channels() {
            frequencies.push(closed(channel, profile)?, GFP_KERNEL)?;
        }
        let mut rates = KVVec::with_capacity(profile.rates().len(), GFP_KERNEL)?;
        for rate in profile.rates() {
            rates.push(
                replies::Rate {
                    rate: u32::from(rate.bitrate),
                    short_preamble: rate.modulation == Modulation::Cck,
                },
                GFP_KERNEL,
            )?;
        }
        let legacy = shared::legacy(profile.ht(), profile.vht())?;
        let mut role_data = KVVec::new();
        for (role, shared) in [
            (Role::Station, SharedRole::Station),
            (Role::Ap, SharedRole::Ap),
            (Role::P2pClient, SharedRole::P2pClient),
            (Role::P2pGo, SharedRole::P2pGo),
        ] {
            if roles & shared.bit() != 0
                && let Some(data) = RoleData::prepare(profile, role, shared)?
            {
                role_data.push(data, GFP_KERNEL)?;
            }
        }
        Ok(Self {
            index,
            closed: frequencies,
            rates,
            legacy,
            roles: role_data,
        })
    }
}

pub(super) struct Report(shared::Report);

impl Report {
    pub(super) fn prepare(profile: Profile, roles: u16) -> Result<Self> {
        let mut bands = KVVec::new();
        for band in profile.bands() {
            bands.push(BandData::prepare(band, roles)?, GFP_KERNEL)?;
        }
        Ok(Self(shared::Report::new(bands)))
    }

    pub(super) fn with<R>(
        &self,
        channels: Option<&Channels>,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        self.0.with(
            channels
                .filter(|rows| rows.current())
                .map(|rows| rows.bands.as_slice()),
            consume,
        )
    }
}
