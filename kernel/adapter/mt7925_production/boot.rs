// SPDX-License-Identifier: GPL-2.0-only
//! Initial boot-derived profile and the exact native regulatory commit.
//!
//! Board/installation evidence is supplied by the actual platform policy
//! owner. This transaction consumes it once to prepare the original host
//! RF authority and to program the original firmware CLC/channel/SKU table.
//! No PHY can publish before the original native transaction acknowledges.

use core::num::NonZeroUsize;
use kernel::prelude::*;
use wireless_cfg80211::{
    inventory::capability::{Combination, Common},
    regulatory as rf,
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::tx_scheduler::Policy as SchedulerPolicy;
use wireless_mt7925::{
    clc::Environment,
    host_regulatory::{self, BoardLimit, Domain, Snapshot},
    profile::{self, Mode, Profile},
};

use super::{
    Configuration, Data,
    physical::{Host, Physical},
};
use crate::{
    mt7925::monotonic_ms,
    mt7925_driver::Live,
    mt7925_wiphy::{Channels, Published},
    wireless_core::{self, Rf},
};

/// Explicit qualified frontend and storage limits, independent of the
/// actual country/installation policy. Capacities are allocated before
/// the first firmware regulatory command.
pub(crate) struct Boot<'a> {
    pub(crate) profile: profile::Limits,
    pub(crate) common: Common,
    pub(crate) combinations: &'a [Combination],
    pub(crate) configuration: Configuration,
    pub(crate) scheduler: SchedulerPolicy,
    pub(crate) queues: NonZeroUsize,
    pub(crate) packets: NonZeroUsize,
    pub(crate) statuses: NonZeroUsize,
    pub(crate) rf_grants: NonZeroUsize,
    pub(crate) rf_networks: NonZeroUsize,
    pub(crate) pump_budget: NonZeroUsize,
}

/// Independent sources resolved by the original module/board owner.
/// Native snapshot rows cover every boot-profile primary, including
/// disabled rows. Shared RF rules and the hardware board ceiling both
/// remain in force; neither may substitute for the other.
pub(crate) struct Policy<'a> {
    pub(crate) domain: Domain,
    pub(crate) snapshot: Snapshot<'a>,
    pub(crate) shared: rf::Policy<'a>,
}

/// Exact boot/profile and original native/host RF state. Private fields
/// prevent a caller from supplying a guessed profile or unacknowledged
/// channel table as a completed boot transaction.
pub(crate) struct Initial {
    pub(super) profile: Published,
    pub(super) data: KBox<Data>,
    pub(super) configuration: Configuration,
    pub(super) channels: Channels,
    pub(super) pump_budget: NonZeroUsize,
}

fn environment(domain: Domain, shared: rf::Environment) -> bool {
    shared
        == match domain.environment {
            Environment::Any => rf::Environment::Unknown,
            Environment::Indoor => rf::Environment::Indoor,
            Environment::Outdoor => rf::Environment::Outdoor,
        }
}

/// The shared radio's admitted geometry must be a subset of the actual
/// boot-derived physical inventory. Missing rows merely disable RF
/// admission for those channels. Never advertise or accept a foreign
/// radio, unsupported width/waveform, radar detector or puncturing mode.
fn validate_profile(profile: Profile, policy: rf::Policy<'_>) -> Result {
    for row in policy.channels {
        let band = profile
            .bands()
            .find(|band| {
                band.band() == row.channel.band && band.channels().any(|c| c == row.channel)
            })
            .ok_or(EINVAL)?;
        let cck = row.channel.band == Band::Ghz2;
        let features = if cck {
            rf::RadioFeatures::CCK
        } else {
            rf::RadioFeatures::NONE
        };
        if row.max_bw_khz > band.width().mhz() * 1000
            || row.ofdm_bw_khz > band.ofdm_width().mhz() * 1000
            || row.he_bw_khz
                > if band.modes().contains(Mode::He) {
                    band.he_width().mhz() * 1000
                } else {
                    0
                }
            || row.eht_bw_khz
                > if band.modes().contains(Mode::Eht) {
                    band.width().mhz() * 1000
                } else {
                    0
                }
            || (row.features != rf::RadioFeatures::NONE && row.features != features)
        {
            return Err(EINVAL);
        }
    }
    Ok(())
}

#[inline(never)]
fn shared_rf(
    radio: core::num::NonZeroU64,
    now: u64,
    profile: Profile,
    policy: rf::Policy<'_>,
    grants: NonZeroUsize,
    networks: NonZeroUsize,
) -> Result<Rf<wireless_core::RfPolicy>> {
    validate_profile(profile, policy)?;
    let dfs_slots = profile.bands().map(|band| band.channels().count()).sum();
    let resources = wireless_core::fresh_rf(
        radio,
        now,
        wireless_core::capture_rf(policy)?,
        (dfs_slots, grants.get(), networks.get()),
    )?;
    // Private, never-used radio: all original allocations may drop on
    // startup failure. A recovered physical history uses its own original
    // recovery transaction, not this fresh PCI boot path.
    rf::Authority::start(resources, now).map_err(|_| EINVAL)
}

/// Keep the large RF allocation and scheduler construction in their own
/// stack frame, separate from the borrowed boot and firmware-policy input.
#[inline(never)]
fn allocate_data(
    epoch: wireless_mt7925::session::Epoch,
    profile: Profile,
    boot: &Boot<'_>,
    policy: rf::Policy<'_>,
) -> Result<KBox<Data>> {
    let now = monotonic_ms();
    let mut rf = Some(shared_rf(
        epoch.device,
        now,
        profile,
        policy,
        boot.rf_grants,
        boot.rf_networks,
    )?);
    Data::allocate(
        epoch,
        &mut rf,
        boot.scheduler,
        boot.configuration.interfaces,
        boot.queues,
        boot.packets,
        boot.statuses,
    )
}

impl Initial {
    /// Capture the exact real boot inventory and program the original
    /// firmware regulatory state before the PHY becomes discoverable.
    ///
    /// The caller holds the original fresh Port and supplies current
    /// board/SAR/antenna evidence and independently resolved shared RF
    /// sources. No upper producer is admitted during this transaction.
    #[inline(never)]
    pub(crate) fn prepare<'board, H: Host>(
        live: &mut Live<'_, Physical<H>>,
        boot: &Boot<'_>,
        policy: &Policy<'_>,
        mut board: impl FnMut(Channel) -> Option<BoardLimit<'board>>,
    ) -> Result<Self> {
        if !environment(policy.domain, policy.shared.environment)
            || live.context.host_gate().allowed()
            || live.context.regulatory().generation().is_some()
        {
            return Err(EINVAL);
        }
        let profile =
            Published::capture::<Physical<H>>(live, boot.profile, boot.common, boot.combinations)?;
        let data = allocate_data(profile.epoch(), profile.hardware(), boot, policy.shared)?;
        let channels = program::<H>(
            live,
            profile.hardware(),
            policy.domain,
            policy.snapshot,
            &mut board,
        )?;
        Ok(Self {
            profile,
            data,
            configuration: boot.configuration,
            channels,
            pump_budget: boot.pump_budget,
        })
    }
}

/// The original firmware programming, followed by capture of its exact
/// acknowledgement. A failed report allocation or supersession revokes
/// that admission before returning to PCI rollback.
#[inline(never)]
fn program<'board, H: Host>(
    live: &mut Live<'_, Physical<H>>,
    profile: Profile,
    domain: Domain,
    snapshot: Snapshot<'_>,
    board: impl FnMut(Channel) -> Option<BoardLimit<'board>>,
) -> Result<Channels> {
    let mut output =
        wireless_core::Arena::allocate(snapshot.channels.len(), host_regulatory::empty)?;
    let native = host_regulatory::resolve(profile, domain, snapshot, board, &mut output)
        .map_err(|_| EINVAL)?;
    let gate = live.context.host_gate();
    let ticket = gate.revoke().ok_or(ENODEV)?;
    if let Err(failure) = live.context.apply_regulatory(live.engine, ticket, native) {
        pr_err!(
            "wireless-redox MT7925 initial regulatory transaction: {:?}\n",
            failure
        );
        return Err(EIO);
    }
    match Channels::capture(live.context, profile, ticket, snapshot.channels) {
        Ok(channels) => Ok(channels),
        Err(error) => {
            if let Some(revocation) = gate.revoke() {
                let _ = live.context.begin_regulatory(revocation);
            }
            Err(error)
        }
    }
}
