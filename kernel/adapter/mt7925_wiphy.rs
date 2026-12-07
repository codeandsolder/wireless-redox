// SPDX-License-Identifier: GPL-2.0-only
//! Immutable boot-derived physical inventory for the shared native wiphy.
//! The registration owner and the frontend borrow the same allocation.
//! No second PHY identity, Linux cfg80211 object or guessed MAC is created.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::inventory::{
    FrequencyRange, ProfileSource, Radio,
    capability::{Combination, Common, Role as SharedRole},
};
use wireless_mt7925::{
    profile::{self, Limits, Profile, Role},
    session::Epoch,
};

#[path = "mt7925_wiphy/report.rs"]
mod report;
pub(crate) use report::Channels;

use super::{
    mt7925_driver::{Frontend, Live},
    streaming::DeviceRef,
};

fn error(error: profile::Error) -> Error {
    match error {
        profile::Error::Mac | profile::Error::Geometry => EINVAL,
        profile::Error::NoBand => ENODEV,
    }
}

struct Inventory {
    epoch: Epoch,
    parent: DeviceRef,
    hardware: Profile,
    common: Common,
    ranges: KVVec<FrequencyRange>,
    combinations: KVVec<Combination>,
    report: report::Report,
}

/// Share the one immutable capability allocation between the registered
/// inventory and its actual device frontend. Regulatory permission,
/// station state and runtime operations are not part of this snapshot.
#[derive(Clone)]
pub(crate) struct Published(Arc<Inventory>);

impl Published {
    /// Capture the actual boot inventory under the original Port.
    /// The caller supplies the qualified board/host limits and the exact
    /// frontend capabilities. Never infer implementation of an operation
    /// merely from the firmware's advertised capability bit.
    #[inline(never)]
    pub(crate) fn capture<P: Frontend>(
        live: &Live<'_, P>,
        limits: Limits,
        frontend: Common,
        combinations: &[Combination],
    ) -> Result<Self> {
        let epoch = live.inventory.epoch();
        if live.context.resources.epoch() != epoch || !live.context.ready_for(epoch) {
            return Err(ENODEV);
        }
        let hardware = Profile::new(live.inventory.capabilities, limits).map_err(error)?;
        let mut roles = 0;
        for (native, shared) in [
            (Role::Station, SharedRole::Station),
            (Role::Ap, SharedRole::Ap),
            (Role::P2pClient, SharedRole::P2pClient),
            (Role::P2pGo, SharedRole::P2pGo),
        ] {
            if hardware.roles().contains(native) {
                roles |= shared.bit();
            }
        }
        // The profile library currently qualifies single-link geometry.
        // The actual frontend may further restrict roles and capabilities.
        const RANDOM_SCAN_MAC: u32 = 1 << 29;
        let common = Common {
            roles: frontend.roles & roles,
            features: if hardware.random_scan() {
                frontend.features
            } else {
                frontend.features & !RANDOM_SCAN_MAC
            },
            extended: frontend.extended,
            mlo_roles: 0,
            max_links: 1,
            netns: frontend.netns,
        };
        if !common.valid()
            || combinations
                .iter()
                .any(|c| !c.valid(common.roles, 0, false))
        {
            return Err(EINVAL);
        }
        let mut ranges = KVVec::new();
        for (low, high) in hardware.spectral_ranges() {
            ranges.push(FrequencyRange { low, high }, GFP_KERNEL)?;
        }
        if ranges.is_empty() {
            return Err(EINVAL);
        }
        let mut qualified = KVVec::with_capacity(combinations.len(), GFP_KERNEL)?;
        qualified.extend_from_slice(combinations, GFP_KERNEL)?;
        Ok(Self(Arc::new(
            Inventory {
                epoch,
                parent: live.context.resources.device().clone(),
                hardware,
                common,
                ranges,
                combinations: qualified,
                report: report::Report::prepare(hardware, common.roles)?,
            },
            GFP_KERNEL,
        )?))
    }

    pub(crate) fn epoch(&self) -> Epoch {
        self.0.epoch
    }

    /// Retain the actual PCI parent for the original Core projection.
    pub(crate) fn parent(&self) -> DeviceRef {
        self.0.parent.clone()
    }

    pub(crate) fn with_report<R>(
        &self,
        channels: Option<&Channels>,
        consume: impl FnOnce(
            wireless_cfg80211::runtime::production::WiphyReport<'_>,
        ) -> wireless_cfg80211::dispatch::Result<R>,
    ) -> wireless_cfg80211::dispatch::Result<R> {
        if channels.is_some_and(|rows| {
            rows.generation().epoch() != self.0.epoch || rows.profile() != self.0.hardware
        }) {
            return Err(wireless_cfg80211::dispatch::Error::STALE);
        }
        self.0.report.with(channels, consume)
    }

    pub(crate) fn hardware(&self) -> Profile {
        self.0.hardware
    }
}

impl ProfileSource for Published {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        core::iter::once(Radio {
            id: self.0.epoch.device,
            common: self.0.common,
            frequencies: self.0.ranges.as_slice(),
            combinations: self.0.combinations.as_slice(),
        })
    }

    fn combinations(&self) -> &[Combination] {
        self.0.combinations.as_slice()
    }

    fn software_roles(&self) -> u16 {
        0
    }
}
