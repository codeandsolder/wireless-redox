// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-backed RF state and non-copy physical recovery history.

use super::super::{DfsRegion, PowerClass, Restrictions};
use super::persistence::{ClockBounds, DfsCheckpoint, InstallationId, restore_records};
use super::retune::Retuning;
use super::{
    ChannelStatus, DfsSlot, DfsState, Error, GrantSlot, NetworkSlot, Owner, PolicyProvider,
    clear_timed_availability, dfs_available, ensure_dfs_slots, is_monitored, nop_until,
    validate_policy,
};
use core::num::NonZeroU64;
use wireless_ieee80211::channel::Channel;

#[derive(Debug)]
pub(super) struct Identity {
    pub(super) radio: NonZeroU64,
    pub(super) serial: u64,
    pub(super) now: u64,
    pub(super) installation: Option<InstallationId>,
}

#[derive(Debug)]
pub(super) struct State<P> {
    pub(super) identity: Identity,
    pub(super) closed: bool,
    pub(super) policy_open: bool,
    pub(super) policy: P,
    pub(super) retune: Option<Retuning>,
    pub(super) pending_checkpoint: Option<DfsCheckpoint>,
    pub(super) persistence_dirty: bool,
}

/// The original physical radio history, retained independently of its
/// firmware epoch. This non-copy owner carries both radar NOP state and
/// monotonically issued ticket identities.
#[derive(Debug)]
pub struct History<D> {
    identity: Identity,
    dfs: D,
}

impl<D: AsRef<[DfsSlot]>> History<D> {
    /// Initialize history for a newly allocated, never-reused physical
    /// radio identity. Existing history must instead be transferred.
    /// # Errors
    /// Nonempty history storage; returns the original allocation.
    pub fn fresh(radio: NonZeroU64, now: u64, dfs: D) -> Result<Self, (Error, D)> {
        if dfs.as_ref().iter().any(|slot| slot.state().is_some()) {
            return Err((Error::Busy, dfs));
        }
        Ok(Self {
            identity: Identity {
                radio,
                serial: 0,
                now,
                installation: None,
            },
            dfs,
        })
    }

    /// Exact physical owner identity, not a firmware boot epoch.
    #[must_use = "retain the same physical radio identity through recovery"]
    pub const fn radio(&self) -> NonZeroU64 {
        self.identity.radio
    }

    /// Last accepted monotonic time across firmware recovery.
    #[must_use = "do not restart the regulatory time domain"]
    pub const fn last_time(&self) -> u64 {
        self.identity.now
    }

    /// Retained physical channel history, for diagnostics and storage sizing.
    #[must_use = "retain all non-occupancy history"]
    pub fn dfs(&self) -> &[DfsSlot] {
        self.dfs.as_ref()
    }
}

/// Original owned allocations and installed policy, available after
/// the authority closes and every producer drains.
///
/// A replacement policy
/// can be installed and grant/network arenas resized before restarting.
#[derive(Debug)]
pub struct Resources<P, D, G, N> {
    /// Original non-copy physical history.
    pub history: History<D>,
    /// Owned policy provider, returned even after failed startup.
    pub policy: P,
    /// Vacant grant slots.
    pub grants: G,
    /// Vacant network authorization slots.
    pub networks: N,
}

/// Startup failure with the entire original resource owner.
pub type StartError<P, D, G, N> = (Error, Resources<P, D, G, N>);

/// Relocatable, allocation-owning RF authority for one physical tuning
/// context. The caller stores this under its native lock and borrows an
/// `Owner` only for the duration of a serialized operation.
#[derive(Debug)]
pub struct Authority<P, D, G, N> {
    state: State<P>,
    dfs: D,
    grants: G,
    networks: N,
}

impl<P: PolicyProvider, D, G, N> Authority<P, D, G, N>
where
    D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>,
    G: AsRef<[GrantSlot]> + AsMut<[GrantSlot]>,
    N: AsRef<[NetworkSlot]> + AsMut<[NetworkSlot]>,
{
    /// Start a fresh or recovered RF authority with all allocations owned.
    /// Clear timed CAC credit but retain ETSI installation credit and NOP. The same
    /// physical identity and serial sequence survive a firmware reset.
    /// # Errors
    /// Clock rollback, invalid policy, occupied or inadequate storage.
    /// All original resources are returned on failure.
    pub fn start(
        mut resources: Resources<P, D, G, N>,
        now: u64,
    ) -> Result<Self, StartError<P, D, G, N>> {
        if now < resources.history.identity.now {
            return Err((Error::Time, resources));
        }
        if resources.grants.as_ref().is_empty()
            || resources
                .grants
                .as_ref()
                .iter()
                .any(|slot| slot.0.is_some())
            || resources
                .networks
                .as_ref()
                .iter()
                .any(|slot| slot.0.is_some())
        {
            return Err((Error::Busy, resources));
        }
        let view = resources.policy.policy();
        if let Err(error) = validate_policy(view, now).and_then(|()| {
            ensure_dfs_slots(
                resources.history.dfs.as_mut(),
                view.channels,
                resources.grants.as_ref(),
                now,
            )
        }) {
            return Err((error, resources));
        }
        clear_timed_availability(resources.history.dfs.as_mut());
        let Resources {
            history,
            policy,
            grants,
            networks,
        } = resources;
        let History { mut identity, dfs } = history;
        identity.now = now;
        Ok(Self {
            state: State {
                identity,
                closed: false,
                policy_open: true,
                policy,
                retune: None,
                pending_checkpoint: None,
                persistence_dirty: true,
            },
            dfs,
            grants,
            networks,
        })
    }

    /// Borrow the sole transition implementation under the caller's lock.
    #[must_use = "retain this view for the serialized RF transitions"]
    pub fn owner(&mut self) -> Owner<'_, P> {
        Owner {
            state: &mut self.state,
            dfs: self.dfs.as_mut(),
            grants: self.grants.as_mut(),
            networks: self.networks.as_mut(),
        }
    }

    /// Exact physical radio owner identity.
    #[must_use = "match grants to their original physical radio"]
    pub const fn radio(&self) -> NonZeroU64 {
        self.state.identity.radio
    }

    /// Borrow the actual open, unexpired installed provider for discovery.
    /// No time advancement, allocation, or RF permission is performed.
    ///
    /// # Errors
    /// A time preceding the last accepted monotonic observation.
    pub fn current_policy(&self, now: u64) -> Result<Option<&P>, Error> {
        if now < self.state.identity.now {
            return Err(Error::Time);
        }
        Ok((!self.state.closed
            && self.state.policy_open
            && self.state.policy.policy().expires_ms > now)
            .then_some(&self.state.policy))
    }

    /// Current primary discovery from the exact installed sources and
    /// original DFS history. Expired/revoked policies have no live view.
    ///
    /// # Errors
    /// Time rollback or missing physical DFS storage for a live channel.
    pub fn channel_status(
        &self,
        channel: Channel,
        class: PowerClass,
        now: u64,
    ) -> Result<Option<ChannelStatus>, Error> {
        let Some(provider) = self.current_policy(now)? else {
            return Ok(None);
        };
        let policy = provider.policy();
        let Some(admission) = policy.advertisement(channel, class, now) else {
            return Ok(None);
        };
        let radar = admission.restrictions.intersects(Restrictions::DFS);
        let dfs = if let Some(until_ms) = nop_until(self.dfs.as_ref(), channel, now) {
            // NOP is a physical exclusion even if a new domain no longer
            // requires radar detection on that primary.
            Some(DfsState::NonOccupancy { until_ms })
        } else if radar {
            let state = self
                .dfs
                .as_ref()
                .iter()
                .find(|slot| slot.channel == Some(channel))
                .ok_or(Error::Policy)?
                .state;
            let region = policy.dfs_region;
            let credit = dfs_available(state, region, admission.cac_ms, now);
            let monitoring = is_monitored(self.grants.as_ref(), channel, now);
            Some(if monitoring && (region != DfsRegion::Etsi || credit) {
                DfsState::Monitoring
            } else if credit {
                state
            } else {
                DfsState::Usable
            })
        } else {
            None
        };
        Ok(Some(ChannelStatus {
            channel,
            class,
            restrictions: admission.restrictions,
            limits: admission.limits,
            dfs,
            cac_ms: radar.then_some(admission.cac_ms),
        }))
    }

    /// Extract all original allocations only after explicit close,
    /// network withdrawal and producer drain. Keep the history for recovery.
    /// # Errors
    /// Returns the original authority if any admission or producer remains.
    pub fn into_resources(self) -> Result<Resources<P, D, G, N>, Self> {
        if !self.state.closed
            || self.state.retune.is_some()
            || self.state.pending_checkpoint.is_some()
            || self.grants.as_ref().iter().any(|slot| slot.0.is_some())
            || self.networks.as_ref().iter().any(|slot| slot.0.is_some())
        {
            return Err(self);
        }
        Ok(Resources {
            history: History {
                identity: self.state.identity,
                dfs: self.dfs,
            },
            policy: self.state.policy,
            grants: self.grants,
            networks: self.networks,
        })
    }
}

impl<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>> History<D> {
    /// Restore a trusted, durably committed snapshot for the same installation.
    /// A fresh radio incarnation and clock domain are mandatory after reboot.
    /// The caller must distinguish first installation from missing/corrupt
    /// history; this method never turns damaged data into an empty history.
    /// # Errors
    /// Malformed snapshot, installation mismatch, nonempty or inadequate storage.
    /// Returns the original storage unchanged on failure.
    pub fn restore(
        radio: NonZeroU64,
        installation: InstallationId,
        now: u64,
        clock: Option<ClockBounds>,
        mut dfs: D,
        bytes: &[u8],
    ) -> Result<Self, (Error, D)> {
        if let Err(error) = restore_records(installation, now, clock, dfs.as_mut(), bytes) {
            return Err((error, dfs));
        }
        Ok(Self {
            identity: Identity {
                radio,
                serial: 0,
                now,
                installation: Some(installation),
            },
            dfs,
        })
    }

    /// Reconstruct unknown history without granting CAC credit or skipping a
    /// possible NOP. The platform supplies every physically possible DFS
    /// primary (including those currently prohibited by policy).
    /// # Errors
    /// Nonempty or insufficient storage, invalid/duplicate channels or NOP.
    pub fn recover_unknown(
        radio: NonZeroU64,
        installation: InstallationId,
        now: u64,
        nop_ms: u64,
        mut dfs: D,
        channels: &[wireless_ieee80211::channel::Channel],
    ) -> Result<Self, (Error, D)> {
        if dfs.as_ref().iter().any(|slot| slot.channel.is_some()) {
            return Err((Error::Busy, dfs));
        }
        if channels.len() > dfs.as_ref().len() {
            return Err((Error::Capacity, dfs));
        }
        if nop_ms < 1_800_000
            || channels.iter().enumerate().any(|(i, channel)| {
                !channel.frequency_khz().is_some_and(|freq| {
                    crate::regulatory::geometry::valid_primary(channel.band, freq)
                }) || channels[..i].contains(channel)
            })
        {
            return Err((Error::Evidence, dfs));
        }
        let Some(until_ms) = now.checked_add(nop_ms) else {
            return Err((Error::Time, dfs));
        };
        for (slot, channel) in dfs.as_mut().iter_mut().zip(channels) {
            *slot = DfsSlot {
                channel: Some(*channel),
                state: super::DfsState::NonOccupancy { until_ms },
                radar_ms: None,
                radar_utc_latest_ms: None,
                nop_utc_latest_ms: None,
            };
        }
        Ok(Self {
            identity: Identity {
                radio,
                serial: 0,
                now,
                installation: Some(installation),
            },
            dfs,
        })
    }

    /// Move every assigned channel's DFS history into an empty replacement
    /// allocation, returning the original vacant storage. Only closed,
    /// drained authorities expose this history owner. No history is lost
    /// even if the current policy no longer advertises a channel.
    /// # Errors
    /// Nonempty or insufficient replacement storage; both original
    /// allocations and the physical identity are returned intact.
    pub fn resize<S: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        mut self,
        mut replacement: S,
    ) -> Result<(History<S>, D), (Error, Self, S)> {
        if replacement
            .as_ref()
            .iter()
            .any(|slot| slot.state().is_some())
        {
            return Err((Error::Busy, self, replacement));
        }
        let count = self
            .dfs
            .as_ref()
            .iter()
            .filter(|slot| slot.state().is_some())
            .count();
        if replacement.as_ref().len() < count {
            return Err((Error::Capacity, self, replacement));
        }
        for (target, source) in replacement.as_mut().iter_mut().zip(
            self.dfs
                .as_mut()
                .iter_mut()
                .filter(|slot| slot.state().is_some()),
        ) {
            *target = core::mem::replace(source, DfsSlot::empty());
        }
        Ok((
            History {
                identity: self.identity,
                dfs: replacement,
            },
            self.dfs,
        ))
    }
}
