// SPDX-License-Identifier: GPL-2.0-only
//! AP association, radio-arena and shared TIM composition.
//!
//! The platform serializes these operations with association and physical
//! producer changes. A multi-link association's TIM is shared: a single
//! radio's empty queue cannot clear another radio's pending indication.

use crate::ap::{
    AccessCategories, Aid, Error,
    buffer::{Kind, OwnerId, OwnerSlot, PacketSlot, Pool, Removed, Storage},
    lifecycle::{AccessPoint, ApLink, Association},
    power_save::{MaxService, Station, StationPolicy},
};
use core::num::NonZeroU64;

/// Reserve the logical association and its first radio registration together.
///
/// If the radio cannot allocate its registration, release the new AID again
/// without exposing it to a hardware producer. The logical association is
/// retained across additional radio registrations for the same peer.
///
/// # Errors
/// Invalid or occupied AID, unavailable arena storage or identity exhaustion.
pub fn associate<C, T, P>(
    ap: &mut AccessPoint<
        C,
        T,
        impl Storage<Option<NonZeroU64>>,
        impl Storage<Option<ApLink<C, T>>>,
    >,
    pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    aid: Aid,
    policy: StationPolicy,
    delivery: AccessCategories,
    max_service: MaxService,
) -> Result<Station, Error> {
    let association = ap.associate(aid)?;
    match Station::new(pool, association, policy, delivery, max_service) {
        Ok(station) => Ok(station),
        Err(error) => {
            ap.disassociate(association)?;
            Err(error)
        }
    }
}

/// Exact pressure/expiry victim routing; the original removed packet remains
/// with its caller until the TIM change and packet retirement are handled.
///
/// # Errors
/// Retired or foreign arena registration.
pub fn victim<P>(
    pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    removed: &Removed<P>,
) -> Result<Kind, Error> {
    pool.kind(removed.queue.owner())
}

/// A live power-save registration's contribution to its association's TIM.
/// The original association and pool registration are retained explicitly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimSource {
    association: Association,
    owner: OwnerId,
    pending: Option<bool>,
}

impl TimSource {
    /// Sample the actual exact radio registration under serialization.
    ///
    /// # Errors
    /// Foreign or retired arena registration.
    pub fn sample<P>(
        station: &Station,
        pool: &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    ) -> Result<Self, Error> {
        let association = station.association();
        let owner = station.owner();
        if pool.kind(owner)? != Kind::Station(association) {
            return Err(Error::Stale);
        }
        Ok(Self {
            association,
            owner,
            pending: station.tim_pending(pool)?,
        })
    }

    /// Original association to resolve in the interface owner.
    #[must_use = "route to the exact original shared TIM owner"]
    pub const fn association(self) -> Association {
        self.association
    }

    /// Original radio registration, not a station or hardware numeric index.
    #[must_use = "retain the original radio registration identity"]
    pub const fn owner(self) -> OwnerId {
        self.owner
    }
}

/// Refresh one association from its complete set of live radio contributions.
///
/// Sample and apply within the same producer serialization. The iterator
/// must include every live radio registration for the association; a pressure
/// victim identifies the association to refresh, not its only radio.
///
/// Firmware-owned TIM is not modified. A mixed host/firmware TIM contract
/// requires a qualified shared owner and cannot be synthesized from these
/// independent observations.
///
/// # Errors
/// Stale association, missing or foreign contributions, or incompatible
/// host/firmware ownership. No TIM change occurs on error.
pub fn refresh_tim<C, T>(
    ap: &mut AccessPoint<
        C,
        T,
        impl Storage<Option<NonZeroU64>>,
        impl Storage<Option<ApLink<C, T>>>,
    >,
    association: Association,
    sources: impl IntoIterator<Item = TimSource>,
) -> Result<Option<bool>, Error> {
    ap.validate_association(association)?;
    let mut host = None;
    let mut firmware = false;
    for source in sources {
        if source.association != association {
            return Err(Error::Stale);
        }
        match source.pending {
            Some(pending) => host = Some(host.unwrap_or(false) || pending),
            None => firmware = true,
        }
    }
    match (host, firmware) {
        (Some(pending), false) => ap.indicate(association, pending).map(Some),
        (None, true) => Ok(None),
        (Some(_), true) => Err(Error::Offload),
        (None, false) => Err(Error::State),
    }
}

/// Retire the last radio registration and the logical AID after the exact
/// association and all its producers have drained. Earlier radio
/// registrations retire independently while the AID remains live.
///
/// # Errors
/// Stale association, open or still busy radio registration. The station
/// remains in the caller's slot on failure.
pub fn retire_last<C, T, P>(
    ap: &mut AccessPoint<
        C,
        T,
        impl Storage<Option<NonZeroU64>>,
        impl Storage<Option<ApLink<C, T>>>,
    >,
    pool: &mut Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
    station: &mut Option<Station>,
) -> Result<(), Error> {
    let peer = station.as_ref().ok_or(Error::Stale)?;
    let association = peer.association();
    ap.validate_association(association)?;
    peer.retire(pool)?;
    ap.disassociate(association)?;
    *station = None;
    Ok(())
}
