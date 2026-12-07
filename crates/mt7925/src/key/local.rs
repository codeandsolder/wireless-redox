// SPDX-License-Identifier: GPL-2.0-only
//! Local transmit group-key ownership tied to an exact interface lifetime.

use core::ops::DerefMut;
use wireless_mac80211::rx_security::{Identity, KeyEpoch, Keys, Scope};

use crate::{
    station::{Kind, Phase, Registry},
    status::Station,
};

use super::Error;

/// Exact scope of a local transmit GTK. A remote receive GTK uses a peer
/// link incarnation instead, even when both keys have the same index.
#[must_use = "use the original local interface incarnation for both scope fields"]
pub const fn scope(interface: Station) -> Scope {
    Scope::Group {
        peer: interface.incarnation,
        link: interface.incarnation,
    }
}

/// A single current hardware data-key identity, if fully programmed.
#[must_use = "admit only the exact live hardware data key"]
pub fn live<M>(keys: &Keys<M>) -> Option<Identity> {
    live_epoch(keys).map(KeyEpoch::identity)
}

/// The exact programming epoch of the only usable hardware data key.
/// Reprogramming retained material changes this value even when Identity
/// remains the same.
#[must_use = "bind physical publication to the live programming epoch"]
pub fn live_epoch<M>(keys: &Keys<M>) -> Option<KeyEpoch> {
    if !keys.stable() || keys.receive_only() || keys.software_tx() {
        return None;
    }
    let mut epochs = (0..4).filter_map(|index| keys.epoch(index));
    let epoch = epochs.next()?;
    epochs.next().is_none().then_some(epoch)
}

/// Original interface-owned transmit group table. A checked-out table
/// remains reserved and cannot be replaced by a new allocation.
#[derive(Debug)]
pub struct Group<K> {
    interface: Station,
    table: Option<K>,
}

/// Exclusive original table, used during sleepable MCU programming.
#[derive(Debug)]
#[must_use = "return the original local key table even after failed programming"]
pub struct Lease<K> {
    interface: Station,
    table: K,
}

impl<K> Lease<K> {
    /// Original interface identity, including device epoch.
    #[must_use = "program and restore only the original interface key owner"]
    pub const fn interface(&self) -> Station {
        self.interface
    }

    /// Borrow the exclusive original table for key programming.
    pub fn keys<M>(&mut self) -> &mut Keys<M>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        &mut self.table
    }
}

impl<K> Group<K> {
    /// Reserve an empty local key owner before opening interface admission.
    /// # Errors
    /// Stale interface, wrong scope, existing hardware key or open owner.
    pub fn new<M>(registry: &Registry, interface: Station, table: K) -> Result<Self, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        let record = registry.record(interface)?;
        if !matches!(record.kind, Kind::Interface { .. })
            || !matches!(
                record.phase,
                Phase::Reserved | Phase::Prepared | Phase::Closing
            )
            || record.data_key().is_some()
            || table.scope() != scope(interface)
            || table.receive_only()
            || (0..4).any(|index| table.live(index).is_some())
        {
            return Err(Error::Inventory);
        }
        Ok(Self {
            interface,
            table: Some(table),
        })
    }

    /// Original interface lifetime.
    #[must_use = "route operations to their original local group owner"]
    pub const fn interface(&self) -> Station {
        self.interface
    }

    /// Current usable transmit data key, not a receive-only GTK.
    #[must_use = "admit group traffic only with its original live key"]
    pub fn current<M>(&self) -> Option<Identity>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        live(self.table.as_deref()?)
    }

    /// Current exact programming epoch for physical group TX.
    #[must_use = "reject deferred group TX after reprogramming"]
    pub fn current_epoch<M>(&self) -> Option<KeyEpoch>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        live_epoch(self.table.as_deref()?)
    }

    /// Transfer the exact table after closing the interface and all peers.
    /// # Errors
    /// Stale topology, open dependent or outstanding lease.
    pub fn take<M>(&mut self, registry: &Registry) -> Result<Lease<K>, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        let record = registry.record(self.interface)?;
        if !matches!(record.phase, Phase::Closing | Phase::Prepared)
            || registry.records().any(|dependent| {
                dependent.kind.parent() == Some(self.interface)
                    && !matches!(dependent.phase, Phase::Closing | Phase::Prepared)
            })
        {
            return Err(Error::Inventory);
        }
        let table = self.table.take().ok_or(Error::Inventory)?;
        Ok(Lease {
            interface: self.interface,
            table,
        })
    }

    /// Restore the same exclusive table; return the lease on mismatch.
    /// # Errors
    /// Wrong original interface or an occupied destination.
    pub fn restore<M>(&mut self, lease: Lease<K>) -> Result<(), Lease<K>>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        if self.interface != lease.interface
            || self.table.is_some()
            || lease.table.scope() != scope(self.interface)
            || lease.table.receive_only()
        {
            return Err(lease);
        }
        self.table = Some(lease.table);
        Ok(())
    }

    /// Whether there is no outstanding exclusive programming lease.
    #[must_use = "never discard an outstanding key owner"]
    pub const fn returned(&self) -> bool {
        self.table.is_some()
    }

    /// Qualify removal before releasing the station's original identity.
    /// # Errors
    /// Interface is still exposed, has a live key, or a lease is outstanding.
    pub fn can_retire<M>(&self, registry: &Registry) -> Result<(), Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        let record = registry.record(self.interface)?;
        if !matches!(record.phase, Phase::Reserved | Phase::Retired)
            || record.data_key().is_some()
            || !self.returned()
            || self.current().is_some()
        {
            return Err(Error::Inventory);
        }
        Ok(())
    }
}
