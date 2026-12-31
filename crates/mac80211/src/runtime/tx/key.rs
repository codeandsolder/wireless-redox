// SPDX-License-Identifier: GPL-2.0-only
//! Pairwise TX authorization from the original key programming authority.
//!
//! A driver whose RX engine owns the key table can retain only immutable
//! epochs in the shared scheduler. Never install a second material table.

use super::Error;
use crate::rx_security::{KeyEpoch, Keys, Proof, Scope};

/// Key view held by the original scheduler peer. An externally owned
/// view is revoked before a programming lease is checked out. Physical
/// publication must also validate the epoch against the native table.
pub trait KeyAuthority {
    /// Original pairwise scope.
    fn scope(&self) -> Scope;
    /// Whether the original programming owner is available.
    fn available(&self) -> bool;
    /// Whether the original key owner performs software transmit crypto.
    fn software_tx(&self) -> bool;
    /// Whether the key owner permits transmit selection.
    fn receive_only(&self) -> bool;
    /// Exact current programming epoch.
    fn epoch(&self, index: u8) -> Option<KeyEpoch>;
    /// Check an already authenticated management proof at delivery.
    fn proof_current(&self, proof: &Proof) -> bool;
}

impl<M> KeyAuthority for Keys<M> {
    fn scope(&self) -> Scope {
        self.scope()
    }

    fn available(&self) -> bool {
        self.stable()
    }

    fn software_tx(&self) -> bool {
        self.software_tx()
    }

    fn receive_only(&self) -> bool {
        self.receive_only()
    }

    fn epoch(&self, index: u8) -> Option<KeyEpoch> {
        self.epoch(index)
    }

    fn proof_current(&self, proof: &Proof) -> bool {
        self.check_proof(proof).is_ok()
    }
}

/// Retain the actual key authority in caller-owned stable storage.
///
/// Kernel callers need not move a full replay/crypto table through a
/// bounded-stack registration or retirement. Every query is delegated to
/// the original owner, not to an independently mutable epoch cache.
#[derive(Debug)]
pub struct KeyStorage<S>(S);

impl<S> KeyStorage<S> {
    /// Wrap the original allocated authority.
    #[must_use = "retain the original key allocation"]
    pub const fn new(storage: S) -> Self {
        Self(storage)
    }

    /// Return the original allocation unchanged at retirement.
    #[must_use = "retire the original key material"]
    pub fn into_storage(self) -> S {
        self.0
    }
}

impl<S: core::ops::Deref> core::ops::Deref for KeyStorage<S> {
    type Target = S::Target;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<S: core::ops::DerefMut> core::ops::DerefMut for KeyStorage<S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<S: core::ops::Deref> KeyAuthority for KeyStorage<S>
where
    S::Target: KeyAuthority,
{
    fn scope(&self) -> Scope {
        self.0.scope()
    }

    fn available(&self) -> bool {
        self.0.available()
    }

    fn software_tx(&self) -> bool {
        self.0.software_tx()
    }

    fn receive_only(&self) -> bool {
        self.0.receive_only()
    }

    fn epoch(&self, index: u8) -> Option<KeyEpoch> {
        self.0.epoch(index)
    }

    fn proof_current(&self, proof: &Proof) -> bool {
        self.0.proof_current(proof)
    }
}

/// Compact projection of the native hardware-owned pairwise table.
/// No key bytes, replay floors, PN counters or independently generated
/// key incarnations. It cannot grant TX while the real owner is leased.
#[derive(Debug)]
pub struct HardwareKeys {
    scope: Scope,
    epochs: [Option<KeyEpoch>; 4],
    available: bool,
}

impl HardwareKeys {
    /// A new peer starts closed until its original table is observed.
    #[must_use = "retain the original pairwise view for this peer"]
    pub const fn new(peer: core::num::NonZeroU64) -> Self {
        Self {
            scope: Scope::Pairwise { peer },
            epochs: [None; 4],
            available: false,
        }
    }

    /// Revoke before any exclusive key lease or physical reconfiguration.
    pub const fn revoke(&mut self) {
        self.available = false;
        self.epochs = [None; 4];
    }

    /// Capture only the current epochs from the original native table,
    /// after definitive programming and restoration. Caller serializes
    /// this with the native lease and station activation boundaries.
    ///
    /// # Errors
    /// Wrong original scope, software/receive-only authority, or
    /// unresolved programming. Every rejection leaves admission closed.
    pub fn refresh<M>(&mut self, keys: &Keys<M>) -> Result<(), Error> {
        self.revoke();
        if keys.scope() != self.scope || keys.software_tx() || keys.receive_only() || !keys.stable()
        {
            return Err(Error::Protection);
        }
        for (index, slot) in (0u8..4).zip(&mut self.epochs) {
            *slot = keys.epoch(index);
        }
        self.available = true;
        Ok(())
    }
}

impl KeyAuthority for HardwareKeys {
    fn scope(&self) -> Scope {
        self.scope
    }

    fn available(&self) -> bool {
        self.available
    }

    fn software_tx(&self) -> bool {
        false
    }

    fn receive_only(&self) -> bool {
        false
    }

    fn epoch(&self, index: u8) -> Option<KeyEpoch> {
        if !self.available {
            return None;
        }
        self.epochs.get(usize::from(index)).copied().flatten()
    }

    fn proof_current(&self, proof: &Proof) -> bool {
        self.epoch(proof.identity().index)
            .is_some_and(|epoch| proof.matches_epoch(epoch))
    }
}
