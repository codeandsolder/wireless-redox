// SPDX-License-Identifier: GPL-2.0-only
//! Host controlled-port authority for an AP station.
//!
//! The original association is retained with the original physical peer.
//! Authorization does not follow a reused AID or a firmware mapping alone.

use super::lifecycle::Association;
use crate::{
    runtime::tx::{Error, PortPolicy, Protection, key::KeyAuthority},
    rx_data::{Cleartext, Port as RxPort},
    rx_security::{KeyEpoch, Scope},
};
use core::num::NonZeroU64;

/// The AP association's independent host authorization state. No key
/// material, transmit counter or firmware peer is created here.
#[derive(Debug)]
pub struct Port {
    association: Association,
    scope: Scope,
    policy: PortPolicy,
    authorized: bool,
}

impl Port {
    /// Construct a closed controlled port for the original association.
    ///
    /// # Errors
    /// Invalid negotiated control protocol.
    pub const fn new(
        association: Association,
        peer: NonZeroU64,
        policy: PortPolicy,
    ) -> Result<Self, Error> {
        if policy.ethertype < 1536 {
            return Err(Error::Protocol);
        }
        Ok(Self {
            association,
            scope: Scope::Pairwise { peer },
            policy,
            authorized: false,
        })
    }

    /// Match the exact original peer, association and negotiated policy.
    pub(crate) fn matches(
        &self,
        association: Association,
        peer: NonZeroU64,
        policy: PortPolicy,
    ) -> bool {
        self.association == association
            && self.scope == (Scope::Pairwise { peer })
            && self.policy == policy
    }

    fn check(&self, association: Association) -> Result<(), Error> {
        if self.association != association {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn keys<K: KeyAuthority>(&self, keys: &K) -> Result<(), Error> {
        if keys.scope() != self.scope || !keys.available() || keys.receive_only() {
            return Err(Error::Protection);
        }
        Ok(())
    }

    /// Whether an explicit authorization request on a fresh association can
    /// be honored before that association has its own pairwise key.
    #[must_use = "keep protected ports closed until their own pairwise key is installed"]
    pub const fn allows_keyless_authorization(&self) -> bool {
        !self.policy.protected_data
    }

    /// Apply the explicit authorization request after the adapter has
    /// validated the live associated peer. Closing requires no key.
    ///
    /// # Errors
    /// Stale association or authorization without live required protection.
    pub fn authorize<K: KeyAuthority>(
        &mut self,
        association: Association,
        open: bool,
        keys: &K,
        selected: Option<KeyEpoch>,
    ) -> Result<(), Error> {
        self.check(association)?;
        if open {
            self.keys(keys)?;
            self.policy.protection(keys, selected, false)?;
        }
        self.authorized = open;
        Ok(())
    }

    /// Revoke the host gate before closing the original physical producers.
    pub const fn close(&mut self) {
        self.authorized = false;
    }

    pub(crate) const fn authorized(&self) -> bool {
        self.authorized
    }

    /// Resolve receive policy at delivery time. The adapter must independently
    /// check that this exact association is still live in its registry.
    ///
    /// # Errors
    /// Stale association.
    pub fn receive(&self, association: Association) -> Result<(RxPort, Cleartext), Error> {
        self.check(association)?;
        Ok(self.policy.receive(self.authorized))
    }

    /// Resolve packet protection using the original selected key, not a
    /// cached authorization-time epoch. Explicit clear transmission is
    /// accepted only for the negotiated control protocol.
    ///
    /// # Errors
    /// Stale association, closed port, foreign or unavailable key authority,
    /// or ordinary data without required protection.
    pub fn transmit<K: KeyAuthority>(
        &self,
        association: Association,
        protocol: u16,
        explicit_clear_control: bool,
        keys: &K,
        selected: Option<KeyEpoch>,
    ) -> Result<Protection, Error> {
        self.admit(
            association,
            protocol == self.policy.ethertype,
            explicit_clear_control,
            keys,
            selected,
        )
    }

    /// The original enqueue classified the actual header. A scheduler
    /// receipt retains that classification through reservation/publication.
    pub(crate) fn admit<K: KeyAuthority>(
        &self,
        association: Association,
        control: bool,
        explicit_clear_control: bool,
        keys: &K,
        selected: Option<KeyEpoch>,
    ) -> Result<Protection, Error> {
        self.check(association)?;
        self.keys(keys)?;
        if !self.authorized && !control {
            return Err(Error::Admission);
        }
        if explicit_clear_control {
            return if control {
                Ok(Protection::Clear)
            } else {
                Err(Error::Protocol)
            };
        }
        self.policy.protection(keys, selected, control)
    }
}

/// Resolve the original AP group transmit key selection.
///
/// An open BSS may use its stable empty table without a key. Installing
/// material without a valid default does not authorize cleartext.
/// Hardware-specific selection of a live epoch is separately qualified
/// at actual publication.
///
/// # Errors
/// Wrong domain, unavailable keys, stale selection or missing protection.
pub fn group_epoch<K: KeyAuthority>(
    policy: PortPolicy,
    keys: &K,
    default: Option<u8>,
) -> Result<Option<KeyEpoch>, Error> {
    if !matches!(keys.scope(), Scope::Group { .. }) || !keys.available() || keys.receive_only() {
        return Err(Error::Protection);
    }
    match default {
        Some(index) => keys.epoch(index).map(Some).ok_or(Error::Protection),
        None if !policy.protected_data && (0..4).all(|index| keys.epoch(index).is_none()) => {
            Ok(None)
        }
        None => Err(Error::Protection),
    }
}
