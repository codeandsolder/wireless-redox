// SPDX-License-Identifier: GPL-2.0-only
//! Transactional interface configuration changes. Role-specific owners must
//! leave and drain before changing their interface type (`cfg80211_change_iface`,
//! backports 7.2 net/wireless/util.c).

use core::num::NonZeroU64;

use super::{
    Activity, Error, InterfaceId, InterfaceSpec, ProfileSource, Registry, Role, WiphyId, unicast,
};

/// Original interface registration and non-reused change incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceChangeTicket {
    interface: InterfaceId,
    serial: NonZeroU64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Reconfiguring {
    ticket: InterfaceChangeTicket,
    spec: InterfaceSpec,
}

impl<P: ProfileSource> Registry<'_, P> {
    /// Choose a distinct address for a new independently addressed interface
    /// on this wiphy. Retained hidden and closing registrations, their links,
    /// and pending replacement configurations still own their addresses.
    /// The caller must reserve the interface under the same inventory lock.
    ///
    /// The permanent address is preferred; additional interfaces use locally
    /// administered unicast addresses, starting from the permanent suffix.
    /// Explicit requests are never silently substituted. This is opt-in:
    /// roles intentionally sharing an address use their own admission policy.
    ///
    /// # Errors
    /// Stale or closed wiphy, invalid address, an explicit address already
    /// owned by another registration, or exhaustion of the local suffix.
    pub fn unique_interface_address(
        &self,
        wiphy: WiphyId,
        permanent: [u8; 6],
        requested: Option<[u8; 6]>,
    ) -> Result<[u8; 6], Error> {
        self.open_wiphy(wiphy)?;
        let taken = |address| {
            self.interfaces.iter().flatten().any(|i| {
                i.id.wiphy() == wiphy
                    && (i.spec.address == address
                        || i.reconfiguring.is_some_and(|c| c.spec.address == address))
            }) || self
                .links
                .iter()
                .flatten()
                .any(|l| l.id.interface().wiphy() == wiphy && l.spec.address == address)
        };
        let address = requested.unwrap_or(permanent);
        if !unicast(address) {
            return Err(Error::Invalid);
        }
        if !taken(address) {
            return Ok(address);
        }
        if requested.is_some() {
            return Err(Error::Busy);
        }

        let mut candidate = permanent;
        candidate[0] |= 2;
        let first = candidate;
        loop {
            if !taken(candidate) {
                return Ok(candidate);
            }
            // Carry through the entire 40-bit suffix without modifying the
            // local/unicast bits or relying on a truncated interface index.
            for byte in candidate[1..].iter_mut().rev() {
                *byte = byte.wrapping_add(1);
                if *byte != 0 {
                    break;
                }
            }
            if candidate == first {
                return Err(Error::Exhausted);
            }
        }
    }

    /// Reserve a new interface role, address and/or primary radio. The
    /// original registration and ifindex remain unchanged. The caller must
    /// first drain the previous operational activation and external users;
    /// bridge membership and role-specific requirements are checked by the
    /// platform and dispatch authority.
    /// # Errors
    /// Stale, busy, unsupported or invalid replacement.
    pub fn begin_interface_change(
        &mut self,
        id: InterfaceId,
        spec: InterfaceSpec,
    ) -> Result<InterfaceChangeTicket, Error> {
        let i = self.open_interface(id)?;
        if i.activity != Activity::Down || i.reconfiguring.is_some() {
            return Err(Error::Busy);
        }
        let profile = &self.open_wiphy(id.wiphy())?.profile;
        let common = profile.common().ok_or(Error::Invalid)?;
        if !i.spec.role.has_netdev()
            || !spec.role.has_netdev()
            || i.spec.role == Role::ApVlan
            || common.roles & spec.role.bit() == 0
            || profile.radio(spec.radio).is_none()
        {
            return Err(Error::Unsupported);
        }
        if spec.ifindex != i.spec.ifindex || !unicast(spec.address) {
            return Err(Error::Invalid);
        }
        let n = self.ii(id)?;
        let ticket = InterfaceChangeTicket {
            interface: id,
            serial: self.generations.serial()?,
        };
        self.interfaces[n]
            .as_mut()
            .ok_or(Error::Stale)?
            .reconfiguring = Some(Reconfiguring { ticket, spec });
        Ok(ticket)
    }

    fn interface_change(&self, ticket: InterfaceChangeTicket) -> Result<Reconfiguring, Error> {
        self.open_interface(ticket.interface)?
            .reconfiguring
            .filter(|c| c.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// The reserved replacement for this exact external operation.
    /// # Errors
    /// Stale or closed transaction.
    pub fn proposed_interface(
        &self,
        ticket: InterfaceChangeTicket,
    ) -> Result<InterfaceSpec, Error> {
        Ok(self.interface_change(ticket)?.spec)
    }

    /// Atomically publish the new configuration after external success.
    /// # Errors
    /// Stale or closed interface/transaction.
    pub fn commit_interface_change(&mut self, ticket: InterfaceChangeTicket) -> Result<(), Error> {
        let change = self.interface_change(ticket)?;
        let n = self.ii(ticket.interface)?;
        let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
        i.spec = change.spec;
        i.reconfiguring = None;
        self.discovery_changed();
        Ok(())
    }

    /// Release the reservation only once the old external configuration is
    /// restored. The previous registration identity and attributes survive.
    /// # Errors
    /// Stale or closed interface/transaction.
    pub fn rollback_interface_restored(
        &mut self,
        ticket: InterfaceChangeTicket,
    ) -> Result<(), Error> {
        self.interface_change(ticket)?;
        let n = self.ii(ticket.interface)?;
        self.interfaces[n]
            .as_mut()
            .ok_or(Error::Stale)?
            .reconfiguring = None;
        Ok(())
    }

    /// Fence a failed change whose external rollback failed. Teardown must
    /// join the external operation and drain both configurations before
    /// retiring the registration.
    /// # Errors
    /// Stale or closed interface/transaction.
    pub fn fence_failed_interface_change(
        &mut self,
        ticket: InterfaceChangeTicket,
    ) -> Result<(), Error> {
        self.interface_change(ticket)?;
        self.close_interface(ticket.interface)
    }
}
