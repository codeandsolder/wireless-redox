// SPDX-License-Identifier: GPL-2.0-only
//! Original AP start channel transaction, retained across firmware responses.

use super::{
    Binding, Borrow, Error, Grant, Outcome, ProfileSource, Registry, Result, Retained, Ticket,
    owners, rf,
};
use crate::{inventory::ChangeTicket, regulatory::PolicyProvider, runtime::station::channel_use};
use wireless_mac80211::ap::lifecycle::{ApLink, Phase};

/// Bind the original pending AP operation to its prepared inventory change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartBinding {
    pub(super) binding: Binding,
    pub(super) change: ChangeTicket,
    pub(super) ticket: Ticket,
}

impl StartBinding {
    /// Exact AP link registration.
    #[must_use = "check the original AP link"]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Exact pending AP operation.
    #[must_use = "correlate the original physical startup transaction"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }

    fn check<C, T>(self, link: &ApLink<C, T>) -> Result<bool> {
        self.binding.check_native(link)?;
        let (ticket, published) = link.pending_operation().ok_or(Error::STALE)?;
        if ticket != self.ticket || link.phase() != Phase::Starting {
            return Err(Error::STALE);
        }
        Ok(published)
    }

    /// Revalidate the prepared channel and live RF grant before each
    /// physical startup step, without publishing channel discovery.
    ///
    /// # Errors
    /// Stale activation, pending operation, inventory change or RF grant.
    pub fn validate<'a, P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &'a mut rf::Owner<'_, R>,
        link: &ApLink<C, T>,
        now: u64,
    ) -> Result<&'a Grant> {
        self.check(link)?;
        let grant = link.active().ok_or(Error::NO_LINK)?.channel.borrow();
        self.binding.check_radio(registry, grant)?;
        let staged = registry.prepared_change(self.change, self.binding.inventory())?;
        if staged.channel != Some(channel_use(grant)) {
            return Err(Error::STALE);
        }
        Binding::check_rf(rf, grant, now)
    }

    /// Arm the shared ticket at the first actual physical publication.
    ///
    /// # Errors
    /// Stale or revoked original prepared operation.
    pub fn publish<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        now: u64,
    ) -> Result<()> {
        self.validate(registry, rf, link, now)?;
        link.publish(self.ticket).map_err(owners::ap_error)
    }

    /// Join the actual acknowledged physical startup and atomically publish
    /// the prepared inventory channel with the original AP data gate.
    /// A rejected MAC completion leaves the inventory staged.
    ///
    /// # Errors
    /// Unpublished, revoked, stale or invalidated prepared change.
    pub fn complete<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &mut Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        now: u64,
    ) -> Result<Retained<C, T>> {
        if !self.check(link)? {
            return Err(Error::BUSY);
        }
        self.validate(registry, rf, link, now)?;
        registry.commit_change_with(self.change, || {
            link.complete(self.ticket, Outcome::Applied)
                .map_err(owners::ap_error)
        })
    }

    /// Roll back an unpublished start after the physical reservation has
    /// been cancelled. The caller cancels the shared operation immediately
    /// afterwards; a published/uncertain start must retain both owners.
    ///
    /// # Errors
    /// Already published or stale original change.
    pub fn rollback<P: ProfileSource, C, T>(
        self,
        registry: &mut Registry<'_, P>,
        link: &ApLink<C, T>,
    ) -> Result<()> {
        if self.check(link)? {
            return Err(Error::BUSY);
        }
        registry
            .rollback_change_restored(self.change)
            .map_err(Into::into)
    }
}
