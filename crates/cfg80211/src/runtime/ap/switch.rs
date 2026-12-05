// SPDX-License-Identifier: GPL-2.0-only
//! Bind CSA to prepared inventory and prospective physical RF ownership.

use super::{
    Binding, Borrow, Error, Grant, LinkTarget, PolicyProvider, ProfileSource, Registry, Result,
    Ticket, dispatch, owners, rf,
};
use crate::inventory::ChangeTicket;
use crate::runtime::station::channel_use;
use wireless_mac80211::ap::lifecycle::{
    AnnouncementId, ApLink, Operation, Outcome, Retained, Switch,
};

/// The prepared inventory and prospective RF transactions shared by all
/// affected links. The caller coordinates their commit under producer fences.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Change {
    /// Prepared complete inventory configuration.
    pub inventory: ChangeTicket,
    /// Prospective physical context, not yet admitted.
    pub rf: rf::RetuneId,
}

/// Original replacement owners and their already prepared transactions.
#[derive(Debug)]
pub struct ProposedSwitch<C, T> {
    /// Exact transactions.
    pub change: Change,
    /// Original template and replacement RF owners.
    pub config: Switch<C, T>,
}

/// CSA identity bound to a single original link and replacement grant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SwitchBinding {
    binding: Binding,
    change: Change,
    announcement: AnnouncementId,
    target: rf::Ticket,
}

impl Binding {
    fn check_prospective<P: ProfileSource, R: PolicyProvider>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        change: Change,
        grant: &Grant,
        prepared: bool,
        now: u64,
    ) -> Result<()> {
        if registry.running(self.activation.interface())? != self.activation {
            return Err(Error::STALE);
        }
        let spec = registry.live_link(self.inventory)?;
        let staged = registry.prepared_change(change.inventory, self.inventory)?;
        if spec.radio != grant.context.id.radio()
            || staged.channel != Some(channel_use(grant))
            || staged.beacon_interval != spec.beacon_interval
        {
            return Err(Error::STALE);
        }
        if !matches!(grant.request.operation, rf::Operation::Initiate(_)) {
            return Err(Error::PERMISSION);
        }
        let live = if prepared {
            rf.prepared_retune_grant(change.rf, grant.ticket, now)
        } else {
            rf.prospective_grant(change.rf, grant.ticket, now)
        }
        .map_err(owners::regulatory_error)?;
        if live != grant {
            return Err(Error::STALE);
        }
        Ok(())
    }

    /// Reserve CSA while the old context remains admitted. All affected links
    /// must be prepared in the inventory before starting announcements.
    ///
    /// # Errors
    /// Stale link, target, transaction, grant or native lifecycle rejection.
    /// Returns every original proposed owner intact.
    pub fn announce<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        request: &dispatch::ap::Switch<'_>,
        proposed: ProposedSwitch<C, T>,
        now: u64,
    ) -> core::result::Result<SwitchBinding, (Error, ProposedSwitch<C, T>)> {
        let checked = (|| {
            if request.target.activation != Some(self.activation)
                || request.target.id() != self.activation.interface()
                || request.link.number() != self.native.link().get()
                || matches!(request.link, LinkTarget::Mld(id) if id != self.inventory)
            {
                return Err(Error::STALE);
            }
            self.validate(registry, rf, link, now)?;
            self.check_prospective(
                registry,
                rf,
                proposed.change,
                proposed.config.target.channel.borrow(),
                false,
                now,
            )
        })();
        if let Err(error) = checked {
            return Err((error, proposed));
        }
        let ProposedSwitch { change, config } = proposed;
        let target = config.target.channel.borrow().ticket;
        let announcement = owners::switch_ap(link, request, config)
            .map_err(|(error, config)| (error, ProposedSwitch { change, config }))?;
        Ok(SwitchBinding {
            binding: self,
            change,
            announcement,
            target,
        })
    }
}

impl SwitchBinding {
    /// Exact announcement receipt for actual transmitted beacons.
    #[must_use = "correlate countdown acknowledgments"]
    pub const fn announcement(self) -> AnnouncementId {
        self.announcement
    }

    fn target<C: Borrow<Grant>, T>(self, link: &ApLink<C, T>) -> Result<&Grant> {
        self.binding.check_native(link)?;
        if link.announcement() != Some(self.announcement) {
            return Err(Error::STALE);
        }
        let target = link.csa().ok_or(Error::STALE)?.target.channel.borrow();
        if target.ticket != self.target {
            return Err(Error::STALE);
        }
        Ok(target)
    }

    /// Reserve the switch only after actual countdown completion.
    /// Reserve every affected link before closing the original RF admission.
    ///
    /// # Errors
    /// Countdown incomplete, original context revoked or target invalidated.
    pub fn reserve<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        now: u64,
    ) -> Result<Ticket> {
        let target = self.target(link)?;
        self.binding.validate(registry, rf, link, now)?;
        self.binding
            .check_prospective(registry, rf, self.change, target, false, now)?;
        link.switch().map_err(owners::ap_error)
    }

    /// Publish the non-emitting channel switch only after all old physical
    /// producers have drained and the RF retune is armed.
    ///
    /// # Errors
    /// Stale ticket, unprepared retune, or invalidated replacement.
    pub fn publish<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        ticket: Ticket,
        now: u64,
    ) -> Result<()> {
        let target = self.target(link)?;
        if ticket.link() != self.binding.native || ticket.operation() != Operation::Switch {
            return Err(Error::STALE);
        }
        self.binding
            .check_prospective(registry, rf, self.change, target, true, now)?;
        link.publish(ticket).map_err(owners::ap_error)
    }

    /// Complete after physical retune/template acknowledgement, RF commit
    /// (including detector acknowledgement when necessary), and inventory
    /// commit. The old template owner is returned only now.
    ///
    /// # Errors
    /// Stale or unpublished receipt or target not yet admitted.
    pub fn complete<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        ticket: Ticket,
        now: u64,
    ) -> Result<Retained<C, T>> {
        let target = self.target(link)?;
        if ticket.link() != self.binding.native || ticket.operation() != Operation::Switch {
            return Err(Error::STALE);
        }
        self.binding.check_grant(registry, rf, target, now)?;
        link.complete(ticket, Outcome::Applied)
            .map_err(owners::ap_error)
    }

    /// Cancel an announcement after retiring its producer, before the RF
    /// fence. The coordinator rolls back shared transactions after every
    /// participating link has canceled.
    ///
    /// # Errors
    /// Stale announcement, original context closed or switch already reserved.
    pub fn cancel<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        now: u64,
    ) -> Result<Switch<C, T>> {
        self.target(link)?;
        self.binding.validate(registry, rf, link, now)?;
        link.cancel_announcement().map_err(owners::ap_error)
    }

    /// Close the link on any irreversible or uncertain switch failure.
    /// Retain both template/channel owners through physical recovery.
    ///
    /// # Errors
    /// Stale announcement or inactive transition.
    pub fn fault<C: Borrow<Grant>, T>(self, link: &mut ApLink<C, T>) -> Result<()> {
        self.target(link)?;
        link.fault_announcement(self.announcement)
            .map_err(owners::ap_error)
    }
}
