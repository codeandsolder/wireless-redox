// SPDX-License-Identifier: GPL-2.0-only
//! Bind the actual AP lifecycle to the live inventory and RF authority.
//!
//! The platform serializes these gates through physical producer update.
//! A copied grant never authorizes TX. Stop/retirement must remain possible
//! after permission revocation; those paths do not authorize any emission.

mod request;
mod start;
mod switch;

pub use request::{Command, Request};

pub use start::StartBinding;

pub use switch::{Change, ProposedSwitch, SwitchBinding};

use core::{borrow::Borrow, num::NonZeroU64};
use wireless_mac80211::ap::{
    BeaconTicket,
    buffer::{OwnerSlot, PacketSlot, Pool, Storage},
    lifecycle::{
        AccessPoint, ApLink, Configuration, LinkIdentity, Operation, Outcome, Retained, Role,
        Ticket,
    },
    power_save::{GroupQueue, GroupReceipt, GroupTicket, ServiceTicket, Station},
};

use crate::{
    dispatch::{self, Error, LinkTarget, Result, Socket, Target, owners},
    inventory::{
        Activation, ChannelConfig, LinkId, LinkNumber, ProfileSource, Registry, capability,
    },
    regulatory::{self as rf, Grant, PolicyProvider},
    runtime::station::channel_use,
};

/// Exact AP link registration within an operational inventory activation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    activation: Activation,
    inventory: LinkId,
    native: LinkIdentity,
}

impl Binding {
    /// Bind the native link to the exact live inventory link.
    ///
    /// # Errors
    /// Stale activation, foreign or mismatched link, non-AP/GO role.
    pub fn new<P: ProfileSource, C, T>(
        registry: &Registry<'_, P>,
        socket: Socket,
        target: Target,
        selection: LinkTarget,
        link: &ApLink<C, T>,
    ) -> Result<Self> {
        let activation = owners::link(registry, socket, target, selection)?;
        let inventory = match selection {
            LinkTarget::Legacy => registry.resolve_link(target.id(), LinkNumber::Legacy)?,
            LinkTarget::Mld(id) => id,
        };
        let role = match target.interface.spec.role {
            capability::Role::Ap => Role::Ap,
            capability::Role::P2pGo => Role::GroupOwner,
            _ => return Err(Error::UNSUPPORTED),
        };
        let native = link.identity();
        if role != link.role()
            || native.interface() != target.id().wire()
            || native.link().get() != selection.number()
        {
            return Err(Error::STALE);
        }
        Ok(Self {
            activation,
            inventory,
            native,
        })
    }

    /// Original interface activation, independent of registration reuse.
    #[must_use = "match the original active interface"]
    pub const fn activation(self) -> Activation {
        self.activation
    }

    /// Original inventory link, retained through stop and producer drainage.
    #[must_use = "retain the original inventory owner"]
    pub const fn inventory(self) -> LinkId {
        self.inventory
    }

    /// Exact AP lifecycle identity, independent of numeric link reuse.
    #[must_use = "route callbacks to the original AP link"]
    pub const fn native(self) -> LinkIdentity {
        self.native
    }

    fn check_native<C, T>(self, link: &ApLink<C, T>) -> Result<()> {
        if self.native != link.identity() {
            return Err(Error::STALE);
        }
        Ok(())
    }

    fn check_radio<P: ProfileSource>(
        self,
        registry: &Registry<'_, P>,
        grant: &Grant,
    ) -> Result<()> {
        if registry.running(self.activation.interface())? != self.activation
            || registry.live_link(self.inventory)?.radio != grant.context.id.radio()
        {
            return Err(Error::STALE);
        }
        Ok(())
    }

    fn check_rf<'a, R: PolicyProvider>(
        rf: &'a mut rf::Owner<'_, R>,
        grant: &Grant,
        now_ms: u64,
    ) -> Result<&'a Grant> {
        if !matches!(grant.request.operation, rf::Operation::Initiate(_)) {
            return Err(Error::PERMISSION);
        }
        let live = rf
            .validate(grant.ticket, true, now_ms)
            .map_err(owners::regulatory_error)?;
        if !live.extends(grant) {
            return Err(Error::STALE);
        }
        Ok(live)
    }

    fn check_grant<'a, P: ProfileSource, R: PolicyProvider>(
        self,
        registry: &Registry<'_, P>,
        rf: &'a mut rf::Owner<'_, R>,
        grant: &Grant,
        now_ms: u64,
    ) -> Result<&'a Grant> {
        self.check_radio(registry, grant)?;
        if registry.live_link(self.inventory)?.channel != Some(channel_use(grant)) {
            return Err(Error::STALE);
        }
        Self::check_rf(rf, grant, now_ms)
    }

    /// Reserve start against a live initiating RF grant and prepare the
    /// original inventory channel change. No new channel is visible yet.
    ///
    /// # Errors
    /// Wrong activation, link, channel, interval, DTIM or regulatory grant.
    /// Returns the original configuration intact on failure.
    pub fn start<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &mut Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        request: &dispatch::ap::Start<'_>,
        config: Configuration<C, T>,
        now_ms: u64,
    ) -> core::result::Result<StartBinding, (Error, Configuration<C, T>)> {
        let checked = (|| {
            self.check_native(link)?;
            if request.target.activation != Some(self.activation)
                || request.target.id() != self.activation.interface()
                || request.link.number() != self.native.link().get()
                || matches!(request.link, LinkTarget::Mld(id) if id != self.inventory)
            {
                return Err(Error::STALE);
            }
            self.check_radio(registry, config.channel.borrow())?;
            Self::check_rf(rf, config.channel.borrow(), now_ms)?;
            Ok(())
        })();
        if let Err(error) = checked {
            return Err((error, config));
        }

        let change = match registry.begin_change(self.activation.interface().wiphy()) {
            Ok(change) => change,
            Err(error) => return Err((error.into(), config)),
        };
        let staged = registry
            .stage_change(
                change,
                self.inventory,
                ChannelConfig {
                    channel: Some(channel_use(config.channel.borrow())),
                    beacon_interval: Some(request.interval),
                },
            )
            .and_then(|()| registry.prepare_change(change));
        if let Err(error) = staged {
            let error = registry
                .rollback_change_restored(change)
                .err()
                .unwrap_or(error);
            return Err((error.into(), config));
        }
        match owners::start_ap(link, request, config) {
            Ok(ticket) => Ok(StartBinding {
                binding: self,
                change,
                ticket,
            }),
            Err((error, config)) => {
                let error = registry
                    .rollback_change_restored(change)
                    .err()
                    .map_or(error, Error::from);
                Err((error, config))
            }
        }
    }

    /// Current qualified active RF grant, including DFS monitoring.
    ///
    /// # Errors
    /// Foreign or retired link/activation, missing active configuration, or
    /// expired/revoked RF authority.
    pub fn validate<'a, P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &'a mut rf::Owner<'_, R>,
        link: &ApLink<C, T>,
        now_ms: u64,
    ) -> Result<&'a Grant> {
        self.check_native(link)?;
        if link.phase() == wireless_mac80211::ap::lifecycle::Phase::Starting {
            return Err(Error::BUSY);
        }
        let grant = link.active().ok_or(Error::NO_LINK)?.channel.borrow();
        self.check_grant(registry, rf, grant, now_ms)
    }

    /// Renew the original AP RF owner without replacing templates or changing
    /// the beacon clock. Only expiry extensions of identical hardware
    /// configuration are permitted; callers must reschedule actual producer
    /// expiry fences under the same serialization.
    ///
    /// # Errors
    /// Stale, revoked, expired or changed RF owner, invalid expiry or closed
    /// link activation.
    pub fn renew<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &ApLink<C, T>,
        expires_ms: u64,
        now_ms: u64,
    ) -> Result<Grant> {
        let ticket = self.validate(registry, rf, link, now_ms)?.ticket;
        rf.renew(ticket, expires_ms, now_ms)
            .copied()
            .map_err(owners::regulatory_error)
    }

    /// Arm update/stop immediately before physical producer visibility.
    ///
    /// A stop only closes or fences producers; it cannot emit any frame.
    /// Start and CSA require their respective prepared inventory transactions.
    ///
    /// # Errors
    /// Stale ticket, invalid lifecycle state, unqualified active grant or
    /// a switch requiring a distinct channel transaction.
    pub fn publish<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        ticket: Ticket,
        now_ms: u64,
    ) -> Result<()> {
        self.check_native(link)?;
        if ticket.link() != self.native {
            return Err(Error::STALE);
        }
        match ticket.operation() {
            Operation::Update => {
                self.validate(registry, rf, link, now_ms)?;
            }
            Operation::Stop => {}
            Operation::Start | Operation::Switch => return Err(Error::UNSUPPORTED),
        }
        link.publish(ticket).map_err(owners::ap_error)
    }

    /// Complete the exact published stop after all physical and host
    /// producers have drained. Release the live inventory channel without
    /// deleting the original interface/link registration. A revoked grant
    /// does not prevent stop; its original owner is returned for RF retirement.
    ///
    /// # Errors
    /// Stale activation, pending change on this link, or MAC retirement error.
    pub fn complete_stop<P: ProfileSource, C: Borrow<Grant>, T>(
        self,
        registry: &mut Registry<'_, P>,
        link: &mut ApLink<C, T>,
        ticket: Ticket,
    ) -> Result<Retained<C, T>> {
        self.check_native(link)?;
        if ticket.operation() != Operation::Stop || link.pending_operation() != Some((ticket, true))
        {
            return Err(Error::STALE);
        }
        let grant = link.active().ok_or(Error::NO_LINK)?.channel.borrow();
        if registry.running(self.activation.interface())? != self.activation {
            return Err(Error::STALE);
        }
        let current = registry.live_link(self.inventory)?;
        registry.release_channel_drained(
            self.inventory,
            ChannelConfig {
                channel: Some(channel_use(grant)),
                beacon_interval: current.beacon_interval,
            },
            || {
                link.complete(ticket, Outcome::Applied)
                    .map_err(owners::ap_error)
            },
        )
    }

    /// Arm an already reserved beacon with its actual active RF grant.
    ///
    /// # Errors
    /// Revoked grant, closed link, invalid or foreign beacon ticket.
    pub fn publish_beacon<P: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        ticket: BeaconTicket,
        now_ms: u64,
    ) -> Result<()> {
        self.validate(registry, rf, link, now_ms)?;
        link.clock_mut()
            .ok_or(Error::NO_LINK)?
            .publish(ticket)
            .map_err(owners::ap_error)
    }

    /// Arm host group delivery only within a live advertised DTIM.
    ///
    /// Apply the returned `MoreData` bit and retain the non-copyable terminal
    /// receipt with the original packet. Keep serialization through actual
    /// physical producer update and commit/rollback.
    ///
    /// # Errors
    /// Revoked RF, ordinary data admission closed, stale DTIM or reservation.
    pub fn arm_group<P, I: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, I>,
        rf: &mut rf::Owner<'_, R>,
        link: &mut ApLink<C, T>,
        delivery: (
            &mut GroupQueue,
            &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ),
        ticket: GroupTicket,
        now_ms: u64,
    ) -> Result<(GroupReceipt, bool)> {
        self.validate(registry, rf, link, now_ms)?;
        if !link.data_allowed() {
            return Err(Error::BUSY);
        }
        let (group, pool) = delivery;
        group
            .arm(pool, link.clock_mut().ok_or(Error::NO_LINK)?, ticket)
            .map_err(owners::ap_error)
    }
    /// Arm one complete host service response on the original live AP link.
    ///
    /// The caller stages every packet and terminal Null before arming.
    /// The original association is checked against the shared TIM owner.
    /// A changed service policy leaves the batch reserved for cancellation.
    ///
    /// # Errors
    /// Foreign association, revoked RF, closed link, stale or changed service.
    pub fn arm_service<P, I: ProfileSource, R: PolicyProvider, C: Borrow<Grant>, T>(
        self,
        registry: &Registry<'_, I>,
        rf: &mut rf::Owner<'_, R>,
        ap: &AccessPoint<
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        service: (
            &mut Station,
            &Pool<P, impl Storage<OwnerSlot>, impl Storage<PacketSlot<P>>>,
        ),
        ticket: ServiceTicket,
        now_ms: u64,
    ) -> Result<()> {
        let link = ap.link(self.native).map_err(owners::ap_error)?;
        self.validate(registry, rf, link, now_ms)?;
        if !link.data_allowed() {
            return Err(Error::BUSY);
        }
        let (station, pool) = service;
        ap.validate_association(station.association())
            .map_err(owners::ap_error)?;
        station.arm_service(pool, ticket).map_err(owners::ap_error)
    }
}
