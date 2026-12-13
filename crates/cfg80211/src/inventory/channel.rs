// SPDX-License-Identifier: GPL-2.0-only
//! Transactional multi-link channel/beacon reconfiguration.
//!
//! The regulatory owner, not this registry, validates the RF grants and
//! fences the actual producers. A prepared transaction retains both the old
//! and new capacity by preventing new admissions until commit or rollback.

use core::num::NonZeroU64;

use super::{Activation, ChannelUse, Error, LinkId, LinkSpec, ProfileSource, Registry, WiphyId};

/// Replacement channel and beacon interval; radio and link identity remain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelConfig {
    /// Qualified channel context (none releases the channel after drain).
    pub channel: Option<ChannelUse>,
    /// Beacon interval in TU, if applicable.
    pub beacon_interval: Option<u16>,
}

/// Exact multi-link reconfiguration transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChangeTicket {
    wiphy: WiphyId,
    serial: NonZeroU64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Changing {
    ticket: ChangeTicket,
    prepared: bool,
    staged: usize,
}

impl<P: ProfileSource> Registry<'_, P> {
    /// Reserve one atomic channel/beacon configuration transaction per wiphy.
    /// No new activation or link reservation may steal either configuration.
    /// # Errors
    /// Stale, closed, moving or already reconfiguring wiphy.
    pub fn begin_change(&mut self, wiphy: WiphyId) -> Result<ChangeTicket, Error> {
        if self.open_wiphy(wiphy)?.changing.is_some() {
            return Err(Error::Busy);
        }
        let index = self.wi(wiphy)?;
        let ticket = ChangeTicket {
            wiphy,
            serial: self.generations.serial()?,
        };
        self.wiphys[index].as_mut().ok_or(Error::Stale)?.changing = Some(Changing {
            ticket,
            prepared: false,
            staged: 0,
        });
        Ok(ticket)
    }

    fn changing(&self, ticket: ChangeTicket) -> Result<Changing, Error> {
        self.open_wiphy(ticket.wiphy)?
            .changing
            .filter(|c| c.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// Stage a replacement without altering the published view.
    /// # Errors
    /// Stale, already prepared, foreign link, closed owner or invalid geometry.
    pub fn stage_change(
        &mut self,
        ticket: ChangeTicket,
        link: LinkId,
        config: ChannelConfig,
    ) -> Result<(), Error> {
        let changing = self.changing(ticket)?;
        if changing.prepared || link.interface.wiphy != ticket.wiphy {
            return Err(Error::State);
        }
        let original = self.live_link(link)?;
        self.check_link_spec(
            self.open_interface(link.interface)?,
            LinkSpec {
                channel: config.channel,
                beacon_interval: config.beacon_interval,
                ..original
            },
        )?;
        let n = self.li(link)?;
        let wi = self.wi(ticket.wiphy)?;
        let l = self.links[n].as_mut().ok_or(Error::Stale)?;
        if l.staged.is_none() {
            let w = self.wiphys[wi].as_mut().ok_or(Error::Stale)?;
            let c = w.changing.as_mut().ok_or(Error::Stale)?;
            c.staged = c.staged.checked_add(1).ok_or(Error::Storage)?;
        }
        l.staged = Some(config);
        Ok(())
    }

    fn validate_targets(&self, ticket: ChangeTicket, changing: Changing) -> Result<(), Error> {
        let mut count = 0;
        for l in self
            .links
            .iter()
            .flatten()
            .filter(|l| l.id.interface.wiphy == ticket.wiphy && l.staged.is_some())
        {
            self.live_link(l.id)?;
            count += 1;
        }
        if count == 0 || count != changing.staged {
            return Err(Error::State);
        }
        Ok(())
    }

    /// Check the entire projected configuration, then authorize the adapter
    /// to perform the external channel changes. No partial config is visible.
    /// # Errors
    /// Stale, empty, changed or invalid concurrent configuration.
    pub fn prepare_change(&mut self, ticket: ChangeTicket) -> Result<(), Error> {
        let changing = self.changing(ticket)?;
        if changing.prepared {
            return Err(Error::State);
        }
        self.validate_targets(ticket, changing)?;
        self.check_usage(ticket.wiphy, true)?;
        let n = self.wi(ticket.wiphy)?;
        self.wiphys[n]
            .as_mut()
            .ok_or(Error::Stale)?
            .changing
            .as_mut()
            .ok_or(Error::Stale)?
            .prepared = true;
        Ok(())
    }

    /// Inspect the staged configuration only for the exact prepared transaction.
    /// # Errors
    /// Stale, unprepared, or a link outside the transaction.
    pub fn prepared_change(
        &self,
        ticket: ChangeTicket,
        link: LinkId,
    ) -> Result<ChannelConfig, Error> {
        if !self.changing(ticket)?.prepared || link.interface.wiphy != ticket.wiphy {
            return Err(Error::State);
        }
        self.live_link(link)?;
        self.links[self.li(link)?]
            .as_ref()
            .and_then(|l| l.staged)
            .ok_or(Error::Stale)
    }

    /// Publish all replacements after external acknowledgements and after
    /// obsolete RF grants/producers have been drained.
    /// # Errors
    /// Stale or unprepared transaction, or a target closed while unlocked.
    pub fn commit_change(&mut self, ticket: ChangeTicket) -> Result<(), Error> {
        self.commit_change_with(ticket, || Ok(()))
    }

    /// Join the original owner's completion and publish its prepared
    /// replacement in one serialized transaction. A rejected completion
    /// leaves the prepared capacity and published inventory intact.
    pub(crate) fn commit_change_with<T, E: From<Error>>(
        &mut self,
        ticket: ChangeTicket,
        complete: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let changing = self.changing(ticket)?;
        if !changing.prepared {
            return Err(Error::State.into());
        }
        self.validate_targets(ticket, changing)?;
        self.check_usage(ticket.wiphy, true)?;
        let n = self.wi(ticket.wiphy)?;
        let wiphy = self.wiphys[n].as_mut().ok_or(Error::Stale)?;
        let result = complete()?;
        for l in self
            .links
            .iter_mut()
            .flatten()
            .filter(|l| l.id.interface.wiphy == ticket.wiphy)
        {
            if let Some(config) = l.staged.take() {
                l.spec.channel = config.channel;
                l.spec.beacon_interval = config.beacon_interval;
            }
        }
        wiphy.changing = None;
        self.discovery_changed();
        Ok(result)
    }

    /// Cancel an unprepared transaction, or a prepared transaction after
    /// every external change has been rolled back and replacement grants drained.
    /// # Errors
    /// Stale or closed transaction.
    pub fn rollback_change_restored(&mut self, ticket: ChangeTicket) -> Result<(), Error> {
        // A close can race an external hardware operation. The original
        // transaction still owns its staged resources after lookup closes.
        self.wiphy(ticket.wiphy)?
            .changing
            .filter(|change| change.ticket == ticket)
            .ok_or(Error::Stale)?;
        let n = self.wi(ticket.wiphy)?;
        for l in self
            .links
            .iter_mut()
            .flatten()
            .filter(|l| l.id.interface.wiphy == ticket.wiphy)
        {
            l.staged = None;
        }
        self.wiphys[n].as_mut().ok_or(Error::Stale)?.changing = None;
        Ok(())
    }

    /// Return the original published channel reservation after all its RF
    /// and hardware producers have drained. A disconnect can leave the
    /// interface running, or race interface/wiphy shutdown. Both retain
    /// the exact link lifetime until this join. Do not clear a replacement
    /// context or mutate an unrelated projected channel transaction.
    ///
    /// # Errors
    /// Stale link/configuration or a concurrent channel transaction.
    pub fn release_channel_drained<T, E: From<Error>>(
        &mut self,
        link: LinkId,
        expected: ChannelConfig,
        retire: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        if self.wiphy(link.interface.wiphy)?.changing.is_some() {
            return Err(Error::Busy.into());
        }
        let index = self.li(link)?;
        let original = self.links[index].as_mut().ok_or(Error::Stale)?;
        if original.staged.is_some()
            || original.spec.channel != expected.channel
            || original.spec.beacon_interval != expected.beacon_interval
            || expected.channel.is_none()
        {
            return Err(Error::Stale.into());
        }
        let retired = retire()?;
        original.spec.channel = None;
        original.spec.beacon_interval = None;
        self.discovery_changed();
        Ok(retired)
    }

    /// Fence a failed transaction if the adapter cannot restore the original
    /// hardware state. Recovery must drain both configurations before retirement.
    /// # Errors
    /// Stale or closed transaction.
    pub fn fence_failed_change(&mut self, ticket: ChangeTicket) -> Result<(), Error> {
        self.changing(ticket)?;
        self.close_wiphy(ticket.wiphy)
    }
}
