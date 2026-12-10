// SPDX-License-Identifier: GPL-2.0-only
//! Original WMI ingress and immutable AP template staging for device MU-EDCA.
//! The existing AP lifecycle owns beacon publication. The frontend must
//! qualify exclusive firmware control, fence original producers and join
//! actual physical application before confirming a MU-EDCA generation.

use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_ath12k::{
    ap_control::TemplateSource,
    htc_ingress::Event,
    mu_edca_feedback::{self as feedback, Candidate, Observation, Origin, Source},
    transport::{BootIdentity, RadioReady},
    vdev::Snapshot,
};
use wireless_cfg80211::{inventory::capability::Role, runtime::ap::Binding};
use wireless_mac80211::{
    ap::lifecycle::{ApLink, LinkIdentity, Phase, Ticket},
    mu_edca::{Outcome, ap},
    telemetry::Stamp,
};

use super::super::{ap_control::TemplateBytes, data_vdev, streaming::CpuPacket};

/// Establish only from the original acknowledged radio, after the physical
/// owner qualified device-managed MU-EDCA and joined old producers.
pub(crate) fn source(ready: RadioReady, at: Stamp) -> Source {
    Source::new(ready.radio(), ready.plan().endpoint(), at)
}

/// Original callback metadata and CPU-owned packet. No new clock read,
/// HIF lock, allocation or transport re-resolution occurs here.
pub(crate) struct Delivery<'a> {
    pub(crate) boot: BootIdentity,
    pub(crate) event: Event,
    pub(crate) packet: &'a CpuPacket,
    pub(crate) at: Stamp,
}

pub(crate) fn capture<'a>(
    source: &mut Source,
    delivery: Delivery<'_>,
    candidates: impl IntoIterator<Item = Candidate<'a>>,
    emit: impl FnMut(Observation),
) -> core::result::Result<bool, feedback::Error> {
    let Event::Service {
        endpoint,
        service,
        payload,
        ..
    } = delivery.event
    else {
        return Ok(false);
    };
    if !service.credit_flow() {
        return Ok(false);
    }
    let bytes = payload
        .bytes(delivery.packet.bytes())
        .ok_or(feedback::Error::Message)?;
    source.capture(
        Origin {
            boot: delivery.boot,
            endpoint,
            service,
            at: delivery.at,
        },
        bytes,
        candidates,
        emit,
    )
}

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Feedback(feedback::Error),
    Ap(wireless_mac80211::ap::Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

impl From<feedback::Error> for Failure {
    fn from(error: feedback::Error) -> Self {
        Self::Feedback(error)
    }
}

impl From<wireless_mac80211::ap::Error> for Failure {
    fn from(error: wireless_mac80211::ap::Error) -> Self {
        Self::Ap(error)
    }
}

/// One existing AP link's exclusive firmware proposal authority. The
/// original inventory/physical registration ties it to the shared AP
/// lifetime, not a second parameter or beacon owner.
pub(crate) struct Link {
    native: LinkIdentity,
    owner: feedback::Owner,
}

/// One original pending MU generation joined to the original AP update
/// ticket. Neither reservation nor CE publication is physical acceptance.
#[must_use = "retire the original AP and MU publication together"]
pub(crate) struct Update {
    publication: ap::Publication,
    ticket: Ticket,
}

impl Update {
    pub(crate) const fn publication(&self) -> ap::Publication {
        self.publication
    }

    pub(crate) const fn ticket(&self) -> Ticket {
        self.ticket
    }
}

impl Link {
    pub(crate) fn new<C>(
        binding: feedback::Binding,
        registration: Binding,
        provision: data_vdev::Binding,
        link: &ApLink<C, TemplateBytes>,
        config: ap::Config,
        at: Stamp,
    ) -> core::result::Result<Self, Failure> {
        if registration.native() != link.identity()
            || registration.inventory() != provision.link()
            || provision.role() != Role::Ap
            || binding.vif != provision.target()
        {
            return Err(feedback::Error::Stale.into());
        }
        Ok(Self {
            native: link.identity(),
            owner: feedback::Owner::new(binding, config, at)?,
        })
    }

    /// Original exclusive authority; used for initial baseline and for
    /// actual joined physical receipts. Do not construct another owner.
    pub(crate) fn authority(&mut self) -> &mut feedback::Owner {
        &mut self.owner
    }

    /// Snapshot eligibility synchronously under existing AP serialization.
    /// The caller must not acquire the HIF or process locks in a callback.
    pub(crate) fn candidate<'a, C>(
        &'a self,
        link: &ApLink<C, TemplateBytes>,
        snapshot: &'a Snapshot,
    ) -> Option<Candidate<'a>> {
        if link.identity() != self.native || link.phase() != Phase::Running {
            return None;
        }
        Some(Candidate {
            owner: &self.owner,
            vif: snapshot,
        })
    }

    /// Reserve a private immutable replacement in the existing AP owner.
    /// A failed allocation, staging or AP reservation rejects the still
    /// unpublished MU transaction without advancing its wire update count.
    /// The caller uses the existing AP control transaction for this ticket.
    pub(crate) fn reserve<C>(
        &mut self,
        link: &mut ApLink<C, TemplateBytes>,
        observation: Observation,
        now: Stamp,
        age: NonZeroU64,
    ) -> core::result::Result<Option<Update>, Failure> {
        if link.identity() != self.native || link.phase() != Phase::Running {
            return Err(feedback::Error::Stale.into());
        }
        let (base, _) = self.owner.confirmed().ok_or(feedback::Error::Stale)?;
        let frame = link
            .active()
            .ok_or(feedback::Error::Stale)?
            .template
            .beacon()?;
        if let Err(error) = feedback::Owner::check_template(base, frame) {
            self.owner.close();
            return Err(error.into());
        }
        let Some(publication) = self.owner.begin(observation, now, age)? else {
            return Ok(None);
        };
        let replacement = TemplateBytes::copy_with(frame, |head, tail| {
            self.owner.stage_beacon(publication, now, head, tail)?;
            Ok::<(), Failure>(())
        });
        let result = replacement.and_then(|replacement| {
            let ticket = link.update(replacement).map_err(|(error, _)| error)?;
            Ok(Update { publication, ticket })
        });
        match result {
            Ok(update) => Ok(Some(update)),
            Err(error) => {
                self.owner.finish(publication, Outcome::Rejected, now)?;
                Err(error)
            }
        }
    }

    /// Check the exact joined MU reservation immediately before the existing
    /// AP owner's visibility boundary. A WMI command or unsequenced beacon
    /// status is not a physical application receipt.
    pub(crate) fn validate<C>(
        &mut self,
        link: &ApLink<C, TemplateBytes>,
        update: &Update,
        at: Stamp,
    ) -> core::result::Result<(), Failure> {
        if link.identity() != self.native
            || link.pending_operation() != Some((update.ticket, false))
        {
            return Err(feedback::Error::Stale.into());
        }
        self.owner.validate(update.publication, at)?;
        Ok(())
    }

    /// Join the terminal result after the original AP ticket has retired.
    /// Applied is permitted only with actual template visibility and
    /// physical parameter application; the caller owns that proof.
    pub(crate) fn finish<C>(
        &mut self,
        link: &ApLink<C, TemplateBytes>,
        update: &Update,
        ticket: Ticket,
        outcome: Outcome,
        at: Stamp,
    ) -> core::result::Result<(), Failure> {
        if link.identity() != self.native
            || ticket != update.ticket
            || link.pending_operation().is_some()
            || (outcome != Outcome::Unknown && link.phase() != Phase::Running)
        {
            return Err(feedback::Error::Stale.into());
        }
        if outcome != Outcome::Unknown {
            let frame = link
                .active()
                .ok_or(feedback::Error::Stale)?
                .template
                .beacon()?;
            if let Err(error) = self.owner.check_outcome(update.publication, outcome, frame) {
                self.owner
                    .finish(update.publication, Outcome::Unknown, at)?;
                return Err(error.into());
            }
        }
        self.owner.finish(update.publication, outcome, at)?;
        Ok(())
    }
}
