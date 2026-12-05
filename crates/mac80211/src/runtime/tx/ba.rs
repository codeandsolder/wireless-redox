// SPDX-License-Identifier: GPL-2.0-only
//! Compose TX BA effects with the same original scheduler queues.
//!
//! One peer/TID owns the agreement and sequence domain across every link,
//! including separate control-port FIFOs. Driver management work is
//! executed outside the gate, then acknowledged using its exact identity.

use super::{Error, Packet, Peer, Radio, Route};
pub use crate::tx_scheduler::BaDomain;
use crate::{
    mlme,
    tx_ba::{self, Capabilities, Delba, Effect, SessionId, StartResult, StopMode, TxDisposition},
    tx_scheduler::{self as scheduler, OwnerSlot, PacketSlot, QueueSlot, Traffic},
};
use core::ops::DerefMut;
use wireless_ieee80211::{
    block_ack::{AddResponse, Delete},
    sequence::Sequence,
};

/// An event for the existing peer/TID native BA owner.
#[derive(Clone, Copy, Debug)]
pub enum Event<'a> {
    /// Actual joined start fence and next unassigned sequence.
    StartFenced(SessionId, Sequence),
    /// Original driver's initial start result and actual sequence.
    DriverStarted(SessionId, StartResult, Sequence),
    /// Original driver's asynchronous readiness.
    DriverReady(SessionId),
    /// Admitted peer response, routed by the original link and agreement.
    Response(SessionId, AddResponse<'a>),
    /// Actual driver agreement programming result.
    DriverEnabled(SessionId, bool),
    /// Admitted recipient DELBA for this exact session.
    PeerDelete(SessionId, Delete<'a>),
    /// Timer callback for the exact session.
    Expire(SessionId),
    /// Request stop, with destruction escalation when required.
    Stop(tx_ba::StopReason),
    /// Actual joined data and setup producers.
    StopFenced(SessionId),
    /// Actual driver retirement of the exact requested stop mode.
    DriverStopped(SessionId, StopMode),
    /// Measured activity of a transmitted aggregate.
    Activity(SessionId),
    /// DELBA accepted by the independent management producer. A rejected
    /// enqueue is not acceptance and must leave this effect pending.
    DelbaAccepted(SessionId),
}

/// Work outside the shared state lock. A pending DELBA is never represented
/// as an already resumed data queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "execute or retain the actual BA work"]
pub enum Work {
    /// Existing native BA effect, after its scheduler gate was applied.
    Native(Effect),
    /// Send this exact DELBA on the independent management producer before
    /// reporting acceptance. The data and control-port TID queues remain held.
    SendDelba(SessionId, Delba),
}

impl<P, O, Q, S> Radio<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<Packet<P>>]>,
{
    /// Register the actual qualified driver/peer agreement owner once for
    /// this peer/TID. All link and control-port queues share its gate.
    ///
    /// # Errors
    /// Foreign route, duplicate owner, invalid TID or outstanding producers.
    pub fn register_ba(&mut self, route: Route, caps: Capabilities) -> Result<BaDomain, Error> {
        self.check_route(route)?;
        self.scheduler
            .register_ba(route.queue(), caps)
            .map_err(Into::into)
    }

    /// Find a registered agreement domain through any original live FIFO.
    /// # Errors
    /// Stale queue or unregistered domain.
    pub fn ba_domain(&self, route: Route) -> Result<BaDomain, Error> {
        self.check_route(route)?;
        self.scheduler.ba_domain(route.queue()).map_err(Into::into)
    }

    /// Enumerate agreements even after every link FIFO has retired.
    /// # Errors
    /// Stale peer.
    pub fn ba_domains<K>(
        &self,
        peer: &Peer<K>,
    ) -> Result<impl Iterator<Item = BaDomain> + '_, Error> {
        self.scheduler.ba_domains(peer.owner()).map_err(Into::into)
    }

    /// Start host BA under the actual peer authorization and key state.
    ///
    /// # Errors
    /// Foreign route, unauthorized peer, existing/unsupported agreement or
    /// unaccepted prior management work.
    pub fn begin_ba<K>(
        &mut self,
        peer: &Peer<K>,
        station: &mlme::Station,
        route: Route,
        timeout_tu: u16,
        now_ms: u64,
    ) -> Result<Work, Error> {
        self.check_route(route)?;
        if !matches!(route.traffic(), Traffic::Data(_)) {
            return Err(Error::Protocol);
        }
        peer.admit(station, route)?;
        let domain = self.scheduler.ba_domain(route.queue())?;
        let (state, tokens) = self.scheduler.ba_begin(domain)?;
        if state.delba.is_some() {
            return Err(Error::Queue(scheduler::Error::Busy));
        }
        let effect = state
            .session
            .begin(true, timeout_tu, now_ms, tokens)
            .map_err(Error::Ba)?;
        self.apply_ba(domain, effect, None, now_ms)
    }

    /// Current exact session or pending management handoff. No dialog token
    /// or numeric station index is sufficient to reconstruct this identity.
    ///
    /// # Errors
    /// Foreign route or unregistered owner.
    pub fn ba_current(&self, domain: BaDomain) -> Result<Option<SessionId>, Error> {
        let ba = self.scheduler.ba(domain)?;
        Ok(ba.delba.map(|(id, _)| id).or_else(|| ba.session.current()))
    }

    /// Exact timer deadline, in milliseconds.
    ///
    /// # Errors
    /// Foreign route or unregistered owner.
    pub fn ba_deadline(&self, domain: BaDomain) -> Result<Option<(SessionId, u64)>, Error> {
        Ok(self.scheduler.ba(domain)?.session.deadline())
    }

    /// Retry an unaccepted DELBA without advancing or reopening the TID.
    ///
    /// # Errors
    /// Foreign route or unregistered owner.
    pub fn ba_pending_delba(&self, domain: BaDomain) -> Result<Option<Work>, Error> {
        Ok(self
            .scheduler
            .ba(domain)?
            .delba
            .map(|(id, body)| Work::SendDelba(id, body)))
    }

    /// Current agreement eligibility; the driver still qualifies each MPDU.
    ///
    /// # Errors
    /// Foreign route.
    pub fn aggregation(&self, route: Route) -> Result<TxDisposition, Error> {
        self.check_route(route)?;
        self.scheduler
            .ba_disposition(route.queue())
            .map_err(Into::into)
    }

    /// Apply actual driver, timer and admitted management events in order.
    /// A fence callback must also have joined the driver's management/setup
    /// work; the scheduler independently verifies all selected and physical
    /// packet owners in the exact sequence domain have retired.
    ///
    /// # Errors
    /// Foreign or stale event, unresolved fence or native BA rejection.
    pub fn ba_event(
        &mut self,
        domain: BaDomain,
        event: Event<'_>,
        now_ms: u64,
    ) -> Result<Work, Error> {
        if matches!(
            event,
            Event::StartFenced(..) | Event::StopFenced(_) | Event::DriverStopped(..)
        ) {
            self.scheduler.ba_fenced(domain)?;
        }
        let state = self.scheduler.ba_mut(domain)?;
        if let Some((id, _)) = state.delba {
            match event {
                Event::DelbaAccepted(actual) if actual == id => {
                    state.delba = None;
                    self.scheduler
                        .ba_gate(domain, false, false, now_ms.wrapping_mul(1000))?;
                    return Ok(Work::Native(Effect::Resume(None)));
                }
                Event::Stop(tx_ba::StopReason::Destroy) => state.delba = None,
                _ => return Err(Error::Stale),
            }
        } else if matches!(event, Event::DelbaAccepted(_)) {
            return Err(Error::Stale);
        }
        let session = &mut state.session;
        let prior = session.current();
        let effect = match event {
            Event::StartFenced(id, sequence) => session.start_fenced(id, sequence, now_ms),
            Event::DriverStarted(id, result, sequence) => {
                session.driver_started(id, result, sequence, now_ms)
            }
            Event::DriverReady(id) => session.driver_ready(id, now_ms),
            Event::Response(id, response) => session.response(id, response, now_ms),
            Event::DriverEnabled(id, accepted) => session.driver_enabled(id, accepted, now_ms),
            Event::PeerDelete(id, body) => session.peer_delete(id, body),
            Event::Expire(id) => Ok(session.expire(id, now_ms)),
            Event::Stop(reason) => Ok(session.stop(reason)),
            Event::StopFenced(id) => session.stop_fenced(id),
            Event::DriverStopped(id, mode) => session.driver_stopped(id, mode),
            Event::Activity(id) => session.activity(id, now_ms).map(|()| Effect::None),
            Event::DelbaAccepted(_) => return Err(Error::Stale),
        }
        .map_err(Error::Ba)?;
        self.apply_ba(domain, effect, prior, now_ms)
    }

    fn apply_ba(
        &mut self,
        domain: BaDomain,
        effect: Effect,
        prior: Option<SessionId>,
        now_ms: u64,
    ) -> Result<Work, Error> {
        let scheduler_time = now_ms.wrapping_mul(1000);
        match effect {
            Effect::FenceStart(_) | Effect::FenceStop(_) => {
                self.scheduler
                    .ba_gate(domain, true, false, scheduler_time)?;
            }
            Effect::Operational | Effect::Resume(None) => {
                self.scheduler
                    .ba_gate(domain, false, false, scheduler_time)?;
            }
            Effect::Closed => self.scheduler.ba_gate(domain, true, true, scheduler_time)?,
            Effect::Resume(Some(body)) => {
                let id = prior.ok_or(Error::Stale)?;
                self.scheduler.ba_mut(domain)?.delba = Some((id, body));
                return Ok(Work::SendDelba(id, body));
            }
            _ => (),
        }
        Ok(Work::Native(effect))
    }
}
