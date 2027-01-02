// SPDX-License-Identifier: GPL-2.0-only
//! Single-link MT7925 TX Block Ack. mac80211 owns the agreement and the
//! original TID queues. This adapter retains one driver effect until its
//! management submission or firmware acknowledgement actually joins.

use super::*;
use wireless_ieee80211::{qos::Tid, sequence::Sequence};
use wireless_mac80211::{
    runtime::tx::ba::{BaDomain, Event, SequenceEvidence, Work},
    tx_ba::{Agreement, Effect, SessionId, StartResult, StopReason, TxDisposition},
    tx_scheduler::Traffic,
};
use wireless_mt7925::control::{BaDirection, BaLink, BlockAck};

type Outcome<T> = dispatch::Result<T>;

pub(super) struct Originator {
    domain: BaDomain,
    id: SessionId,
    link: BaLink,
    pending: Option<Work>,
    programmed: Option<Agreement>,
    waiting: bool,
    ready_at: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct Program {
    pub(crate) id: SessionId,
    pub(crate) link: BaLink,
    pub(crate) command: BlockAck,
    work: Work,
}

pub(crate) enum Step {
    Idle,
    Send(ba::ActionTx),
    Program(Program),
}

impl Originator {
    fn record(&mut self, work: Work) -> Outcome<bool> {
        self.ready_at = None;
        self.waiting = false;
        match work {
            Work::Native(Effect::None) => Ok(false),
            Work::Native(Effect::Operational | Effect::Resume(None) | Effect::Closed) => {
                self.pending = None;
                Ok(true)
            }
            Work::Native(
                Effect::FenceStop(_)
                | Effect::StopDriver(..)
                | Effect::SendRequest(..)
                | Effect::EnableDriver(..),
            )
            | Work::SendDelba(..) => {
                self.pending = Some(work);
                Ok(false)
            }
            _ => Err(dispatch::Error::PROTOCOL),
        }
    }

    fn event(&mut self, radio: &mut Radio<CpuPacket>, event: Event, now: u64) -> Outcome<bool> {
        let work = radio
            .ba_event(self.domain, event, now)
            .map_err(station::mac_error)?;
        self.record(work)
    }

    fn deadline(&self, radio: &Radio<CpuPacket>, now: u64) -> Outcome<Option<u64>> {
        if let Some(at) = self.ready_at {
            return Ok(Some(mlme::policy::remaining_ms(now, at)));
        }
        let deadline = radio.ba_deadline(self.domain).map_err(station::mac_error)?;
        Ok(deadline.map(|(_, at)| mlme::policy::remaining_ms(now, at)))
    }

    fn program(&self, work: Work, agreement: Agreement, enabled: bool) -> Program {
        Program {
            id: self.id,
            link: self.link,
            command: BlockAck {
                tid: self.id.tid(),
                direction: BaDirection::Originator,
                start: agreement.start,
                window: agreement.window,
                amsdu: agreement.amsdu,
                enabled,
            },
            work,
        }
    }

    // StopFenced also checks selected queues and private reservations.
    // Retry a busy fence only on the next original packet terminal.
    fn stop(&mut self, radio: &mut Radio<CpuPacket>, now: u64) -> Outcome<Option<Program>> {
        if let Some(Work::Native(Effect::FenceStop(id))) = self.pending {
            match radio.ba_event(self.domain, Event::StopFenced(id), now) {
                Ok(work) => {
                    self.record(work)?;
                }
                Err(wireless_mac80211::runtime::tx::Error::Queue(
                    wireless_mac80211::tx_scheduler::Error::Busy,
                )) => {
                    self.waiting = true;
                    return Ok(None);
                }
                Err(error) => return Err(station::mac_error(error)),
            }
        }
        if let Some(work @ Work::Native(Effect::StopDriver(id, mode))) = self.pending {
            if let Some(active) = self.programmed {
                return Ok(Some(self.program(work, active, false)));
            }
            // No STA_REC_BA was ever enabled on a declined or expired request.
            self.event(radio, Event::DriverStopped(id, mode), now)?;
        }
        Ok(None)
    }
}

impl StationOwner {
    fn can_advance_ba(&self) -> bool {
        self.activation.active().is_some()
            && self.admin_effect.is_none()
            && self.management_effect.is_none()
            && !self.management_tx.occupied()
            && self.key_pending.is_none()
    }

    pub(super) fn ba_deadlines(
        &self,
        radio: &Radio<CpuPacket>,
        pass: &mut DeadlinePass,
        now: u64,
    ) -> Outcome<()> {
        if !self.can_advance_ba() {
            return Ok(());
        }
        pass.effects |= self.ba_replies[0].is_some();
        let Some(state) = self.originator.as_ref() else {
            return Ok(());
        };
        if let Some(delay) = state.deadline(radio, now)? {
            if delay == 0 {
                pass.effects = true;
            } else {
                pass.next_ms = Some(pass.next_ms.map_or(delay, |old| old.min(delay)));
            }
        }
        pass.effects |= state.pending.is_some() && !state.waiting;
        Ok(())
    }

    pub(super) fn check_ba_action(&self, guard: ba::Guard) -> Outcome<()> {
        let session = match guard {
            ba::Guard::Request(id) | ba::Guard::Delete(id) => id,
            _ => return Ok(()),
        };
        let Some(state) = self.originator.as_ref().filter(|state| state.id == session) else {
            return Err(dispatch::Error::STALE);
        };
        match (state.pending, guard) {
            (Some(Work::Native(Effect::SendRequest(id, _))), ba::Guard::Request(_))
            | (Some(Work::SendDelba(id, _)), ba::Guard::Delete(_))
                if id == session =>
            {
                Ok(())
            }
            _ => Err(dispatch::Error::STALE),
        }
    }

    pub(super) fn wake_ba_fence(&mut self) -> bool {
        self.originator
            .as_mut()
            .is_some_and(|state| core::mem::take(&mut state.waiting))
    }
}

impl<R: rf::PolicyProvider> Datapath<R> {
    /// ADDBA is independent in the two directions. An incoming request may
    /// be admitted before the terminal status of our own action. Retain the
    /// response body and its original lane guard until the TX slot reopens.
    pub(crate) fn defer_ba_reply(&mut self, reply: &mut Option<ba::ActionTx>) -> Outcome<bool> {
        let route = reply.as_ref().ok_or(dispatch::Error::INVALID)?.route;
        let owner = self.station_mut(route.interface)?;
        if !owner.management_tx.occupied() && owner.management_effect.is_none() {
            return Ok(false);
        }
        if owner.activation.active().is_none()
            || owner
                .management
                .get(usize::from(route.binding.rx().id))
                .copied()
                .flatten()
                != Some(route.binding)
        {
            return Err(dispatch::Error::STALE);
        }
        let slot = owner
            .ba_replies
            .iter_mut()
            .find(|r| r.is_none())
            .ok_or(dispatch::Error::NO_SPACE)?;
        *slot = reply.take();
        Ok(true)
    }

    pub(crate) fn take_ba_reply(&mut self) -> Option<ba::ActionTx> {
        let owner = self
            .stations
            .iter_mut()
            .flatten()
            .find(|owner| owner.ba_replies[0].is_some() && owner.can_advance_ba())?;
        let reply = owner.ba_replies[0].take();
        owner.ba_replies.rotate_left(1);
        reply
    }

    pub(crate) fn check_ba_action(&mut self, reply: &ba::ActionTx) -> Outcome<()> {
        self.station_mut(reply.route.interface)?
            .check_ba_action(reply.guard())
    }
}

impl StationOwner {
    /// Start on the first best-effort data enqueue. Port authorization on the
    /// station can precede key installation at the AP. A fresh WCID has not
    /// used TID 0 yet, and EAPOL uses a separate queue. Fence the original
    /// queue here, before WFDMA can assign a sequence number to that data.
    #[inline(never)]
    pub(super) fn start_tx_ba(
        &mut self,
        radio: &mut Radio<CpuPacket>,
        route: Route,
        now: u64,
    ) -> Outcome<bool> {
        if route.traffic() != Traffic::Data(Tid::ZERO) || self.original()?.target.mld() {
            return Ok(false);
        }
        let Some(caps) = self
            .prepared
            .as_ref()
            .and_then(|context| context.phy.transmit_ba())
        else {
            return Ok(false);
        };
        let binding = self.link(route.source().id)?;
        let link = BaLink {
            station: binding.native.station,
            own_mac: binding.policy.link.own_mac,
        };
        let peer = self.peer()?;
        let domain = radio.register_ba(route, caps).map_err(station::mac_error)?;
        let Work::Native(Effect::FenceStart(session)) = radio
            .begin_ba(peer, &self.native, route, 0, now)
            .map_err(station::mac_error)?
        else {
            return Err(dispatch::Error::PROTOCOL);
        };
        let next = SequenceEvidence::Device(Sequence::new(0));
        let Work::Native(Effect::StartDriver(_, _)) = radio
            .ba_event(domain, Event::StartFenced(session, next), now)
            .map_err(station::mac_error)?
        else {
            return Err(dispatch::Error::PROTOCOL);
        };
        // The AP starts installing its pairwise key on receipt of message 4.
        // On a protected link a request sent immediately can be ACKed at
        // the MAC and discarded while the peer is still programming keys.
        // Allow a short grace period measured from port opening, not from
        // the first data packet. Late traffic incurs no extra delay.
        const PEER_KEY_GRACE_MS: u64 = 40;
        let ready_at = self
            .port_opened_at
            .filter(|_| peer.policy().protected_data)
            .map(|at| at.wrapping_add(PEER_KEY_GRACE_MS))
            .filter(|&at| mlme::policy::remaining_ms(now, at) != 0);
        let start = if ready_at.is_some() {
            StartResult::DelayRequest
        } else {
            StartResult::Ready
        };
        let request = radio
            .ba_event(domain, Event::DriverStarted(session, start, next), now)
            .map_err(station::mac_error)?;
        self.originator = Some(Originator {
            domain,
            id: session,
            link,
            ready_at,
            pending: ready_at.is_none().then_some(request),
            programmed: None,
            waiting: false,
        });
        Ok(true)
    }
}

impl<R: rf::PolicyProvider> Datapath<R> {
    pub(crate) fn next_tx_ba(&self, now: u64) -> Outcome<Option<InterfaceId>> {
        for owner in self.stations.iter().flatten() {
            let Some(state) = owner.originator.as_ref() else {
                continue;
            };
            if owner.can_advance_ba()
                && ((state.pending.is_some() && !state.waiting)
                    || state.deadline(&self.radio, now)? == Some(0))
            {
                return Ok(Some(owner.id));
            }
        }
        Ok(None)
    }

    #[inline(never)]
    pub(crate) fn advance_tx_ba(&mut self, id: InterfaceId, now: u64) -> Outcome<Step> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        if !owner.can_advance_ba() {
            return Ok(Step::Idle);
        }
        let Some(state) = owner.originator.as_mut() else {
            return Ok(Step::Idle);
        };
        if state.deadline(&self.radio, now)? == Some(0) {
            let event = if state.ready_at.is_some() {
                Event::DriverReady(state.id)
            } else {
                Event::Expire(state.id)
            };
            state.event(&mut self.radio, event, now)?;
        }
        if let Some(program) = state.stop(&mut self.radio, now)? {
            return Ok(Step::Program(program));
        }
        match state.pending {
            Some(work @ Work::Native(Effect::EnableDriver(_, agreement))) => {
                Ok(Step::Program(state.program(work, agreement, true)))
            }
            Some(work @ (Work::Native(Effect::SendRequest(..)) | Work::SendDelba(..))) => {
                let peer = state.id.domain();
                let route = self.ba_route(peer)?;
                let protected = self
                    .station_mut(id)?
                    .action_key(route.binding, management_tx::ActionClass::BlockAck)?
                    .is_some();
                Ok(Step::Send(ba::ActionTx::originator(
                    route, protected, work,
                )?))
            }
            Some(Work::Native(Effect::FenceStop(_))) => Ok(Step::Idle),
            None => {
                self.wake_credit();
                Ok(Step::Idle)
            }
            _ => Err(dispatch::Error::PROTOCOL),
        }
    }

    /// The original port and the management-effects owner serialize this
    /// completion with hardware setup, peer teardown and timeout processing.
    #[inline(never)]
    pub(crate) fn tx_ba_programmed(
        &mut self,
        id: InterfaceId,
        command: Program,
        accepted: bool,
        now: u64,
    ) -> Outcome<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let state = owner.originator.as_mut().ok_or(dispatch::Error::STALE)?;
        if state.id != command.id || state.pending != Some(command.work) {
            return Err(dispatch::Error::STALE);
        }
        let event = match command.work {
            Work::Native(Effect::EnableDriver(session, agreement)) => {
                state.programmed = accepted.then_some(agreement);
                Event::DriverEnabled(session, accepted)
            }
            Work::Native(Effect::StopDriver(session, mode)) if accepted => {
                state.programmed = None;
                Event::DriverStopped(session, mode)
            }
            _ => return Err(dispatch::Error::PROTOCOL),
        };
        if state.event(&mut self.radio, event, now)? {
            self.wake_credit();
        }
        self.wake_deadline();
        Ok(())
    }

    pub(crate) fn tx_ba_submitted(
        &mut self,
        id: InterfaceId,
        guard: ba::Guard,
        submitted: bool,
        now: u64,
    ) -> Outcome<()> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let state = owner.originator.as_mut().ok_or(dispatch::Error::STALE)?;
        match (state.pending, guard) {
            (Some(Work::Native(Effect::SendRequest(session, _))), ba::Guard::Request(current))
                if session == current =>
            {
                state.pending = None;
                if !submitted {
                    state.event(&mut self.radio, Event::Stop(StopReason::Local), now)?;
                }
            }
            (Some(Work::SendDelba(session, _)), ba::Guard::Delete(current))
                if session == current && submitted =>
            {
                state.event(&mut self.radio, Event::DelbaAccepted(session), now)?;
                self.wake_credit();
            }
            _ => return Err(dispatch::Error::STALE),
        }
        self.wake_deadline();
        Ok(())
    }

    pub(super) fn tx_ba_activity(&mut self, route: Route, disposition: TxDisposition, now: u64) {
        let TxDisposition::Aggregate(id, agreement) = disposition else {
            return;
        };
        if agreement.timeout_tu == 0 {
            return;
        }
        let Ok(owner) = Self::find(&self.stations, route.source().connection.interface()) else {
            return;
        };
        let Some(state) = owner.originator.as_ref() else {
            return;
        };
        if id == state.id && state.programmed == Some(agreement) && state.pending.is_none() {
            // The previous deadline still wakes us and recomputes the remaining time.
            let _ = self.radio.ba_event(state.domain, Event::Activity(id), now);
        }
    }

    #[inline(never)]
    pub(crate) fn receive_tx_ba(
        &mut self,
        route: NoticeRoute,
        frame: &pmf::Admitted<'_>,
        now: u64,
    ) -> Outcome<()> {
        let owner = Self::find_mut(&mut self.stations, route.interface.wire())?;
        let state = owner.originator.as_ref().ok_or(dispatch::Error::STALE)?;
        if state.link.station != route.binding.source().link().station
            || state.pending.is_some()
            || state.ready_at.is_some()
            || state.deadline(&self.radio, now)? == Some(0)
        {
            return Err(dispatch::Error::STALE);
        }
        let work = self
            .radio
            .ba_receive(
                owner.peer()?,
                &owner.native,
                route.binding.rx(),
                state.id,
                frame,
                now,
            )
            .map_err(station::mac_error)?;
        owner
            .originator
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .record(work)?;
        self.wake_deadline();
        Ok(())
    }

    /// Before retiring the peer, fence its last publications and disable
    /// the exact originating WCID even when the MLME binding has closed.
    pub(crate) fn flush_tx_ba(
        &mut self,
        id: InterfaceId,
        peer: NonZeroU64,
        now: u64,
    ) -> Outcome<Option<Program>> {
        let owner = Self::find_mut(&mut self.stations, id.wire())?;
        let Some(state) = owner.originator.as_mut() else {
            return Ok(None);
        };
        if owner.activation.active().is_some() || state.id.domain() != peer {
            return Err(dispatch::Error::STALE);
        }
        if owner.management_tx.occupied() {
            return Err(dispatch::Error::BUSY);
        }
        state.event(&mut self.radio, Event::Stop(StopReason::Destroy), now)?;
        if let Some(program) = state.stop(&mut self.radio, now)? {
            return Ok(Some(program));
        }
        if state.pending.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        Ok(None)
    }
}
