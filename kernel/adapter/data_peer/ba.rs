// SPDX-License-Identifier: GPL-2.0-only
//! Acknowledged hardware RX Block Ack configuration on the original REO queue.

use super::{Owner, Phase, Purpose, Runtime, htc, now_ms};
use kernel::prelude::*;
use wireless_ath12k::reo::{self, State, Ticket, Tid};
use wireless_ieee80211::block_ack::AddRequest;
use wireless_mac80211::rx_ba::{self, Agreement, Capabilities, Decision, Reject};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Complete(Option<Agreement>),
    Pending(Ticket),
}

#[derive(Debug)]
pub(crate) enum Failure {
    Rejected(Reject),
    Kernel(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}

pub(super) struct Pending {
    tid: Tid,
    ticket: Ticket,
}

impl Owner {
    fn check_ba<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result {
        self.check_boot(runtime)?;
        let state = self.snapshot(runtime)?;
        if self.purpose != Purpose::Remote
            || self.closing
            || self.disassociating
            || self.drained
            || self.retired
            || self.key.is_some()
            || self.ba.is_some()
            || state.busy
            || !state.associated
            || state.phase != Phase::Live
        {
            return Err(EBUSY);
        }
        Ok(())
    }

    /// The frontend must drain original RX readers of the affected TID and
    /// retain that gate until the command's exact terminal status.
    ///
    /// # Safety
    /// No old TID packet/reorder owner may cross the configuration change.
    pub(crate) unsafe fn start_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        request: AddRequest<'_>,
        mut caps: Capabilities,
    ) -> core::result::Result<Progress, Failure> {
        self.check_ba(runtime)?;
        let tid = Tid::new(request.parameters.tid().get()).ok_or(EINVAL)?;
        let queue = self.queue(tid).ok_or(EBUSY)?;
        let maximum = queue
            .max_ba_window()
            .ok_or(Failure::Rejected(Reject::UnsupportedTid))?;
        caps.max_window = caps.max_window.min(maximum);
        match rx_ba::negotiate(request, caps, queue.agreement()).map_err(Failure::Rejected)? {
            Decision::Repeat(agreement) => Ok(Progress::Complete(Some(agreement))),
            Decision::Install(agreement) | Decision::Replace(agreement) => self
                .stage_ba(runtime, tid, Some(agreement))
                .map_err(Failure::Kernel),
        }
    }

    /// # Safety
    /// Original RX readers and reordered packets for the TID are drained.
    pub(crate) unsafe fn stop_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        tid: Tid,
    ) -> Result<Progress> {
        self.check_ba(runtime)?;
        let queue = self.queue(tid).ok_or(EBUSY)?;
        if queue.max_ba_window().is_none() {
            return Err(EINVAL);
        }
        if queue.agreement().is_none() {
            return Ok(Progress::Complete(None));
        }
        self.stage_ba(runtime, tid, None)
    }

    fn stage_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        tid: Tid,
        agreement: Option<Agreement>,
    ) -> Result<Progress> {
        let queue = self
            .queues
            .as_deref_mut()
            .ok_or(ENODEV)?
            .queue_mut(tid)
            .ok_or(ENODEV)?;
        let ticket = runtime.radio.command(|command| {
            let ring = command.ring()?;
            ring.refresh().map_err(|_| EIO)?;
            match ring.stage_block_ack(
                queue,
                agreement,
                now_ms().saturating_mul(1_000_000),
                |io, slot, bytes| io.write(slot, 0, bytes),
            ) {
                Ok(ticket) => {
                    // Queue/ring ownership already retains the exact ticket.
                    ring.publish();
                    Ok(ticket)
                }
                Err(reo::QueueStageError::Submit(error))
                    if matches!(
                        error.reason,
                        reo::StageFailure::State(reo::Error::RingFull | reo::Error::SlotBusy)
                    ) =>
                {
                    Err(EAGAIN)
                }
                Err(_) => Err(EIO),
            }
        })?;
        self.ba = Some(Pending { tid, ticket });
        Ok(Progress::Pending(ticket))
    }

    pub(super) fn ba_complete(&mut self, completion: &reo::Completion<Ticket>) -> Result {
        let pending = self.ba.as_ref().ok_or(ENODEV)?;
        if pending.ticket != completion.owner {
            return Err(EINVAL);
        }
        self.queues
            .as_deref_mut()
            .ok_or(ENODEV)?
            .complete(completion, now_ms())
            .map_err(|_| EINVAL)
    }

    /// A success response may be generated only from this acknowledged result.
    /// EAGAIN retains the original request; timeout requires boot fencing.
    pub(crate) fn finish_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        ticket: Ticket,
    ) -> Result<Progress> {
        self.check_boot(runtime)?;
        let pending = self.ba.as_ref().ok_or(ENODEV)?;
        if pending.ticket != ticket {
            return Err(EINVAL);
        }
        let queues = self.queues.as_deref().ok_or(ENODEV)?;
        runtime.check_reo_deadline(queues, now_ms())?;
        let queue = queues.queue(pending.tid).ok_or(ENODEV)?;
        match queue.state() {
            State::InFlight {
                ticket: current, ..
            } if current == ticket => Ok(Progress::Pending(ticket)),
            State::Live => {
                let agreement = queue.agreement();
                self.ba = None;
                Ok(Progress::Complete(agreement))
            }
            State::BlockAckFaulted => {
                self.ba = None;
                self.closing = true;
                Err(EIO)
            }
            _ => Err(EIO),
        }
    }
}
