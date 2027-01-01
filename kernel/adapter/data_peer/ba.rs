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
    Retry,
}

impl Progress {
    fn staged(ticket: Option<Ticket>) -> Self {
        ticket.map_or(Self::Retry, Self::Pending)
    }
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

#[derive(Clone, Copy)]
enum Request {
    Configure(Option<Agreement>),
    Observe,
}

/// Terminal hardware observation or a still-pending original command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Sample {
    Wait,
    Complete(core::result::Result<reo::Observation, reo::Outcome>),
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
                .stage_ba(runtime, tid, Request::Configure(Some(agreement)))
                .map(Progress::staged)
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
        self.stage_ba(runtime, tid, Request::Configure(None))
            .map(Progress::staged)
    }

    fn stage_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        tid: Tid,
        request: Request,
    ) -> Result<Option<Ticket>> {
        let queue = self
            .queues
            .as_deref_mut()
            .ok_or(ENODEV)?
            .queue_mut(tid)
            .ok_or(ENODEV)?;
        let staged = runtime.radio.try_command(|command| {
            let ring = command.ring()?;
            ring.refresh().map_err(|_| EIO)?;
            let now = now_ms().saturating_mul(1_000_000);
            let staged = match request {
                Request::Configure(agreement) => {
                    ring.stage_block_ack(queue, agreement, now, |io, slot, bytes| {
                        io.write(slot, 0, bytes)
                    })
                }
                Request::Observe => {
                    ring.stage_statistics(queue, now, |io, slot, bytes| io.write(slot, 0, bytes))
                }
            };
            match staged {
                Ok(ticket) => {
                    // Queue/ring ownership already retains the exact ticket.
                    ring.publish();
                    Ok(Some(ticket))
                }
                Err(reo::QueueStageError::Submit(error))
                    if matches!(
                        error.reason,
                        reo::StageFailure::State(reo::Error::RingFull | reo::Error::SlotBusy)
                    ) =>
                {
                    Ok(None)
                }
                Err(_) => Err(EIO),
            }
        })?;
        let ticket = staged.flatten();
        if let Some(ticket) = ticket {
            self.ba = Some(Pending { tid, ticket });
        }
        Ok(ticket)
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

    pub(super) fn ba_recovery_abort(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        receipt: &reo::RecoveryAbort<Ticket>,
    ) -> Result {
        let pending = self.ba.as_ref().ok_or(ENODEV)?;
        if pending.ticket != receipt.aborted().owner {
            return Err(EINVAL);
        }
        self.queues
            .as_deref_mut()
            .ok_or(ENODEV)?
            .abort_for_recovery(permit, receipt, now_ms())
            .map_err(|_| EINVAL)
    }

    /// Observe actual MPDU/BAR counters without closing receive admission.
    /// The original pending slot prevents key changes and retirement until
    /// the exact status is joined, just like BA configuration.
    pub(crate) fn sample_ba<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        tid: Tid,
    ) -> Result<Ticket> {
        self.check_ba(runtime)?;
        self.stage_ba(runtime, tid, Request::Observe)?.ok_or(EAGAIN)
    }

    /// Consume the exact terminal observation. A failed read does not
    /// mutate the agreement, and a missing status still requires recovery.
    pub(crate) fn finish_ba_sample<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        ticket: Ticket,
    ) -> Result<Sample> {
        self.check_boot(runtime)?;
        let pending = self.ba.as_ref().ok_or(ENODEV)?;
        if pending.ticket != ticket
            || !matches!(ticket.operation(), reo::Operation::ObserveBlockAck { .. })
        {
            return Err(EINVAL);
        }
        let queues = self.queues.as_deref_mut().ok_or(ENODEV)?;
        if !runtime.check_reo_deadline(queues, now_ms())? {
            return Ok(Sample::Wait);
        }
        let queue = queues.queue_mut(pending.tid).ok_or(ENODEV)?;
        let Some(result) = queue.finish_statistics(ticket).map_err(|_| EINVAL)? else {
            return Ok(Sample::Wait);
        };
        self.ba = None;
        Ok(Sample::Complete(result))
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
        if pending.ticket != ticket
            || !matches!(ticket.operation(), reo::Operation::ConfigureBlockAck { .. })
        {
            return Err(EINVAL);
        }
        let queues = self.queues.as_deref().ok_or(ENODEV)?;
        if !runtime.check_reo_deadline(queues, now_ms())? {
            return Ok(Progress::Retry);
        }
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
