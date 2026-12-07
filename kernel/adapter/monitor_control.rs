// SPDX-License-Identifier: GPL-2.0-only
//! Process-context monitor interface orchestration over the live HIF.
//!
//! The platform serializes calls under RTNL. No command waits synchronously
//! for CE or WMI while holding RTNL or the HIF owner mutex. The worker drives
//! progress on completions, credit availability, or the returned deadline.

use core::{fmt, ptr::NonNull};
use kernel::{
    bindings::net_device,
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_ath12k::{
    dp_lmac::MonitorMode,
    htc_ingress,
    monitor_control::{Action, Config, Session, Tuning},
    transport::{CaptureRoute, RetirementError, VifTarget},
    vdev::{Command, Ticket},
};

use super::{hif_start::Runtime, htc, monitor_skb};

const RESPONSE_MS: u64 = 5_000;
const RETRY_MS: u64 = 10;

pub(super) fn now_ms() -> u64 {
    u64::try_from(Monotonic::ktime_get() / kernel::time::NSEC_PER_MSEC).unwrap_or_default()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    Again,
    Wait { retry_ms: u64 },
    Response { deadline_ms: u64 },
    Active,
    Paused,
    Retire,
    Retired,
}

pub(crate) enum Failure {
    Prepare(htc::PrepareError),
    Publish(htc::PublishError),
    Ingress(htc_ingress::Error),
    State(wireless_ath12k::monitor_control::Error),
    Kernel(Error),
    Retirement(wireless_ath12k::transport::Error),
    Timeout(Ticket),
}

impl fmt::Debug for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepare(error) => formatter.debug_tuple("Prepare").field(error).finish(),
            Self::Publish(error) => formatter.debug_tuple("Publish").field(error).finish(),
            Self::Ingress(error) => formatter.debug_tuple("Ingress").field(error).finish(),
            Self::State(error) => formatter.debug_tuple("State").field(error).finish(),
            Self::Kernel(error) => formatter.debug_tuple("Kernel").field(error).finish(),
            Self::Retirement(error) => formatter.debug_tuple("Retirement").field(error).finish(),
            Self::Timeout(ticket) => formatter.debug_tuple("Timeout").field(ticket).finish(),
        }
    }
}

fn retry() -> Progress {
    Progress::Wait {
        retry_ms: now_ms().saturating_add(RETRY_MS),
    }
}

struct Mapped {
    pending: htc::Pending,
    opening: bool,
    response: bool,
    superseded: bool,
}

struct Bound {
    route: CaptureRoute,
    token: monitor_skb::Binding,
    revoked: bool,
}

#[must_use = "retain through VDEV retirement or fenced boot recovery"]
pub(crate) struct Owner {
    session: Session,
    binding: Option<Bound>,
    mapped: Option<Mapped>,
    awaiting: Option<(Ticket, u64)>,
    unmapped: Option<RetirementError>,
    retired: bool,
}

impl Owner {
    // The returned session is retained in process state, not in the worker
    // dispatch frame together with a second session transition.
    #[inline(never)]
    pub(crate) fn reserve<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        config: Config,
        tuning: Tuning,
    ) -> core::result::Result<KBox<Self>, Failure> {
        let storage =
            KBox::new_uninit(GFP_KERNEL).map_err(|error| Failure::Kernel(error.into()))?;
        let target = runtime
            .controller
            .allocate_monitor()
            .map_err(Failure::Prepare)?;
        Ok(storage.write(Self {
            session: Session::new(target, config, tuning),
            binding: None,
            mapped: None,
            awaiting: None,
            unmapped: None,
            retired: false,
        }))
    }

    pub(crate) const fn target(&self) -> VifTarget {
        self.session.target()
    }

    pub(crate) const fn close(&mut self) {
        self.session.close();
    }

    /// Immediately revoke host capture admission without waiting for NAPI
    /// or firmware. Administrative stop must call this before reopening.
    pub(super) fn close_delivery<P: htc::Protocol>(&mut self, runtime: &Runtime<'_, P>) -> Result {
        if let Some(binding) = &mut self.binding {
            binding.revoked = true;
            runtime.radio.close_monitor(binding.token)?;
        }
        Ok(())
    }

    /// Retain the same VDEV, but revoke the old host binding and cancel
    /// any unpublished command prepared for a superseded channel. A
    /// published response remains owned by its original ticket.
    pub(super) fn retune<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        tuning: Option<Tuning>,
    ) -> core::result::Result<(), Failure> {
        self.check_boot(runtime)?;
        if self.session.retune(tuning).map_err(Failure::State)? {
            if let Some(mapped) = &mut self.mapped {
                mapped.superseded = true;
            }
            self.close_delivery(runtime).map_err(Failure::Kernel)?;
        }
        Ok(())
    }

    fn check_boot<P: htc::Protocol>(
        &self,
        runtime: &Runtime<'_, P>,
    ) -> core::result::Result<(), Failure> {
        if runtime.controller.boot() != self.target().radio.boot {
            return Err(Failure::Kernel(EINVAL));
        }
        Ok(())
    }

    fn unbind<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> core::result::Result<Progress, Failure> {
        let Some(binding) = self.binding.as_ref() else {
            return Ok(Progress::Again);
        };
        let binding = binding.token;
        runtime
            .radio
            .close_monitor(binding)
            .map_err(Failure::Kernel)?;
        match runtime.radio.unbind_monitor(binding) {
            Ok(()) => {
                self.binding = None;
                Ok(Progress::Again)
            }
            Err(EBUSY) => Ok(retry()),
            Err(error) => Err(Failure::Kernel(error)),
        }
    }

    fn prepare(
        &mut self,
        result: core::result::Result<Option<htc::Pending>, htc::PrepareError>,
        response: bool,
    ) -> core::result::Result<Progress, Failure> {
        match result {
            Ok(Some(pending)) => {
                self.mapped = Some(Mapped {
                    pending,
                    opening: !self.session.closing(),
                    response,
                    superseded: false,
                });
                Ok(Progress::Again)
            }
            Ok(None) => Ok(Progress::Again),
            Err(htc::PrepareError::Mapping {
                reason, retirement, ..
            }) => {
                self.unmapped = retirement;
                Err(Failure::Kernel(reason))
            }
            Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                wireless_ath12k::transport::Error::NoCredits { .. }
                | wireless_ath12k::transport::Error::MonitorBusy
                | wireless_ath12k::transport::Error::Vdev(wireless_ath12k::vdev::Error::Busy),
            ))) => Ok(retry()),
            Err(error) => Err(Failure::Prepare(error)),
        }
    }

    fn publish<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> core::result::Result<Progress, Failure> {
        let Some(mapped) = &mut self.mapped else {
            return Err(Failure::Kernel(EINVAL));
        };
        if mapped.superseded || (self.session.closing() && mapped.opening) {
            runtime
                .controller
                .cancel(&mut mapped.pending)
                .map_err(Failure::Publish)?;
            self.mapped = None;
            return Ok(Progress::Again);
        }
        let ticket = if mapped.response {
            let Some(htc::Ticket::Vdev(ticket)) = mapped.pending.ticket() else {
                return Err(Failure::Kernel(EINVAL));
            };
            Some(ticket)
        } else {
            None
        };
        if !runtime
            .controller
            .publish(runtime.hif, &mut mapped.pending)
            .map_err(Failure::Publish)?
        {
            return Ok(retry());
        }
        self.mapped = None;
        self.awaiting = ticket.map(|ticket| (ticket, now_ms().saturating_add(RESPONSE_MS)));
        Ok(Progress::Again)
    }

    /// Advance exactly one operation. The caller retains the original device
    /// and this owner across waits and errors, and schedules another poll
    /// after a relevant completion or the returned monotonic deadline.
    ///
    /// # Safety
    /// RTNL is held; device is the same registered and running radiotap
    /// netdev for the entire session. Administrative stop revokes host
    /// delivery; reopening/unregister require the old binding to drain.
    pub(crate) unsafe fn advance<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
        device: NonNull<net_device>,
    ) -> core::result::Result<Progress, Failure> {
        self.check_boot(runtime)?;
        if self.retired {
            return Ok(Progress::Retired);
        }
        if self
            .binding
            .as_ref()
            .is_some_and(|binding| binding.revoked || self.session.closing())
        {
            return self.unbind(runtime);
        }
        if let Some(failed) = self.unmapped.take() {
            if let Err(failed) = runtime.controller.cancel_unmapped(failed.reservation) {
                let reason = failed.reason;
                self.unmapped = Some(failed);
                return Err(Failure::Retirement(reason));
            }
            return Ok(Progress::Again);
        }
        if self.mapped.is_some() {
            return self.publish(runtime);
        }
        let snapshot = runtime
            .controller
            .monitor_snapshot(self.target())
            .map_err(Failure::Prepare)?;
        if let Some((ticket, deadline_ms)) = self.awaiting {
            if snapshot.awaiting == Some(ticket) {
                if now_ms() < deadline_ms {
                    return Ok(Progress::Response { deadline_ms });
                }
                if runtime
                    .controller
                    .vdev_timeout_if_pending(ticket)
                    .map_err(Failure::Ingress)?
                {
                    return Err(Failure::Timeout(ticket));
                }
                self.awaiting = None;
                return Ok(Progress::Again);
            }
            self.awaiting = None;
        }
        let action = self
            .session
            .next(
                &snapshot,
                self.binding.as_ref().map(|binding| binding.route),
            )
            .map_err(Failure::State)?;
        match action {
            Action::Vdev(command) => {
                let response = matches!(
                    command,
                    Command::Start(_) | Command::Stop(_) | Command::Delete(_)
                );
                self.prepare(runtime.controller.prepare_vdev(command).map(Some), response)
            }
            Action::Capture => self.prepare(
                runtime
                    .controller
                    .prepare_monitor(MonitorMode::Capture(self.target())),
                false,
            ),
            Action::RestoreStatus => self.prepare(
                runtime.controller.prepare_monitor_restore(self.target()),
                false,
            ),
            Action::Bind(route) => {
                // SAFETY: the caller holds RTNL and the live original netdev.
                let binding = unsafe { runtime.radio.bind_monitor(route, device) }
                    .map_err(Failure::Kernel)?;
                self.binding = Some(Bound {
                    route,
                    token: binding,
                    revoked: false,
                });
                Ok(Progress::Again)
            }
            Action::Unbind => self.unbind(runtime),
            Action::Wait => Ok(retry()),
            Action::Active => Ok(Progress::Active),
            Action::Paused => Ok(Progress::Paused),
            Action::Retire => Ok(Progress::Retire),
        }
    }

    /// Release only after the platform proves ordered WMI ingress and all
    /// dependent VDEV packet/peer readers drained. Deletion ACK alone is
    /// not that proof.
    ///
    /// # Safety
    /// The caller has drained all dependent owners for this incarnation.
    pub(crate) unsafe fn release_drained<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> core::result::Result<(), Failure> {
        self.check_boot(runtime)?;
        if self.retired {
            return Ok(());
        }
        if self.binding.is_some()
            || self.mapped.is_some()
            || self.unmapped.is_some()
            || self.awaiting.is_some()
        {
            return Err(Failure::Kernel(EBUSY));
        }
        let snapshot = runtime
            .controller
            .monitor_snapshot(self.target())
            .map_err(Failure::Prepare)?;
        if self.session.next(&snapshot, None).map_err(Failure::State)? != Action::Retire {
            return Err(Failure::Kernel(EBUSY));
        }
        runtime
            .controller
            .release_vdev_drained(self.target())
            .map_err(Failure::Prepare)?;
        self.retired = true;
        Ok(())
    }

    /// Discard this session after the original device has fenced DMA and
    /// drained its radio and transport owners, including netdev binding.
    pub(super) fn retire_fenced<P: htc::Protocol>(
        &mut self,
        proof: &super::hif_start::Drained<'_, P>,
    ) -> Result {
        if proof.boot() != self.target().radio.boot {
            return Err(EINVAL);
        }
        self.binding = None;
        self.mapped = None;
        self.unmapped = None;
        self.awaiting = None;
        self.retired = true;
        Ok(())
    }
}
