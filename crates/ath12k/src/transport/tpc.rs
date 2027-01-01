// SPDX-License-Identifier: GPL-2.0-only
//! A single diagnostic SU sample from the original AP and WMI command lane.

use core::num::{NonZeroU32, NonZeroU64};

use super::{CommandFrame, Error, Purpose, Reservation, Transport, VifTarget, ap_power::PowerBand};
use crate::{
    htc::{self, Endpoint},
    regulatory, vdev,
    wmi_tpc::{self, SummaryAssembler},
    wmi_vdev,
};

/// Outcome of the one-shot read-only AP power diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TpcSample {
    /// Complete original firmware observation.
    Complete(wmi_tpc::Summary),
    /// No complete validated response arrived before the deadline.
    Timeout,
    /// Firmware supplied an invalid or ambiguous response.
    InvalidReport,
    /// AP or regulatory owner changed before the snapshot could be read.
    Changed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Route {
    target: VifTarget,
    endpoint: Endpoint,
    pdev: NonZeroU32,
    program: NonZeroU64,
    channel_mhz: u32,
    expected_tx_chains: Option<u32>,
}

#[derive(Debug)]
pub(super) enum Sample {
    Unused,
    Prepared(Route, u64),
    Waiting(Route, SummaryAssembler),
    Ready(Route, wmi_tpc::Summary),
    Invalid,
    Changed,
    Spent,
}

impl Sample {
    pub(super) const fn retire(&mut self, published: bool) {
        if let Self::Prepared(route, _) = *self {
            *self = if published {
                Self::Waiting(route, SummaryAssembler::new())
            } else {
                Self::Spent
            };
        }
    }

    pub(super) fn vdev_changing(&mut self, command: vdev::Command<'_>) {
        if matches!(
            command,
            vdev::Command::Start(_)
                | vdev::Command::Down(_)
                | vdev::Command::Stop(_)
                | vdev::Command::Delete(_)
        ) && matches!(*self, Self::Waiting(route, _) | Self::Ready(route, _) if route.target == command.target())
        {
            *self = Self::Changed;
        }
    }
}

impl Transport {
    fn tpc_route(&self, target: VifTarget) -> Result<Option<Route>, Error> {
        let ready = self.runtime_radio()?;
        if ready.radio() != target.radio {
            return Err(Error::WrongRadioPlan);
        }
        let snapshot = self.vdevs.snapshot(target)?;
        if snapshot.kind != Some(wmi_vdev::Kind::Ap) || snapshot.state.phase != vdev::Phase::Up {
            return Err(vdev::Error::WrongPhase.into());
        }
        let profile = self.vdevs.started(target)?.ok_or(vdev::Error::WrongPhase)?;
        let plan = ready.plan();
        let Some(power_band) = PowerBand::select(plan.chip(), profile) else {
            return Ok(None);
        };
        let pdev = NonZeroU32::new(target.radio.firmware_pdev).ok_or(Error::InvalidReservation)?;
        let expected_tx_chains = match power_band {
            PowerBand::Integrated if profile.streams.tx == 2 => None,
            PowerBand::Companion
                if self
                    .discovery
                    .as_ref()
                    .and_then(|startup| power_band.limits(plan, startup))
                    .is_some_and(|limits| {
                        limits.contains(profile.channel.center_mhz)
                            && limits.streams() == Some(profile.streams)
                    }) =>
            {
                Some(u32::from(profile.streams.tx))
            }
            _ => return Err(Error::InvalidReservation),
        };
        let program = self
            .regulatory
            .programmed_ticket()
            .filter(|_| self.rf_programmed())
            .ok_or(regulatory::Error::NotProgrammed)?;
        Ok(Some(Route {
            target,
            endpoint: ready.plan().endpoint(),
            pdev,
            program: program.serial,
            channel_mhz: profile.channel.center_mhz,
            expected_tx_chains,
        }))
    }

    /// Reserve a single-user TPC snapshot for the original live Wave7 AP.
    /// Each boot can attempt one sample for the integrated AP or the qualified
    /// companion HE20 channel. The sample cannot change RF authority.
    ///
    /// # Errors
    /// The original AP or regulatory program is stale, or WMI is unavailable.
    pub fn prepare_ap_tpc(
        &mut self,
        target: VifTarget,
    ) -> Result<Option<CommandFrame<{ wmi_tpc::QUERY_BYTES + 8 }, ()>>, Error> {
        if !matches!(self.tpc, Sample::Unused) {
            return Ok(None);
        }
        let Some(route) = self.tpc_route(target)? else {
            return Ok(None);
        };
        let payload = wmi_tpc::query(route.pdev.get(), wmi_tpc::RequestType::Su);
        let mut reservation = self.reserve(route.endpoint, payload.len())?;
        reservation.purpose = Purpose::Tpc;
        self.tpc = Sample::Prepared(route, self.vdev_revision);
        let mut frame = [0; wmi_tpc::QUERY_BYTES + 8];
        frame[..8].copy_from_slice(&reservation.header.to_wire());
        frame[8..].copy_from_slice(&payload);
        Ok(Some(CommandFrame {
            frame,
            reservation,
            ticket: (),
        }))
    }

    pub(super) fn validate_tpc_publication(
        &self,
        reservation: &Reservation,
        publish: bool,
    ) -> Result<(), Error> {
        let Sample::Prepared(route, revision) = self.tpc else {
            return Err(Error::InvalidReservation);
        };
        if reservation.header.endpoint != route.endpoint
            || (publish
                && (revision != self.vdev_revision || self.tpc_route(route.target)? != Some(route)))
        {
            return Err(Error::InvalidReservation);
        }
        Ok(())
    }

    pub(super) fn accept_tpc(&mut self, frame: htc::Frame<'_>) -> Result<(), Error> {
        self.apply_credits(frame.trailer)?;
        if matches!(self.tpc, Sample::Ready(route, _) if route.endpoint == frame.header.endpoint) {
            self.tpc = Sample::Invalid;
        }
        let Sample::Waiting(route, mut assembler) = self.tpc else {
            return Ok(());
        };
        if frame.header.endpoint != route.endpoint {
            return Ok(());
        }
        self.tpc = if self.tpc_route(route.target).ok().flatten() == Some(route) {
            match assembler.push(
                frame.payload,
                route.pdev,
                route.channel_mhz,
                route.expected_tx_chains,
            ) {
                Ok(Some(summary)) => Sample::Ready(route, summary),
                Ok(None) => Sample::Waiting(route, assembler),
                Err(_) => Sample::Invalid,
            }
        } else {
            Sample::Changed
        };
        Ok(())
    }

    /// Collect the completed sample or time out the published diagnostic.
    /// The compact response has no request ID, so a boot never retries it.
    #[must_use = "publish or report the result of the original observational sample"]
    pub fn finish_ap_tpc(&mut self) -> Option<TpcSample> {
        let read = match self.tpc {
            Sample::Ready(route, summary)
                if self.tpc_route(route.target).ok().flatten() == Some(route) =>
            {
                TpcSample::Complete(summary)
            }
            Sample::Waiting(route, _)
                if self.tpc_route(route.target).ok().flatten() == Some(route) =>
            {
                TpcSample::Timeout
            }
            Sample::Ready(..) | Sample::Waiting(..) | Sample::Changed => TpcSample::Changed,
            Sample::Invalid => TpcSample::InvalidReport,
            Sample::Unused | Sample::Prepared(..) | Sample::Spent => return None,
        };
        self.tpc = Sample::Spent;
        Some(read)
    }
}
