// SPDX-License-Identifier: GPL-2.0-only
//! Read-only, one-shot TPC comparison against stock firmware configuration.

use super::{Controller, Hif, Pending, PrepareError, Protocol, RetirementError, VifTarget};
use kernel::{prelude::*, time::msecs_to_jiffies, workqueue};
use wireless_ath12k::{transport::TpcSample, wmi_tpc::Summary};

pub(super) enum Retained {
    Mapped(Pending),
    Unmapped(RetirementError),
}

impl<P: Protocol> Controller<P> {
    /// Attempt one snapshot after the original AP and netdev are active.
    /// No diagnostic result changes the AP acknowledgment or RF authority.
    #[inline(never)]
    pub(crate) fn sample_ap_tpc(&self, hif: &Hif<Self>, target: VifTarget) {
        let mut pending = match self.prepare_ap_tpc(target) {
            Ok(Some(pending)) => pending,
            Ok(None) => return,
            Err(error) => {
                if let PrepareError::Mapping {
                    retirement: Some(error),
                    ..
                } = error
                {
                    *self.shared.tpc_retained.lock() = Some(Retained::Unmapped(error));
                }
                pr_info!("Wave7 AP TPC unavailable: request preparation failed\n");
                return;
            }
        };
        match self.publish(hif, &mut pending) {
            Ok(true) => {
                // Pinned ath12k uses a one-second TPC response deadline.
                let _ = workqueue::system()
                    .enqueue_delayed::<_, 1>(self.shared.clone(), msecs_to_jiffies(1000));
            }
            result => {
                if self.cancel(&mut pending).is_err() {
                    *self.shared.tpc_retained.lock() = Some(Retained::Mapped(pending));
                }
                if result.is_ok() {
                    pr_info!("Wave7 AP TPC unavailable: transmit queue busy\n");
                } else {
                    pr_info!("Wave7 AP TPC unavailable: request publication failed\n");
                }
            }
        }
    }

    fn prepare_ap_tpc(&self, target: VifTarget) -> Result<Option<Pending>, PrepareError> {
        let (pipe, frame) = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let ready = transport
                .radio_ready()
                .ok_or(super::transport::Error::RadioNotReady)?;
            let pipe = transport
                .binding(ready.plan().endpoint())
                .ok_or(super::transport::Error::UnboundEndpoint)?
                .tx_pipe;
            let Some(frame) = transport.prepare_ap_tpc(target)? else {
                return Ok(None);
            };
            (pipe, frame)
        };
        let mapped = self.map(frame.bytes());
        self.finish_mapping(pipe, None, frame.into_reservation(), mapped)
            .map(Some)
    }

    pub(super) fn finish_ap_tpc(&self) {
        let result = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()
                .and_then(|()| ingress.transport_mut())
                .ok()
                .and_then(wireless_ath12k::transport::Transport::finish_ap_tpc)
        };
        match result {
            Some(TpcSample::Complete(report)) => log_report(report),
            Some(TpcSample::Timeout) => pr_info!("Wave7 AP TPC unavailable: response timed out\n"),
            Some(TpcSample::InvalidReport) => {
                pr_info!("Wave7 AP TPC unavailable: invalid firmware response\n")
            }
            Some(TpcSample::Changed) => {
                pr_info!("Wave7 AP TPC unavailable: AP or regulatory state changed\n")
            }
            None => pr_info!("Wave7 AP TPC unavailable: original transport closed\n"),
        }
    }

    pub(super) fn retire_ap_tpc(&self) -> Result {
        let owner = self.shared.tpc_retained.lock().take();
        let retry = match owner {
            Some(Retained::Mapped(mut pending)) => self
                .cancel(&mut pending)
                .err()
                .map(|_| Retained::Mapped(pending)),
            Some(Retained::Unmapped(error)) => self
                .cancel_unmapped(error.reservation)
                .err()
                .map(Retained::Unmapped),
            None => None,
        };
        if let Some(retry) = retry {
            *self.shared.tpc_retained.lock() = Some(retry);
            return Err(EBUSY);
        }
        Ok(())
    }
}

fn log_report(summary: Summary) {
    let cfg = summary.config;
    pr_info!(
        "Wave7 AP TPC: channel_mhz={} phy_mode={} reg_domain={} power_limit={} twice_max_reg_power={} twice_antenna_reduction={} twice_antenna_gain={} tx_chains={} reg_power_quarter_dbm={:?} cck_0x100_quarter_dbm={:?} rate_max={} ctl={} flags={:#x} caps={:#x}\n",
        cfg.channel_mhz,
        cfg.phy_mode,
        cfg.reg_domain,
        cfg.power_limit,
        cfg.twice_max_reg_power,
        cfg.twice_antenna_reduction,
        cfg.twice_antenna_gain,
        cfg.tx_chains,
        summary.reg_power_quarter_dbm,
        summary.cck_0x100_quarter_dbm,
        cfg.rate_max,
        cfg.ctl,
        cfg.flags,
        cfg.caps,
    );
}
