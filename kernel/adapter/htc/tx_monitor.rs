// SPDX-License-Identifier: GPL-2.0-only
//! Original ingress reservation and CE publication for TX-monitor commands.

use super::{Controller, Pending, PrepareError, Protocol, Ticket};
use wireless_ath12k::{
    transport::{Transport, TxMonitorProgress},
    tx_monitor::Filter,
    tx_monitor_rings::Ready,
};

impl<P: Protocol> Controller<P> {
    /// Bind the actual retained ring owner, after priming its source.
    pub(crate) fn begin_tx_monitor(&self, rings: &Ready<'_>) -> Result<(), PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        ingress.transport_mut()?.begin_tx_monitor(rings)?;
        Ok(())
    }

    /// Map the next original setup command outside the ingress lock.
    pub(crate) fn prepare_tx_monitor_setup(&self) -> Result<Option<Pending>, PrepareError> {
        self.prepare_htt_publication(Ticket::TxMonitor, Transport::prepare_tx_monitor_setup)
    }

    /// Map the exact requested filter intent on the bound ring.
    pub(crate) fn prepare_tx_monitor_filter(
        &self,
        filter: Filter,
    ) -> Result<Option<Pending>, PrepareError> {
        self.prepare_htt_publication(Ticket::TxMonitor, |transport| {
            transport.prepare_tx_monitor_filter(filter)
        })
    }

    /// Observe CE publication only; this never establishes a firmware fence.
    pub(crate) fn tx_monitor_progress(&self) -> Result<Option<TxMonitorProgress>, PrepareError> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        Ok(ingress.transport_mut()?.tx_monitor_progress())
    }
}
