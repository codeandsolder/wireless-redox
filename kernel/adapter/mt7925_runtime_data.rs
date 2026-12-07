// SPDX-License-Identifier: GPL-2.0-only
//! Original native station datapath composition across PCI lifetime.
//!
//! The physical graph and common Core already own the RX association,
//! endpoint, scheduler and TX-ring resources. This owner joins the actual
//! deferred terminal and RX callback services to that same private
//! frontend; it does not allocate another radio, scheduler or netdev.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{inventory::WiphyId, runtime::production::Phase};
use wireless_mt7925::session::Epoch;

use super::{Family, FamilyCore, Host, Rx, Status, StatusSink, data, data_ref, endpoint, errno};
use crate::{
    mt7925_netdev::scheduled::{pump::Pump, terminal},
    production_rx::{Ingress, Receiver},
    production_status::CoreSink,
};

pub(super) struct Runtime<H: Host> {
    sink: StatusSink<H>,
    terminal: Status<H>,
    receive: Arc<Rx<H>>,
}

impl<H: Host> Runtime<H> {
    pub(super) fn allocate(epoch: Epoch, host: &H) -> Result<Self> {
        let sink = CoreSink::allocate(epoch, host.signals())?;
        let terminal = terminal::Deferred::allocate(sink.clone())?;
        let receive = Receiver::allocate(epoch, host.management())?;
        Ok(Self {
            sink,
            terminal,
            receive,
        })
    }

    pub(super) fn terminal(&self) -> Status<H> {
        self.terminal.clone()
    }

    pub(super) fn receive(&self) -> Arc<Rx<H>> {
        self.receive.clone()
    }

    /// The original shared publication is still private, with its one
    /// scheduler pump and endpoint projection already prepared. A partial
    /// bind remains in this object for the same PCI retirement path.
    pub(super) fn bind(&self, family: &Family<H>, id: WiphyId) -> Result {
        self.sink
            .bind(
                family.core.clone(),
                id,
                family.publisher,
                data::<H>,
                wake_data::<H>,
            )
            .map_err(errno)?;
        self.receive
            .bind(Ingress::new(
                family.core.clone(),
                id,
                family.publisher,
                data_ref::<H>,
                endpoint::<H>,
            ))
            .map_err(errno)
    }

    /// Logical admission is closed first. Join the original association
    /// receive publication before endpoint and physical resource release.
    pub(super) fn close_receive(&self) -> Result {
        self.receive.close_join().map_err(errno)
    }

    /// Terminal ownership outlives logical closure and physical DMA drain.
    /// This boundary is entered only after all original native producers
    /// have joined. Failed notification work retains its original receipt.
    pub(super) fn join_terminal(&self) -> Result {
        terminal::Deferred::seal_join(&self.terminal)
    }

    pub(super) fn detach(&self) -> Result {
        self.sink.detach().map_err(errno)
    }
}

/// A real scheduler credit was reclaimed by Deferred, outside native
/// locks. Resolve the original live pump from the exact retained wiphy
/// and epoch, clone under Core, and kick only after dropping Core.
/// A late completion can still retire status in Closing but cannot
/// resurrect data publication or wake a replacement epoch.
fn wake_data<H: Host>(core: &FamilyCore<H>, id: WiphyId, epoch: Epoch) {
    let pump = core
        .inspect_retained(id, |frontend, phase| {
            if phase != Phase::Live {
                return None;
            }
            let device = H::project_ref(frontend).ok()?;
            let binding = device.binding.as_ref()?;
            let pump = &binding.pump;
            if pump.wiphy() != id || pump.epoch() != epoch {
                return None;
            }
            Some(pump.clone())
        })
        .ok()
        .flatten();
    if let Some(pump) = pump {
        Pump::kick(&pump);
    }
}
