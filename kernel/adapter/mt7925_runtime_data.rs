// SPDX-License-Identifier: GPL-2.0-only
//! Original native station datapath composition across PCI lifetime.
//!
//! The physical graph and common Core already own the RX association,
//! endpoint, scheduler and TX-ring resources. This owner joins the actual
//! deferred terminal and RX callback services to that same private
//! frontend; it does not allocate another radio, scheduler or netdev.

use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch,
    endpoint::Activation,
    inventory::{InterfaceId, ProfileSource, WiphyId},
    runtime::production::Phase,
};
use wireless_mac80211::mlme::ConnectionId;
use wireless_mt7925::session::Epoch;
use wireless_mt7925::{
    control::BssState,
    status::Station,
    tx_admission::{InterfaceRoute, OwnerContext},
};

use super::{Family, FamilyCore, Host, Rx, Status, StatusSink, data, data_ref, endpoint, errno};
use crate::{
    mt7925_driver::{Frontend, Port},
    mt7925_netdev::scheduled::{
        Account,
        pump::{Clock, Pump},
        terminal,
    },
    mt7925_production::{Device, Tx, Wake},
    netdev::Endpoint,
    production_core::Core,
    production_rx::{Ingress, Receiver},
    production_status::CoreSink,
};

/// Original scheduler credit publisher. It may be kicked under Core;
/// the existing deferred worker resolves the live frontend afterwards.
struct CreditWake<S: terminal::Sink>(Arc<terminal::Deferred<S>>);

impl<S: terminal::Sink> Wake for CreditWake<S> {
    fn kick(&self) {
        terminal::Deferred::request_data(&self.0);
    }
}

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
        let credit: Arc<dyn Wake> = Arc::new(CreditWake(self.terminal.clone()), GFP_KERNEL)?;
        family
            .core
            .preparing(id, |frontend| {
                data::<H>(frontend)?.install_credit_wake(credit)
            })
            .map_err(errno)?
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

/// A real hardware or scheduler credit was reclaimed, outside native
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
            // Queue only, never enter Core from the endpoint callback.
            device.interfaces.credit();
            Some(pump.clone())
        })
        .ok()
        .flatten();
    if let Some(pump) = pump {
        Pump::kick(&pump);
    }
}

/// Exact connection's host activation transaction. It retains the one
/// original endpoint and Port; it neither allocates another association
/// nor permits a stale control effect to publish a replacement.
pub(crate) struct DataTransport<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    core: Core<I, F, G>,
    project: fn(&mut F) -> dispatch::Result<&mut Device<P, I, F, G, S>>,
    port: Arc<Port<P>>,
    endpoint: Arc<Endpoint<Tx<P, I, F, G, S>>>,
    id: InterfaceId,
    connection: ConnectionId,
    primary: Station,
}

impl<P, I, F, G, S> Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// Capture the original endpoint under Core after association setup.
    /// Activate/close only outside Core and the native operation locks.
    pub(crate) fn data_transport(
        &self,
        id: InterfaceId,
        connection: ConnectionId,
    ) -> dispatch::Result<DataTransport<P, I, F, G, S>> {
        let binding = self.binding.as_ref().ok_or(dispatch::Error::NO_DEVICE)?;
        if binding.pump.wiphy() != id.wiphy() || self.retired {
            return Err(dispatch::Error::STALE);
        }
        Ok(DataTransport {
            core: binding.core.clone(),
            project: binding.project,
            port: self.port.clone(),
            endpoint: self.endpoint(id).ok_or(dispatch::Error::STALE)?,
            id,
            connection,
            primary: self.data.activation_primary(id, connection)?,
        })
    }
}

impl<P, I, F, G, S> DataTransport<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// Capture the actual connected BSS and association while holding
    /// the original Port -> station operation -> association -> registry
    /// gates. Join the same host/shared activation under Core. Carrier is
    /// exposed only after that join; no fallible operation follows it.
    #[inline(never)]
    pub(crate) fn activate(&self) -> dispatch::Result<Activation<InterfaceRoute>> {
        self.port.with_live(|live| {
            live.stations.serialize_tx(|| {
                live.association.with_tx(|peer| {
                    live.stations.encode(|native| {
                        if native.record(self.primary).ok().and_then(|record| record.bss_profile())
                            .is_none_or(|profile| profile.state != BssState::Connected)
                        {
                            return Err(dispatch::Error::NOT_CONNECTED);
                        }
                        let route = InterfaceRoute::new(native, self.primary)
                            .map_err(|_| dispatch::Error::STALE)?;
                        self.core.live(self.id.wiphy(), |frontend, registry| {
                            let device = (self.project)(frontend)?;
                            if device.data.epoch() != self.port.epoch()
                                || device.endpoint(self.id).is_none_or(|endpoint|
                                    !core::ptr::eq(&*endpoint, &*self.endpoint))
                            {
                                return Err(dispatch::Error::STALE);
                            }
                            device.data.qualify_activation(
                                registry, self.id, self.connection, route, Clock::now().ms,
                                |link| route.check(native, link.station).is_ok()
                                    && matches!(peer(link.station), Some(OwnerContext::Peer(context)) if context.link == link),
                            )?;
                            self.endpoint.activate(route, |activation| {
                                device.data.activate(registry, self.id, self.connection, activation)
                            })
                        })?
                    })
                })
            })
        }).map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Close shared data queues and schedule terminal drainage first,
    /// then join host producers without
    /// Core or Port. A stale receipt cannot close a new connection.
    pub(crate) fn close(&self, activation: Activation<InterfaceRoute>) -> dispatch::Result<()> {
        if activation.endpoint() != self.id.wire() || activation.route().primary() != self.primary {
            return Err(dispatch::Error::STALE);
        }
        self.core.terminal(self.id.wiphy(), |frontend, _| {
            let device = (self.project)(frontend)?;
            if device.data.epoch() != self.port.epoch() {
                return Err(dispatch::Error::STALE);
            }
            device.data.deactivate(self.id, self.connection, activation)
        })??;
        let receipt = self.endpoint.join_association_close(Some(activation))?;
        self.core.terminal(self.id.wiphy(), |frontend, _| {
            let device = (self.project)(frontend)?;
            if device.data.epoch() != self.port.epoch()
                || device.retirement_endpoint(self.id).is_none_or(|endpoint| !core::ptr::eq(&*endpoint, &*self.endpoint))
            {
                return Err(dispatch::Error::STALE);
            }
            device.data.join_host_close(self.id, self.connection, receipt)
        })?
    }

    /// Join the original shared peer only after host closure, software
    /// FIFO drainage, physical terminal receipts and status transport.
    /// BUSY retains ownership; terminal progress wakes the control owner.
    /// This does not certify a native WCID/event fence: the caller still
    /// owes that independent physical retirement before recycling WCIDs.
    pub(crate) fn retire(&self) -> dispatch::Result<()> {
        self.core.terminal(self.id.wiphy(), |frontend, _| {
            let device = (self.project)(frontend)?;
            if device.data.epoch() != self.port.epoch() {
                return Err(dispatch::Error::STALE);
            }
            if !self.endpoint.association_drained() {
                return Err(dispatch::Error::BUSY);
            }
            device.data.retire_peer(self.id, self.connection)
        })?
    }
}
