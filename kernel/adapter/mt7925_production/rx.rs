// SPDX-License-Identifier: GPL-2.0-only
//! Publish the original authenticated RX owners to the exact shared
//! station, endpoint or netlink socket. The association delivery gate
//! serializes this producer against native link and replay retirement.

use kernel::sync::Arc;
use wireless_cfg80211::{
    dispatch::{self, replies::ControlRx},
    endpoint::Activation,
    inventory::{InterfaceId, ProfileSource, WiphyId},
    nl80211::Error as WireError,
    regulatory::PolicyProvider,
    runtime::{
        control_port::Delivery,
        production::{EventPhase, EventWork},
    },
};
use wireless_ieee80211::msdu::EthernetHeader;
use wireless_mt7925::{
    rx_admission::{Admitted, Link},
    tx_admission::InterfaceRoute,
};

use super::{
    genl::{Net, Publisher},
    mt7925_rx::{EthernetBatch, EthernetFrame, Reception},
    netdev::{Endpoint, Transmit},
    production_core::Core,
    production_station::Datapath,
};

type Route = Activation<InterfaceRoute>;
type DResult<T> = dispatch::Result<T>;
type Project<F, R> = fn(&mut F) -> DResult<&mut Datapath<R>>;
type EndpointOf<F, T> = fn(&F, InterfaceId) -> Option<Arc<Endpoint<T>>>;

enum Destination<T: Transmit<Route = InterfaceRoute>> {
    Ethernet(Arc<Endpoint<T>>, Route, EthernetHeader),
    Control(Net, Route, ControlRx),
}

/// Retain an original event receipt if the transport delivered but the
/// shared owner join failed. Do not retry publication or retire the PHY
/// while the original receipt is outstanding.
struct Pending {
    work: Option<EventWork<()>>,
    delivered: Option<DResult<()>>,
}

#[derive(Default)]
pub(crate) struct Report {
    pub(crate) ethernet: usize,
    pub(crate) control: usize,
    pub(crate) dropped: usize,
}

pub(crate) struct Ingress<I, F, G, R, T: Transmit<Route = InterfaceRoute>> {
    core: Core<I, F, G>,
    wiphy: WiphyId,
    publisher: Publisher,
    project: Project<F, R>,
    endpoint: EndpointOf<F, T>,
    pending: Option<Pending>,
}

impl<I: ProfileSource, F, G, R: PolicyProvider, T: Transmit<Route = InterfaceRoute>>
    Ingress<I, F, G, R, T>
{
    pub(crate) fn new(
        core: Core<I, F, G>,
        wiphy: WiphyId,
        publisher: Publisher,
        project: Project<F, R>,
        endpoint: EndpointOf<F, T>,
    ) -> Self {
        Self {
            core,
            wiphy,
            publisher,
            project,
            endpoint,
            pending: None,
        }
    }

    /// Join outstanding transport work before accepting more receive owners
    /// and again after the producer is closed, before frontend retirement.
    pub(crate) fn join(&mut self) -> DResult<()> {
        if let Some(pending) = &mut self.pending {
            self.core.finish_notification(
                &mut pending.work,
                pending.delivered.ok_or(dispatch::Error::PROTOCOL)?,
                |_, _, (), _| (),
            )?;
            self.pending = None;
        }
        Ok(())
    }

    fn destination(
        &self,
        source: Link,
        frame: &EthernetFrame,
        protected: bool,
        reception: Option<Reception>,
    ) -> DResult<Destination<T>> {
        self.core.live(self.wiphy, |frontend, registry| {
            let (owner, delivery) = (self.project)(frontend)?.receive(
                registry,
                source,
                frame.header(),
                protected,
                reception,
            )?;
            let activation = owner.activation()?;
            let id = owner.id();
            match delivery {
                Delivery::Ethernet(header) => Ok(Destination::Ethernet(
                    (self.endpoint)(frontend, id).ok_or(dispatch::Error::STALE)?,
                    activation,
                    header,
                )),
                Delivery::Netlink(rx) => {
                    Ok(Destination::Control(owner.net().clone(), activation, rx))
                }
            }
        })?
    }

    fn control(
        &mut self,
        source: Link,
        frame: &EthernetFrame,
        protected: bool,
        net: &Net,
        activation: Route,
        original: ControlRx,
    ) -> DResult<()> {
        let length = frame
            .payload_len()
            .map_err(|e| dispatch::Error::platform(e.to_errno()))?;
        let capacity = length
            .checked_add(128)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let result = self.core.notify(
            self.wiphy,
            EventPhase::Live,
            self.publisher,
            Some(net),
            capacity,
            |frontend, registry, output| {
                let (owner, delivery) = (self.project)(frontend)?.receive(
                    registry,
                    source,
                    frame.header(),
                    protected,
                    None,
                )?;
                let Delivery::Netlink(rx) = delivery else {
                    return Err(dispatch::Error::STALE);
                };
                if owner.activation()? != activation
                    || rx.socket != original.socket
                    || rx.interface.id != original.interface.id
                    || rx.link != original.link
                {
                    return Err(dispatch::Error::STALE);
                }
                let event = rx.event(output, length, |out| {
                    frame.copy_payload(out).map_err(|_| WireError::Payload)
                })?;
                Ok((event, ()))
            },
            |_, _, (), delivered| delivered,
        );
        match result {
            Ok(delivered) => delivered,
            Err(error) => {
                if error.retained.is_some() {
                    self.pending = Some(Pending {
                        work: error.retained,
                        delivered: error.delivery,
                    });
                }
                Err(error.error)
            }
        }
    }

    /// The caller holds the native association delivery gate but not the
    /// state, station or ring mutex. All netif_rx and netlink publication
    /// occur outside Core. A failed control-port delivery never becomes
    /// Ethernet delivery. Invalid individual MSDUs do not suppress the
    /// remainder of an already authenticated aggregate.
    pub(crate) fn deliver(&mut self, source: Link, batch: EthernetBatch) -> DResult<Report> {
        self.join()?;
        let protected = matches!(batch.admitted, Admitted::Protected(_));
        let mut report = Report::default();
        let mut reception = batch.reception;
        for mut frame in batch.frames {
            match self.destination(source, &frame, protected, reception.take()) {
                Ok(Destination::Ethernet(endpoint, activation, header)) => {
                    let bytes = frame.len();
                    let delivered = frame.rewrite(header).and_then(|()| {
                        endpoint.with_receive(activation, |receive| {
                            // SAFETY: the exact activation lease retains the
                            // registered netdev; the skb is still private.
                            let accepted = unsafe { frame.enqueue(receive.device()) } == 0;
                            receive.account(bytes, accepted);
                            accepted
                        })
                    });
                    if delivered == Ok(true) {
                        report.ethernet += 1;
                    } else {
                        report.dropped += 1;
                    }
                }
                Ok(Destination::Control(net, activation, rx)) => {
                    match self.control(source, &frame, protected, &net, activation, rx) {
                        Ok(()) => report.control += 1,
                        Err(error) if self.pending.is_some() => return Err(error),
                        Err(_) => report.dropped += 1,
                    }
                }
                Err(_) => report.dropped += 1,
            }
        }
        Ok(report)
    }
}

use super::mt7925_association::{Delivery as NativeDelivery, Management};
use kernel::{prelude::*, sync::Mutex};
use wireless_mt7925::session::Epoch;

/// The concrete upper owner consumes RX delivery accounting and faults.
/// Management and BA notifications remain the original native callbacks.
pub(crate) trait Observer: Management {
    fn data_result(&self, source: Link, result: DResult<Report>);
}

enum Phase<I, F, G, R, T: Transmit<Route = InterfaceRoute>> {
    Unbound,
    Bound(Ingress<I, F, G, R, T>),
    Paused(Ingress<I, F, G, R, T>),
    Closing(Ingress<I, F, G, R, T>),
    Closed,
}

/// Callback owner created before native PCI boot and bound exactly once
/// to the actual reserved wiphy. The physical frontend owns this Arc;
/// it must not be stored in Core's frontend (which would form a cycle).
#[pin_data]
pub(crate) struct Receiver<I, F, G, R, T: Transmit<Route = InterfaceRoute>, M> {
    epoch: Epoch,
    management: M,
    #[pin]
    phase: Mutex<Phase<I, F, G, R, T>>,
}

impl<I: ProfileSource, F, G, R: PolicyProvider, T: Transmit<Route = InterfaceRoute>, M>
    Receiver<I, F, G, R, T, M>
{
    pub(crate) fn allocate(epoch: Epoch, management: M) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                epoch, management,
                phase <- kernel::new_mutex!(Phase::Unbound, "mt7925-production-rx"),
            }),
            GFP_KERNEL,
        )
    }

    /// The caller retains the original physical owner through close/join.
    /// Bind before exposing the wiphy; ingress itself only accepts live work.
    pub(crate) fn bind(&self, ingress: Ingress<I, F, G, R, T>) -> DResult<()> {
        let mut phase = self.phase.lock();
        if !matches!(*phase, Phase::Unbound) {
            return Err(dispatch::Error::BUSY);
        }
        let epoch = ingress.core.preparing(ingress.wiphy, |frontend| {
            (ingress.project)(frontend).map(|data| data.epoch())
        })??;
        if epoch != self.epoch {
            return Err(dispatch::Error::STALE);
        }
        *phase = Phase::Bound(ingress);
        Ok(())
    }

    /// Reversibly close upper data delivery. Joining the phase mutex
    /// excludes the active callback, and pending notification receipts
    /// remain in the original ingress even if their join fails.
    pub(crate) fn pause_join(&self) -> DResult<()> {
        let mut phase = self.phase.lock();
        let original = core::mem::replace(&mut *phase, Phase::Closed);
        match original {
            Phase::Bound(ingress) | Phase::Paused(ingress) => *phase = Phase::Paused(ingress),
            other => {
                *phase = other;
                return Err(dispatch::Error::STALE);
            }
        }
        let Phase::Paused(ingress) = &mut *phase else {
            return Err(dispatch::Error::STALE);
        };
        ingress.join()
    }

    /// Reopen original data ingress only after notification join.
    pub(crate) fn resume(&self) -> DResult<()> {
        let mut phase = self.phase.lock();
        if let Phase::Bound(ingress) = &mut *phase {
            return ingress.join();
        }
        let Phase::Paused(ingress) = &mut *phase else {
            return Err(dispatch::Error::STALE);
        };
        ingress.join()?;
        let original = core::mem::replace(&mut *phase, Phase::Closed);
        let Phase::Paused(ingress) = original else {
            *phase = original;
            return Err(dispatch::Error::STALE);
        };
        *phase = Phase::Bound(ingress);
        Ok(())
    }

    /// Stop new data callbacks, join any event receipt, then release the
    /// Core reference. Call outside the Port, association and Core locks;
    /// the callback itself holds association gate -> phase -> Core.
    pub(crate) fn close_join(&self) -> DResult<()> {
        let mut phase = self.phase.lock();
        let original = core::mem::replace(&mut *phase, Phase::Closed);
        let mut ingress = match original {
            Phase::Bound(ingress) | Phase::Paused(ingress) | Phase::Closing(ingress) => ingress,
            Phase::Unbound | Phase::Closed => return Ok(()),
        };
        if let Err(error) = ingress.join() {
            *phase = Phase::Closing(ingress);
            return Err(error);
        }
        // Drop the potentially last Core handle outside the callback lock.
        drop(phase);
        drop(ingress);
        Ok(())
    }
}

impl<I, F, G, R, T, M> NativeDelivery for Arc<Receiver<I, F, G, R, T, M>>
where
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    R: PolicyProvider + 'static,
    T: Transmit<Route = InterfaceRoute>,
    M: Observer,
{
    type Management = M;
    fn management(&self) -> &M {
        &self.management
    }

    fn data(&self, source: Link, batch: EthernetBatch) {
        let result = {
            let mut phase = self.phase.lock();
            match &mut *phase {
                Phase::Bound(ingress) if source.station.epoch == self.epoch => {
                    ingress.deliver(source, batch)
                }
                Phase::Paused(_) if source.station.epoch == self.epoch => {
                    // Native RX may still drain while HIF stops. These
                    // authenticated CPU frames are ordinary receive drops,
                    // not a lost native ownership or containment fault.
                    Ok(Report {
                        dropped: batch.frames.len(),
                        ..Report::default()
                    })
                }
                _ => Err(dispatch::Error::STALE),
            }
        };
        self.management.data_result(source, result);
    }
}
