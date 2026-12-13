// SPDX-License-Identifier: GPL-2.0-only
//! Sleepable CQM programming and original-interface event attribution.

use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    cnm_residency,
    cqm::{self, Notice, Owner, Prepared, Publication, Threshold, Ticket},
    dma_link, offchannel,
    session::Epoch,
    status::Station,
    transport::{self, Observation},
};

use super::{
    mt7925::ReceiveSink,
    mt7925_inbox::Events,
    mt7925_offchannel::{self, EventRouter as OffchannelRouter},
    mt7925_service::Engine,
    mt7925_station::Stations,
    mt7925_status::Delivery,
};

#[derive(Debug)]
pub(crate) enum Failure {
    Monitor(cqm::Error),
    Kernel(Error),
    Transport(transport::Error<dma_link::Error<Error, Error>>),
}

impl From<cqm::Error> for Failure {
    fn from(error: cqm::Error) -> Self {
        Self::Monitor(error)
    }
}

/// Upper-layer notifications, without the monitor or registry lock held.
/// Do not issue commands synchronously from the event callback.
/// Recheck the original incarnation before any deferred upper-layer delivery.
pub(crate) trait Observer: mt7925_offchannel::Observer {
    fn cqm(&mut self, notice: Notice) -> Result;

    /// Optional original CNM residency notification on the existing
    /// serialized MCU consumer, after dropping registry and CNM locks.
    /// No synchronous command, blocking work, or RF admission decision.
    /// The collector may project the receipt into its existing recorder.
    fn cnm_observation(&mut self, _receipt: cnm_residency::Receipt) {}

}

pub(crate) struct Router<E, T: Send + 'static, C: Delivery<T>> {
    controller: Arc<Controller>,
    stations: Arc<Stations<T, C>>,
    other: E,
}

impl<E, T: Send + 'static, C: Delivery<T>> Router<E, T, C> {
    pub(crate) fn matches_owners(
        &self,
        controller: &Arc<Controller>,
        stations: &Arc<Stations<T, C>>,
    ) -> bool {
        Arc::ptr_eq(&self.controller, controller) && Arc::ptr_eq(&self.stations, stations)
    }
}

impl<E: Observer, T: Send + 'static, C: Delivery<T>> Events for Router<E, T, C> {
    fn event(&mut self, observation: Observation<'_>) -> Result {
        let event = observation.event();
        if event.unified() && event.id == cnm_residency::EVENT {
            // CNM is optional diagnostics, not a command completion or RF
            // grant. Retain the original receipt under the real registry.
            // Malformed diagnostic data must not fault the baseline.
            match self.stations.observe_cnm(observation) {
                Ok(ingress) => {
                    if let Some(receipt) = ingress.observed() {
                        self.other.cnm_observation(receipt);
                    }
                }
                Err(error) => {
                    pr_debug!("MT7925 CNM observation rejected: {:?}\n", error);
                }
            }
            return self.other.event(observation);
        }
        if !event.unified() || event.id != cqm::EVENT {
            return self.other.event(observation);
        }
        let notice = self
            .stations
            .encode(|registry| {
                self.controller
                    .state
                    .lock()
                    .event(registry, self.controller.epoch, event.payload)
            })
            .map_err(|_| EIO)?;
        if let Some(notice) = notice {
            self.other.cqm(notice)?;
        }
        Ok(())
    }
}

impl<E: Observer, T: Send + 'static, C: Delivery<T>> mt7925_offchannel::Observer
    for Router<E, T, C>
{
    fn offchannel(&mut self, notice: offchannel::Notice) -> Result {
        self.other.offchannel(notice)
    }
}

pub(crate) type EventsFor<E, T, C> = OffchannelRouter<Router<E, T, C>>;

#[pin_data]
pub(crate) struct Controller {
    epoch: Epoch,
    #[pin]
    state: Mutex<Owner>,
    #[pin]
    operation: Mutex<()>,
}

impl Controller {
    pub(crate) fn allocate(epoch: Epoch) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                epoch,
                state <- kernel::new_mutex!(Owner::new(*epoch), "mt7925-cqm-state"),
                operation <- kernel::new_mutex!((), "mt7925-cqm-command"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn router<E, T: Send + 'static, C: Delivery<T>>(
        controller: &Arc<Self>,
        stations: &Arc<Stations<T, C>>,
        other: E,
    ) -> Router<E, T, C> {
        Router {
            controller: controller.clone(),
            stations: stations.clone(),
            other,
        }
    }

    /// The caller verifies the interface is an associated station and
    /// serializes against association changes and station removal.
    pub(crate) fn start<E: Observer, S: ReceiveSink, D, F, T: Send + 'static, C: Delivery<T>>(
        controller: &Arc<Self>,
        engine: &Engine<EventsFor<E, T, C>, S, D, F>,
        stations: &Arc<Stations<T, C>>,
        station: Station,
        threshold: Threshold,
    ) -> core::result::Result<Ticket, Failure> {
        let _operation = controller.operation.lock();
        let prepared = stations
            .encode(|registry| controller.state.lock().start(registry, station, threshold))?;
        Self::send(controller, engine, stations, prepared)?;
        Ok(prepared.ticket)
    }

    pub(crate) fn stop<E: Observer, S: ReceiveSink, D, F, T: Send + 'static, C: Delivery<T>>(
        controller: &Arc<Self>,
        engine: &Engine<EventsFor<E, T, C>, S, D, F>,
        stations: &Arc<Stations<T, C>>,
        ticket: Ticket,
    ) -> core::result::Result<(), Failure> {
        let _operation = controller.operation.lock();
        let prepared = controller.state.lock().stop(ticket)?;
        Self::send(controller, engine, stations, prepared)
    }

    fn send<E: Observer, S: ReceiveSink, D, F, T: Send + 'static, C: Delivery<T>>(
        controller: &Arc<Self>,
        engine: &Engine<EventsFor<E, T, C>, S, D, F>,
        stations: &Arc<Stations<T, C>>,
        prepared: Prepared,
    ) -> core::result::Result<(), Failure> {
        // Commit publication while still under the exact command/event
        // engine lock, before an idle worker can dispatch the first event.
        // No monitor or station lock is held during transport publication.
        match engine.command_checked(
            |outer| {
                let router = outer.other();
                router.matches_owners(controller, stations)
            },
            |transport| {
                if transport.epoch() != controller.epoch {
                    controller
                        .state
                        .lock()
                        .published(prepared.ticket, Publication::Unpublished)?;
                    return Err(Failure::Monitor(cqm::Error::Target));
                }
                let result = transport.send(cqm::COMMAND, &prepared.bytes);
                let publication = match &result {
                    Ok(()) => Publication::Published,
                    Err(transport::Error::Publication(transport::Publication::Unpublished(_))) => {
                        Publication::Unpublished
                    }
                    Err(_) => Publication::Ambiguous,
                };
                controller
                    .state
                    .lock()
                    .published(prepared.ticket, publication)?;
                result.map_err(Failure::Transport)
            },
        ) {
            Ok(result) => result,
            Err(error) => {
                controller
                    .state
                    .lock()
                    .published(prepared.ticket, Publication::Unpublished)?;
                Err(Failure::Kernel(error))
            }
        }
    }

    pub(crate) fn references(&self, station: Station) -> bool {
        self.state.lock().references(station)
    }

    /// # Safety
    /// Firmware no longer emits events for this monitor and all prior
    /// notifications have drained from hardware and CPU queues. Publishing
    /// disable alone is not that evidence.
    pub(crate) unsafe fn release_after_fence(
        &self,
        ticket: Ticket,
    ) -> core::result::Result<(), Failure> {
        let _operation = self.operation.lock();
        self.state
            .lock()
            .release_after_fence(ticket)
            .map_err(Failure::Monitor)
    }
}
