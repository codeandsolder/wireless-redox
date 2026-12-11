// SPDX-License-Identifier: GPL-2.0-only
//! Sleepable command/event composition for one off-channel owner.
//!
//! The operation lock serializes start and stop. The state lock is never
//! held during an MCU transaction: grants and completion can arrive before
//! the result and are dispatched by that same command owner.

use kernel::{
    prelude::*,
    sync::{Arc, Mutex},
};
use wireless_mt7925::{
    boot::{self, Control},
    dma_link,
    mcu::Response,
    mmio::Address,
    offchannel::{self, Notice, Owner, Prepared, Progress, Ticket},
    regulatory::Regulatory,
    scan::retirement::{Layout, Observation},
    session::{Epoch, Reply},
    station::{Outcome, Registry},
    status::Station,
    transport::{self, Doorbell, Publication},
};

use super::{
    mt7925::{ReceiveSink, monotonic_ms},
    mt7925_inbox::Events,
    mt7925_irq::ControlPlane,
    mt7925_scan::Routes,
    mt7925_service::Engine,
};

#[derive(Debug)]
pub(crate) enum Failure {
    Lane(offchannel::Error),
    Kernel(Error),
    Transport(transport::Error<dma_link::Error<Error, Error>>),
    Status(u32),
    Response,
}

impl From<offchannel::Error> for Failure {
    fn from(error: offchannel::Error) -> Self {
        Self::Lane(error)
    }
}

/// Non-lane event consumer and off-channel notification sideband.
/// Callbacks cannot synchronously issue another MCU command.
pub(crate) trait Observer: Events {
    fn offchannel(&mut self, notice: Notice) -> Result;
}

pub(crate) struct EventRouter<E> {
    controller: Arc<Controller>,
    routes: Arc<Routes>,
    other: E,
}

impl<E> EventRouter<E> {
    pub(crate) fn matches_controller(&self, controller: &Arc<Controller>) -> bool {
        Arc::ptr_eq(&self.controller, controller)
    }

    pub(crate) const fn other(&self) -> &E {
        &self.other
    }
}

impl<E: Observer> Events for EventRouter<E> {
    fn event(&mut self, observation: transport::Observation<'_>) -> Result {
        let event = observation.event();
        if event.unified()
            && matches!(
                event.id,
                wireless_mt7925::scan::EVENT | wireless_mt7925::roc::EVENT
            )
        {
            let notice = self
                .controller
                .state
                .lock()
                .event(self.controller.epoch, event, monotonic_ms())
                .map_err(|_| EIO)?;
            if let Some(ticket) = notice.immediate {
                self.routes.terminal(ticket);
            }
            self.other.offchannel(notice)
        } else {
            self.other.event(observation)
        }
    }
}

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
                state <- kernel::new_mutex!(Owner::new(*epoch), "mt7925-offchannel-state"),
                operation <- kernel::new_mutex!((), "mt7925-offchannel-command"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn router<E>(
        controller: &Arc<Self>,
        routes: Arc<Routes>,
        other: E,
    ) -> EventRouter<E> {
        EventRouter {
            controller: controller.clone(),
            routes,
            other,
        }
    }

    pub(crate) fn progress(&self, regulatory: &Regulatory) -> Progress {
        self.state.lock().progress(regulatory, monotonic_ms())
    }

    pub(crate) fn next_deadline_ms(&self) -> Option<u64> {
        self.state.lock().next_deadline_ms()
    }

    pub(super) fn immediate_scan_retained(&self) -> bool {
        self.state.lock().immediate_scan_retained()
    }

    pub(crate) fn references(&self, station: Station) -> bool {
        self.state.lock().references(station)
    }

    pub(crate) fn lease(
        &self,
        registry: &Registry,
        regulatory: &Regulatory,
        ticket: Ticket,
        station: Station,
    ) -> Option<offchannel::Lease> {
        self.state
            .lock()
            .lease(registry, regulatory, ticket, station, monotonic_ms())
    }

    /// The preparation callback may borrow the station registry to validate
    /// exact identities. It must not issue MCU commands. The caller retains
    /// the device-level control serialization against station removal and
    /// regulatory replacement for the complete operation.
    pub(crate) fn start<E: Observer, S: ReceiveSink, T, F, A>(
        controller: &Arc<Self>,
        engine: &Engine<EventRouter<E>, S, T, F>,
        scratch: &mut [u8],
        before_stage: impl FnOnce(Ticket) -> Result<A>,
        publish: impl FnOnce(A, &mut Doorbell<'_>) -> Result,
        prepare: impl FnOnce(
            &Mutex<Owner>,
            &mut [u8],
        ) -> core::result::Result<Prepared, offchannel::Error>,
    ) -> core::result::Result<Ticket, Failure> {
        let _operation = controller.operation.lock();
        let prepared = prepare(&controller.state, scratch)?;
        // Prepare the exact observation owner before DMA staging. Its
        // route will only become visible at the guarded producer boundary.
        // An allocation failure is definitely unpublished.
        let result = before_stage(prepared.ticket)
            .map_err(Failure::Kernel)
            .and_then(|stage| {
                Self::send(controller, engine, prepared, scratch, |doorbell| {
                    publish(stage, doorbell)
                })
            });
        controller
            .state
            .lock()
            .start_result(prepared.ticket, outcome(&result))?;
        result.map(|()| prepared.ticket)
    }

    /// Execute the independent scheduled enable under the same command
    /// owner, preserving the configured ticket on unpublished failure.
    pub(crate) fn enable<E: Observer, S: ReceiveSink, T, F>(
        controller: &Arc<Self>,
        engine: &Engine<EventRouter<E>, S, T, F>,
        prepare: impl FnOnce(
            &Mutex<Owner>,
            &mut [u8],
        ) -> core::result::Result<Prepared, offchannel::Error>,
    ) -> core::result::Result<(), Failure> {
        let _operation = controller.operation.lock();
        let mut scratch = [0; 12];
        let prepared = prepare(&controller.state, &mut scratch)?;
        let result = Self::send(controller, engine, prepared, &scratch, unconditional);
        controller
            .state
            .lock()
            .enable_result(prepared.ticket, outcome(&result))?;
        result
    }

    pub(crate) fn take_scheduled(
        &self,
        registry: &Registry,
        regulatory: &Regulatory,
        ticket: Ticket,
    ) -> bool {
        self.state
            .lock()
            .take_scheduled(registry, regulatory, ticket)
    }

    pub(crate) fn stop<E: Observer, S: ReceiveSink, T, F>(
        controller: &Arc<Self>,
        engine: &Engine<EventRouter<E>, S, T, F>,
        ticket: Ticket,
    ) -> core::result::Result<(), Failure> {
        let _operation = controller.operation.lock();
        let mut scratch = [0; 16];
        let prepared = controller.state.lock().prepare_stop(ticket, &mut scratch)?;
        let result = Self::send(controller, engine, prepared, &scratch, unconditional);
        controller
            .state
            .lock()
            .stop_result(ticket, outcome(&result))?;
        result
    }

    fn send<E: Observer, S: ReceiveSink, T, F>(
        controller: &Arc<Self>,
        engine: &Engine<EventRouter<E>, S, T, F>,
        prepared: Prepared,
        scratch: &[u8],
        publish: impl FnOnce(&mut Doorbell<'_>) -> Result,
    ) -> core::result::Result<(), Failure> {
        let bytes = scratch
            .get(..prepared.len)
            .ok_or(Failure::Lane(offchannel::Error::Output))?;
        engine
            .command_checked(
                |router| router.matches_controller(controller),
                |transport| {
                    if transport.epoch() != prepared.ticket.epoch() {
                        return Err(Failure::Lane(offchannel::Error::Target));
                    }
                    match transport
                        .transact_guarded(
                            prepared.command,
                            Reply::UnifiedResult,
                            bytes,
                            |doorbell| publish(doorbell).map_err(dma_link::Error::Platform),
                        )
                        .map_err(Failure::Transport)?
                    {
                        Response::Status(0) => Ok(()),
                        Response::Status(status) => Err(Failure::Status(status)),
                        _ => Err(Failure::Response),
                    }
                },
            )
            .map_err(Failure::Kernel)?
    }

    /// Observe autonomous cleanup and issue the qualified zero-TLV
    /// scan command. Its result uses the same firmware publication path
    /// as scan completion. This orders the MCU stream, not unrelated
    /// hardware RX or per-WCID events; the caller retains their fences.
    pub(crate) fn scan_event_marker<E: Observer, S: ReceiveSink, T, F>(
        controller: &Arc<Self>,
        engine: &Engine<EventRouter<E>, S, T, F>,
        control: &Arc<ControlPlane>,
        layout: Layout,
        ticket: Ticket,
    ) -> Result<bool> {
        let _operation = controller.operation.lock();
        if control.epoch() != controller.epoch {
            return Err(EINVAL);
        }
        let sequence = controller
            .state
            .lock()
            .scan_retirement_sequence(ticket)
            .map_err(|_| EINVAL)?;
        let observed = ControlPlane::port(control)
            .observe_runtime(|registers| {
                layout.observe(sequence, |address| {
                    registers
                        .read(Address::Physical(address))
                        .map_err(boot::Error::Register)
                })
            })
            .map_err(|_| EIO)?;
        match observed {
            Observation::Pending => return Ok(false),
            Observation::Clean => {}
            Observation::LayoutMismatch => return Err(ENODEV),
            Observation::Unavailable | Observation::Recovery => return Err(EIO),
        }
        // The exact qualified handler returns success without dispatching
        // a scan TLV. The transaction verifies its own CID and sequence.
        engine.command_checked(
            |router| router.matches_controller(controller),
            |transport| {
                if transport.epoch() != ticket.epoch() {
                    return Err(EINVAL);
                }
                match transport
                    .transact(
                        wireless_mt7925::scan::COMMAND,
                        Reply::UnifiedMcuResult,
                        &[0; 4],
                    )
                    .map_err(|_| EIO)?
                {
                    Response::Status(0) => Ok(true),
                    _ => Err(EIO),
                }
            },
        )?
    }

    /// # Safety
    /// The caller stopped autonomous RF activity for this exact operation,
    /// synchronized all off-channel TX, and drained earlier scan/ROC
    /// events from firmware, DMA and CPU queues. A result ACK is not that
    /// evidence. Keep the owner faulted if no such fence is available.
    pub(crate) unsafe fn release_after_fence(
        &self,
        ticket: Ticket,
    ) -> core::result::Result<offchannel::Termination, Failure> {
        let _operation = self.operation.lock();
        self.state
            .lock()
            .release_after_fence(ticket)
            .map_err(Failure::Lane)
    }
}

fn outcome(result: &core::result::Result<(), Failure>) -> Outcome {
    match result {
        Ok(()) => Outcome::Accepted,
        Err(
            Failure::Kernel(_)
            | Failure::Lane(_)
            | Failure::Transport(transport::Error::Publication(Publication::Unpublished(_))),
        ) => Outcome::Unpublished,
        Err(_) => Outcome::Failed,
    }
}

/// Internal operations with their existing original Port/owner authority,
/// not an externally qualified shared scan admission.
pub(super) fn unconditional(doorbell: &mut Doorbell<'_>) -> Result {
    doorbell.commit();
    Ok(())
}
