// SPDX-License-Identifier: GPL-2.0-only
//! Ordered TX-monitor publication through the original HTC/CE owner.

use super::{Command, CommandFrame, ControlTicket, Error, Lane, Operation, Transport};
use crate::{
    htc::Service,
    tx_monitor::{CONFIG_BYTES, Filter},
    tx_monitor_rings::{Kind, Ready},
};

/// Next initialization command for the original TX-monitor DMA inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxMonitorStep {
    /// Source ring setup.
    Source,
    /// Destination ring setup.
    Destination,
    /// Explicit initial disabled filter.
    Disable,
    /// All initialization commands reached the CE doorbell.
    Complete,
}

impl TxMonitorStep {
    const fn action(self) -> Option<Action> {
        match self {
            Self::Source => Some(Action::Setup(Kind::Source)),
            Self::Destination => Some(Action::Setup(Kind::Destination)),
            Self::Disable => Some(Action::Filter(Filter::Disabled)),
            Self::Complete => None,
        }
    }
}

/// A filter intent published to CE, not firmware acknowledgement or DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxMonitorPublication {
    /// Exact original publication ticket.
    pub ticket: ControlTicket,
    /// Requested filter.
    pub filter: Filter,
}

/// Publication progress for the one original inventory in this boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxMonitorProgress {
    /// Next initialization command.
    pub step: TxMonitorStep,
    /// Most recently published filter intent, if any.
    pub publication: Option<TxMonitorPublication>,
    /// Reserved but unpublished command.
    pub pending: Option<ControlTicket>,
}

/// Exact HTT ring setup or metadata-only filter frame with HTC header.
pub type TxMonitorFrame = CommandFrame<{ CONFIG_BYTES + 8 }>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    Setup(Kind),
    Filter(Filter),
}

#[derive(Debug)]
pub(super) struct Program {
    // All four immutable payloads come from the same exclusive Ready witness.
    // No independently supplied address or route can enter this transaction.
    source: [u8; 52],
    destination: [u8; 52],
    disabled: [u8; CONFIG_BYTES],
    power: [u8; CONFIG_BYTES],
    step: TxMonitorStep,
    publication: Option<TxMonitorPublication>,
}

impl Program {
    fn new(rings: &Ready<'_>) -> Result<Self, Error> {
        Ok(Self {
            source: rings.setup(Kind::Source).map_err(Error::HttSetup)?,
            destination: rings.setup(Kind::Destination).map_err(Error::HttSetup)?,
            disabled: rings
                .filter(Filter::Disabled)
                .map_err(Error::TxMonitorWire)?,
            power: rings
                .filter(Filter::PowerEvidence)
                .map_err(Error::TxMonitorWire)?,
            step: TxMonitorStep::Source,
            publication: None,
        })
    }

    const fn payload(&self, action: Action) -> &[u8; CONFIG_BYTES] {
        match action {
            Action::Setup(Kind::Source) => &self.source,
            Action::Setup(Kind::Destination) => &self.destination,
            Action::Filter(Filter::Disabled) => &self.disabled,
            Action::Filter(Filter::PowerEvidence) => &self.power,
        }
    }

    fn permits(&self, action: Action) -> bool {
        if let Some(expected) = self.step.action() {
            action == expected
        } else {
            matches!(action, Action::Filter(filter) if self.publication.is_none_or(|last| last.filter != filter))
        }
    }

    pub(super) fn commit(&mut self, action: Action, ticket: ControlTicket) {
        match action {
            Action::Setup(Kind::Source) => self.step = TxMonitorStep::Destination,
            Action::Setup(Kind::Destination) => self.step = TxMonitorStep::Disable,
            Action::Filter(filter) => {
                self.step = TxMonitorStep::Complete;
                self.publication = Some(TxMonitorPublication { ticket, filter });
            }
        }
    }
}

impl Transport {
    /// Bind one complete exclusive TX-monitor ring inventory to the acknowledged
    /// WMI/HTT runtime. The caller retains its actual DMA owner until the
    /// physical fence; neither a filter disable nor this binding is a fence.
    ///
    /// # Errors
    /// Incomplete runtime, stale or mismatched radio plan, duplicate binding,
    /// or invalid wire geometry.
    pub fn begin_tx_monitor(&mut self, rings: &Ready<'_>) -> Result<(), Error> {
        if rings.init().boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        if self.runtime_radio_ref()?.plan() != rings.init() {
            return Err(Error::WrongRadioPlan);
        }
        if self.tx_monitor.is_some() {
            return Err(Error::TxMonitorAlreadyStarted);
        }
        self.tx_monitor = Some(Program::new(rings)?);
        Ok(())
    }

    /// Observe only the original CE publication progress.
    #[must_use = "the progress describes CE publication, not firmware acknowledgement"]
    pub fn tx_monitor_progress(&self) -> Option<TxMonitorProgress> {
        if self.lane == Lane::Faulted {
            return None;
        }
        let program = self.tx_monitor.as_ref()?;
        Some(TxMonitorProgress {
            step: program.step,
            publication: program.publication,
            pending: self.tx_monitor_pending.map(|command| command.ticket),
        })
    }

    /// Reserve the next setup command. Failed mapping/submission and
    /// cancellation leave the step unchanged.
    ///
    /// # Errors
    /// Incomplete runtime, missing ring owner, busy reservation or transport
    /// failure.
    pub fn prepare_tx_monitor_setup(&mut self) -> Result<Option<TxMonitorFrame>, Error> {
        self.runtime_radio_ref()?;
        let program = self.tx_monitor.as_ref().ok_or(Error::TxMonitorNotReady)?;
        if self.tx_monitor_pending.is_some() {
            return Err(Error::TxMonitorBusy);
        }
        let Some(action) = program.step.action() else {
            return Ok(None);
        };
        self.prepare_tx_monitor_action(action).map(Some)
    }

    /// Reserve a metadata-only filter transition on the bound original
    /// destination. Identical published intent is a no-op.
    ///
    /// # Errors
    /// Incomplete setup/runtime, busy reservation or transport failure.
    pub fn prepare_tx_monitor_filter(
        &mut self,
        filter: Filter,
    ) -> Result<Option<TxMonitorFrame>, Error> {
        self.runtime_radio_ref()?;
        let program = self.tx_monitor.as_ref().ok_or(Error::TxMonitorNotReady)?;
        if self.tx_monitor_pending.is_some() {
            return Err(Error::TxMonitorBusy);
        }
        if program.step != TxMonitorStep::Complete {
            return Err(Error::TxMonitorNotReady);
        }
        if program
            .publication
            .is_some_and(|last| last.filter == filter)
        {
            return Ok(None);
        }
        self.prepare_tx_monitor_action(Action::Filter(filter))
            .map(Some)
    }

    fn prepare_tx_monitor_action(&mut self, action: Action) -> Result<TxMonitorFrame, Error> {
        let program = self.tx_monitor.as_ref().ok_or(Error::TxMonitorNotReady)?;
        let payload = *program.payload(action);
        let endpoint = self
            .service_endpoint(Service::HTT)
            .ok_or(Error::MissingService)?;
        self.prepare_command(Operation::TxMonitor(action), endpoint, &payload)
    }

    pub(super) fn validate_tx_monitor_action(&self, action: Action) -> Result<(), Error> {
        self.runtime_radio_ref()?;
        if !self
            .tx_monitor
            .as_ref()
            .ok_or(Error::TxMonitorNotReady)?
            .permits(action)
        {
            return Err(Error::InvalidReservation);
        }
        Ok(())
    }

    pub(super) fn tx_monitor_command(&self, ticket: ControlTicket) -> Result<Command, Error> {
        self.tx_monitor_pending
            .filter(|command| command.ticket == ticket)
            .ok_or(Error::InvalidReservation)
    }
}
