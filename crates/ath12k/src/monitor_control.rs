// SPDX-License-Identifier: GPL-2.0-only
//! Monitor interface lifecycle over the original VDEV and HTT owners.
//!
//! The transport remains authoritative for committed firmware state. A
//! session supplies configuration and intent, never a speculative phase.

use crate::{
    dp_lmac::MonitorMode,
    transport::{CaptureRoute, VifTarget},
    vdev::{Command, Parameters, Phase, State, Ticket},
    wmi_vdev::{
        Create, DataFormat, Kind, Mbssid, Parameter, SetParam, Start, StartKind, StartProfile,
        Streams, Subtype, Up,
    },
};

/// Monitor creation and channel parameters supplied by the regulatory owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    /// Local interface MAC address.
    pub address: [u8; 6],
    /// Physical radio MAC address used as the monitor VDEV BSSID.
    pub radio_address: [u8; 6],
    /// Stream capability for the 2.4 GHz band.
    pub streams_2g: Streams,
    /// Stream capability for the upper bands.
    pub streams_5g: Streams,
    /// Radio RTS threshold in firmware units.
    pub rts_threshold: u32,
    /// Firmware statistics identifier, when allocated.
    pub stats_id: Option<u8>,
}

/// Channel selection supplied by the regulatory owner. A changed profile
/// uses STOP/DOWN/START on the same VDEV, not identifier reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tuning {
    /// Authorized channel and associated START parameters.
    pub profile: StartProfile,
    /// Configured TX spatial stream count, from the radio chain mask.
    pub nss: core::num::NonZeroU8,
}

/// Coherent snapshot from the original transport lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Exact monitor interface incarnation.
    pub target: VifTarget,
    /// Current VDEV state, including outstanding reservations.
    pub vdev: State,
    /// Published capture filter intent.
    pub mode: MonitorMode,
    /// A filter publication is reserved but has not committed.
    pub filter_pending: bool,
    /// Framing selected by the acknowledged radio initialization.
    pub data_format: DataFormat,
    /// Published common VDEV parameters.
    pub parameters: Parameters,
    /// Acknowledged channel request, only while the VDEV is started.
    pub started: Option<StartProfile>,
    /// Exact usable capture activation, if any.
    pub route: Option<CaptureRoute>,
    /// Exact published VDEV response still outstanding.
    pub awaiting: Option<Ticket>,
}

/// One operation to perform before observing the transport again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Prepare a typed VDEV command in its original lifecycle lane.
    Vdev(Command<'static>),
    /// Publish full capture for this exact up VDEV.
    Capture,
    /// Restore the status filter only if this VDEV still owns capture.
    RestoreStatus,
    /// Bind the exact capture publication to a registered monitor netdev.
    Bind(CaptureRoute),
    /// Close and drain the previous host binding before further work.
    Unbind,
    /// Wait for a reserved command or firmware response.
    Wait,
    /// The interface has a live host binding to its current capture route.
    Active,
    /// No authorized channel: retain the VDEV but stop RF and capture.
    Paused,
    /// Vacant or deleted; the platform must prove dependent owners drained
    /// before releasing the VDEV identity.
    Retire,
}

/// A monitor session cannot proceed with the observed state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Snapshot or host binding belongs to a different VDEV incarnation.
    WrongTarget,
    /// A different VDEV owns the radio's capture filter.
    CaptureOwned,
    /// Firmware faulted or the VDEV is unexpectedly terminal.
    Faulted,
    /// Administrative teardown is irreversible.
    Closing,
}

/// Configuration and monotonic close intent for one reserved monitor VDEV.
///
/// The owner serializes its own commands and retains unpublished
/// reservations. Retuning keeps the original VDEV, but revokes the host
/// binding and establishes a new capture activation after the acknowledged
/// channel transition. An old activation is never reused across a restart.
#[derive(Debug)]
#[must_use = "retain the VDEV until retirement or fenced boot recovery"]
pub struct Session {
    target: VifTarget,
    config: Config,
    tuning: Option<Tuning>,
    closing: bool,
}

impl Session {
    /// Adopt a freshly reserved VDEV identity.
    pub const fn new(target: VifTarget, config: Config, tuning: Tuning) -> Self {
        Self {
            target,
            config,
            tuning: Some(tuning),
            closing: false,
        }
    }

    /// Original interface incarnation.
    #[must_use = "use the exact VDEV incarnation for all control operations"]
    pub const fn target(&self) -> VifTarget {
        self.target
    }

    /// Irreversibly request teardown, including a partially opened session.
    pub const fn close(&mut self) {
        self.closing = true;
    }

    /// Whether teardown has been requested.
    #[must_use = "closing intent determines whether pending opening commands may publish"]
    pub const fn closing(&self) -> bool {
        self.closing
    }

    /// Replace or revoke the desired channel without predicting firmware state.
    /// No authorized channel means stop and retain the original VDEV.
    /// The caller cancels an unpublished superseded command and revokes
    /// any existing host binding before advancing the new intent.
    ///
    /// # Errors
    /// Administrative teardown has already started.
    pub fn retune(&mut self, tuning: Option<Tuning>) -> Result<bool, Error> {
        if self.closing {
            return Err(Error::Closing);
        }
        let changed = self.tuning != tuning;
        self.tuning = tuning;
        Ok(changed)
    }

    const fn create(&self) -> Command<'static> {
        Command::Create(Create {
            target: self.target,
            kind: Kind::Monitor,
            subtype: Subtype::None,
            address: self.config.address,
            streams_2g: self.config.streams_2g,
            streams_5g: self.config.streams_5g,
            mbssid: Mbssid {
                flags: 1,
                transmitting_vdev: 0,
            },
            stats_id: self.config.stats_id,
            mld: None,
        })
    }

    const fn start(&self, tuning: Tuning) -> Command<'static> {
        Command::Start(Start {
            target: self.target,
            kind: StartKind::Initial {
                ssid: &[],
                hidden: false,
                pmf: false,
                multi_link: None,
            },
            channel: tuning.profile.channel,
            beacon_interval: 0,
            dtim_period: 0,
            beacon_tx_rate: 0,
            streams: tuning.profile.streams,
            he_ops: tuning.profile.he_ops,
            cac_duration_ms: tuning.profile.cac_duration_ms,
            regdomain: tuning.profile.regdomain,
            mbssid: NO_MBSSID,
            punct_bitmap: tuning.profile.punct_bitmap,
        })
    }

    const fn up(&self) -> Command<'static> {
        Command::Up(Up {
            target: self.target,
            aid: 0,
            bssid: self.config.radio_address,
            non_transmitting: None,
        })
    }

    fn missing_parameter(&self, snapshot: &Snapshot, tuning: Tuning) -> Option<Command<'static>> {
        [
            Parameter::TxEncap(snapshot.data_format),
            Parameter::RxDecap(snapshot.data_format),
            Parameter::SpatialStreams(tuning.nss),
            Parameter::RtsThreshold(self.config.rts_threshold),
        ]
        .into_iter()
        .find(|&parameter| !snapshot.parameters.contains(parameter))
        .map(|parameter| {
            Command::SetParam(SetParam {
                target: self.target,
                parameter,
            })
        })
    }

    /// Select the next operation without predicting command completion.
    ///
    /// # Errors
    /// Wrong incarnation, conflicting capture owner, or faulted VDEV.
    pub fn next(&self, snapshot: &Snapshot, bound: Option<CaptureRoute>) -> Result<Action, Error> {
        if snapshot.target != self.target || bound.is_some_and(|route| route.target != self.target)
        {
            return Err(Error::WrongTarget);
        }
        let tuned = self
            .tuning
            .is_some_and(|tuning| snapshot.started == Some(tuning.profile));
        let parameter = self
            .tuning
            .and_then(|tuning| self.missing_parameter(snapshot, tuning));
        if bound.is_some()
            && (self.closing || bound != snapshot.route || !tuned || parameter.is_some())
        {
            return Ok(Action::Unbind);
        }
        if snapshot.vdev.phase == Phase::Faulted {
            return Err(Error::Faulted);
        }
        if snapshot.vdev.busy || snapshot.filter_pending {
            return Ok(Action::Wait);
        }
        let owns_capture = snapshot.mode == MonitorMode::Capture(self.target);
        if self.closing || self.tuning.is_none() {
            return Ok(match snapshot.vdev.phase {
                Phase::Up | Phase::Started => Action::Vdev(Command::Stop(self.target)),
                Phase::StoppedUp => Action::Vdev(Command::Down(self.target)),
                Phase::Created | Phase::Vacant | Phase::Deleted if owns_capture => {
                    Action::RestoreStatus
                }
                Phase::Created if self.closing => Action::Vdev(Command::Delete(self.target)),
                Phase::Vacant | Phase::Deleted if self.closing => Action::Retire,
                Phase::Vacant | Phase::Created => Action::Paused,
                Phase::Deleted | Phase::Faulted => return Err(Error::Faulted),
            });
        }
        if matches!(snapshot.mode, MonitorMode::Capture(owner) if owner != self.target) {
            return Err(Error::CaptureOwned);
        }
        // A superseded START may have completed while a new channel was
        // requested. Stop the acknowledged old profile before changing
        // parameters or issuing another START. Keep the same incarnation.
        if matches!(snapshot.vdev.phase, Phase::Up | Phase::Started) && !tuned {
            return Ok(Action::Vdev(Command::Stop(self.target)));
        }
        if snapshot.vdev.phase == Phase::Created && owns_capture {
            return Ok(Action::RestoreStatus);
        }
        if matches!(
            snapshot.vdev.phase,
            Phase::Created | Phase::Started | Phase::Up
        ) && let Some(command) = parameter
        {
            return Ok(Action::Vdev(command));
        }
        let tuning = self.tuning.ok_or(Error::Faulted)?;
        Ok(match snapshot.vdev.phase {
            Phase::Vacant => Action::Vdev(self.create()),
            Phase::Created => Action::Vdev(self.start(tuning)),
            Phase::Started => Action::Vdev(self.up()),
            Phase::Up => match snapshot.route {
                Some(route) if bound == Some(route) => Action::Active,
                Some(route) => Action::Bind(route),
                None => Action::Capture,
            },
            Phase::StoppedUp => Action::Vdev(Command::Down(self.target)),
            Phase::Deleted | Phase::Faulted => return Err(Error::Faulted),
        })
    }
}

const NO_MBSSID: Mbssid = Mbssid {
    flags: 0,
    transmitting_vdev: 0,
};

/// Host administrative state, independent of the authoritative firmware lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Interface {
    /// Registered but no session is retained.
    Down,
    /// Administrative open accepted; firmware is being configured.
    Opening,
    /// The current session has a live capture binding.
    Active,
    /// Administrative stop accepted; finish or cancel original commands.
    Closing,
    /// Firmware deletion is complete; dependent ingress still needs drainage.
    AwaitDrain(VifTarget),
    /// The exact original dependent owners have drained; release the identity.
    Release(VifTarget),
    /// An uncertain session is retained for fenced recovery.
    Failed,
    /// Registration admission is permanently closed.
    Removed,
}

/// Administrative transition error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterfaceError {
    /// Previous activation has not retired or registration is closed.
    Busy,
    /// The event does not match the current administrative state.
    State,
}

impl Interface {
    /// Accept open only after the previous session has completely retired.
    /// # Errors
    /// Closing, drainage, active, failed or removed interface.
    pub fn open(&mut self) -> Result<(), InterfaceError> {
        if *self != Self::Down {
            return Err(InterfaceError::Busy);
        }
        *self = Self::Opening;
        Ok(())
    }

    /// Stop is monotonic for the current session, including before reserve.
    pub const fn stop(&mut self) {
        if matches!(self, Self::Opening | Self::Active) {
            *self = Self::Closing;
        }
    }

    /// Reflect actual binding availability without reviving a closed session.
    /// # Errors
    /// Administrative stop or removal already won.
    pub const fn binding(&mut self, active: bool) -> Result<(), InterfaceError> {
        if !matches!(self, Self::Opening | Self::Active) {
            return Err(InterfaceError::State);
        }
        *self = if active { Self::Active } else { Self::Opening };
        Ok(())
    }

    /// Wait for explicit drainage of the deleted original incarnation.
    /// # Errors
    /// Retirement was not requested.
    pub fn await_drain(&mut self, target: VifTarget) -> Result<(), InterfaceError> {
        if *self != Self::Closing {
            return Err(InterfaceError::State);
        }
        *self = Self::AwaitDrain(target);
        Ok(())
    }

    /// Accept only the exact retirement identity, never a reusable VDEV ID.
    /// # Errors
    /// No matching dependent-drain request.
    pub fn drained(&mut self, target: VifTarget) -> Result<(), InterfaceError> {
        if *self != Self::AwaitDrain(target) {
            return Err(InterfaceError::State);
        }
        *self = Self::Release(target);
        Ok(())
    }

    /// Complete normal teardown only after no session remains.
    /// # Errors
    /// The administrative state is not retiring.
    pub fn retired(&mut self, target: Option<VifTarget>) -> Result<(), InterfaceError> {
        match (*self, target) {
            (Self::Closing, None) => {}
            (Self::Release(expected), Some(target)) if expected == target => {}
            _ => return Err(InterfaceError::State),
        }
        *self = Self::Down;
        Ok(())
    }

    /// Retain the uncertain session until fenced recovery.
    pub const fn fail(&mut self) {
        *self = Self::Failed;
    }

    /// Permanently close the original registered interface.
    pub const fn remove(&mut self) {
        *self = Self::Removed;
    }
}
