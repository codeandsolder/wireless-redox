// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide deep-sleep policy and HIF override sequencing.
//!
//! `CHIP_CONFIG` is unacknowledged. A submitted policy is evidence of
//! publication only, not confirmation of physical sleep or firmware state.

use crate::{
    hif,
    mcu::{Command, Operation},
    session::{Epoch, Session},
    transport::{self, Link, Publication, SessionTransport},
};

/// Firmware chip configuration command.
pub const CHIP_CONFIG: Command = Command::Unified {
    id: 0x0e,
    operation: Operation::Set,
};

/// Requested device power policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Policy {
    /// Keep the firmware in full-power mode.
    FullPower,
    /// Permit firmware-managed deep sleep.
    AllowDeepSleep,
}

/// Encode the complete fixed-size chip configuration, including its
/// null-terminated command and zeroed unused bytes.
#[must_use = "submit the entire fixed-size chip configuration"]
pub const fn deep_sleep(policy: Policy) -> [u8; 336] {
    let mut bytes = [0; 336];
    bytes[4] = 2;
    bytes[6] = 0x4c;
    bytes[7] = 1;
    bytes[12] = 14;
    let command = match policy {
        Policy::FullPower => b"KeepFullPwr 1\0",
        Policy::AllowDeepSleep => b"KeepFullPwr 0\0",
    };
    let mut i = 0;
    while i < command.len() {
        bytes[16 + i] = command[i];
        i += 1;
    }
    bytes
}

/// The host's admission state, not the instantaneous firmware power state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Runtime policy can be changed.
    Runtime,
    /// Suspend override submitted; runtime policy is retained for resume.
    Override,
    /// HIF resumed; full-power publication is pending.
    Waking,
    /// Full power submitted; physical gate and receive filter must be qualified.
    Validating,
    /// Physical resume qualified; the previous runtime policy must still be restored.
    Restoring,
    /// Uncertain/partial transition requires recovery.
    Faulted,
}

/// A live receive-processing window, independently of ordinary publication.
///
/// Derived from the original HIF and power owners, not from an empty queue.
/// This is not producer exclusion, nor a PCI/DMA access permit: the platform
/// must independently retain running transport and serialize power transitions.
#[derive(Clone, Copy, Debug)]
pub struct EventWindow<'a> {
    policy: &'a Owner,
    hif: &'a hif::Owner,
}

impl EventWindow<'_> {
    /// Ordinary publication is expected only in the runtime window.
    #[must_use = "check ordinary command admission"]
    pub const fn ordinary(self) -> bool {
        matches!(self.policy.state, State::Runtime)
    }

    /// The original accepted suspend result, if publication is closed by HIF.
    #[must_use = "retain the original held HIF completion"]
    pub const fn held(self) -> Option<hif::Completion> {
        if self.ordinary() {
            None
        } else {
            self.hif.completion()
        }
    }

    /// Check the original idle session and the independent publication gate.
    /// A faulted or in-flight command must not be retired by an idle consumer.
    #[must_use = "check the original session and event window"]
    pub fn admits(self, session: &Session, ordinary: bool) -> bool {
        self.policy.epoch == session.epoch() && session.is_idle() && self.ordinary() == ordinary
    }
}

/// Failure to manage the exact device power-policy owner.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Wrong epoch, transport state or policy phase.
    Admission,
    /// Deep-sleep command failed.
    Transport(transport::Error<E>),
    /// HIF transition failed.
    Hif(hif::Failure<E>),
    /// HIF could not suspend and restoring runtime policy also failed.
    Rollback {
        /// Original HIF failure.
        hif: hif::Failure<E>,
        /// Failure to restore the previous policy.
        restore: transport::Error<E>,
    },
}

impl<E> Failure<E> {
    /// Whether a resume failed before the pending command was published.
    /// The caller must additionally check the original owner's phase.
    #[must_use = "retry only definite pre-publication failures"]
    pub const fn resume_retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport(transport::Error::Publication(Publication::Unpublished(_)))
                | Self::Hif(hif::Failure::Transaction(
                    transport::EventFailure::Transport(
                        transport::Error::Publication(Publication::Unpublished(_))
                            | transport::Error::ClockOverflow
                    )
                ))
        )
    }
}

/// Single policy owner for the firmware epoch.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    desired: Policy,
    submitted: Option<Policy>,
    state: State,
}

impl Owner {
    /// Retain the selected runtime preference. Initially firmware policy
    /// is unknown, even if it happens to match the desired setting.
    #[must_use = "retain a single owner per firmware epoch"]
    pub const fn new(epoch: Epoch, desired: Policy) -> Self {
        Self {
            epoch,
            desired,
            submitted: None,
            state: State::Runtime,
        }
    }

    /// The host-selected runtime policy.
    #[must_use = "retain the runtime preference across suspend"]
    pub const fn desired(&self) -> Policy {
        self.desired
    }

    /// Most recently published policy, not an acknowledgment.
    #[must_use = "distinguish publication from firmware state"]
    pub const fn submitted(&self) -> Option<Policy> {
        self.submitted
    }

    /// Current admission phase.
    #[must_use = "do not reopen ordinary traffic after a partial transition"]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Observe the original event-only receive window. A confirmed HIF
    /// hold retains the exact accepted result and does not reopen commands.
    /// Partial resume/rollback and recovery are not receive-drain windows.
    #[must_use = "retain the exact permitted event window"]
    pub fn event_window<'a>(
        &'a self,
        hif: &'a hif::Owner,
        epoch: Epoch,
    ) -> Option<EventWindow<'a>> {
        if self.epoch != epoch || hif.epoch() != epoch {
            return None;
        }
        match (self.state, hif.state()) {
            (State::Runtime, hif::State::Active) => {}
            (State::Override, hif::State::Suspended) => {
                let completion = hif.completion()?;
                if !completion.suspended() || completion.origin().epoch() != epoch {
                    return None;
                }
            }
            _ => return None,
        }
        Some(EventWindow { policy: self, hif })
    }

    fn admit<L: Link>(
        &self,
        transport: &SessionTransport<'_, L>,
        state: State,
    ) -> Result<(), Failure<L::Error>> {
        if self.epoch != transport.epoch() || self.state != state || !transport.is_idle() {
            return Err(Failure::Admission);
        }
        Ok(())
    }

    fn publish<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        policy: Policy,
    ) -> Result<(), transport::Error<L::Error>> {
        if self.submitted == Some(policy) {
            return Ok(());
        }
        match transport.send(CHIP_CONFIG, &deep_sleep(policy)) {
            Ok(()) => {
                self.submitted = Some(policy);
                Ok(())
            }
            Err(error) => {
                if !matches!(
                    error,
                    transport::Error::Publication(Publication::Unpublished(_))
                ) {
                    self.submitted = None;
                    self.state = State::Faulted;
                }
                Err(error)
            }
        }
    }

    /// Submit and retain the runtime policy, without inventing a firmware ACK.
    ///
    /// # Errors
    /// Invalid phase/epoch or publication failure.
    pub fn set<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        policy: Policy,
    ) -> Result<(), Failure<L::Error>> {
        self.admit(transport, State::Runtime)?;
        self.publish(transport, policy)
            .map_err(Failure::Transport)?;
        self.desired = policy;
        Ok(())
    }

    /// Override the runtime policy and suspend HIF on the same command owner.
    /// If HIF was definitely not published, restore the original runtime
    /// policy before allowing ordinary commands again.
    ///
    /// # Errors
    /// Wrong phase/epoch, publication, HIF or rollback failure.
    pub fn suspend<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        hif: &mut hif::Owner,
    ) -> Result<(), Failure<L::Error>> {
        self.admit(transport, State::Runtime)?;
        if hif.epoch() != self.epoch || hif.state() != hif::State::Active {
            return Err(Failure::Admission);
        }
        self.publish(transport, Policy::AllowDeepSleep)
            .map_err(Failure::Transport)?;
        self.state = State::Override;
        match hif.transition(transport, true) {
            Ok(()) => Ok(()),
            Err(error) => {
                if hif.state() == hif::State::Active && transport.is_idle() {
                    if let Err(restore) = self.publish(transport, self.desired) {
                        self.state = State::Faulted;
                        return Err(Failure::Rollback {
                            hif: error,
                            restore,
                        });
                    }
                    self.state = State::Runtime;
                } else {
                    self.state = State::Faulted;
                }
                Err(Failure::Hif(error))
            }
        }
    }

    /// Whether a resume can still complete on the original HIF owner.
    #[must_use = "retry only the pending portion of resume"]
    pub fn resume_pending(&self, hif: &hif::Owner) -> bool {
        hif.epoch() == self.epoch
            && matches!(
                (self.state, hif.state()),
                (State::Override, hif::State::Suspended)
                    | (
                        State::Waking | State::Validating | State::Restoring,
                        hif::State::Active
                    )
            )
    }

    /// Resume HIF first, then publish full power for the physical gate and
    /// receive-filter qualification. Do not send ordinary MCU commands
    /// before the matching HIF resume result. Preserve the desired runtime
    /// policy for `finish_resume`. Retry only the pending publication.
    ///
    /// # Errors
    /// Wrong phase/epoch, HIF result or full-power publication failed.
    pub fn resume_awake<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        hif: &mut hif::Owner,
    ) -> Result<(), Failure<L::Error>> {
        if !self.resume_pending(hif) {
            return Err(Failure::Admission);
        }
        self.admit(transport, self.state)?;
        if self.state == State::Override {
            if let Err(error) = hif.transition(transport, false) {
                if hif.state() != hif::State::Suspended || !transport.is_idle() {
                    self.state = State::Faulted;
                }
                return Err(Failure::Hif(error));
            }
            self.state = State::Waking;
        }
        if self.state == State::Waking {
            self.publish(transport, Policy::FullPower)
                .map_err(Failure::Transport)?;
            self.state = State::Validating;
        }
        Ok(())
    }

    /// Restore the retained runtime preference after the caller has qualified
    /// the physical resume gate and rebuilt its receive filter. A definitely
    /// unpublished restoration is retryable without repeating those steps.
    /// Ordinary publication stays closed until this succeeds.
    ///
    /// # Errors
    /// Wrong phase/epoch or policy restoration failed.
    pub fn finish_resume<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        hif: &hif::Owner,
    ) -> Result<(), Failure<L::Error>> {
        if !matches!(self.state, State::Validating | State::Restoring) || !self.resume_pending(hif)
        {
            return Err(Failure::Admission);
        }
        self.admit(transport, self.state)?;
        self.state = State::Restoring;
        self.publish(transport, self.desired)
            .map_err(Failure::Transport)?;
        self.state = State::Runtime;
        Ok(())
    }
}

/// Unified network offload configuration.
pub const OFFLOAD: Command = Command::Unified {
    id: 6,
    operation: Operation::Set,
};

/// Power-save modes implemented by the reference station driver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Keep the associated station awake.
    Awake,
    /// Firmware-controlled dynamic power save.
    Dynamic,
}

/// Beacon and DTIM delivery timing, also used by the AP power service.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timing {
    /// Beacon interval in time units (1024 microseconds).
    pub beacon_interval: core::num::NonZeroU16,
    /// Delivery traffic indication period in beacons.
    pub dtim_period: core::num::NonZeroU8,
}

/// Exact per-BSS power or network offload command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BssCommand<'a> {
    /// Change infrastructure or P2P client power-save mode.
    PowerSave(Mode),
    /// Install beacon/DTIM timing.
    BeaconTiming(Timing),
    /// Disable the existing BSS power service.
    Disable,
    /// Replace the IPv4 ARP offload address list, in network byte order.
    /// Empty input clears the address inventory using the same wire format.
    Arp(&'a [[u8; 4]]),
}

/// Maximum IPv4 address inventory in the pinned mac80211 interface.
pub const MAX_ARP_ADDRESSES: usize = 4;

/// Failure to encode a complete per-BSS request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EncodeError {
    /// Invalid BSS index or address inventory extent.
    Geometry,
    /// Insufficient output storage.
    Storage,
}

impl BssCommand<'_> {
    /// Firmware command dialect for this record.
    #[must_use = "use the matching command with the encoded BSS payload"]
    pub const fn command(self) -> Command {
        match self {
            Self::Arp(_) => OFFLOAD,
            _ => crate::control::BSS,
        }
    }

    /// Encode a complete initialized BSS request. Do not silently truncate
    /// address lists; an insufficient output leaves the buffer unchanged.
    ///
    /// # Errors
    /// Invalid BSS, too many IPv4 addresses or insufficient storage.
    pub fn encode(self, bss: u8, output: &mut [u8]) -> Result<usize, EncodeError> {
        if bss >= crate::station::BSS_COUNT {
            return Err(EncodeError::Geometry);
        }
        let mut body = [0; 4 + MAX_ARP_ADDRESSES * 8];
        let (tag, len) = match self {
            Self::PowerSave(mode) => {
                body[0] = if mode == Mode::Dynamic { 2 } else { 0 };
                (21, 4)
            }
            Self::BeaconTiming(timing) => {
                body[..2].copy_from_slice(&timing.beacon_interval.get().to_le_bytes());
                body[2] = timing.dtim_period.get();
                (22, 8)
            }
            Self::Disable => (27, 0),
            Self::Arp(addresses) => {
                if addresses.len() > MAX_ARP_ADDRESSES {
                    return Err(EncodeError::Geometry);
                }
                body[0] = 1;
                body[1] = u8::try_from(addresses.len()).map_err(|_| EncodeError::Geometry)?;
                for (slot, address) in body[4..].as_chunks_mut::<8>().0.iter_mut().zip(addresses) {
                    slot[..4].copy_from_slice(address);
                }
                (0, 4 + addresses.len() * 8)
            }
        };
        let out = output.get_mut(..8 + len).ok_or(EncodeError::Storage)?;
        crate::tlv::encode(tag, &body[..len], &mut out[4..]).map_err(|_| EncodeError::Storage)?;
        out[..4].copy_from_slice(&[bss, 0, 0, 0]);
        Ok(out.len())
    }
}
