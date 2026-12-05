// SPDX-License-Identifier: GPL-2.0-only
//! Device-wide receive filter arbitration for MT7925.
//!
//! The reference programs one PHY-wide RX filter, not an independent
//! other-beacon bit per virtual interface. Never use that bit to implement
//! multiple unqualified beacon owners.

use crate::{
    control::{BeaconTiming, BssProfile, BssState, Connection},
    mcu::{Command, Operation, Response},
    session::{Epoch, Reply},
    station::{Kind, Phase, Registry},
    status::Station,
    transport::{self, Link, Publication, SessionTransport},
};

/// Firmware band configuration command.
pub const COMMAND: Command = Command::Unified {
    id: 8,
    operation: Operation::Set,
};
/// Full band header and filter TLV.
pub const BYTES: usize = 72;

/// Supported host receive requests. Consumers combine requirements by union.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Receive {
    /// Include frames with failed FCS.
    pub failed_fcs: bool,
    /// Include control frames.
    pub control: bool,
    /// Include frames from other BSSes.
    pub other_bss: bool,
}

impl Receive {
    /// No additional frame classes requested.
    pub const NORMAL: Self = Self {
        failed_fcs: false,
        control: false,
        other_bss: false,
    };

    /// Combine independent consumers without narrowing either request.
    #[must_use = "retain all receive requirements"]
    pub const fn union(self, other: Self) -> Self {
        Self {
            failed_fcs: self.failed_fcs || other.failed_fcs,
            control: self.control || other.control,
            other_bss: self.other_bss || other.other_bss,
        }
    }

    /// Firmware FIF bits, including the mandatory enable bit.
    #[must_use = "use the firmware namespace, not host FIF numeric flags"]
    pub const fn flags(self) -> u32 {
        0x8000_0000
            | ((self.failed_fcs as u32) << 2)
            | ((self.control as u32) << 5)
            | ((self.other_bss as u32) << 6)
    }
}

/// Exact filter operation. The bitmap update uses RFCR bits, not FIF bits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Replace the firmware FIF policy.
    Classes(Receive),
    /// Set or clear the PHY-wide `DROP_OTHER_BEACON` bit.
    DropOtherBeacons(bool),
}

impl Request {
    /// Encode the MT7925 reference request on its single host PHY (index 0).
    #[must_use = "send the entire initialized filter request"]
    pub const fn encode(self) -> [u8; BYTES] {
        let mut bytes = [0; BYTES];
        bytes[4] = 12;
        bytes[6] = 68;
        match self {
            Self::Classes(receive) => {
                let flags = receive.flags().to_le_bytes();
                bytes[12] = flags[0];
                bytes[13] = flags[1];
                bytes[14] = flags[2];
                bytes[15] = flags[3];
            }
            Self::DropOtherBeacons(drop) => {
                bytes[8] = 1;
                bytes[17] = 8; // RFCR bit 11
                bytes[20] = if drop { 1 } else { 2 };
            }
        }
        bytes
    }
}

/// Exact acknowledged beacon-filter owner evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Beacon {
    /// Exact associated infrastructure station interface.
    pub station: Station,
    /// Last acknowledged timing and its original transaction.
    pub timing: BeaconTiming,
    /// Acknowledged BASIC role and association revision.
    pub profile: BssProfile,
}

/// Invalid host policy or stale beacon owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// An incompatible receive consumer or interface inventory.
    Conflict,
    /// An inactive, stale or unqualified beacon owner.
    Identity,
}

/// Immutable checked policy, tied to the registry and firmware epoch.
/// Serialize the registry against changes through the entire execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Plan {
    epoch: Epoch,
    receive: Receive,
    beacon: Option<Beacon>,
}

impl Plan {
    /// Resolve a complete receive policy. A consumer of other beacons (monitor,
    /// discovery, or off-channel operation) precludes the global drop bit.
    ///
    /// # Errors
    /// Conflicting consumers, unqualified interface role or stale identity.
    pub fn new(
        registry: &Registry,
        receive: Receive,
        other_beacons: bool,
        beacon: Option<Station>,
    ) -> Result<Self, Error> {
        let qualified = if let Some(station) = beacon {
            if other_beacons || receive.other_bss {
                return Err(Error::Conflict);
            }
            let record = registry.record(station).map_err(|_| Error::Identity)?;
            let Kind::Interface { .. } = record.kind else {
                return Err(Error::Identity);
            };
            let profile = record.bss_profile().ok_or(Error::Identity)?;
            let timing = record.beacon_timing().ok_or(Error::Identity)?;
            if record.phase != Phase::Active
                || profile.connection != Connection::InfrastructureStation
                || profile.state != BssState::Connected
            {
                return Err(Error::Identity);
            }
            // No per-BSS RFCR ownership or multi-BSSID drop semantics are
            // qualified. Other retained interfaces can still need beacons,
            // even while not currently admitting ordinary packets.
            if registry.records().any(|other| {
                matches!(other.kind, Kind::Interface { .. })
                    && other.station != station
                    && other.phase != Phase::Retired
            }) {
                return Err(Error::Conflict);
            }
            Some(Beacon {
                station,
                timing,
                profile,
            })
        } else {
            None
        };
        Ok(Self {
            epoch: registry.epoch(),
            receive,
            beacon: qualified,
        })
    }

    /// Revalidate the exact original BSS revision and complete inventory.
    ///
    /// # Errors
    /// Registry changed since preparation.
    pub fn validate(self, registry: &Registry) -> Result<(), Error> {
        if Self::new(
            registry,
            self.receive,
            false,
            self.beacon.map(|owner| owner.station),
        )? != self
        {
            return Err(Error::Identity);
        }
        Ok(())
    }
}

/// Last fully acknowledged filter configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Applied {
    /// Firmware receive classes.
    pub receive: Receive,
    /// Original qualified beacon consumer, if hardware drop is enabled.
    pub beacon: Option<Beacon>,
}

/// Failure of a serialized filter transaction.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Wrong device epoch or non-idle command session.
    Admission,
    /// Transport operation failed.
    Transport(transport::Error<E>),
    /// Firmware rejected a command.
    Status(u32),
    /// Wrong response dialect.
    Response,
}

/// Exclusive owner of the firmware RX filter for this device epoch.
///
/// No successful partial prefix is advertised as a complete configuration.
/// An unknown state can only be recovered through a full acknowledged
/// rewrite with the global drop bit cleared first.
#[derive(Debug)]
pub struct Owner {
    epoch: Epoch,
    desired: Receive,
    applied: Option<Plan>,
}

impl Owner {
    /// Firmware state is initially unknown.
    #[must_use = "retain exactly one filter owner per firmware epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            desired: Receive::NORMAL,
            applied: None,
        }
    }

    /// Last completely acknowledged state, or unknown after partial failure.
    #[must_use = "do not admit other-beacon consumers with unknown filter state"]
    pub fn applied(&self) -> Option<Applied> {
        self.applied.map(|plan| Applied {
            receive: plan.receive,
            beacon: plan.beacon,
        })
    }

    /// Discard hardware acknowledgment evidence after unqualified retention.
    /// Keep the committed receive classes for an explicit full replay.
    pub const fn invalidate(&mut self) {
        self.applied = None;
    }

    fn send<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        request: Request,
    ) -> Result<(), Failure<L::Error>> {
        match transport.transact(COMMAND, Reply::UnifiedResult, &request.encode()) {
            Ok(Response::Status(0)) => {
                self.applied = None;
                Ok(())
            }
            Ok(Response::Status(status)) => {
                self.applied = None;
                Err(Failure::Status(status))
            }
            Ok(_) => {
                self.applied = None;
                Err(Failure::Response)
            }
            Err(error) => {
                if !matches!(
                    error,
                    transport::Error::Publication(Publication::Unpublished(_))
                        | transport::Error::ClockOverflow
                ) {
                    self.applied = None;
                }
                Err(Failure::Transport(error))
            }
        }
    }

    /// Apply a complete checked policy using one serialized command owner.
    /// Revalidate the plan and exclude registry changes before calling.
    ///
    /// Clear a previously enabled or unknown global bit before changing
    /// policy. A full FIF replacement may itself alter RFCR, so explicitly
    /// establish the final bit after it. Beacon timing must already be
    /// acknowledged before enabling the global bit.
    ///
    /// # Errors
    /// Wrong epoch or firmware transaction failure.
    pub fn apply<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
        plan: Plan,
    ) -> Result<(), Failure<L::Error>> {
        if plan.epoch != self.epoch || transport.epoch() != self.epoch || !transport.is_idle() {
            return Err(Failure::Admission);
        }
        if self.applied == Some(plan) {
            return Ok(());
        }
        let previous = self.applied;
        if previous.is_none_or(|old| old.beacon.is_some()) {
            self.send(transport, Request::DropOtherBeacons(false))?;
        }
        let replace_classes = previous.is_none_or(|old| old.receive != plan.receive);
        if replace_classes {
            self.send(transport, Request::Classes(plan.receive))?;
        }
        if replace_classes || plan.beacon.is_some() {
            self.send(transport, Request::DropOtherBeacons(plan.beacon.is_some()))?;
        }
        self.desired = plan.receive;
        self.applied = Some(plan);
        Ok(())
    }

    /// Admit other-beacon consumers before any off-channel or BSS transition.
    /// Preserve the last committed receive-class preference. Do not send
    /// BSS `PM_DISABLE`: that command controls a separate per-BSS service.
    ///
    /// # Errors
    /// Wrong epoch or failed filter reconfiguration.
    pub fn allow_other_beacons<L: Link>(
        &mut self,
        transport: &mut SessionTransport<'_, L>,
    ) -> Result<(), Failure<L::Error>> {
        self.apply(
            transport,
            Plan {
                epoch: self.epoch,
                receive: self.desired,
                beacon: None,
            },
        )
    }
}
