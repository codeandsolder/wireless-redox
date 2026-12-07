// SPDX-License-Identifier: GPL-2.0-only
//! Common AP/STA VDEV provisioning, using only committed firmware state.
//!
//! Channel activation and peer/key lifetimes are independent owners. This
//! owner provisions framing and common parameters before either starts,
//! and does not delete an interface while those producers remain live.

use core::num::NonZeroU8;
use wireless_ieee80211::channel::Band;

use crate::{
    transport::{Radio, VifTarget},
    vdev::{Command, Phase, Snapshot},
    wmi_init::{Decap, Plan},
    wmi_vdev::{Create, DataFormat, Kind, Mbssid, Parameter, SetParam, Streams, Subtype},
};

/// Provisioning validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Foreign radio or VDEV incarnation.
    Foreign,
    /// Unsupported role, framing or invalid hardware inventory.
    Configuration,
    /// The committed firmware interface does not match the owner.
    Mismatch,
    /// Terminal firmware failure.
    Faulted,
}

/// Configuration derived from the exact selected firmware inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    radio: Radio,
    kind: Kind,
    address: [u8; 6],
    streams_2g: Streams,
    streams_5g: Streams,
    parameters: [Parameter; 4],
}

impl Config {
    /// Validate the requested role and framing before reserving a VDEV.
    ///
    /// RX uses the original boot's decapsulation mode; Ethernet TX may
    /// be selected by an upper that negotiated hardware encapsulation.
    ///
    /// # Errors
    /// Unsupported role, invalid MAC, incompatible framing or no TX chains.
    pub fn new(
        plan: &Plan,
        kind: Kind,
        address: [u8; 6],
        tx: DataFormat,
        rts_threshold: u32,
    ) -> Result<Self, Error> {
        if !matches!(kind, Kind::Ap | Kind::Station) || address[0] & 1 != 0 || address == [0; 6] {
            return Err(Error::Configuration);
        }
        let decap = plan.resources().decap();
        if (tx == DataFormat::Raw) != (decap == Decap::Raw) {
            return Err(Error::Configuration);
        }
        let radio = plan.radio();
        let streams = |band| {
            radio
                .band(band)
                .and_then(crate::wmi_init::BandLimits::streams)
        };
        let streams_2g = streams(Band::Ghz2).unwrap_or_default();
        let streams_5g = streams(Band::Ghz5)
            .or_else(|| streams(Band::Ghz6))
            .unwrap_or_default();
        let nss = NonZeroU8::new(streams_2g.tx.max(streams_5g.tx)).ok_or(Error::Configuration)?;
        Ok(Self {
            radio: Radio {
                boot: plan.boot(),
                firmware_pdev: u32::from(radio.pdev()),
            },
            kind,
            address,
            streams_2g,
            streams_5g,
            parameters: [
                Parameter::TxEncap(tx),
                Parameter::RxDecap(decap.into()),
                Parameter::SpatialStreams(nss),
                Parameter::RtsThreshold(rts_threshold),
            ],
        })
    }

    /// The original firmware radio.
    #[must_use = "reserve on the exact physical radio"]
    pub const fn radio(self) -> Radio {
        self.radio
    }

    /// The original published creation and all common parameters match.
    /// A pending RF operation does not change committed framing.
    #[must_use = "check committed configuration before channel activation"]
    pub fn matches(self, snapshot: &Snapshot) -> bool {
        snapshot.target.radio == self.radio
            && matches!(
                snapshot.state.phase,
                Phase::Created | Phase::Started | Phase::Up
            )
            && snapshot.kind == Some(self.kind)
            && snapshot.address == self.address
            && self
                .parameters
                .into_iter()
                .all(|p| snapshot.parameters.contains(p))
    }

    const fn create(self, target: VifTarget) -> Command<'static> {
        Command::Create(Create {
            target,
            kind: self.kind,
            subtype: Subtype::None,
            address: self.address,
            streams_2g: self.streams_2g,
            streams_5g: self.streams_5g,
            mbssid: Mbssid {
                flags: 1,
                transmitting_vdev: 0,
            },
            stats_id: None,
            mld: None,
        })
    }
}

/// One operation selected from the current committed state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Submit the exact next firmware command.
    Command(Command<'static>),
    /// A reservation or published response is still outstanding.
    Wait,
    /// Ready for channel/peer owners, without granting RF admission.
    Configured,
    /// Close channel operation through its original AP/STA owner.
    Stop,
    /// Drain all dependent owners before deleting the created VDEV.
    Drain,
    /// Vacant or terminal; ordered ingress must drain before ID release.
    Retire,
}

/// Immutable provisioning intent and monotonic close request.
#[derive(Debug)]
pub struct Session {
    target: VifTarget,
    config: Config,
    closing: bool,
}

impl Session {
    /// Bind the original reservation to its physical configuration.
    ///
    /// # Errors
    /// The allocator supplied a different physical radio.
    pub fn new(target: VifTarget, config: Config) -> Result<Self, Error> {
        if target.radio != config.radio {
            return Err(Error::Foreign);
        }
        Ok(Self {
            target,
            config,
            closing: false,
        })
    }

    /// Original VDEV incarnation, retained through ordered retirement.
    #[must_use = "use the original incarnation for every dependent owner"]
    pub const fn target(&self) -> VifTarget {
        self.target
    }

    /// Irreversibly close the provisioning owner.
    pub const fn close(&mut self) {
        self.closing = true;
    }

    /// Whether deletion has been requested.
    #[must_use = "cancel unpublished opening work when closing"]
    pub const fn closing(&self) -> bool {
        self.closing
    }

    /// Advance from the original lane, not a local speculative state.
    ///
    /// The platform supplies drainage evidence only after every original
    /// channel, peer, key, packet and deferred reader has been joined.
    ///
    /// # Errors
    /// Stale incarnation, incompatible committed creation or terminal fault.
    pub fn next(&self, snapshot: &Snapshot, drained: bool) -> Result<Action, Error> {
        if snapshot.target != self.target {
            return Err(Error::Foreign);
        }
        if snapshot.state.phase == Phase::Faulted {
            return Err(Error::Faulted);
        }
        if snapshot.state.busy {
            return Ok(Action::Wait);
        }
        if !matches!(snapshot.state.phase, Phase::Vacant | Phase::Deleted)
            && (snapshot.kind != Some(self.config.kind) || snapshot.address != self.config.address)
        {
            return Err(Error::Mismatch);
        }
        if self.closing {
            return Ok(match snapshot.state.phase {
                Phase::Vacant | Phase::Deleted => Action::Retire,
                Phase::Created if drained => Action::Command(Command::Delete(self.target)),
                Phase::Created => Action::Drain,
                Phase::Started | Phase::Up | Phase::StoppedUp => Action::Stop,
                Phase::Faulted => return Err(Error::Faulted),
            });
        }
        match snapshot.state.phase {
            Phase::Vacant => Ok(Action::Command(self.config.create(self.target))),
            Phase::Deleted | Phase::StoppedUp => Err(Error::Mismatch),
            Phase::Created | Phase::Started | Phase::Up => {
                let missing = self
                    .config
                    .parameters
                    .into_iter()
                    .find(|&p| !snapshot.parameters.contains(p));
                match missing {
                    None => Ok(Action::Configured),
                    Some(parameter) if snapshot.state.phase == Phase::Created => {
                        Ok(Action::Command(Command::SetParam(SetParam {
                            target: self.target,
                            parameter,
                        })))
                    }
                    Some(_) => Err(Error::Mismatch),
                }
            }
            Phase::Faulted => Err(Error::Faulted),
        }
    }
}
