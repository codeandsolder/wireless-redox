// SPDX-License-Identifier: GPL-2.0-only
//! Passive diagnostics on the original boot's acknowledged WMI service.
//!
//! The caller serializes the producer with its existing ingress owner and
//! obtains the host clock and scope from the original capture source.

use core::ops::DerefMut;
use wireless_mac80211::telemetry::{
    self, Clock, DiagnosticGap, Event, Export, Recorder, Sample, Scope, Stamp,
};

use super::{CapturedObservation, Context};
use crate::{
    ce_hw::Chip,
    diagnostic_catalog::{
        LoadedImage, Profile,
        wire::{self, EVENT_ID, StockStream},
    },
    htc::{Endpoint, Service},
    transport::{BootIdentity, Radio, RadioReady},
    wmi::Header,
};

/// Exact physical observation route and independent host capture identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    /// Original boot-qualified PDEV.
    pub radio: Radio,
    /// Independently selected physical chip.
    pub chip: Chip,
    /// Acknowledged primary WMI endpoint.
    pub endpoint: Endpoint,
    /// Host flight recorder identity; radio-wide, without inferred VDEV scope.
    pub scope: Scope,
    /// Host collection clock, not the firmware timestamp domain.
    pub clock: Clock,
}

impl Source {
    /// Construct the original route from the firmware-acknowledged radio.
    #[must_use = "retain the original radio and capture scope"]
    pub const fn acknowledged(ready: &RadioReady, scope: Scope, clock: Clock) -> Self {
        Self {
            radio: ready.radio(),
            chip: ready.plan().chip(),
            endpoint: ready.plan().endpoint(),
            scope,
            clock,
        }
    }
}

/// Metadata retained with the original synchronized receive payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin {
    /// Original callback boot, not the current replacement boot.
    pub boot: BootIdentity,
    /// Negotiated endpoint that delivered this packet.
    pub endpoint: Endpoint,
    /// Original service on that endpoint.
    pub service: Service,
    /// Independently sampled host collection time.
    pub at: Stamp,
}

/// Failure to establish the original stream or record evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong original image, route, host scope or clock.
    Identity,
    /// Original diagnostic batch rejected; a gap was recorded.
    Wire(wire::Error),
    /// Original flight recorder exhausted its sequence space.
    Recorder(telemetry::Error),
}

/// Capture result.
///
/// Unknown dictionary identifiers do not count as rejected PMLO
/// observations and are not represented as traffic measurements.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Not this producer's diagnostic event.
    Ignored,
    /// Qualified batch, with counts of selected admitted/rejected messages.
    Batch {
        /// Valid selected PMLO observations recorded.
        admitted: usize,
        /// Selected observations with a recorded discontinuity.
        rejected: usize,
    },
}

/// Original passive diagnostic producer and its sole shared flight recorder.
///
/// No allocation, clock read or additional lock during callback capture.
#[derive(Debug)]
pub struct Collector<S> {
    source: Source,
    profile: Profile,
    stream: StockStream,
    recorder: Recorder<S>,
}

impl<S: DerefMut<Target = [Option<telemetry::Record>]>> Collector<S> {
    /// Bind the independently measured original successful loader receipt.
    ///
    /// # Errors
    /// Unsupported image or scope; this wire dictionary does not qualify WBE.
    pub fn new(source: Source, image: &LoadedImage, recorder: Recorder<S>) -> Result<Self, Error> {
        if source.endpoint == Endpoint::CONTROL
            || source.scope.interface.is_some()
            || source.scope.link.is_some()
            || source.scope.peer.is_some()
        {
            return Err(Error::Identity);
        }
        let profile = Profile::from_loaded_image(source.radio.boot, source.chip, image)
            .map_err(|_| Error::Identity)?;
        let stream =
            StockStream::new(profile, source.radio, Service::WMI).map_err(|_| Error::Identity)?;
        Ok(Self {
            source,
            profile,
            stream,
            recorder,
        })
    }

    fn record(&mut self, at: Stamp, event: Event) -> Result<(), Error> {
        self.recorder
            .record(Sample {
                at,
                scope: self.source.scope,
                event,
            })
            .map_err(Error::Recorder)?;
        Ok(())
    }

    fn gap(&mut self, at: Stamp, reason: DiagnosticGap) -> Result<(), Error> {
        self.record(
            at,
            Event::FirmwareDiagnosticGap {
                catalog: wire::flight_catalog(self.profile),
                reason,
            },
        )
    }

    /// Observe the original service payload.
    ///
    /// Reject stale boots before capture. Every qualified batch and every
    /// rejected diagnostic is separate from host retention/overwrite accounting.
    ///
    /// # Errors
    /// Wrong boot/clock, malformed diagnostic or recorder exhaustion.
    pub fn capture(&mut self, origin: Origin, payload: &[u8]) -> Result<Progress, Error> {
        if origin.boot != self.source.radio.boot {
            return Err(Error::Identity);
        }
        if origin.service != Service::WMI || origin.endpoint != self.source.endpoint {
            return Ok(Progress::Ignored);
        }
        let Some(header) = payload.first_chunk::<4>() else {
            return Ok(Progress::Ignored);
        };
        if Header::from_wire(*header).id.get() != EVENT_ID {
            return Ok(Progress::Ignored);
        }
        if origin.at.clock != self.source.clock {
            return Err(Error::Identity);
        }
        let batch = match self
            .stream
            .receive_payload(origin.boot, origin.service, payload)
        {
            Ok(Some(batch)) => batch,
            Ok(None) => return Ok(Progress::Ignored),
            Err(error) => {
                let reason = match error {
                    wire::Error::Version | wire::Error::VersionRecord => DiagnosticGap::Version,
                    _ => DiagnosticGap::Framing,
                };
                self.gap(origin.at, reason)?;
                return Err(Error::Wire(error));
            }
        };
        self.record(origin.at, batch.flight_event())?;
        let context = Context {
            radio: self.source.radio,
            chip: self.source.chip,
            stamp: origin.at,
            window: None,
        };
        let mut admitted = 0;
        let mut rejected = 0;
        for message in batch.messages() {
            match CapturedObservation::decode(message, context) {
                Ok(Some(observation)) => {
                    self.record(origin.at, observation.flight_event())?;
                    admitted += 1;
                }
                Ok(None) => (),
                Err(_) => {
                    self.gap(origin.at, DiagnosticGap::Observation)?;
                    rejected += 1;
                }
            }
        }
        Ok(Progress::Batch { admitted, rejected })
    }

    /// Drain one retained shared flight record under producer serialization.
    #[must_use = "export the original retained record"]
    pub fn pop(&mut self) -> Option<telemetry::Record> {
        self.recorder.pop()
    }

    /// Export the original host recorder accounting alongside drained records.
    #[must_use = "retain loss even when no diagnostic record survives"]
    pub const fn snapshot(&self) -> Export {
        self.recorder.snapshot()
    }
}
