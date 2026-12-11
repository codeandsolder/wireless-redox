// SPDX-License-Identifier: GPL-2.0-only
//! Passive stock PMLO collection in the original serialized WMI callback.
//! The physical boot supplies the successful loader receipt and acknowledged
//! radio. The host clock and flight scope belong to the existing owner.

use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_ath12k::{
    diagnostic_catalog::LoadedImage,
    htc_ingress::Event,
    pmlo_telemetry::collector::{self, Origin, Progress, Source},
    transport::{BootIdentity, RadioReady},
};
use wireless_mac80211::telemetry::{Clock, Record, Recorder, Scope, Stamp};

use super::super::{streaming::CpuPacket, wireless_core::Arena};

pub(crate) type Collector = collector::Collector<Arena<Option<Record>>>;

/// Allocate before publication, not from the receive callback.
pub(crate) fn allocate(
    ready: &RadioReady,
    image: &LoadedImage,
    scope: Scope,
    clock: Clock,
    stream: NonZeroU64,
    capacity: usize,
) -> Result<Collector> {
    let arena = Arena::allocate(capacity, || None)?;
    let recorder = Recorder::new(stream, arena).map_err(|_| EINVAL)?;
    Collector::new(Source::acknowledged(ready, scope, clock), image, recorder)
        .map_err(|_| EINVAL)
}

/// Process the original CPU packet and already validated HTC extent.
/// Collection is passive and does not change RF admission or schedule work.
pub(crate) fn capture(
    collector: &mut Collector,
    boot: BootIdentity,
    event: Event,
    packet: &CpuPacket,
    at: Stamp,
) -> core::result::Result<Progress, collector::Error> {
    let Event::Service { endpoint, service, payload, .. } = event else {
        return Ok(Progress::Ignored);
    };
    let bytes = payload.bytes(packet.bytes()).ok_or(collector::Error::Identity)?;
    collector.capture(Origin { boot, endpoint, service, at }, bytes)
}
