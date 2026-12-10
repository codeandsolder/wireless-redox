// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    diagnostic_catalog::{
        Profile,
        wire::{Batch, Error as WireError, STOCK_VERSION, StockStream, Timestamp},
    },
    htc::Service,
    pmlo_telemetry::{CapturedObservation, Context, Error, PreferredLink, Record},
    transport::{BootIdentity, Radio},
    wmi::Message,
};
use wireless_mac80211::telemetry::{Clock, Stamp};

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    firmware_pdev: 1,
};
const CONTEXT: Context = Context {
    radio: RADIO,
    chip: Chip::Ipq5332,
    stamp: Stamp {
        clock: Clock {
            domain: NonZeroU64::MIN,
            hz: NonZeroU64::MIN,
        },
        ticks: 50,
    },
    window: None,
};

fn profile() -> Result<Profile, String> {
    Profile::from_digest(
        Chip::Ipq5332,
        "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
    )
    .map_err(|e| format!("{e:?}"))
}

fn wire<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

fn version(value: u32) -> Vec<u8> {
    let mut bytes = vec![0; 4];
    bytes.extend([1, 0, 0, 0, 4, 0, 0, 0]);
    bytes.extend(value.to_le_bytes());
    bytes
}

// Independent literal fixture for stock PD1 preferred-link id 6655 (0x19ff),
// extended type 7, vdev 19, level 5, four i32 arguments.
const PREFERRED: [u8; 28] = [
    0x56, 0x34, 0x12, 0x07, 0xef, 0xcd, 0xab, 0x89, 0x10, 0x9d, 0xff, 0x19, 0x01, 0, 0, 0, 0x02, 0,
    0, 0, 0x03, 0, 0, 0, 0xff, 0xff, 0xff, 0xff,
];

#[test]
fn original_event_to_typed_preferred_counters() -> Result<(), String> {
    let mut payload = version(STOCK_VERSION);
    payload[..4].copy_from_slice(&7_u32.to_le_bytes());
    // Unrelated event, not a dictionary message despite sharing the ID.
    payload.extend([0, 0, 0, 1, 0, 0, 0xff, 0x19]);
    payload.extend(PREFERRED);
    let mut event = vec![0x11, 0xd0, 0x01, 0];
    event.extend(
        u16::try_from(payload.len())
            .map_err(|e| e.to_string())?
            .to_le_bytes(),
    );
    event.extend([17, 0]);
    event.extend(payload);
    let batch = wire(Batch::from_wmi(wire(Message::parse(&event))?))?;
    let mut stream = wire(StockStream::new(profile()?, RADIO, Service::WMI))?;
    let qualified = wire(stream.accept(RADIO, batch))?;
    assert_eq!(qualified.dropped(), 7);
    let mut messages = qualified.messages();
    let message = messages.next().ok_or("missing message")?;
    assert!(messages.next().is_none());
    let capture = wire(CapturedObservation::decode(message, CONTEXT))?.ok_or("not PMLO")?;
    assert_eq!(
        capture.firmware_timestamp,
        Timestamp::Extended(0x0012_3456_89ab_cdef)
    );
    assert_eq!(capture.level, 5);
    assert_eq!(capture.vdev, 19);
    assert_eq!(capture.dropped, 7);
    assert_eq!(capture.observation.context, CONTEXT);
    assert_eq!(
        capture.observation.record,
        Record::PreferredLink(PreferredLink {
            secondary_scheduled: 1,
            preferred_timeout: 2,
            schedule_delay_ipc: 3,
            timeout_ipc: u32::MAX,
        })
    );
    assert_eq!(
        CapturedObservation::decode(
            message,
            Context {
                radio: Radio {
                    firmware_pdev: 2,
                    ..RADIO
                },
                ..CONTEXT
            }
        ),
        Err(Error::WrongRadio)
    );
    Ok(())
}

#[test]
fn version_must_precede_messages_and_not_cross_boots() -> Result<(), String> {
    let mut stream = wire(StockStream::new(profile()?, RADIO, Service::WMI))?;
    let mut data = vec![0; 4];
    data.extend(PREFERRED);
    assert_eq!(
        stream.accept(RADIO, wire(Batch::parse(&data))?),
        Err(WireError::Version)
    );
    let good = version(STOCK_VERSION);
    wire(stream.accept(RADIO, wire(Batch::parse(&good))?))?;
    let other = Radio {
        boot: BootIdentity {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..RADIO.boot
        },
        ..RADIO
    };
    assert_eq!(
        stream.accept(other, wire(Batch::parse(&data))?),
        Err(WireError::Identity)
    );
    assert_eq!(
        wire(stream.accept(RADIO, wire(Batch::parse(&data))?))?
            .messages()
            .count(),
        1
    );
    let wrong = version(STOCK_VERSION + 1);
    assert_eq!(
        stream.accept(RADIO, wire(Batch::parse(&wrong))?),
        Err(WireError::Version)
    );
    assert_eq!(
        stream.accept(RADIO, wire(Batch::parse(&data))?),
        Err(WireError::Version)
    );
    data.extend(&good[4..]);
    assert_eq!(
        stream.accept(RADIO, wire(Batch::parse(&data))?),
        Err(WireError::Version)
    );
    Ok(())
}

#[test]
fn malformed_later_records_are_not_partially_delivered() {
    let mut data = version(STOCK_VERSION);
    let boundary = data.len();
    data.extend(PREFERRED);
    for end in boundary + 1..data.len() {
        assert_eq!(Batch::parse(&data[..end]), Err(WireError::Truncated));
    }
    data.extend([0, 0, 0, 4, 0, 0, 0, 0]);
    assert_eq!(Batch::parse(&data), Err(WireError::RecordType));
    let misaligned = [0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 42, 0, 0, 0, 0];
    assert_eq!(Batch::parse(&misaligned), Err(WireError::Alignment));
}

#[test]
fn unrelated_message_and_wrong_argument_width() -> Result<(), String> {
    let mut data = version(STOCK_VERSION);
    // Short message with a non-PMLO dictionary id and an opaque argument.
    data.extend([0x12, 0x34, 0x56, 3, 4, 0, 1, 0, 1, 2, 3, 4]);
    // Preferred-link record with only one word instead of four.
    data.extend([0, 0, 0, 3, 4, 0, 0xff, 0x19, 0, 0, 0, 0]);
    let mut stream = wire(StockStream::new(profile()?, RADIO, Service::WMI))?;
    let mut messages = wire(stream.accept(RADIO, wire(Batch::parse(&data))?))?.messages();
    let unrelated = messages.next().ok_or("missing unrelated message")?;
    assert_eq!(unrelated.record().timestamp, Timestamp::Short(0x56_3412));
    assert_eq!(wire(CapturedObservation::decode(unrelated, CONTEXT))?, None);
    assert_eq!(
        CapturedObservation::decode(messages.next().ok_or("missing PMLO message")?, CONTEXT),
        Err(Error::ArgumentCount)
    );
    Ok(())
}

#[path = "support/htc.rs"]
mod fixture;

use wireless_ath12k::{
    diagnostic_catalog::LoadedImage,
    htc::{Endpoint, Ready},
    pmlo_telemetry::collector::{Collector, Error as CaptureError, Origin, Progress, Source},
    transport::{Inbound, TransportSlot},
};
use wireless_mac80211::telemetry::{DiagnosticGap, Event, Export, Recorder, Scope};

fn binary(hex: &str) -> Result<[u8; 32], String> {
    let mut bytes = [0; 32];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[offset * 2..offset * 2 + 2], 16)
            .map_err(|error| error.to_string())?;
    }
    Ok(bytes)
}

fn loaded(chip: Chip) -> Result<LoadedImage, String> {
    let (length, metadata, payload) = match chip {
        Chip::Ipq5332 => (
            5_672_720,
            "b0a81930843be44738f32be1ffa653be9c499ee746c991eac2c82c60bf4c7872",
            "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
        ),
        Chip::Qcn6432 => (
            6_197_840,
            "57b8b17a92aad2c83b747f191fa173454802b29443bd6ec29bb59cecef3dc7e4",
            "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4",
        ),
    };
    Ok(LoadedImage {
        boot: RADIO.boot,
        chip,
        loadable_segments: 1,
        file_bytes: length,
        metadata_digest: binary(metadata)?,
        payload_digest: binary(payload)?,
    })
}

const SCOPE: Scope = Scope {
    device: NonZeroU64::MIN,
    radio: NonZeroU64::MIN,
    interface: None,
    link: None,
    peer: None,
};

const fn source(chip: Chip, endpoint: Endpoint) -> Source {
    Source {
        radio: RADIO,
        chip,
        endpoint,
        scope: SCOPE,
        clock: CONTEXT.stamp.clock,
    }
}

fn wmi_batch(batch: &[u8]) -> Result<Vec<u8>, String> {
    let mut payload = vec![0x11, 0xd0, 0x01, 0];
    payload.extend(wire(u16::try_from(batch.len()))?.to_le_bytes());
    payload.extend([17, 0]);
    payload.extend(batch);
    Ok(payload)
}

fn preferred_batch(id: u16) -> Vec<u8> {
    let mut batch = version(STOCK_VERSION);
    batch[..4].copy_from_slice(&7_u32.to_le_bytes());
    let mut message = PREFERRED;
    message[10..12].copy_from_slice(&id.to_le_bytes());
    batch.extend(message);
    batch
}

fn assert_flight(
    collector: &mut Collector<Vec<Option<wireless_mac80211::telemetry::Record>>>,
    at: Stamp,
    id: u16,
    catalog: u16,
) -> Result<(), String> {
    let catalog = core::num::NonZeroU16::new(catalog).ok_or("catalog")?;
    let first = collector.pop().ok_or("missing loss")?;
    assert_eq!(
        first.sample.event,
        Event::FirmwareDiagnosticBatch {
            catalog,
            dropped: 7
        }
    );
    let second = collector.pop().ok_or("missing message")?;
    let decoded = wire(wireless_mac80211::telemetry::Record::from_words(
        second.words(),
    ))?;
    assert_eq!(decoded, second);
    assert_eq!(decoded.sample.at, at);
    assert_eq!(decoded.sample.scope, SCOPE);
    let Event::FirmwareDiagnostic(record) = decoded.sample.event else {
        return Err("not firmware diagnostic".into());
    };
    assert_eq!(record.identity(), (catalog, id, 0x9d));
    assert_eq!(record.timestamp(), (56, 0x0012_3456_89ab_cdef));
    assert_eq!(record.arguments(), &[1, 2, 3, u32::MAX]);
    let Export::Snapshot { stats, .. } = collector.snapshot() else {
        return Err("missing snapshot".into());
    };
    assert_eq!(
        (stats.recorded, stats.drained, stats.overwritten),
        (2, 2, 0)
    );
    Ok(())
}

#[test]
fn routed_stock_radio_diagnostics_reach_shared_recorder() -> Result<(), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = wire(slot.configure(
        RADIO.boot,
        Ready {
            credits: 128,
            credit_size: 512,
            max_endpoints: 9,
            extended: None,
        },
        1,
        fixture::configuration(3),
    ))?;
    fixture::finish(transport, RADIO.boot).map_err(|error| format!("{error:?}"))?;
    let endpoint = (1..9)
        .filter_map(Endpoint::new)
        .find(|ep| {
            transport
                .binding(*ep)
                .is_some_and(|b| b.service == Service::WMI)
        })
        .ok_or("no WMI endpoint")?;
    for (chip, id, catalog) in [(Chip::Ipq5332, 6655, 0x1001), (Chip::Qcn6432, 6898, 0x1002)] {
        let payload = wmi_batch(&preferred_batch(id))?;
        let [lo, hi] = wire(u16::try_from(payload.len()))?.to_le_bytes();
        let mut frame = vec![endpoint.get(), 0, lo, hi, 0, 0, 0, 0];
        frame.extend(payload);
        let Inbound::Service {
            endpoint: routed,
            service,
            payload,
            ..
        } = wire(transport.receive(RADIO.boot, 2, &frame, None))?
        else {
            return Err("diagnostic was not routed".into());
        };
        let origin = Origin {
            boot: RADIO.boot,
            endpoint: routed,
            service,
            at: CONTEXT.stamp,
        };
        let recorder = wire(Recorder::new(NonZeroU64::MIN, vec![None; 2]))?;
        let mut collector = wire(Collector::new(
            source(chip, endpoint),
            &loaded(chip)?,
            recorder,
        ))?;
        assert_eq!(
            collector.capture(
                Origin {
                    service: Service::HTT,
                    ..origin
                },
                payload
            ),
            Ok(Progress::Ignored)
        );
        assert_eq!(
            collector.capture(
                Origin {
                    endpoint: Endpoint::CONTROL,
                    ..origin
                },
                payload
            ),
            Ok(Progress::Ignored)
        );
        assert_eq!(
            collector.capture(origin, payload),
            Ok(Progress::Batch {
                admitted: 1,
                rejected: 0
            })
        );
        assert_flight(&mut collector, origin.at, id, catalog)?;
    }
    Ok(())
}

#[test]
fn collector_records_version_framing_and_observation_gaps() -> Result<(), String> {
    let chip = Chip::Ipq5332;
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let source = source(chip, endpoint);
    let mut wrong = loaded(chip)?;
    wrong.boot.generation = NonZeroU64::MIN.saturating_add(1);
    let recorder = wire(Recorder::new(NonZeroU64::MIN, vec![None; 8]))?;
    assert!(matches!(
        Collector::new(source, &wrong, recorder),
        Err(CaptureError::Identity)
    ));
    let recorder = wire(Recorder::new(NonZeroU64::MIN, vec![None; 8]))?;
    let mut collector = wire(Collector::new(source, &loaded(chip)?, recorder))?;
    let origin = Origin {
        boot: RADIO.boot,
        endpoint,
        service: Service::WMI,
        at: CONTEXT.stamp,
    };
    let correct = wmi_batch(&preferred_batch(6655))?;
    assert_eq!(
        collector.capture(
            Origin {
                boot: wrong.boot,
                ..origin
            },
            &correct
        ),
        Err(CaptureError::Identity)
    );
    assert_eq!(collector.pop(), None);
    let wrong_version = wmi_batch(&version(STOCK_VERSION + 1))?;
    assert_eq!(
        collector.capture(origin, &wrong_version),
        Err(CaptureError::Wire(WireError::Version))
    );
    assert!(matches!(
        collector.capture(origin, &correct[..correct.len() - 1]),
        Err(CaptureError::Wire(WireError::Event))
    ));
    let mut short = version(STOCK_VERSION);
    short.extend([0, 0, 0, 3, 4, 0, 0xff, 0x19, 0, 0, 0, 0]);
    assert_eq!(
        collector.capture(origin, &wmi_batch(&short)?),
        Ok(Progress::Batch {
            admitted: 0,
            rejected: 1
        })
    );
    let catalog = core::num::NonZeroU16::new(0x1001).ok_or("catalog")?;
    for event in [
        Event::FirmwareDiagnosticGap {
            catalog,
            reason: DiagnosticGap::Version,
        },
        Event::FirmwareDiagnosticGap {
            catalog,
            reason: DiagnosticGap::Framing,
        },
        Event::FirmwareDiagnosticBatch {
            catalog,
            dropped: 0,
        },
        Event::FirmwareDiagnosticGap {
            catalog,
            reason: DiagnosticGap::Observation,
        },
    ] {
        let record = collector.pop().ok_or("missing loss evidence")?;
        assert_eq!(record.sample.event, event);
        assert_eq!(
            wire(wireless_mac80211::telemetry::Record::from_words(
                record.words()
            ))?,
            record
        );
    }
    assert_eq!(collector.pop(), None);
    Ok(())
}
