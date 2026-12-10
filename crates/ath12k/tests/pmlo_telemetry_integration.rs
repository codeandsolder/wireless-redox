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

#[test]
fn routed_stock_radio_diagnostics_reach_shared_recorder() -> Result<(), String> {
    use wireless_ath12k::{
        htc::Ready,
        transport::{Inbound, TransportSlot},
    };
    use wireless_mac80211::telemetry::{Event, Recorder, Sample, Scope};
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
    fixture::finish(transport, RADIO.boot).map_err(|e| format!("{e:?}"))?;
    let endpoint = (1..9)
        .filter_map(wireless_ath12k::htc::Endpoint::new)
        .find(|ep| {
            transport
                .binding(*ep)
                .is_some_and(|b| b.service == Service::WMI)
        })
        .ok_or("no WMI endpoint")?;
    for (chip, digest, id, catalog) in [
        (
            Chip::Ipq5332,
            "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
            6655_u16,
            0x1001,
        ),
        (
            Chip::Qcn6432,
            "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4",
            6898_u16,
            0x1002,
        ),
    ] {
        let mut batch = version(STOCK_VERSION);
        batch[..4].copy_from_slice(&7_u32.to_le_bytes());
        let mut message = PREFERRED;
        message[10..12].copy_from_slice(&id.to_le_bytes());
        batch.extend(message);
        let mut payload = vec![0x11, 0xd0, 0x01, 0];
        payload.extend(wire(u16::try_from(batch.len()))?.to_le_bytes());
        payload.extend([17, 0]);
        payload.extend(batch);
        let [lo, hi] = wire(u16::try_from(payload.len()))?.to_le_bytes();
        let mut frame = vec![endpoint.get(), 0, lo, hi, 0, 0, 0, 0];
        frame.extend(payload);
        let Inbound::Service {
            service, payload, ..
        } = wire(transport.receive(RADIO.boot, 2, &frame, None))?
        else {
            return Err("diagnostic was not routed".into());
        };
        let mut stream = wire(StockStream::new(
            wire(Profile::from_digest(chip, digest))?,
            RADIO,
            Service::WMI,
        ))?;
        assert_eq!(
            stream.receive_payload(RADIO.boot, Service::HTT, payload),
            Ok(None)
        );
        let qualified = wire(stream.receive_payload(RADIO.boot, service, payload))?
            .ok_or("not a diagnostic batch")?;
        let scope = Scope {
            device: NonZeroU64::MIN,
            radio: NonZeroU64::MIN,
            interface: None,
            link: None,
            peer: None,
        };
        let mut recorder = wire(Recorder::new(NonZeroU64::MIN, vec![None; 2]))?;
        let context = Context { chip, ..CONTEXT };
        let capture = wire(CapturedObservation::decode(
            qualified.messages().next().ok_or("no message")?,
            context,
        ))?
        .ok_or("not PMLO")?;
        for event in [qualified.flight_event(), capture.flight_event()] {
            wire(recorder.record(Sample {
                at: context.stamp,
                scope,
                event,
            }))?;
        }
        let first = recorder.pop().ok_or("missing loss")?;
        assert_eq!(
            first.sample.event,
            Event::FirmwareDiagnosticBatch {
                catalog: core::num::NonZeroU16::new(catalog).ok_or("catalog")?,
                dropped: 7
            }
        );
        let second = recorder.pop().ok_or("missing message")?;
        let decoded = wire(wireless_mac80211::telemetry::Record::from_words(
            second.words(),
        ))?;
        assert_eq!(decoded, second);
        let Event::FirmwareDiagnostic(record) = decoded.sample.event else {
            return Err("not firmware diagnostic".into());
        };
        assert_eq!(
            record.identity(),
            (
                core::num::NonZeroU16::new(catalog).ok_or("catalog")?,
                id,
                0x9d
            )
        );
        assert_eq!(record.timestamp(), (56, 0x0012_3456_89ab_cdef));
        assert_eq!(record.arguments(), &[1, 2, 3, u32::MAX]);
        assert_eq!(recorder.stats().overwritten, 0);
    }
    Ok(())
}
