// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    scan::{
        BssidHint, Dwell, Error, Event, Identity, Kind, Lane, Priority, Receipt, Request,
        ShortHint, Update,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Message, MessageId, Tag},
};

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    firmware_pdev: 2,
};
const VIF: VifTarget = VifTarget {
    radio: RADIO,
    vdev: 5,
    incarnation: NonZeroU64::MIN,
};

const fn receipt(identity: Identity, update: Update) -> Receipt {
    Receipt { identity, update }
}

const fn event(id: Identity, kind: Kind, reason: u32, frequency: u32) -> Event {
    Event {
        kind,
        reason,
        frequency,
        requestor: id.requestor(),
        scan_id: id.scan_id(),
        vdev: id.target().vdev,
        tsf: 42,
    }
}

#[test]
fn command_layout_and_transactionality() -> Result<(), Error> {
    let mut lane = Lane::new(RADIO);
    let id = lane.reserve(VIF)?;
    let req = Request {
        priority: Priority::High,
        dwell: Dwell::default(),
        flags: 16,
        probes: 2,
        channels: &[2412, 5955],
        ssids: &[b"test", b""],
        bssids: &[[255; 6]],
        ies: &[1, 1, 4],
        short_hints: &[ShortHint {
            frequency_flags: 5955,
            ssid: 0x1234,
        }],
        bssid_hints: &[BssidHint {
            frequency_flags: 5975,
            address: [1, 2, 3, 4, 5, 6],
        }],
    };
    let mut bytes = [0xaa; 512];
    assert_eq!(req.encode(id, &mut bytes, 10), Err(Error::ShortOutput));
    assert_eq!(bytes, [0xaa; 512]);
    assert_eq!(
        Request {
            ies: &[0; 513],
            ..req
        }
        .encode(id, &mut bytes, 512),
        Err(Error::InvalidRequest)
    );
    assert_eq!(bytes, [0xaa; 512]);
    let len = req.encode(id, &mut bytes, 512)?;
    let msg = Message::parse(&bytes[..len])?;
    assert_eq!(msg.header.id, MessageId::SCAN);
    let records: Vec<_> = msg.tlvs.iter().collect();
    assert_eq!(records.len(), 7);
    assert_eq!(records[0].tag, Tag(77));
    assert_eq!(records[0].value.len(), 156);
    let words: Vec<_> = records[0].words()?.collect();
    assert_eq!(
        &words[..7],
        &[id.scan_id(), id.requestor(), 5, 3, 0x7ff, 50, 150]
    );
    assert_eq!(&words[16..20], &[2, 1, 2, 3]);
    assert_eq!(&words[35..39], &[0, 70, 70, 0]);
    assert_eq!(records[1].words()?.collect::<Vec<_>>(), vec![2412, 5955]);
    assert_eq!(records[2].value.len(), 72);
    assert_eq!(
        &records[2].value[..8],
        &[4, 0, 0, 0, b't', b'e', b's', b't']
    );
    assert_eq!(records[3].value, &[255, 255, 255, 255, 255, 255, 0, 0]);
    assert_eq!(records[4].value, &[1, 1, 4, 0]);
    assert_eq!(records[5].words()?.collect::<Vec<_>>(), vec![5955, 0x1234]);
    assert_eq!(&records[6].value[4..], &[1, 2, 3, 4, 5, 6, 0, 0]);
    assert!(bytes[len..].iter().all(|&b| b == 0xaa));
    let stop = id.stop();
    let msg = Message::parse(&stop)?;
    assert_eq!(msg.header.id, MessageId::STOP_SCAN);
    let record = msg.tlvs.iter().next().ok_or(Error::InvalidEvent)?;
    assert_eq!(record.tag, Tag(78));
    assert_eq!(
        record.words()?.collect::<Vec<_>>(),
        vec![id.requestor(), id.scan_id(), 0, 5, 2]
    );
    Ok(())
}

#[test]
fn cancellation_and_stop_keep_identity() -> Result<(), Error> {
    let mut lane = Lane::new(RADIO);
    let cancelled = lane.reserve(VIF)?;
    assert_eq!(
        lane.event(RADIO, event(cancelled, Kind::Completed, 0, 0)),
        Err(Error::WrongState)
    );
    lane.cancel(cancelled)?;
    let id = lane.reserve(VIF)?;
    assert_ne!(id, cancelled);
    lane.publish(id)?;
    assert_eq!(lane.cancel(id), Err(Error::WrongState));
    assert_eq!(lane.reserve(VIF), Err(Error::Busy));
    assert_eq!(
        lane.event(RADIO, event(cancelled, Kind::Completed, 0, 0)),
        Err(Error::WrongScan)
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::Started, 0, 0)),
        Ok(receipt(id, Update::Started))
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::ForeignChannel, 0, 5955)),
        Ok(receipt(id, Update::Channel(NonZeroU32::new(5955))))
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::Suspended, 0, 0)),
        Ok(receipt(id, Update::Progress))
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::Resumed, 0, 0)),
        Ok(receipt(id, Update::Progress))
    );
    assert_eq!(lane.prepare_stop(id)?, id.stop());
    assert_eq!(
        lane.active(),
        Some((id, wireless_ath12k::scan::State::Running))
    );
    lane.publish_stop(id)?;
    assert_eq!(lane.reserve(VIF), Err(Error::Busy));
    assert_eq!(
        lane.event(RADIO, event(id, Kind::Started, 0, 0)),
        Err(Error::WrongState)
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::Completed, 0, 0)),
        Ok(receipt(
            id,
            Update::Finished {
                success: false,
                reason: 0
            }
        ))
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::Completed, 0, 0)),
        Err(Error::WrongScan)
    );
    Ok(())
}

#[test]
fn identifiers_do_not_alias_after_twelve_bit_wrap() -> Result<(), Error> {
    let mut lane = Lane::new(RADIO);
    let first = lane.reserve(VIF)?;
    lane.cancel(first)?;
    for _ in 1..4096 {
        let id = lane.reserve(VIF)?;
        lane.cancel(id)?;
    }
    let id = lane.reserve(VIF)?;
    assert_eq!(first.scan_id(), id.scan_id());
    assert_ne!(first.requestor(), id.requestor());
    lane.publish(id)?;
    assert_eq!(
        lane.event(RADIO, event(first, Kind::Completed, 0, 0)),
        Err(Error::WrongScan)
    );
    let radio = Radio {
        firmware_pdev: 3,
        ..RADIO
    };
    assert_eq!(
        lane.event(radio, event(id, Kind::Completed, 0, 0)),
        Err(Error::WrongRadio)
    );
    assert_eq!(
        lane.event(RADIO, event(id, Kind::StartFailed, 4, 0)),
        Ok(receipt(
            id,
            Update::Finished {
                success: false,
                reason: 4
            }
        ))
    );
    Ok(())
}

#[test]
fn parse_event_rejects_malformed_and_duplicate_records() -> Result<(), Error> {
    let mut bytes = Vec::new();
    for word in [
        0x3001_u32,
        36 << 16 | 0x1c,
        8,
        0,
        5955,
        0xa000,
        0xa001,
        5,
        42,
    ] {
        bytes.extend(word.to_le_bytes());
    }
    let ev = Event::parse(&bytes)?;
    assert_eq!(ev.kind, Kind::ForeignChannel);
    assert_eq!(ev.frequency, 5955);
    assert_eq!(ev.tsf, 42);
    for end in 0..bytes.len() {
        assert!(Event::parse(&bytes[..end]).is_err());
    }
    let extra = bytes[4..].to_vec();
    bytes.extend(extra);
    assert_eq!(Event::parse(&bytes), Err(Error::InvalidEvent));
    Ok(())
}
