// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use wireless_mt7925::{
    ftm::{NanCompletionError, decode_nan_completion},
    mcu::{Command, Operation, Response},
    session::{Epoch, Event, Ingress, Reply, Session},
    tlv,
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

// Constructed from the recovered MT7925 firmware event writer, not a
// claimed RF capture. Nonzero opaque fields ensure none are discarded.
const REPORT: [u8; 40] = [
    0x98, 0x17, 0x23, 0x42, 0x00, 0xff, 0x12, 0x34, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
    0x11, 0x22, 0x33, 0x44, 0x03, 0x05, 0x07, 0x09, 0x21, 0x31, 0x41, 0x51, 0x61, 0x71, 0x81, 0x91,
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80,
];
const PEER: [u8; 6] = [2, 0x15, 0x24, 0x33, 0x42, 0x51];

fn payload() -> Vec<u8> {
    let mut bytes = vec![0x11, 0x22, 0x33, 0x44, 0x0c, 0, 0x34, 0];
    bytes.extend_from_slice(&PEER);
    bytes.extend_from_slice(&[0x91, 0x72]);
    bytes.extend_from_slice(&REPORT);
    bytes
}

const fn event(payload: &[u8]) -> Event<'_> {
    Event {
        id: 0x56,
        extended_id: 0,
        sequence: 0,
        options: 6,
        source_destination: 0,
        payload,
    }
}

#[test]
fn firmware_report_preserves_unknown_data_and_tlv_framing() -> Result<(), String> {
    let original = payload();
    // An event with a distinct known/unknown record on either side still
    // conveys the original report. Lengths are inclusive and not padded.
    let mut bytes = original[..4].to_vec();
    bytes.extend_from_slice(&[0x2b, 0, 5, 0, 0xb7]);
    bytes.extend_from_slice(&original[4..]);
    bytes.extend_from_slice(&[0xff, 0xff, 6, 0, 0x81, 0x92]);
    let input = event(&bytes);
    let result = decode_nan_completion(input)
        .map_err(|error| format!("{error:?}"))?
        .ok_or("missing FTM_DONE report")?;
    assert_eq!(result.peer, PEER);
    assert_eq!(result.opaque, [0x91, 0x72]);
    assert_eq!(result.report, REPORT);
    assert_eq!(result.event, input);
    assert_eq!(
        decode_nan_completion(event(&[1, 2, 3, 4, 0x13, 0, 5, 0, 0x42])),
        Ok(None)
    );
    assert_eq!(decode_nan_completion(Event { id: 0x5d, ..input }), Ok(None));
    assert_eq!(
        decode_nan_completion(Event {
            options: 2,
            ..input
        }),
        Ok(None)
    );
    Ok(())
}

#[test]
fn malformed_or_ambiguous_envelopes_never_return_partial_reports() {
    let bytes = payload();
    for length in 0..4 {
        assert_eq!(
            decode_nan_completion(event(&bytes[..length])),
            Err(NanCompletionError::Geometry)
        );
    }
    assert_eq!(decode_nan_completion(event(&bytes[..4])), Ok(None));
    for length in 5..bytes.len() {
        assert!(decode_nan_completion(event(&bytes[..length])).is_err());
    }
    let mut short = bytes[..bytes.len() - 1].to_vec();
    short[6] = 51;
    assert_eq!(
        decode_nan_completion(event(&short)),
        Err(NanCompletionError::Geometry)
    );
    let mut long = bytes.clone();
    long[6] = 53;
    long.push(0x99);
    assert_eq!(
        decode_nan_completion(event(&long)),
        Err(NanCompletionError::Geometry)
    );
    let mut duplicate = bytes.clone();
    duplicate.extend_from_slice(&bytes[4..]);
    assert_eq!(
        decode_nan_completion(event(&duplicate)),
        Err(NanCompletionError::Geometry)
    );
    let mut malformed_tail = bytes;
    malformed_tail.extend_from_slice(&[0x42, 0, 3, 0]);
    assert_eq!(
        decode_nan_completion(event(&malformed_tail)),
        Err(NanCompletionError::Wire(tlv::Error::InvalidLength))
    );
}

#[test]
fn completion_notification_does_not_retire_an_outstanding_mcu_owner() -> Result<(), String> {
    let mut session = Session::new(EPOCH);
    let command = Command::Unified {
        id: 0x56,
        operation: Operation::Set,
    };
    let ticket = session
        .prepare(command, Reply::Expected, 0, &mut [0; 48])
        .map_err(|error| format!("{error:?}"))?;
    session
        .published(ticket)
        .map_err(|error| format!("{error:?}"))?;
    let sequence = ticket.sequence().get();
    let mut packet = vec![0; 44];
    packet[36] = 0x56;
    // Even a coincident sequence is not solicited command identity.
    packet[37] = sequence;
    packet[38] = 6;
    packet.extend_from_slice(&payload());
    let Ingress::Event(original) = session
        .receive(EPOCH, &packet)
        .map_err(|error| format!("{error:?}"))?
    else {
        return Err("NAN FTM_DONE was not routed as unsolicited".into());
    };
    let report = decode_nan_completion(original)
        .map_err(|error| format!("{error:?}"))?
        .ok_or("missing FTM_DONE report")?;
    assert_eq!(report.peer, PEER);
    assert_eq!(report.report, REPORT);

    let mut ack = [0; 52];
    ack[36] = 1;
    ack[37] = sequence;
    ack[38] = 2;
    ack[44] = 0x56;
    assert_eq!(
        session
            .receive(EPOCH, &ack)
            .map_err(|error| format!("{error:?}"))?,
        Ingress::Completed {
            ticket,
            response: Response::Status(0),
        }
    );
    Ok(())
}
