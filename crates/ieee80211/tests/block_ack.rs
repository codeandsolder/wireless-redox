// SPDX-License-Identifier: GPL-2.0-only
//! Block Ack and `QoS` field coverage over the complete finite wire domain.

use wireless_ieee80211::{
    block_ack::{
        Action, BarInformation, DeleteParameters, Encoding, Error, Extension, Parameters, Policy,
        Request,
    },
    element::ElementError,
    frame::Frame,
    qos::{AckPolicy, QosControl, Tid},
    sequence::SequenceControl,
};

#[test]
fn exhaustive_parameter_and_qos_fields() {
    for raw in 0..=u16::MAX {
        let wire = raw.to_le_bytes();
        let p = Parameters::from_wire(wire);
        assert_eq!(p.to_wire(), wire);
        assert_eq!(p.tid().get(), ((raw >> 2) & 15).to_le_bytes()[0]);
        assert_eq!(p.amsdu(), raw & 1 != 0);
        let policy = if raw & 2 == 0 {
            Policy::Delayed
        } else {
            Policy::Immediate
        };
        assert_eq!(p.policy(), policy);
        assert_eq!(p.buffer_size_low(), raw >> 6);
        assert_eq!(
            Parameters::new(p.tid(), p.policy(), p.amsdu(), p.buffer_size_low()),
            Some(p)
        );

        let d = DeleteParameters::from_wire(wire);
        assert_eq!(d.to_wire(), wire);
        assert_eq!(d.tid().get(), (raw >> 12).to_le_bytes()[0]);
        assert_eq!(d.initiator(), raw & 0x0800 != 0);
        assert_eq!(
            DeleteParameters::new(d.tid(), d.initiator()).to_wire(),
            (raw & 0xf800).to_le_bytes()
        );

        let q = QosControl::from_wire(wire);
        assert_eq!(q.to_wire(), wire);
        assert_eq!(q.tid().get(), wire[0] & 15);
        assert_eq!(q.end_of_service_period(), raw & 0x10 != 0);
        assert_eq!(q.amsdu_present(), raw & 0x80 != 0);
        assert_eq!(q.contextual_octet(), wire[1]);
        assert_eq!(
            q.ack_policy(),
            match raw & 0x60 {
                0 => AckPolicy::Normal,
                0x20 => AckPolicy::NoAck,
                0x40 => AckPolicy::NoExplicitAck,
                _ => AckPolicy::BlockAck,
            }
        );
    }
    for raw in 0..=u8::MAX {
        assert_eq!(Tid::new(raw).map(Tid::get), (raw < 16).then_some(raw));
    }
}

#[test]
fn extension_octets_and_errors() -> Result<(), Error> {
    for raw in 0..=u8::MAX {
        let ext = Extension::from_wire(raw);
        let wire = ext.to_element();
        assert_eq!(wire, [159, 1, raw]);
        assert_eq!(Extension::parse(&wire)?, Some(ext));
        assert_eq!(ext.no_fragmentation(), raw & 1 != 0);
        assert_eq!(ext.fragmentation_level(), (raw >> 1) & 3);
        assert_eq!(ext.buffer_size_high(), raw >> 5);
        assert_eq!(
            Extension::new(
                ext.no_fragmentation(),
                ext.fragmentation_level(),
                ext.buffer_size_high()
            )
            .map(Extension::to_element),
            Some([159, 1, raw & 0xe7])
        );
    }
    assert_eq!(Extension::new(false, 4, 0), None);
    assert_eq!(Extension::new(false, 0, 8), None);
    assert_eq!(
        Extension::parse(&[1, 0, 159, 2, 0x21, 0xaa])?,
        Some(Extension::from_wire(0x21))
    );
    assert_eq!(Extension::parse(&[1, 0, 2, 1, 0])?, None);
    assert_eq!(
        Extension::parse(&[159, 0]),
        Err(Error::MissingExtensionData)
    );
    assert_eq!(
        Extension::parse(&[159, 1, 1, 159, 1, 2]),
        Err(Error::DuplicateExtension)
    );
    assert_eq!(
        Extension::parse(&[159, 1, 1, 0]),
        Err(Error::MalformedElement(ElementError::TruncatedHeader))
    );
    assert_eq!(
        Extension::parse(&[159, 2, 1]),
        Err(Error::MalformedElement(ElementError::TruncatedPayload))
    );
    Ok(())
}

#[test]
fn action_parameter_words_preserve_wire_and_semantics() -> Result<(), Error> {
    let mut output = [0; 12];
    for raw in 0..=u16::MAX {
        let [lo, hi] = raw.to_le_bytes();
        for high_bit in [0, 0x80] {
            let req = [3, high_bit, 7, lo, hi, 0x34, 0x12, 0x70, 0xab, 159, 1, 0x21];
            let parsed = Action::parse_body(&req)?;
            assert_eq!(parsed.write_body(&mut output)?, req);
            if let Action::AddRequest(request) = parsed {
                assert_eq!(request.dialog_token, 7);
                assert_eq!(request.parameters.to_wire(), [lo, hi]);
                assert_eq!(request.timeout_tu, 0x1234);
                assert_eq!(request.elements, [159, 1, 0x21]);
                assert_eq!(request.start, SequenceControl::from_wire([0x70, 0xab]));
                assert_eq!(
                    request
                        .parameters
                        .buffer_size(Extension::parse(request.elements)?),
                    (raw >> 6) | 1024
                );
                assert_eq!(
                    request.encoding,
                    if high_bit == 0 {
                        Encoding::Normal
                    } else {
                        Encoding::Ndp
                    }
                );
            } else {
                return Err(Error::WrongFrame);
            }
            let resp = [
                3,
                high_bit | 1,
                8,
                0x78,
                0x56,
                lo,
                hi,
                0x34,
                0x12,
                159,
                1,
                0x21,
            ];
            let parsed = Action::parse_body(&resp)?;
            assert_eq!(parsed.write_body(&mut output)?, resp);
            let Action::AddResponse(response) = parsed else {
                return Err(Error::WrongFrame);
            };
            assert_eq!(response.dialog_token, 8);
            assert_eq!(response.status, 0x5678);
            assert_eq!(response.parameters.to_wire(), [lo, hi]);
            assert_eq!(response.timeout_tu, 0x1234);
            assert_eq!(response.elements, [159, 1, 0x21]);
            let encoding = if high_bit == 0 {
                Encoding::Normal
            } else {
                Encoding::Ndp
            };
            assert_eq!(response.encoding, encoding);
            let del = [3, high_bit | 2, lo, hi, 0x34, 0x12];
            let parsed = Action::parse_body(&del)?;
            assert_eq!(parsed.write_body(&mut output)?, del);
            let Action::Delete(delete) = parsed else {
                return Err(Error::WrongFrame);
            };
            assert_eq!(delete.parameters.to_wire(), [lo, hi]);
            assert_eq!(delete.reason, 0x1234);
            assert_eq!(delete.encoding, encoding);
            assert_eq!(delete.remainder, []);
        }
    }
    Ok(())
}

#[test]
fn action_lengths_categories_and_transactional_writes() -> Result<(), Error> {
    for code in 0..=u8::MAX {
        let body = [3, code, 0, 0, 0, 0, 0, 0, 0];
        let len = match code & 0x7f {
            0 | 1 => 9,
            2 => 6,
            _ => {
                assert_eq!(
                    Action::parse_body(&body),
                    Err(Error::UnsupportedAction(code))
                );
                continue;
            }
        };
        let action = Action::parse_body(&body[..len])?;
        for truncated in 0..len {
            assert_eq!(
                Action::parse_body(&body[..truncated]),
                Err(Error::Truncated)
            );
            let mut short = [0xaa; 9];
            assert_eq!(
                action.write_body(&mut short[..truncated]),
                Err(Error::BufferTooShort)
            );
            assert_eq!(short, [0xaa; 9]);
        }
    }
    assert_eq!(Action::parse_body(&[4, 0]), Err(Error::WrongCategory(4)));
    let mut bytes = [0; 33];
    bytes[0] = 0xd0;
    bytes[24..].copy_from_slice(&[3, 0, 5, 0, 0, 0, 0, 0, 0]);
    let frame = Frame::parse(&bytes).map_err(|_| Error::Truncated)?;
    assert_eq!(
        Action::from_frame(frame)?,
        Action::parse_body(&bytes[24..])?
    );
    bytes[0] = 0x80;
    let frame = Frame::parse(&bytes).map_err(|_| Error::Truncated)?;
    assert_eq!(Action::from_frame(frame), Err(Error::WrongFrame));
    Ok(())
}

fn bar_frame(info: u8, type_code: u8, body: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; 16];
    frame[0] = 0x84;
    frame[4..10].copy_from_slice(&[1; 6]);
    frame[10..16].copy_from_slice(&[2; 6]);
    frame.extend_from_slice(&[type_code << 1, info << 4]);
    frame.extend_from_slice(body);
    frame
}

fn bar(bytes: &[u8]) -> Result<Request<'_>, Error> {
    Request::from_frame(Frame::parse(bytes).map_err(|_| Error::Truncated)?)
}

#[test]
fn single_tid_and_group_bar_variants() -> Result<(), Error> {
    for type_code in [0, 1, 2, 6] {
        for tid in 0..16 {
            let mut info = vec![0x70, 0xab];
            if type_code == 6 {
                info.extend_from_slice(&[3; 6]);
            }
            let required = 18 + info.len();
            info.extend_from_slice(&[0x55, 0xaa]);
            let frame = bar_frame(tid, type_code, &info);
            let request = bar(&frame)?;
            assert_eq!(request.receiver, [1; 6]);
            assert_eq!(request.transmitter, [2; 6]);
            assert_eq!(request.control.type_code(), type_code);
            assert_eq!(request.control.tid_info(), tid);
            assert_eq!(request.remainder, [0x55, 0xaa]);
            match request.information {
                BarInformation::Single(record) if type_code != 6 => {
                    assert_eq!(record.tid.get(), tid);
                    assert_eq!(record.start, SequenceControl::from_wire([0x70, 0xab]));
                }
                BarInformation::Group { request, group } if type_code == 6 => {
                    assert_eq!(group, [3; 6]);
                    assert_eq!(request.tid.get(), tid);
                    assert_eq!(request.start, SequenceControl::from_wire([0x70, 0xab]));
                }
                _ => return Err(Error::WrongFrame),
            }
            for len in 0..required {
                assert_eq!(bar(&frame[..len]), Err(Error::Truncated));
            }
        }
    }
    for type_code in [4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15] {
        assert_eq!(
            bar(&bar_frame(0, type_code, &[])),
            Err(Error::UnsupportedBarType(type_code))
        );
    }
    Ok(())
}

#[test]
fn multi_tid_bar_all_counts() -> Result<(), Error> {
    for count in 1..=16_u8 {
        let mut info = Vec::new();
        for tid in 0..count {
            info.extend_from_slice(&[0x5a, (tid << 4) | 0x0b, tid << 4, 0xfe]);
        }
        let required = 18 + info.len();
        info.extend_from_slice(&[0xde, 0xad]);
        let frame = bar_frame(count - 1, 3, &info);
        let request = bar(&frame)?;
        assert_eq!(request.remainder, [0xde, 0xad]);
        let BarInformation::Multi(records) = request.information else {
            return Err(Error::WrongFrame);
        };
        assert_eq!(records.len(), usize::from(count));
        assert!(!records.is_empty());
        assert_eq!(records.requests().count(), usize::from(count));
        for (tid, entry) in (0..count).zip(records.requests()) {
            assert_eq!(entry.tid.get(), tid);
            assert_eq!(entry.start, SequenceControl::from_wire([tid << 4, 0xfe]));
            assert_eq!(
                records.records()[usize::from(tid)],
                [0x5a, (tid << 4) | 0x0b, tid << 4, 0xfe]
            );
        }
        for len in 0..required {
            assert_eq!(bar(&frame[..len]), Err(Error::Truncated));
        }
    }
    Ok(())
}
