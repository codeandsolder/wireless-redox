// SPDX-License-Identifier: GPL-2.0-only

use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU32},
};
use wireless_ieee80211::{
    block_ack::{Action, AddRequest, Encoding, Extension, Parameters, Policy, TidRequest},
    qos::Tid,
    sequence::{Sequence, SequenceControl},
};
use wireless_mac80211::{
    reorder::{Delivery, Event, PacketChain, Received, Slot},
    rx_ba::{
        AggregationMode, Agreement, Capabilities, Decision, Reject, SessionError, SoftwareSession,
        negotiate,
    },
};

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn caps(mode: AggregationMode, max_window: u16) -> Result<Capabilities, String> {
    Ok(Capabilities {
        mode: Some(mode),
        max_window: NonZeroU16::new(max_window).ok_or("zero capacity")?,
        admit: true,
        delayed_policy: false,
        encoding: Encoding::Normal,
        receive_amsdu: true,
    })
}

const fn request(tid: u8, width: u16, elements: &[u8]) -> AddRequest<'_> {
    AddRequest {
        encoding: Encoding::Normal,
        dialog_token: 7,
        parameters: Parameters::from_wire(
            ((width & 1023) << 6 | (tid as u16 & 15) << 2 | 3).to_le_bytes(),
        ),
        timeout_tu: 200,
        start: SequenceControl::from_wire([0x50, 0]),
        elements,
    }
}

fn install(request: AddRequest<'_>, caps: Capabilities) -> Result<Agreement, String> {
    match check(negotiate(request, caps, None))? {
        Decision::Install(agreement) => Ok(agreement),
        decision => Err(format!("expected installation, got {decision:?}")),
    }
}

#[test]
fn exhaustive_buffer_limits_and_response_encoding() -> Result<(), String> {
    for (mode, maximum, has_extension, extended) in [
        (AggregationMode::HtOrS1g, 64, false, false),
        (AggregationMode::He, 256, true, false),
        (AggregationMode::Eht, 1024, true, true),
        (AggregationMode::MultiLink, 1024, true, true),
    ] {
        for hardware in [1, 17, 64, 256, 1024, 2048] {
            let caps = caps(mode, hardware)?;
            for requested in 0u16..8192 {
                let high = (requested >> 10).to_le_bytes()[0];
                let elements = [159, 1, high << 5 | 1];
                let effective = if extended {
                    requested
                } else {
                    requested & 1023
                };
                let req = request(3, requested, &elements);
                let result = negotiate(req, caps, None);
                if effective > maximum {
                    assert_eq!(result, Err(Reject::InvalidWindow));
                    continue;
                }
                let Decision::Install(agreement) = check(result)? else {
                    return Err("expected install".into());
                };
                let width = if effective == 0 { maximum } else { effective }.min(hardware);
                assert_eq!(agreement.window().get(), width);
                assert_eq!(agreement.tid().get(), 3);
                assert!(agreement.amsdu());
                assert_eq!(agreement.start(), Sequence::new(5));
                let mut output = [0; 12];
                let Action::AddResponse(response) = check(Action::parse_body(check(
                    agreement.write_response(&mut output),
                )?))?
                else {
                    return Err("expected response".into());
                };
                assert_eq!(response.dialog_token, 7);
                assert_eq!(response.status, 0);
                assert_eq!(response.timeout_tu, req.timeout_tu);
                assert_eq!(response.parameters.policy(), Policy::Immediate);
                let extension = check(Extension::parse(response.elements))?;
                assert_eq!(extension.is_some(), has_extension);
                assert_eq!(response.parameters.buffer_size(extension), width);
            }
        }
    }
    Ok(())
}

#[test]
fn admission_policy_and_extension_errors() -> Result<(), String> {
    let mut caps = caps(AggregationMode::He, 128)?;
    for tid in 8..16 {
        assert_eq!(
            negotiate(request(tid, 1, &[]), caps, None),
            Err(Reject::UnsupportedTid)
        );
    }
    caps.mode = None;
    assert_eq!(
        negotiate(request(0, 1, &[]), caps, None),
        Err(Reject::UnsupportedMode)
    );
    caps.mode = Some(AggregationMode::He);
    caps.admit = false;
    assert_eq!(
        negotiate(request(0, 1, &[]), caps, None),
        Err(Reject::AdmissionBlocked)
    );
    caps.admit = true;
    caps.encoding = Encoding::Ndp;
    assert_eq!(
        negotiate(request(0, 1, &[]), caps, None),
        Err(Reject::NdpRequired)
    );
    assert_eq!(Reject::NdpRequired.status(), 109);
    caps.encoding = Encoding::Normal;
    let mut req = request(0, 1, &[]);
    req.encoding = Encoding::Ndp;
    assert_eq!(negotiate(req, caps, None), Err(Reject::UnsupportedEncoding));
    req.encoding = Encoding::Normal;
    req.parameters = Parameters::from_wire([0x40, 0]);
    assert_eq!(negotiate(req, caps, None), Err(Reject::InvalidPolicy));
    caps.delayed_policy = true;
    assert_eq!(install(req, caps)?.policy(), Policy::Delayed);
    caps.mode = Some(AggregationMode::MultiLink);
    assert_eq!(negotiate(req, caps, None), Err(Reject::InvalidPolicy));
    caps.mode = Some(AggregationMode::He);
    assert!(matches!(
        negotiate(request(0, 1, &[159, 1]), caps, None),
        Err(Reject::MalformedExtension(_))
    ));
    assert!(matches!(
        negotiate(request(0, 1, &[159, 1, 1, 159, 1, 1]), caps, None),
        Err(Reject::MalformedExtension(_))
    ));
    assert_eq!(Reject::InvalidWindow.status(), 38);
    assert_eq!(Reject::AdmissionBlocked.status(), 37);
    Ok(())
}

#[test]
fn duplicate_negotiations_retain_installed_parameters() -> Result<(), String> {
    let caps = caps(AggregationMode::Eht, 1024)?;
    let installed = install(request(1, 128, &[]), caps)?;
    let mut req = request(1, 64, &[]);
    assert_eq!(
        negotiate(req, caps, Some(installed)),
        Ok(Decision::Repeat(installed))
    );
    req.timeout_tu = 201;
    assert_eq!(
        negotiate(req, caps, Some(installed)),
        Err(Reject::TimeoutChanged)
    );
    req.dialog_token += 1;
    let Decision::Replace(next) = check(negotiate(req, caps, Some(installed)))? else {
        return Err("expected replacement".into());
    };
    assert_eq!(next.window().get(), 64);
    assert_eq!(next.timeout_tu(), 201);
    assert_eq!(
        negotiate(request(2, 1, &[]), caps, Some(installed)),
        Err(Reject::WrongTrafficDomain)
    );
    let mut output = [0x55; 11];
    assert!(next.write_response(&mut output).is_err());
    assert_eq!(output, [0x55; 11]);
    Ok(())
}

#[test]
fn negotiated_amsdu_and_fragmentation() -> Result<(), String> {
    let mut caps = caps(AggregationMode::Eht, 1024)?;
    for allowed in [false, true] {
        caps.receive_amsdu = allowed;
        for requested in [false, true] {
            for extension in [0, 1, 0x20, 0x21] {
                let elements = [159, 1, extension];
                let mut req = request(0, 0, &elements);
                req.parameters = Parameters::from_wire([2 | u8::from(requested), 0]);
                let agreement = install(req, caps)?;
                assert_eq!(agreement.amsdu(), requested && allowed);
                let mut output = [0; 12];
                let Action::AddResponse(response) = check(Action::parse_body(check(
                    agreement.write_response(&mut output),
                )?))?
                else {
                    return Err("expected response".into());
                };
                assert_eq!(response.parameters.amsdu(), allowed);
                let ext = check(Extension::parse(response.elements))?.ok_or("extension absent")?;
                assert_eq!(ext.no_fragmentation(), extension == 0 || extension & 1 != 0);
                assert_eq!(ext.fragmentation_level(), 0);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Eq, PartialEq)]
struct Packet(Vec<u32>);

impl PacketChain for Packet {
    fn append(&mut self, mut tail: Self) {
        self.0.append(&mut tail.0);
    }
}

type Session = SoftwareSession<Packet, Vec<Slot<Packet>>>;

fn session(agreement: Agreement, now: u64) -> Result<Session, String> {
    check(SoftwareSession::new(
        agreement,
        (0..agreement.window().get())
            .map(|_| Slot::empty())
            .collect(),
        NonZeroU32::new(1000).ok_or("zero clock")?,
        now,
    ))
}

#[test]
fn independent_timers_wrap_and_bar_dispatch() -> Result<(), String> {
    let agreement = install(request(3, 8, &[]), caps(AggregationMode::He, 128)?)?;
    assert_eq!(
        agreement
            .inactivity_ticks(NonZeroU32::new(250).ok_or("zero clock")?)
            .map(core::num::NonZeroU64::get),
        Some(52)
    );
    let mut session = session(agreement, u64::MAX - 50)?;
    assert_eq!(session.agreement(), agreement);
    assert_eq!(session.inactivity_deadline(), Some(154));
    assert_eq!(session.reorder_deadline(), None);
    let mut events = Vec::new();
    session.receive(
        Received {
            sequence: Sequence::new(6),
            packet: Packet(vec![1]),
            more: false,
        },
        u64::MAX - 40,
        |event| events.push(event),
    );
    assert_eq!(events, []);
    assert_eq!(session.reorder_deadline(), Some(60));
    assert_eq!(session.inactivity_deadline(), Some(164));
    session.release(59, |event| events.push(event));
    assert_eq!(events, []);
    session.release(60, |event| events.push(event));
    assert_eq!(
        events,
        vec![Event::Deliver {
            sequence: Sequence::new(6),
            packet: Packet(vec![1]),
            path: Delivery::Deferred
        }]
    );
    assert_eq!(session.reorder_deadline(), None);
    let request = TidRequest {
        tid: Tid::new(2).ok_or("bad TID")?,
        start: SequenceControl::from_wire([0x80, 0]),
    };
    assert!(!session.bar(request, 63, |event| events.push(event)));
    assert_eq!(session.inactivity_deadline(), Some(164));
    assert!(session.bar(
        TidRequest {
            tid: agreement.tid(),
            ..request
        },
        65,
        |event| events.push(event)
    ));
    assert_eq!(session.inactivity_deadline(), Some(270));
    assert!(!session.inactivity_expired(164));
    assert!(!session.inactivity_expired(269));
    assert!(session.inactivity_expired(270));
    assert!(!session.inactivity_expired(u64::MAX));
    let storage = session.teardown(|event| events.push(event));
    assert_eq!(storage.len(), 8);
    assert_eq!(events.len(), 1);
    Ok(())
}

#[test]
fn disabled_inactivity_and_storage_mismatch() -> Result<(), String> {
    let mut req = request(0, 4, &[]);
    req.timeout_tu = 0;
    let agreement = install(req, caps(AggregationMode::HtOrS1g, 64)?)?;
    let clock = NonZeroU32::new(1000).ok_or("zero clock")?;
    let mismatch = SoftwareSession::<Packet, _>::new(agreement, vec![Slot::empty()], clock, 0);
    assert!(matches!(mismatch, Err(SessionError::WrongStorageWidth)));
    let mut session = session(agreement, 10)?;
    assert_eq!(session.inactivity_deadline(), None);
    assert!(!session.inactivity_expired(1_000_000));
    let mut events = Vec::new();
    session.receive(
        Received {
            sequence: Sequence::new(6),
            packet: Packet(vec![1]),
            more: false,
        },
        10,
        |event| events.push(event),
    );
    assert_eq!(events, []);
    assert_eq!(session.reorder_deadline(), Some(111));
    session.release(111, |event| events.push(event));
    assert_eq!(events.len(), 1);
    assert_eq!(session.inactivity_deadline(), None);
    Ok(())
}

#[test]
fn response_octets_match_independent_addba_wire_vectors() -> Result<(), String> {
    // Category, response action, token, status LE, parameter LE, timeout LE,
    // followed by the optional ADDBA extension IE. No response decoder
    // participates in the expected outcome.
    for (mode, window, request_width, elements, expected) in [
        (
            AggregationMode::HtOrS1g,
            64,
            64,
            &[][..],
            &[3, 1, 7, 0, 0, 0x0f, 0x10, 200, 0][..],
        ),
        (
            AggregationMode::He,
            17,
            64,
            &[159, 1, 1][..],
            &[3, 1, 7, 0, 0, 0x4f, 0x04, 200, 0, 159, 1, 1][..],
        ),
        (
            AggregationMode::Eht,
            1024,
            1024,
            &[159, 1, 33][..],
            &[3, 1, 7, 0, 0, 0x0f, 0, 200, 0, 159, 1, 33][..],
        ),
    ] {
        let agreement = install(request(3, request_width, elements), caps(mode, window)?)?;
        let mut output = [0xa5; 16];
        assert_eq!(check(agreement.write_response(&mut output))?, expected);
        assert!(output[expected.len()..].iter().all(|octet| *octet == 0xa5));
        let mut short = [0xa5; 16];
        assert!(
            agreement
                .write_response(&mut short[..expected.len() - 1])
                .is_err()
        );
        assert_eq!(short, [0xa5; 16]);
    }
    Ok(())
}
