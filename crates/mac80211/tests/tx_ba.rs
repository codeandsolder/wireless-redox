// SPDX-License-Identifier: GPL-2.0-only

use core::{
    fmt::Debug,
    num::{NonZeroU16, NonZeroU64},
};
use wireless_ieee80211::{
    block_ack::{
        Action, AddResponse, Delete, DeleteParameters, Encoding, Extension, Parameters, Policy,
    },
    frame::Frame,
    qos::Tid,
    sequence::Sequence,
};
use wireless_mac80211::{
    rx_ba::AggregationMode,
    tx_ba::{
        Agreement, Capabilities, DialogTokens, Effect, Error, Owner, Request, Session, SessionId,
        StartResult, StopMode, StopReason, TxDisposition,
    },
};

fn check<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn caps(mode: AggregationMode, maximum: u16) -> Result<Capabilities, String> {
    Ok(Capabilities {
        owner: Owner::Host,
        mode,
        max_subframes: NonZeroU16::new(maximum).ok_or("zero capacity")?,
        strict: true,
        amsdu: true,
        encoding: Encoding::Normal,
    })
}

fn make(caps: Capabilities) -> Result<Session, String> {
    Ok(Session::new(
        NonZeroU64::MIN,
        Tid::new(3).ok_or("TID")?,
        caps,
    ))
}

fn begin(session: &mut Session, tokens: &mut DialogTokens, now: u64) -> Result<SessionId, String> {
    let Effect::FenceStart(id) = check(session.begin(true, 19, now, tokens))? else {
        return Err("missing start fence".into());
    };
    assert_eq!(session.disposition(true), TxDisposition::Held);
    assert_eq!(
        check(session.start_fenced(id, Sequence::new(4095), now))?,
        Effect::StartDriver(id, Sequence::new(4095))
    );
    Ok(id)
}

fn send(
    session: &mut Session,
    id: SessionId,
    result: StartResult,
    now: u64,
) -> Result<Request, String> {
    let Effect::SendRequest(current, request) =
        check(session.driver_started(id, result, Sequence::new(0), now))?
    else {
        return Err("missing request".into());
    };
    assert_eq!(current, id);
    assert_eq!(request.start(), Sequence::new(0));
    Ok(request)
}

fn response(
    request: Request,
    width: u16,
    amsdu: bool,
    elements: &[u8],
) -> Result<AddResponse<'_>, String> {
    Ok(AddResponse {
        encoding: Encoding::Normal,
        dialog_token: request.dialog_token(),
        status: 0,
        parameters: Parameters::new(
            Tid::new(3).ok_or("TID")?,
            Policy::Immediate,
            amsdu,
            width & 1023,
        )
        .ok_or("parameters")?,
        timeout_tu: 7,
        elements,
    })
}

fn enable(
    session: &mut Session,
    id: SessionId,
    effect: Effect,
    now: u64,
) -> Result<Agreement, String> {
    let Effect::EnableDriver(current, agreement) = effect else {
        return Err("missing driver enable".into());
    };
    assert_eq!(current, id);
    assert_eq!(session.disposition(true), TxDisposition::Held);
    assert_eq!(
        check(session.driver_enabled(id, true, now))?,
        Effect::Operational
    );
    assert_eq!(
        session.disposition(true),
        TxDisposition::Aggregate(id, agreement)
    );
    Ok(agreement)
}

fn active(
    session: &mut Session,
    tokens: &mut DialogTokens,
    now: u64,
) -> Result<(SessionId, Agreement), String> {
    let id = begin(session, tokens, now)?;
    let request = send(session, id, StartResult::Ready, now)?;
    let effect = check(session.response(id, response(request, 32, true, &[])?, now))?;
    let agreement = enable(session, id, effect, now)?;
    Ok((id, agreement))
}

fn retire(session: &mut Session, id: SessionId, reason: StopReason) -> Result<Effect, String> {
    assert_eq!(session.stop(reason), Effect::FenceStop(id));
    assert_eq!(session.disposition(true), TxDisposition::Held);
    assert_eq!(session.deadline(), None);
    assert_eq!(
        check(session.stop_fenced(id))?,
        Effect::StopDriver(id, StopMode::Continue)
    );
    check(session.driver_stopped(id, StopMode::Continue))
}

#[test]
fn request_wire_and_driver_sequence_override() -> Result<(), String> {
    for (mode, strict, maximum, expected, extension) in [
        (AggregationMode::HtOrS1g, false, 16, 64, None),
        (AggregationMode::HtOrS1g, true, 16, 16, None),
        (AggregationMode::He, false, 1024, 256, Some([159, 1, 1])),
        (AggregationMode::He, true, 17, 17, Some([159, 1, 1])),
        (AggregationMode::Eht, true, 1024, 1024, Some([159, 1, 33])),
        (
            AggregationMode::MultiLink,
            true,
            1024,
            1024,
            Some([159, 1, 33]),
        ),
    ] {
        let mut caps = caps(mode, maximum)?;
        caps.strict = strict;
        let mut session = make(caps)?;
        let mut tokens = DialogTokens::default();
        let id = begin(&mut session, &mut tokens, 1)?;
        let request = send(&mut session, id, StartResult::Ready, 2)?;
        let mut too_short = [0x55; 8];
        assert!(request.write_body(&mut too_short).is_err());
        assert_eq!(too_short, [0x55; 8]);
        let mut body = [0; 12];
        let body = check(request.write_body(&mut body))?;
        let Action::AddRequest(decoded) = check(Action::parse_body(body))? else {
            return Err("wrong wire action".into());
        };
        assert_eq!(decoded.dialog_token, 1);
        assert_eq!(decoded.start.sequence(), Sequence::new(0));
        assert_eq!(decoded.start.fragment(), 0);
        assert_eq!(decoded.timeout_tu, 19);
        assert_eq!(decoded.parameters.policy(), Policy::Immediate);
        assert_eq!(decoded.parameters.tid().get(), 3);
        assert!(decoded.parameters.amsdu());
        assert_eq!(
            decoded.elements,
            extension.as_ref().map_or(&[][..], <[u8; 3]>::as_slice)
        );
        assert_eq!(
            decoded
                .parameters
                .buffer_size(check(Extension::parse(decoded.elements))?),
            expected
        );
    }
    Ok(())
}

#[test]
fn both_async_orders_and_delayed_request() -> Result<(), String> {
    for response_first in [false, true] {
        let mut session = make(caps(AggregationMode::He, 64)?)?;
        let mut tokens = DialogTokens::default();
        let id = begin(&mut session, &mut tokens, 10)?;
        let request = send(&mut session, id, StartResult::Pending, 11)?;
        let effect = if response_first {
            assert_eq!(
                check(session.response(id, response(request, 80, true, &[])?, 12))?,
                Effect::None
            );
            assert_eq!(session.disposition(true), TxDisposition::Held);
            assert_eq!(
                session.response(id, response(request, 1, false, &[])?, 13),
                Err(Error::Stale)
            );
            check(session.driver_ready(id, 14))?
        } else {
            assert_eq!(check(session.driver_ready(id, 12))?, Effect::None);
            assert_eq!(session.deadline(), Some((id, 1011)));
            assert_eq!(session.driver_ready(id, 13), Err(Error::Stale));
            check(session.response(id, response(request, 80, true, &[])?, 14))?
        };
        let agreement = enable(&mut session, id, effect, 15)?;
        assert_eq!(agreement.window.get(), 64);
        assert_eq!(agreement.start, Sequence::new(0));
        assert_eq!(session.deadline(), Some((id, 23)));
        assert_eq!(session.disposition(false), TxDisposition::Legacy);
    }
    let mut session = make(caps(AggregationMode::He, 64)?)?;
    let mut tokens = DialogTokens::default();
    let id = begin(&mut session, &mut tokens, 20)?;
    assert_eq!(
        check(session.driver_started(id, StartResult::DelayRequest, Sequence::new(1), 21))?,
        Effect::None
    );
    assert_eq!(session.deadline(), Some((id, 1021)));
    let Effect::SendRequest(_, request) = check(session.driver_ready(id, 30))? else {
        return Err("delayed send missing".into());
    };
    assert_eq!(request.start(), Sequence::new(1));
    assert_eq!(session.deadline(), Some((id, 1030)));
    let effect = check(session.response(id, response(request, 64, true, &[])?, 31))?;
    assert_eq!(enable(&mut session, id, effect, 32)?.window.get(), 64);
    Ok(())
}

#[test]
fn exhaustive_response_window_and_amsdu_intersection() -> Result<(), String> {
    for (mode, protocol_limit, extended) in [
        (AggregationMode::HtOrS1g, 64, false),
        (AggregationMode::He, 256, false),
        (AggregationMode::Eht, 1024, true),
        (AggregationMode::MultiLink, 1024, true),
    ] {
        for hardware in [1, 17, 64, 256, 1024, 2048] {
            for width in 0u16..8192 {
                let mut caps = caps(mode, hardware)?;
                caps.amsdu = width & 1 == 0;
                let mut session = make(caps)?;
                let mut tokens = DialogTokens::default();
                let id = begin(&mut session, &mut tokens, 0)?;
                let request = send(&mut session, id, StartResult::Ready, 0)?;
                let peer_amsdu = width & 2 == 0;
                let elements = [159, 1, (width >> 10).to_le_bytes()[0] << 5 | 1];
                let effect = check(session.response(
                    id,
                    response(request, width, peer_amsdu, &elements)?,
                    1,
                ))?;
                let expected = (if extended { width } else { width & 1023 })
                    .min(protocol_limit)
                    .min(hardware);
                if expected == 0 {
                    assert_eq!(effect, Effect::FenceStop(id));
                    assert_eq!(
                        check(session.stop_fenced(id))?,
                        Effect::StopDriver(id, StopMode::Continue)
                    );
                    assert_eq!(
                        check(session.driver_stopped(id, StopMode::Continue))?,
                        Effect::Resume(None)
                    );
                } else {
                    let agreement = enable(&mut session, id, effect, 2)?;
                    assert_eq!(agreement.window.get(), expected);
                    assert_eq!(agreement.amsdu, caps.amsdu && peer_amsdu);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn malformed_wrong_and_stale_responses_cannot_mutate_live_session() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::Eht, 1024)?)?;
    let mut tokens = DialogTokens::default();
    let id = begin(&mut session, &mut tokens, 100)?;
    let request = send(&mut session, id, StartResult::Ready, 110)?;
    let valid = response(request, 64, true, &[])?;
    let wrong = [
        AddResponse {
            dialog_token: valid.dialog_token.wrapping_add(1),
            ..valid
        },
        AddResponse {
            encoding: Encoding::Ndp,
            ..valid
        },
        AddResponse {
            parameters: Parameters::from_wire([0, 0]),
            ..valid
        },
    ];
    for resp in wrong {
        assert_eq!(session.response(id, resp, 120), Err(Error::WrongResponse));
        assert_eq!(session.deadline(), Some((id, 1110)));
    }
    for elements in [
        &[159][..],
        &[159, 0],
        &[159, 1, 1, 159, 1, 1],
        &[159, 1, 1, 2, 4],
    ] {
        assert!(matches!(
            session.response(id, AddResponse { elements, ..valid }, 120),
            Err(Error::Malformed(_))
        ));
        assert_eq!(session.deadline(), Some((id, 1110)));
    }
    let effect = check(session.response(id, valid, 121))?;
    let agreement = enable(&mut session, id, effect, 122)?;
    assert_eq!(session.response(id, valid, 123), Err(Error::Stale));
    assert_eq!(
        session.disposition(true),
        TxDisposition::Aggregate(id, agreement)
    );
    let Effect::Resume(Some(delba)) = retire(&mut session, id, StopReason::Local)? else {
        return Err("local DELBA missing".into());
    };
    let mut body = [0; 6];
    assert_eq!(check(delba.write_body(&mut body))?, &[3, 2, 0, 0x38, 37, 0]);
    let new_id = begin(&mut session, &mut tokens, 200)?;
    assert_ne!(id, new_id);
    assert_eq!(session.response(id, valid, 201), Err(Error::Stale));
    assert_eq!(session.driver_ready(id, 201), Err(Error::Stale));
    assert_eq!(
        session.driver_stopped(id, StopMode::Continue),
        Err(Error::Stale)
    );
    assert_eq!(session.expire(id, u64::MAX), Effect::None);
    Ok(())
}

#[test]
fn timeouts_wrap_and_refresh_without_regression() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::He, 64)?)?;
    let mut tokens = DialogTokens::default();
    let start = u64::MAX - 3;
    let (id, _) = active(&mut session, &mut tokens, start)?;
    assert_eq!(session.deadline(), Some((id, 4)));
    assert_eq!(session.expire(id, 3), Effect::None);
    check(session.activity(id, 1))?;
    assert_eq!(session.deadline(), Some((id, 9)));
    check(session.activity(id, u64::MAX))?;
    assert_eq!(session.deadline(), Some((id, 9)));
    assert_eq!(session.expire(id, 4), Effect::None);
    assert_eq!(session.expire(id, 9), Effect::FenceStop(id));
    assert_eq!(session.activity(id, 10), Err(Error::Stale));
    assert_eq!(
        check(session.stop_fenced(id))?,
        Effect::StopDriver(id, StopMode::Continue)
    );
    assert!(matches!(
        check(session.driver_stopped(id, StopMode::Continue))?,
        Effect::Resume(Some(_))
    ));
    let id = begin(&mut session, &mut tokens, 20)?;
    let request = send(&mut session, id, StartResult::Ready, 20)?;
    let response = AddResponse {
        timeout_tu: 0,
        ..response(request, 32, true, &[])?
    };
    let effect = check(session.response(id, response, 21))?;
    enable(&mut session, id, effect, 22)?;
    assert_eq!(session.deadline(), None);
    assert_eq!(session.expire(id, 100_000), Effect::None);
    let current = session.current().ok_or("active zero-timeout agreement")?;
    assert_eq!(current, id);
    let recipient = Delete {
        encoding: Encoding::Normal,
        parameters: DeleteParameters::new(current.tid(), false),
        reason: 37,
        remainder: &[],
    };
    assert_eq!(
        check(session.peer_delete(current, recipient))?,
        Effect::FenceStop(current)
    );
    check(session.stop_fenced(current))?;
    check(session.driver_stopped(current, StopMode::Continue))?;
    assert_eq!(session.current(), None);
    Ok(())
}

#[test]
fn retry_burst_and_total_limit_with_wrapping_clock() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::HtOrS1g, 64)?)?;
    let mut tokens = DialogTokens::default();
    let mut now = u64::MAX - 50;
    for attempt in 1..=16 {
        let id = begin(&mut session, &mut tokens, now)?;
        let request = send(&mut session, id, StartResult::Ready, now)?;
        assert_eq!(request.dialog_token(), attempt);
        assert_eq!(session.expire(id, now.wrapping_add(999)), Effect::None);
        assert_eq!(
            session.expire(id, now.wrapping_add(1000)),
            Effect::FenceStop(id)
        );
        assert_eq!(
            check(session.stop_fenced(id))?,
            Effect::StopDriver(id, StopMode::Continue)
        );
        assert!(matches!(
            check(session.driver_stopped(id, StopMode::Continue))?,
            Effect::Resume(Some(_))
        ));
        if attempt >= 4 {
            assert_eq!(
                session.begin(true, 0, now.wrapping_add(14_999), &mut tokens),
                Err(Error::RetryLimited)
            );
            now = now.wrapping_add(15_000);
        } else {
            now = now.wrapping_add(1000);
        }
    }
    assert_eq!(
        session.begin(true, 0, now.wrapping_add(1_000_000), &mut tokens),
        Err(Error::RetryLimited)
    );
    Ok(())
}

#[test]
fn success_resets_retry_budget_and_wire_token_wraps() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::He, 64)?)?;
    let mut tokens = DialogTokens::default();
    let mut previous = None;
    for attempt in 1u16..=260 {
        let id = begin(&mut session, &mut tokens, u64::from(attempt))?;
        assert_ne!(Some(id), previous);
        if let Some(old) = previous {
            assert_eq!(
                session.driver_started(old, StartResult::Ready, Sequence::new(1), 0),
                Err(Error::Stale)
            );
        }
        let request = send(&mut session, id, StartResult::Ready, u64::from(attempt))?;
        assert_eq!(request.dialog_token(), attempt.to_le_bytes()[0]);
        let effect =
            check(session.response(id, response(request, 64, true, &[])?, u64::from(attempt)))?;
        enable(&mut session, id, effect, u64::from(attempt))?;
        assert_eq!(
            retire(&mut session, id, StopReason::Peer)?,
            Effect::Resume(None)
        );
        previous = Some(id);
    }
    Ok(())
}

#[test]
fn stop_fence_flush_escalation_and_peer_direction() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::He, 64)?)?;
    let mut tokens = DialogTokens::default();
    let (id, _) = active(&mut session, &mut tokens, 0)?;
    let delete = Delete {
        encoding: Encoding::Normal,
        parameters: DeleteParameters::new(id.tid(), true),
        reason: 37,
        remainder: &[],
    };
    assert_eq!(session.peer_delete(id, delete), Err(Error::WrongResponse));
    let recipient = Delete {
        parameters: DeleteParameters::new(id.tid(), false),
        ..delete
    };
    assert_eq!(
        check(session.peer_delete(id, recipient))?,
        Effect::FenceStop(id)
    );
    assert_eq!(
        session.driver_stopped(id, StopMode::Continue),
        Err(Error::Stale)
    );
    assert_eq!(
        check(session.stop_fenced(id))?,
        Effect::StopDriver(id, StopMode::Continue)
    );
    assert_eq!(
        session.stop(StopReason::Destroy),
        Effect::StopDriver(id, StopMode::FlushContinue)
    );
    assert_eq!(session.stop(StopReason::Destroy), Effect::None);
    assert_eq!(
        session.driver_stopped(id, StopMode::Continue),
        Err(Error::Stale)
    );
    assert_eq!(session.disposition(false), TxDisposition::Held);
    assert_eq!(
        check(session.driver_stopped(id, StopMode::FlushContinue))?,
        Effect::Closed
    );
    assert_eq!(session.disposition(true), TxDisposition::Closed);
    assert_eq!(session.begin(true, 0, 0, &mut tokens), Err(Error::Busy));
    Ok(())
}

#[test]
fn partial_start_and_enable_failure() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::He, 64)?)?;
    let mut tokens = DialogTokens::default();
    let Effect::FenceStart(id) = check(session.begin(true, 0, 0, &mut tokens))? else {
        return Err("start".into());
    };
    assert_eq!(session.stop(StopReason::Local), Effect::FenceStop(id));
    assert_eq!(
        session.start_fenced(id, Sequence::new(2), 0),
        Err(Error::Stale)
    );
    assert_eq!(check(session.stop_fenced(id))?, Effect::Resume(None));
    let id = begin(&mut session, &mut tokens, 1)?;
    assert_eq!(
        check(session.driver_started(id, StartResult::Rejected, Sequence::new(0), 2))?,
        Effect::Resume(None)
    );
    let id = begin(&mut session, &mut tokens, 3)?;
    assert_eq!(session.expire(id, 1003), Effect::FenceStop(id));
    assert_eq!(
        session.driver_started(id, StartResult::Ready, Sequence::new(0), 1004),
        Err(Error::Stale)
    );
    assert_eq!(
        check(session.stop_fenced(id))?,
        Effect::StopDriver(id, StopMode::Continue)
    );
    assert_eq!(
        check(session.driver_stopped(id, StopMode::Continue))?,
        Effect::Resume(None)
    );
    let id = begin(&mut session, &mut tokens, 1005)?;
    let request = send(&mut session, id, StartResult::Ready, 1006)?;
    assert!(matches!(
        check(session.response(id, response(request, 32, true, &[])?, 1007))?,
        Effect::EnableDriver(_, _)
    ));
    assert_eq!(
        check(session.driver_enabled(id, false, 1008))?,
        Effect::FenceStop(id)
    );
    assert_eq!(session.driver_enabled(id, true, 1009), Err(Error::Stale));
    assert_eq!(
        check(session.stop_fenced(id))?,
        Effect::StopDriver(id, StopMode::Continue)
    );
    assert!(matches!(
        check(session.driver_stopped(id, StopMode::Continue))?,
        Effect::Resume(Some(_))
    ));
    Ok(())
}

#[test]
fn firmware_owner_and_link_identity() -> Result<(), String> {
    let mut caps = caps(AggregationMode::Eht, 1024)?;
    caps.owner = Owner::Firmware;
    let mut firmware = make(caps)?;
    assert_eq!(
        firmware.begin(true, 0, 0, &mut DialogTokens::default()),
        Err(Error::Unsupported)
    );
    assert_eq!(firmware.disposition(true), TxDisposition::Firmware);
    assert_eq!(firmware.disposition(false), TxDisposition::Legacy);
    let Effect::FenceStop(id) = firmware.stop(StopReason::Destroy) else {
        return Err("missing teardown fence".into());
    };
    assert_eq!(firmware.disposition(true), TxDisposition::Held);
    assert_eq!(check(firmware.stop_fenced(id))?, Effect::Closed);
    assert_eq!(firmware.disposition(true), TxDisposition::Closed);
    caps.owner = Owner::Host;
    let mut one = make(caps)?;
    let mut two = Session::new(
        NonZeroU64::new(2).ok_or("link")?,
        Tid::new(3).ok_or("TID")?,
        caps,
    );
    assert_eq!(
        one.begin(false, 0, 0, &mut DialogTokens::default()),
        Err(Error::Blocked)
    );
    let one_id = begin(&mut one, &mut DialogTokens::default(), 1)?;
    let two_id = begin(&mut two, &mut DialogTokens::default(), 1)?;
    assert_ne!(one_id, two_id);
    assert_eq!(
        two.driver_started(one_id, StartResult::Ready, Sequence::new(0), 2),
        Err(Error::Stale)
    );
    let mut reserved = Session::new(NonZeroU64::MIN, Tid::new(15).ok_or("TID")?, caps);
    assert_eq!(
        reserved.begin(true, 0, 0, &mut DialogTokens::default()),
        Err(Error::Unsupported)
    );
    Ok(())
}

#[test]
fn frame_eligibility_checks_qos_unicast_and_fragmentation() -> Result<(), String> {
    let mut session = make(caps(AggregationMode::He, 64)?)?;
    let mut tokens = DialogTokens::default();
    let (id, agreement) = active(&mut session, &mut tokens, 0)?;
    let mut data = [0u8; 26];
    data[0] = 0x88;
    data[24] = 3;
    assert_eq!(
        session.frame_disposition(check(Frame::parse(&data))?, true),
        TxDisposition::Aggregate(id, agreement)
    );
    assert_eq!(
        session.frame_disposition(check(Frame::parse(&data))?, false),
        TxDisposition::Legacy
    );
    for (byte, value) in [
        (0, 0xc8),
        (1, 4),
        (4, 1),
        (22, 1),
        (24, 4),
        (24, 0x23),
        (24, 0x43),
    ] {
        let mut invalid = data;
        invalid[byte] = value;
        assert_eq!(
            session.frame_disposition(check(Frame::parse(&invalid))?, true),
            TxDisposition::Legacy
        );
    }
    Ok(())
}

#[test]
fn request_octets_and_declined_negotiation_never_enable_aggregation() -> Result<(), String> {
    for (mode, width, expected) in [
        (
            AggregationMode::HtOrS1g,
            64,
            &[3, 0, 1, 0x0f, 0x10, 19, 0, 0xf0, 0xff][..],
        ),
        (
            AggregationMode::He,
            17,
            &[3, 0, 1, 0x4f, 0x04, 19, 0, 0xf0, 0xff, 159, 1, 1][..],
        ),
        (
            AggregationMode::Eht,
            1024,
            &[3, 0, 1, 0x0f, 0, 19, 0, 0xf0, 0xff, 159, 1, 33][..],
        ),
    ] {
        for result in [StartResult::Ready, StartResult::Pending] {
            let mut session = make(caps(mode, width)?)?;
            let mut tokens = DialogTokens::default();
            let id = begin(&mut session, &mut tokens, 1)?;
            let Effect::SendRequest(current, request) =
                check(session.driver_started(id, result, Sequence::new(4095), 2))?
            else {
                return Err("missing request".into());
            };
            assert_eq!(current, id);
            let mut output = [0xa5; 16];
            assert_eq!(check(request.write_body(&mut output))?, expected);
            assert!(output[expected.len()..].iter().all(|octet| *octet == 0xa5));
            let mut reply = response(request, 32, true, &[])?;
            reply.status = 37; // Declined, regardless of offered parameters.
            assert_eq!(
                check(session.response(id, reply, 3))?,
                Effect::FenceStop(id)
            );
            assert_eq!(session.disposition(true), TxDisposition::Held);
            assert_eq!(session.driver_ready(id, 4), Err(Error::Stale));
            assert_eq!(session.driver_enabled(id, true, 4), Err(Error::Stale));
            assert_eq!(
                check(session.stop_fenced(id))?,
                Effect::StopDriver(id, StopMode::Continue)
            );
            assert_eq!(session.disposition(true), TxDisposition::Held);
            assert_eq!(
                check(session.driver_stopped(id, StopMode::Continue))?,
                Effect::Resume(None)
            );
            assert_eq!(session.disposition(true), TxDisposition::Legacy);
            assert_eq!(session.driver_enabled(id, true, 5), Err(Error::Stale));
        }
    }
    Ok(())
}
