// SPDX-License-Identifier: GPL-2.0-only
//! MLD peer/TID ownership survives a physical link's queue retirement.

use super::*;
use wireless_ieee80211::{
    block_ack::{AddResponse, Encoding, Parameters, Policy as BaPolicy},
    sequence::Sequence,
};
use wireless_mac80211::{
    mlme::topology::{Association, LINK_COUNT},
    runtime::tx::ba::{BaDomain, Event, Work as BaWork},
    rx_ba::AggregationMode,
    tx_ba::{
        Capabilities, Effect as BaEffect, Owner, Request as BaRequest, SessionId, StartResult,
        StopMode, StopReason as BaStop, TxDisposition,
    },
};

fn opened() -> Test<(TestRadio, TestPeer, mlme::Station)> {
    opened_with([runtime::SequenceSource::Device; 16])
}
fn opened_with(
    sequences: [runtime::SequenceSource; 16],
) -> Test<(TestRadio, TestPeer, mlme::Station)> {
    let ms = NonZeroU32::new(1000).ok_or("timing")?;
    let mut sta = mlme::Station::new(
        nz(100)?,
        Timing {
            reports_ack: true,
            firmware_sme: true,
            driver_ms: ms,
            external_ms: ms,
            firmware_ms: ms,
        },
    );
    check(sta.up())?;
    let mut links = [None; LINK_COUNT];
    links[0] = Some(Link {
        lifetime: nz(301)?,
        local: address(3)?,
        peer: address(4)?,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
    });
    links[3] = Some(Link {
        lifetime: nz(302)?,
        local: address(5)?,
        peer: address(6)?,
        channel: Channel {
            band: Band::Ghz6,
            number: 5,
        },
    });
    let target = check(Target::multi(address(1)?, address(2)?, 0, &links))?;
    let (id, effect) = check(sta.start(
        Request {
            target,
            peer_lifetime: nz(303)?,
            ssid: Ssid::new(b"network").ok_or("ssid")?,
            authentication: AuthOwner::Firmware,
            kind: RequestKind::Connect,
            security: Security::Controlled,
        },
        0,
    ))?;
    let Work::Prepare(prep) = effect.work else {
        return Err("prepare".into());
    };
    let mut radio = radio()?;
    let mut peer = check(radio.register(&sta, id, POLICY, KeyOwner::Hardware, sequences))?;
    let Work::FirmwareConnect(fw) = check(sta.prepared(prep, true, 1))?.work else {
        return Err("firmware connect".into());
    };
    let mut status = [None; LINK_COUNT];
    status[0] = Some(0);
    status[3] = Some(0);
    let Work::InstallAssociation(install, _) = check(sta.firmware_result(
        fw,
        Ok(Association {
            capability: 0,
            aid: None,
            links: 9,
            dormant: 0,
            status,
        }),
        2,
    ))?
    .work
    else {
        return Err("association".into());
    };
    check(sta.installed(install, true, 3))?;
    stage_key(&mut peer, 0x31)?;
    authorize(&peer, &mut sta, true, 4)?;
    Ok((radio, peer, sta))
}
fn caps() -> Test<Capabilities> {
    Ok(Capabilities {
        owner: Owner::Host,
        mode: AggregationMode::MultiLink,
        max_subframes: NonZeroU16::new(64).ok_or("window")?,
        strict: true,
        amsdu: true,
        encoding: Encoding::Normal,
    })
}
fn tid(n: u8) -> Test<Tid> {
    Tid::new(n).ok_or_else(|| "TID".into())
}
fn start(
    radio: &mut TestRadio,
    peer: &TestPeer,
    sta: &mlme::Station,
    route: Route,
    now: u64,
) -> Test<SessionId> {
    let BaWork::Native(BaEffect::FenceStart(id)) =
        check(radio.begin_ba(peer, sta, route, 19, now))?
    else {
        return Err("start fence".into());
    };
    assert_eq!(id.domain(), peer.lifetime());
    Ok(id)
}
fn request(radio: &mut TestRadio, domain: BaDomain, id: SessionId, now: u64) -> Test<BaRequest> {
    assert_eq!(
        check(radio.ba_event(
            domain,
            Event::StartFenced(
                id,
                runtime::ba::SequenceEvidence::Device(Sequence::new(100))
            ),
            now
        ))?,
        BaWork::Native(BaEffect::StartDriver(id, Sequence::new(100)))
    );
    let BaWork::Native(BaEffect::SendRequest(current, request)) = check(radio.ba_event(
        domain,
        Event::DriverStarted(
            id,
            StartResult::Ready,
            runtime::ba::SequenceEvidence::Device(Sequence::new(100)),
        ),
        now + 1,
    ))?
    else {
        return Err("ADDBA".into());
    };
    assert_eq!(current, id);
    Ok(request)
}
fn enable(
    radio: &mut TestRadio,
    peer: &TestPeer,
    sta: &mlme::Station,
    route: Route,
    request: BaRequest,
    now: u64,
) -> Test {
    let domain = check(radio.ba_domain(route))?;
    let id = check(radio.ba_current(domain))?.ok_or("session")?;
    let response = AddResponse {
        encoding: Encoding::Normal,
        dialog_token: request.dialog_token(),
        status: 0,
        parameters: Parameters::new(id.tid(), BaPolicy::Immediate, true, 32).ok_or("parameters")?,
        timeout_tu: 7,
        elements: &[],
    };
    let bytes = ba_frame(
        sta,
        route.source(),
        wireless_ieee80211::block_ack::Action::AddResponse(response),
    )?;
    let frame = ba_admitted(&bytes)?;
    assert!(matches!(
        check(radio.ba_receive(peer, sta, route.source(), id, &frame, now))?,
        BaWork::Native(BaEffect::EnableDriver(_, _))
    ));
    assert_eq!(
        check(radio.ba_event(domain, Event::DriverEnabled(id, true), now + 1))?,
        BaWork::Native(BaEffect::Operational)
    );
    Ok(())
}

#[test]
fn same_tid_fences_every_link_and_survives_original_queue_retirement() -> Test {
    let (mut radio, peer, sta) = opened()?;
    let a = check(radio.add_queue(&peer, &sta, 0, Traffic::Data(tid(3)?)))?;
    let b = check(radio.add_queue(&peer, &sta, 3, Traffic::Data(tid(3)?)))?;
    let independent = check(radio.add_queue(&peer, &sta, 3, Traffic::Data(tid(7)?)))?;
    let domain = check(radio.register_ba(a, caps()?))?;
    assert_eq!(check(radio.ba_domain(b))?, domain);
    assert!(radio.register_ba(b, caps()?).is_err());
    check(enqueue(&mut radio, &peer, &sta, b, packet(0x800)))?;
    let queue = next(&mut radio, Ac::BestEffort)?;
    assert_eq!(queue, b.queue());
    let (skb, reservation) = check(radio.reserve(&peer, &sta, queue, |_| 100))?.into_parts();
    let staged = check(radio.prepare(&peer, &sta, reservation))?;
    let id = start(&mut radio, &peer, &sta, a, 10)?;
    assert_eq!(radio.aggregation(a), Ok(TxDisposition::Held));
    assert_eq!(radio.aggregation(b), Ok(TxDisposition::Held));
    assert_eq!(radio.aggregation(independent), Ok(TxDisposition::Legacy));
    assert!(
        radio
            .arm_batch(&[staged], |p| *p, |_| Ok((&peer, &sta)))
            .is_err()
    );
    assert!(
        radio
            .ba_event(
                domain,
                Event::StartFenced(
                    id,
                    runtime::ba::SequenceEvidence::Device(Sequence::new(100))
                ),
                10
            )
            .is_err()
    );
    check(radio.cancel(reservation, skb, Cancel::Requeue, 10001))?;
    check(radio.return_queue(queue, 10002))?;
    let late = check(radio.add_queue(&peer, &sta, 3, Traffic::ControlPort(Some(tid(3)?))))?;
    assert_eq!(radio.aggregation(late), Ok(TxDisposition::Held));
    let req = request(&mut radio, domain, id, 11)?;
    enable(&mut radio, &peer, &sta, b, req, 13)?;
    assert_eq!(radio.aggregation(a), radio.aggregation(b));
    assert_eq!(radio.aggregation(late), radio.aggregation(b));
    check(radio.close_queue(a))?;
    check(radio.retire_queue(&peer, a.queue()))?;
    assert_eq!(radio.ba_current(domain), Ok(Some(id)));
    assert!(
        matches!(radio.aggregation(b), Ok(TxDisposition::Aggregate(current, _)) if current == id)
    );
    // The old anchor is gone, but the second link still owns a physical MPDU.
    let queue = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, queue, |_| 100))?.into_parts();
    let staged = check(radio.prepare(&peer, &sta, reservation))?;
    check(radio.arm_batch(&[staged], |p| *p, |_| Ok((&peer, &sta))))?;
    check(radio.return_queue(queue, 14001))?;
    assert_eq!(
        check(radio.ba_event(domain, Event::Stop(BaStop::Local), 15))?,
        BaWork::Native(BaEffect::FenceStop(id))
    );
    assert!(radio.ba_event(domain, Event::StopFenced(id), 15).is_err());
    check(radio.complete(staged, Completion::Unmeasured, 15001))?;
    drop(skb);
    assert_eq!(
        check(radio.ba_event(domain, Event::StopFenced(id), 16))?,
        BaWork::Native(BaEffect::StopDriver(id, StopMode::Continue))
    );
    assert!(matches!(
        check(radio.ba_event(domain, Event::DriverStopped(id, StopMode::Continue), 17))?,
        BaWork::SendDelba(_, _)
    ));
    assert_eq!(radio.aggregation(late), Ok(TxDisposition::Held));
    assert_eq!(
        check(radio.ba_event(domain, Event::DelbaAccepted(id), 18))?,
        BaWork::Native(BaEffect::Resume(None))
    );
    assert_eq!(radio.aggregation(b), Ok(TxDisposition::Legacy));
    Ok(())
}

#[test]
fn peer_dialog_tokens_are_shared_and_domain_outlives_all_queues() -> Test {
    let (mut radio, peer, sta) = opened()?;
    let a = check(radio.add_queue(&peer, &sta, 0, Traffic::Data(tid(3)?)))?;
    let b = check(radio.add_queue(&peer, &sta, 3, Traffic::Data(tid(4)?)))?;
    let first = check(radio.register_ba(a, caps()?))?;
    let second = check(radio.register_ba(b, caps()?))?;
    let one = start(&mut radio, &peer, &sta, a, 10)?;
    assert!(radio.begin_ba(&peer, &sta, a, 19, 10).is_err());
    let two = start(&mut radio, &peer, &sta, b, 10)?;
    let req1 = request(&mut radio, first, one, 11)?;
    let req2 = request(&mut radio, second, two, 11)?;
    assert_eq!(req1.dialog_token(), 1);
    assert_eq!(req2.dialog_token(), 2);
    assert!(
        radio
            .ba_event(second, Event::DriverEnabled(one, true), 13)
            .is_err()
    );
    enable(&mut radio, &peer, &sta, a, req1, 13)?;
    enable(&mut radio, &peer, &sta, b, req2, 13)?;
    check(radio.close(&peer))?;
    check(radio.retire_queue(&peer, a.queue()))?;
    check(radio.retire_queue(&peer, b.queue()))?;
    let mut peer = Some(peer);
    assert!(radio.retire(&mut peer).is_err());
    assert_eq!(
        check(radio.ba_domains(peer.as_ref().ok_or("peer")?))?.collect::<Vec<_>>(),
        [first, second]
    );
    for (domain, id) in [(first, one), (second, two)] {
        assert_eq!(
            check(radio.ba_event(domain, Event::Stop(BaStop::Destroy), 15))?,
            BaWork::Native(BaEffect::FenceStop(id))
        );
        assert_eq!(
            check(radio.ba_event(domain, Event::StopFenced(id), 16))?,
            BaWork::Native(BaEffect::StopDriver(id, StopMode::Flush))
        );
        assert_eq!(
            check(radio.ba_event(domain, Event::DriverStopped(id, StopMode::Flush), 17))?,
            BaWork::Native(BaEffect::Closed)
        );
    }
    let _keys = check(radio.retire(&mut peer))?;
    assert!(peer.is_none());
    assert!(radio.ba_current(first).is_err());
    Ok(())
}

fn count(n: u16) -> Test<NonZeroU16> {
    NonZeroU16::new(n).ok_or_else(|| "sequence count".into())
}

const fn host_sources() -> [runtime::SequenceSource; 16] {
    let mut sources = [runtime::SequenceSource::Device; 16];
    sources[3] = runtime::SequenceSource::Host(Sequence::new(4095));
    sources[4] = runtime::SequenceSource::Host(Sequence::new(200));
    sources
}

#[test]
fn host_ranges_share_tid_across_links_and_preserve_definite_retry() -> Test {
    use runtime::{SequenceAssignment, ba::SequenceEvidence};
    let (mut radio, peer, sta) = opened_with(host_sources())?;
    let first = check(radio.add_queue(&peer, &sta, 0, Traffic::Data(tid(3)?)))?;
    let second = check(radio.add_queue(&peer, &sta, 3, Traffic::ControlPort(Some(tid(3)?))))?;
    let domain = check(radio.register_ba(first, caps()?))?;
    check(enqueue(&mut radio, &peer, &sta, first, packet(0x800)))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 100))?.into_parts();
    assert!(radio.prepare(&peer, &sta, reservation).is_err());
    let range = check(radio.assign_sequences(&peer, &sta, reservation, count(2)?))?;
    assert_eq!(range.at(0), Some(Sequence::new(4095)));
    assert_eq!(range.at(1), Some(Sequence::new(0)));
    assert_eq!(range.at(2), None);
    assert_eq!(
        radio.assign_sequences(&peer, &sta, reservation, count(2)?),
        Ok(range)
    );
    assert!(
        radio
            .assign_sequences(&peer, &sta, reservation, count(1)?)
            .is_err()
    );
    let first_publication = check(radio.prepare(&peer, &sta, reservation))?;
    assert_eq!(
        first_publication.sequence(),
        SequenceAssignment::Host(range)
    );
    check(radio.arm_batch(&[first_publication], |p| *p, |_| Ok((&peer, &sta))))?;
    let reservation = check(radio.rollback_unpublished(first_publication))?;
    let retry = check(radio.prepare(&peer, &sta, reservation))?;
    assert_ne!(retry, first_publication);
    assert_eq!(retry.sequence(), SequenceAssignment::Host(range));
    check(radio.arm_batch(&[retry], |p| *p, |_| Ok((&peer, &sta))))?;
    check(radio.complete(retry, Completion::Unmeasured, 7000))?;
    drop(skb);
    check(radio.return_queue(q, 7000))?;
    check(radio.close_queue(first))?;
    check(radio.retire_queue(&peer, first.queue()))?;
    check(enqueue(&mut radio, &peer, &sta, second, packet(0x888e)))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 100))?.into_parts();
    let range = check(radio.assign_sequences(&peer, &sta, reservation, count(1)?))?;
    assert_eq!(range.at(0), Some(Sequence::new(1)));
    check(radio.cancel(reservation, skb, Cancel::Requeue, 8000))?;
    check(radio.return_queue(q, 8000))?;
    let q = next(&mut radio, Ac::BestEffort)?;
    let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 100))?.into_parts();
    assert_eq!(
        check(radio.assign_sequences(&peer, &sta, reservation, count(1)?))?.at(0),
        Some(Sequence::new(2))
    );
    check(radio.cancel(reservation, skb, Cancel::Return, 9000))?;
    check(radio.return_queue(q, 9000))?;
    // The logical agreement and source survive retirement of every
    // original data FIFO. Register a new data link and obtain the true SSN.
    let data = check(radio.add_queue(&peer, &sta, 3, Traffic::Data(tid(3)?)))?;
    let id = start(&mut radio, &peer, &sta, data, 10)?;
    assert!(
        radio
            .ba_event(
                domain,
                Event::StartFenced(id, SequenceEvidence::Device(Sequence::new(100))),
                10
            )
            .is_err()
    );
    assert_eq!(
        check(radio.ba_event(domain, Event::StartFenced(id, SequenceEvidence::Host), 10))?,
        BaWork::Native(BaEffect::StartDriver(id, Sequence::new(3)))
    );
    let BaWork::Native(BaEffect::SendRequest(_, request)) = check(radio.ba_event(
        domain,
        Event::DriverStarted(id, StartResult::Ready, SequenceEvidence::Host),
        11,
    ))?
    else {
        return Err("request".into());
    };
    assert_eq!(request.start(), Sequence::new(3));
    Ok(())
}

#[test]
fn retained_sequence_span_cannot_wrap_across_oldest_live_grant() -> Test {
    let (mut radio, peer, sta) = opened_with(host_sources())?;
    let route = check(radio.add_queue(&peer, &sta, 0, Traffic::Data(tid(3)?)))?;
    for _ in 0..4 {
        check(enqueue(&mut radio, &peer, &sta, route, packet(0x800)))?;
    }
    let queue = next(&mut radio, Ac::BestEffort)?;
    let (a, ra) = check(radio.reserve(&peer, &sta, queue, |_| 0))?.into_parts();
    let (b, rb) = check(radio.reserve(&peer, &sta, queue, |_| 0))?.into_parts();
    let (c, rc) = check(radio.reserve(&peer, &sta, queue, |_| 0))?.into_parts();
    let (d, rd) = check(radio.reserve(&peer, &sta, queue, |_| 0))?.into_parts();
    check(radio.assign_sequences(&peer, &sta, ra, count(1024)?))?;
    check(radio.assign_sequences(&peer, &sta, rb, count(1023)?))?;
    check(radio.assign_sequences(&peer, &sta, rc, count(1)?))?;
    assert!(radio.assign_sequences(&peer, &sta, rd, count(1)?).is_err());
    check(radio.cancel(rb, b, Cancel::Return, 7000))?;
    assert!(radio.assign_sequences(&peer, &sta, rd, count(1)?).is_err());
    check(radio.cancel(ra, a, Cancel::Return, 7001))?;
    let range = check(radio.assign_sequences(&peer, &sta, rd, count(2047)?))?;
    assert_eq!(range.at(0), Some(Sequence::new(2047)));
    check(radio.cancel(rc, c, Cancel::Return, 7002))?;
    check(radio.cancel(rd, d, Cancel::Return, 7003))?;
    check(radio.return_queue(queue, 7004))?;
    check(radio.close(&peer))?;
    check(radio.retire_queue(&peer, queue))?;
    let _keys = check(radio.retire(&mut Some(peer)))?;
    Ok(())
}

#[test]
fn independent_tid_and_device_owner_cannot_consume_wrong_sequence_source() -> Test {
    use runtime::SequenceAssignment;
    let (mut radio, peer, sta) = opened_with(host_sources())?;
    for (number, expected) in [(4, Some(Sequence::new(200))), (5, None)] {
        let route = check(radio.add_queue(&peer, &sta, 3, Traffic::Data(tid(number)?)))?;
        check(enqueue(&mut radio, &peer, &sta, route, packet(0x800)))?;
        let q = next(&mut radio, Ac::Video)?;
        let (skb, reservation) = check(radio.reserve(&peer, &sta, q, |_| 0))?.into_parts();
        let assigned = radio.assign_sequences(&peer, &sta, reservation, count(1)?);
        if let Some(expected) = expected {
            assert_eq!(check(assigned)?.at(0), Some(expected));
        } else {
            assert!(assigned.is_err());
            assert_eq!(
                check(radio.prepare(&peer, &sta, reservation))?.sequence(),
                SequenceAssignment::Device
            );
        }
        check(radio.cancel(reservation, skb, Cancel::Return, 7000))?;
        check(radio.return_queue(q, 7000))?;
    }
    Ok(())
}

fn response(request: BaRequest, tid: Tid) -> Test<wireless_ieee80211::block_ack::Action<'static>> {
    Ok(wireless_ieee80211::block_ack::Action::AddResponse(
        AddResponse {
            encoding: Encoding::Normal,
            dialog_token: request.dialog_token(),
            status: 0,
            parameters: Parameters::new(tid, BaPolicy::Immediate, true, 32).ok_or("parameters")?,
            timeout_tu: 7,
            elements: &[],
        },
    ))
}

fn proof(
    peer: &mut TestPeer,
    traffic: wireless_mac80211::rx_security::Traffic,
    number: u64,
) -> Test<wireless_mac80211::rx_security::Proof> {
    let identity = peer.keys().epoch(0).ok_or("key")?.identity();
    let number = wireless_mac80211::rx_fragments::PacketNumber::new(number).ok_or("PN")?;
    let ticket = check(peer.keys().preflight(identity, traffic, &[number]))?;
    check(peer.keys_mut().commit_authenticated(ticket))
}

#[test]
fn peer_ba_ingress_qualifies_cross_link_addresses_and_live_management_key() -> Test {
    use wireless_mac80211::rx_security::Traffic as RxTraffic;
    let (mut radio, mut peer, mut sta) = opened()?;
    let a = check(radio.add_queue(&peer, &sta, 0, Traffic::Data(tid(3)?)))?;
    let b = check(radio.add_queue(&peer, &sta, 3, Traffic::Data(tid(3)?)))?;
    let domain = check(radio.register_ba(a, caps()?))?;
    let id = start(&mut radio, &peer, &sta, a, 10)?;
    let request = request(&mut radio, domain, id, 11)?;
    let mut bytes = ba_frame(&sta, b.source(), response(request, id.tid())?)?;
    assert_eq!(
        radio.ba_receive(&peer, &sta, a.source(), id, &ba_admitted(&bytes)?, 13),
        Err(Error::Stale)
    );
    let stale = RxLink {
        lifetime: nz(999)?,
        ..b.source()
    };
    assert_eq!(
        radio.ba_receive(&peer, &sta, stale, id, &ba_admitted(&bytes)?, 13),
        Err(Error::Stale)
    );
    bytes[1] |= 0x40;
    let mut frame = ba_admitted(&bytes)?;
    assert_eq!(
        radio.ba_receive(&peer, &sta, b.source(), id, &frame, 13),
        Err(Error::Protection)
    );
    frame.proof = Some(proof(&mut peer, RxTraffic::NonQos, 1)?);
    assert_eq!(
        radio.ba_receive(&peer, &sta, b.source(), id, &frame, 13),
        Err(Error::Stale)
    );
    frame.proof = Some(proof(&mut peer, RxTraffic::Management, 1)?);
    let identity = peer.keys().epoch(0).ok_or("key")?.identity();
    let op = check(peer.keys_mut().reprogram_quiesced(identity))?;
    check(peer.keys_mut().finish_install(op, Outcome::Accepted))?;
    check(peer.select_key(Some(0)))?;
    assert_eq!(
        radio.ba_receive(&peer, &sta, b.source(), id, &frame, 13),
        Err(Error::Protection)
    );
    frame.proof = Some(proof(&mut peer, RxTraffic::Management, 2)?);
    assert!(matches!(
        check(radio.ba_receive(&peer, &sta, b.source(), id, &frame, 13))?,
        BaWork::Native(BaEffect::EnableDriver(_, _))
    ));
    assert_eq!(
        check(radio.ba_event(domain, Event::DriverEnabled(id, true), 14))?,
        BaWork::Native(BaEffect::Operational)
    );
    authorize(&peer, &mut sta, false, 15)?;
    let mut bytes = ba_frame(
        &sta,
        b.source(),
        wireless_ieee80211::block_ack::Action::Delete(wireless_ieee80211::block_ack::Delete {
            encoding: Encoding::Normal,
            parameters: wireless_ieee80211::block_ack::DeleteParameters::new(id.tid(), false),
            reason: 37,
            remainder: &[],
        }),
    )?;
    bytes[1] |= 0x40;
    let mut frame = ba_admitted(&bytes)?;
    frame.proof = Some(proof(&mut peer, RxTraffic::Management, 3)?);
    assert_eq!(
        check(radio.ba_receive(&peer, &sta, b.source(), id, &frame, 16))?,
        BaWork::Native(BaEffect::FenceStop(id))
    );
    check(sta.down(17))?;
    assert!(
        radio
            .ba_receive(&peer, &sta, b.source(), id, &frame, 18)
            .is_err()
    );
    Ok(())
}
