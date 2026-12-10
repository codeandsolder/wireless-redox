// SPDX-License-Identifier: GPL-2.0-only
//! Exercise the real HTC credit and CE source-ring boundary of broadcast TTLM.

use super::{
    Backend, Event, HTC_PIPE, PIPE, STALE, buffer, check, initialize, publish_vdev_up,
    regulatory_fixture, vdev_create, vdev_response, vdev_runtime, vdev_start, wmi_fixture,
};
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    broadcast_ttlm::{
        self, Binding, Disables, DurationClock, MAX_BYTES, Prepared, Request, Schema, Slot, Status,
        Timing,
    },
    ce_owner::{BroadcastSend, HtcSend, OwnerSlot, Tx},
    htc::Endpoint,
    transport::{self, Inbound, Transport, VifTarget},
    vdev::Command,
    wmi::MessageId,
    wmi_vdev::{MultiLink, StartKind},
};
use wireless_mac80211::{
    telemetry::{Clock, Stamp},
    tid_link::{Authority, BssTime, Direction, Element, Link, Mapping, TimeWindow, Width},
};

fn runtime(mlo: bool) -> Result<(Transport, Endpoint, VifTarget), String> {
    let (mut transport, endpoint) = vdev_runtime()?;
    let target = check(transport.allocate_vdev())?;
    let Command::Create(mut create) = vdev_create(target) else {
        return Err("create fixture".into());
    };
    create.mld = mlo.then_some([2, 6, 7, 8, 9, 10]);
    let frame = check(transport.prepare_vdev(Command::Create(create), None))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    let Command::Start(mut start) = vdev_start(target) else {
        return Err("start fixture".into());
    };
    if mlo {
        start.kind = StartKind::Initial {
            ssid: b"native",
            hidden: false,
            pmf: true,
            multi_link: Some(MultiLink {
                association_link: true,
                multicast_link: true,
                link_add: false,
                partners: &[],
            }),
        };
    }
    let frame = check(transport.prepare_vdev(Command::Start(start), None))?;
    let reservation = frame.into_reservation();
    let credits = reservation.credits();
    check(transport.published(reservation, None))?;
    let started = vdev_response(
        endpoint,
        MessageId::VDEV_STARTED,
        40,
        &[target.vdev, 0, 0, 0, 3, 0, 42, 2, 2, 24],
    )?;
    check(transport.receive(PIPE.boot, 2, &started, None))?;
    regulatory_fixture::credits(&mut transport, endpoint, credits)?;
    super::beacon_owner::publish_fixture(&mut transport, target)?;
    publish_vdev_up(&mut transport, target)?;
    Ok((transport, endpoint, target))
}

fn clock_time(tu: u64) -> Result<BssTime, String> {
    Ok(BssTime {
        id: 1,
        incarnation: NonZeroU64::MIN,
        stamp: Stamp {
            clock: Clock {
                domain: NonZeroU64::MIN,
                hz: NonZeroU64::new(1_000_000).ok_or("hz")?,
            },
            ticks: tu * 1024,
        },
    })
}

fn mapping_element() -> Result<Element, String> {
    check(Element::new(
        Direction::Both,
        Mapping::Default,
        Width::Two,
        Some(110),
        Some(3),
    ))
}

fn qualify_beacon(slot: &mut Slot, prepared: Prepared) -> Result<(), String> {
    use wireless_mac80211::ap::BeaconTemplate;
    let mut head = [0; 36];
    head[0] = 0x80;
    head[4..10].fill(255);
    head[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    head[16..22].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    head[32] = 100;
    let mut tail = [0; 26];
    let len = check(mapping_element()?.encode_ie(&mut tail))?;
    let template = check(BeaconTemplate::new(&head, &tail[..len]))?;
    check(slot.qualify_beacons(
        prepared.ticket,
        &[broadcast_ttlm::BeaconView {
            target: prepared.ticket.target(),
            template,
        }],
    ))
}

fn transaction_with_hardware(
    target: VifTarget,
    hardware: u8,
) -> Result<(Authority, Slot, Prepared, [u8; MAX_BYTES]), String> {
    let beacon = clock_time(100)?;
    let link = Link {
        incarnation: beacon.incarnation,
        clock: beacon.stamp.clock,
    };
    let mut links = [None; 15];
    links[1] = Some(link);
    let authority = check(Authority::new(target.incarnation, &links))?;
    let route = Binding {
        vif: target,
        ieee: 1,
        link,
        hardware,
        timing: Timing {
            switch_origin: Some(beacon),
            current_duration: None,
            planned_duration: Some(DurationClock {
                origin: clock_time(110)?,
                interval: NonZeroU16::MIN,
            }),
        },
        switch_token: Some(0x1234_5678),
    };
    let element = mapping_element()?;
    let mut slot = Slot::default();
    let mut bytes = [0; MAX_BYTES];
    let prepared = check(slot.begin(
        &authority,
        Request {
            schema: Schema::Stock067,
            bindings: &[route],
            target,
            beacon,
            elements: &[element],
            disables: Disables {
                current: 0,
                planned: Some(0),
            },
        },
        &mut bytes,
    ))?;
    Ok((authority, slot, prepared, bytes))
}

fn transaction(
    transport: &Transport,
    target: VifTarget,
) -> Result<(Authority, Slot, Prepared, [u8; MAX_BYTES]), String> {
    let hardware = check(u8::try_from(
        transport
            .radio_ready()
            .ok_or("radio")?
            .plan()
            .radio()
            .hw_link(),
    ))?;
    transaction_with_hardware(target, hardware)
}

fn map(
    slot: &Slot,
    reservation: transport::Reservation,
    expected: &[u8],
) -> Result<BroadcastSend<u32>, String> {
    let header = reservation.header().to_wire();
    let mut reservation = Some(reservation);
    check(BroadcastSend::map(
        slot,
        &mut reservation,
        |prefix, payload| {
            assert_eq!(prefix, header);
            assert_eq!(payload, expected);
            buffer(19, check(u16::try_from(prefix.len() + payload.len()))?)?
                .ok_or_else(|| String::from("buffer"))
        },
    ))
}

fn timer(endpoint: Endpoint, target: VifTarget, status: u32, tsf: u32) -> Result<Vec<u8>, String> {
    let mut payload = Vec::new();
    for word in [broadcast_ttlm::EVENT, 0x0473_000c, target.vdev, status, tsf] {
        payload.extend_from_slice(&word.to_le_bytes());
    }
    wmi_fixture::htc_event(endpoint, &payload)
}

fn checked_reservation(
    transport: &mut Transport,
    slot: &mut Slot,
    authority: &mut Authority,
    prepared: Prepared,
    payload: &[u8],
    endpoint: Endpoint,
) -> Result<transport::Reservation, String> {
    let target = prepared.ticket.target();
    let available = transport.available(endpoint);
    assert_eq!(
        transport.prepare(endpoint, payload).err(),
        Some(transport::Error::ControlState)
    );
    assert!(
        transport
            .prepare_broadcast_ttlm(slot, prepared.ticket, payload)
            .is_err()
    );
    check(transport.arm_broadcast_ttlm(slot, prepared.ticket, target))?;
    assert!(
        transport
            .arm_broadcast_ttlm(slot, prepared.ticket, target)
            .is_err()
    );
    assert_eq!(
        transport
            .prepare_broadcast_ttlm(slot, prepared.ticket, payload)
            .err(),
        Some(transport::Error::BroadcastTtlm(
            broadcast_ttlm::Error::Evidence
        ))
    );
    qualify_beacon(slot, prepared)?;
    let reservation = check(transport.prepare_broadcast_ttlm(slot, prepared.ticket, payload))?;
    let credits = reservation.credits();
    assert_eq!(transport.available(endpoint), available - credits);
    assert_eq!(
        transport
            .prepare_broadcast_ttlm(slot, prepared.ticket, payload)
            .err(),
        Some(transport::Error::BroadcastTtlm(broadcast_ttlm::Error::Busy))
    );
    assert_eq!(
        slot.ingress_fenced(prepared.ticket),
        Err(broadcast_ttlm::Error::Busy)
    );
    // The logical-only publication API cannot consume a typed credit owner.
    assert_eq!(
        slot.publication(prepared.ticket, authority, target, payload)
            .err(),
        Some(broadcast_ttlm::Error::Busy)
    );
    let reservation = transport
        .published(reservation, None)
        .err()
        .ok_or("raw publication accepted")?
        .reservation;
    let reservation = transport
        .cancel(reservation, None)
        .err()
        .ok_or("raw cancellation accepted")?
        .reservation;
    Ok(reservation)
}

fn observe_timer_sequence(
    transport: &mut Transport,
    slot: &mut Slot,
    authority: &mut Authority,
    prepared: Prepared,
    endpoint: Endpoint,
) -> Result<(), String> {
    let target = prepared.ticket.target();
    // Wrong boot and receive pipe cannot produce an AP report.
    let first = timer(endpoint, target, 0, 0x1234_5678)?;
    assert!(transport.receive(STALE.boot, 2, &first, None).is_err());
    assert!(transport.receive(PIPE.boot, 1, &first, None).is_err());
    for (status, tsf, expiry) in [
        (0, 0x1234_5678, None),
        (1, 0x1234_5678, None),
        (2, 0, Some(clock_time(113)?)),
    ] {
        let wire = timer(endpoint, target, status, tsf)?;
        let Inbound::BroadcastTtlm {
            report,
            poll_tx_pipe,
        } = check(transport.receive(PIPE.boot, 2, &wire, None))?
        else {
            return Err("untyped broadcast event".into());
        };
        assert_eq!(report.target(), target);
        assert_eq!(poll_tx_pipe, HTC_PIPE.pipe);
        if status == 2 {
            assert_eq!(report.report().status, Status::Expired);
        }
        check(slot.observe_routed(prepared.ticket, authority, report, expiry))?;
        assert_eq!(
            slot.observe_routed(prepared.ticket, authority, report, expiry),
            Err(broadcast_ttlm::Error::Identity)
        );
        if status == 1 {
            check(slot.advance(
                prepared.ticket,
                authority,
                &[TimeWindow::exact(clock_time(110)?)],
            ))?;
        }
    }
    check(slot.advance(
        prepared.ticket,
        authority,
        &[TimeWindow::exact(clock_time(113)?)],
    ))?;
    assert!(slot.timers_complete(prepared.ticket, authority));
    Ok(())
}

#[test]
fn broadcast_mapping_uses_real_ce_doorbell_and_original_wmi_ingress() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime(true)?;
    let (mut authority, mut slot, prepared, bytes) = transaction(&transport, target)?;
    let payload = &bytes[..prepared.bytes];
    let before = authority.advertisement();
    let available = transport.available(endpoint);
    let old_wire = timer(endpoint, target, 0, 0x1234_5678)?;
    let Inbound::BroadcastTtlm {
        report: old_report, ..
    } = check(transport.receive(PIPE.boot, 2, &old_wire, None))?
    else {
        return Err("untyped original report".into());
    };
    let reservation = checked_reservation(
        &mut transport,
        &mut slot,
        &mut authority,
        prepared,
        payload,
        endpoint,
    )?;
    let credits = reservation.credits();
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut ring = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    let mut raw = [Some(HtcSend {
        buffer: buffer(18, check(u16::try_from(payload.len() + 8))?)?.ok_or("buffer")?,
        reservation,
    })];
    assert!(
        ring.submit_htc(HTC_PIPE, &mut transport, &mut raw, None)
            .is_err()
    );
    let reservation = raw[0].take().ok_or("raw owner lost")?.reservation;
    let mut pending = Some(map(&slot, reservation, payload)?);
    let head_count = || {
        backend
            .0
            .borrow()
            .events
            .iter()
            .filter(|e| matches!(e, Event::Head(_)))
            .count()
    };
    let heads = head_count();
    backend.fail(true);
    assert!(
        ring.submit_broadcast_ttlm(
            HTC_PIPE,
            &mut transport,
            &mut pending,
            &mut slot,
            &mut authority
        )
        .is_err()
    );
    assert!(pending.is_some());
    assert_eq!(head_count(), heads);
    assert_eq!(authority.advertisement(), before);
    assert_eq!(transport.reserved(endpoint), credits);
    backend.fail(false);
    let Inbound::BroadcastTtlm {
        report: pre_doorbell,
        ..
    } = check(transport.receive(PIPE.boot, 2, &old_wire, None))?
    else {
        return Err("untyped pre-publication report".into());
    };
    assert_eq!(
        check(ring.submit_broadcast_ttlm(
            HTC_PIPE,
            &mut transport,
            &mut pending,
            &mut slot,
            &mut authority
        ))?,
        1
    );
    assert!(pending.is_none());
    assert_eq!(head_count(), heads + 1);
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.available(endpoint), available - credits);
    assert!(authority.advertisement().planned.is_some());
    for report in [old_report, pre_doorbell] {
        assert_eq!(
            slot.observe_routed(prepared.ticket, &authority, report, None),
            Err(broadcast_ttlm::Error::Identity)
        );
    }
    observe_timer_sequence(
        &mut transport,
        &mut slot,
        &mut authority,
        prepared,
        endpoint,
    )
}

#[test]
fn broadcast_mapping_cancels_failed_mapping_and_rejects_stale_vdev() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime(true)?;
    let (mut authority, mut slot, prepared, bytes) = transaction(&transport, target)?;
    let payload = &bytes[..prepared.bytes];
    let available = transport.available(endpoint);
    let before = authority.advertisement();
    check(transport.arm_broadcast_ttlm(&mut slot, prepared.ticket, target))?;
    qualify_beacon(&mut slot, prepared)?;
    let reservation = check(transport.prepare_broadcast_ttlm(&mut slot, prepared.ticket, payload))?;
    let mut reservation = Some(reservation);
    assert!(BroadcastSend::<u32>::map(&slot, &mut reservation, |_, _| Err("map failed")).is_err());
    check(transport.cancel_broadcast_ttlm(
        &mut slot,
        reservation.take().ok_or("mapping lost reservation")?,
    ))?;
    assert_eq!(transport.available(endpoint), available);
    let reservation = check(transport.prepare_broadcast_ttlm(&mut slot, prepared.ticket, payload))?;
    let mut pending = Some(map(&slot, reservation, payload)?);
    // A newer VDEV operation invalidates the previously reserved command,
    // even if the operation is subsequently cancelled.
    let down = check(transport.prepare_vdev(Command::Down(target), None))?;
    check(transport.cancel(down.into_reservation(), None))?;
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut ring = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend,
        &mut slots,
    ))))?;
    assert!(
        ring.submit_broadcast_ttlm(
            HTC_PIPE,
            &mut transport,
            &mut pending,
            &mut slot,
            &mut authority
        )
        .is_err()
    );
    assert_eq!(authority.advertisement(), before);
    let buffer = check(BroadcastSend::cancel(&mut pending, |reservation| {
        transport.cancel_broadcast_ttlm(&mut slot, reservation)
    }))?;
    assert!(pending.is_none());
    assert_eq!(buffer.into_owner(), 19);
    assert_eq!(transport.available(endpoint), available);
    check(slot.ingress_fenced(prepared.ticket))?;
    Ok(())
}

#[test]
fn broadcast_mapping_does_not_admit_single_link_ap() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime(false)?;
    let (_, mut slot, prepared, bytes) = transaction(&transport, target)?;
    assert!(
        transport
            .arm_broadcast_ttlm(&mut slot, prepared.ticket, target)
            .is_err()
    );
    let available = transport.available(endpoint);
    assert!(
        transport
            .prepare_broadcast_ttlm(&mut slot, prepared.ticket, &bytes[..prepared.bytes])
            .is_err()
    );
    assert_eq!(transport.available(endpoint), available);
    assert!(
        transport
            .receive(
                PIPE.boot,
                2,
                &timer(endpoint, target, 0, 0x1234_5678)?,
                None
            )
            .is_err()
    );
    check(slot.ingress_fenced(prepared.ticket))?;
    Ok(())
}

#[test]
fn broadcast_mapping_credit_owner_cannot_alias_an_identical_logical_ticket() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime(true)?;
    let (_, mut first, a, bytes_a) = transaction(&transport, target)?;
    let (_, mut second, b, bytes_b) = transaction(&transport, target)?;
    // These are intentionally independent logical slots with identical
    // local counters, authority revisions and bytes. Transport identity
    // must not be inferred from that coincidental equality.
    assert_eq!(a.ticket, b.ticket);
    let available = transport.available(endpoint);
    check(transport.arm_broadcast_ttlm(&mut first, a.ticket, target))?;
    check(transport.arm_broadcast_ttlm(&mut second, b.ticket, target))?;
    qualify_beacon(&mut first, a)?;
    qualify_beacon(&mut second, b)?;
    let token_a =
        check(transport.prepare_broadcast_ttlm(&mut first, a.ticket, &bytes_a[..a.bytes]))?;
    let token_b =
        check(transport.prepare_broadcast_ttlm(&mut second, b.ticket, &bytes_b[..b.bytes]))?;
    let credits = transport.available(endpoint);
    let mut token_a = Some(token_a);
    let mut called = false;
    assert!(
        BroadcastSend::<u32>::map(&second, &mut token_a, |_, _| {
            called = true;
            Err("unexpected mapping")
        })
        .is_err()
    );
    assert!(!called);
    let rejected = transport
        .cancel_broadcast_ttlm(&mut second, token_a.take().ok_or("wrong slot lost token")?)
        .err()
        .ok_or("wrong slot cancelled token")?;
    assert_eq!(rejected.reason, transport::Error::InvalidReservation);
    assert_eq!(transport.available(endpoint), credits);
    let mut send = Some(map(&first, rejected.reservation, &bytes_a[..a.bytes])?);
    assert_eq!(
        BroadcastSend::cancel(&mut send, |token| transport
            .cancel_broadcast_ttlm(&mut second, token))
        .err(),
        Some(transport::Error::InvalidReservation)
    );
    assert!(send.is_some());
    assert_eq!(transport.available(endpoint), credits);
    let buffer = check(BroadcastSend::cancel(&mut send, |token| {
        transport.cancel_broadcast_ttlm(&mut first, token)
    }))?;
    assert_eq!(buffer.into_owner(), 19);
    check(transport.cancel_broadcast_ttlm(&mut second, token_b))?;
    assert_eq!(transport.available(endpoint), available);
    check(first.ingress_fenced(a.ticket))?;
    check(second.ingress_fenced(b.ticket))?;
    Ok(())
}

#[test]
fn broadcast_mapping_uses_acknowledged_hardware_selector_not_caller_guess() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime(true)?;
    let identity = check(transport.broadcast_ttlm_identity(target))?;
    assert_eq!(identity.mld(), [2, 6, 7, 8, 9, 10]);
    assert_eq!(identity.bssid(), [2, 1, 2, 3, 4, 5]);
    assert_eq!(identity.target(), target);
    let incorrect = identity.hardware() ^ 1;
    let (_, mut slot, prepared, bytes) = transaction_with_hardware(target, incorrect)?;
    let available = transport.available(endpoint);
    assert_eq!(
        transport
            .arm_broadcast_ttlm(&mut slot, prepared.ticket, target)
            .err(),
        Some(transport::Error::BroadcastTtlm(
            broadcast_ttlm::Error::Identity
        ))
    );
    assert!(
        transport
            .prepare_broadcast_ttlm(&mut slot, prepared.ticket, &bytes[..prepared.bytes])
            .is_err()
    );
    assert_eq!(transport.available(endpoint), available);
    check(slot.ingress_fenced(prepared.ticket))?;
    Ok(())
}

#[test]
fn broadcast_mapping_changed_staged_beacon_cannot_publish_mapped_command() -> Result<(), String> {
    let (mut transport, endpoint, target) = runtime(true)?;
    let (mut authority, mut slot, prepared, bytes) = transaction(&transport, target)?;
    let before = authority.advertisement();
    let payload = &bytes[..prepared.bytes];
    check(transport.arm_broadcast_ttlm(&mut slot, prepared.ticket, target))?;
    qualify_beacon(&mut slot, prepared)?;
    let reservation = check(transport.prepare_broadcast_ttlm(&mut slot, prepared.ticket, payload))?;
    let credits = reservation.credits();
    let mut pending = Some(map(&slot, reservation, payload)?);
    let backend = Backend::default();
    let mut slots = core::array::from_fn::<_, 4, _>(|_| OwnerSlot::default());
    let mut ring = check(Tx::new(&mut Some((
        initialize(HTC_PIPE)?.tx.ok_or("source")?,
        backend.clone(),
        &mut slots,
    ))))?;
    // Incomplete requalification revokes even an already mapped command.
    assert!(slot.qualify_beacons(prepared.ticket, &[]).is_err());
    let heads = backend
        .0
        .borrow()
        .events
        .iter()
        .filter(|e| matches!(e, Event::Head(_)))
        .count();
    assert!(
        ring.submit_broadcast_ttlm(
            HTC_PIPE,
            &mut transport,
            &mut pending,
            &mut slot,
            &mut authority
        )
        .is_err()
    );
    assert!(pending.is_some());
    assert_eq!(transport.reserved(endpoint), credits);
    assert_eq!(authority.advertisement(), before);
    assert_eq!(
        backend
            .0
            .borrow()
            .events
            .iter()
            .filter(|e| matches!(e, Event::Head(_)))
            .count(),
        heads
    );
    qualify_beacon(&mut slot, prepared)?;
    assert_eq!(
        check(ring.submit_broadcast_ttlm(
            HTC_PIPE,
            &mut transport,
            &mut pending,
            &mut slot,
            &mut authority
        ))?,
        1
    );
    Ok(())
}
