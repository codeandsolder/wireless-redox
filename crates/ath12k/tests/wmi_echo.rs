// SPDX-License-Identifier: GPL-2.0-only
//! Exercise the real HTC owner using independently constructed echo replies.

use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    htc::{Endpoint, Ready, Service},
    transport::{BootIdentity, ControlPhase, Error, Inbound, Transport, TransportSlot},
    wmi_echo::{self as echo, State},
};

#[path = "support/calibration.rs"]
mod calibration_fixture;
#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(
    dead_code,
    reason = "reuse actual boot fixtures, not unrelated PHY exercises"
)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const OLD_BOOT: BootIdentity = BootIdentity {
    generation: NonZeroU64::MIN.saturating_add(1),
    ..BOOT
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

const fn event(cookie: u32) -> [u8; 12] {
    let [a, b, c, d] = cookie.to_le_bytes();
    [1, 0xd0, 1, 0, 4, 0, 0x36, 0, a, b, c, d]
}

fn configured(boot: BootIdentity) -> Result<(Transport, Endpoint, Endpoint), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        boot,
        Ready {
            credits: 128,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        2,
        htc_fixture::configuration(3),
    ))?;
    let endpoint = check(htc_fixture::install(transport, boot, Service::WMI, 1, 2048))?;
    let other = check(htc_fixture::install(
        transport,
        boot,
        Service::WMI_MAC1,
        2,
        2048,
    ))?;
    check(htc_fixture::finish(transport, boot))?;
    Ok((
        slot.into_transport().ok_or("active transport")?,
        endpoint,
        other,
    ))
}

fn acknowledged(boot: BootIdentity) -> Result<(Transport, Endpoint, Endpoint), String> {
    let (mut transport, endpoint, other) = configured(boot)?;
    assert_eq!(transport.prepare_echo().err(), Some(Error::RadioNotReady));
    calibration_fixture::acknowledge(
        &mut transport,
        boot,
        endpoint,
        wireless_ath12k::ce_hw::Chip::Qcn6432,
        false,
    )?;
    Ok((transport, endpoint, other))
}

#[test]
fn exact_wire_and_strict_reply_extent() -> Result<(), String> {
    let cookie = NonZeroU32::new(0x1234_abcd).ok_or("cookie")?;
    assert_eq!(
        echo::command(cookie),
        [0x01, 0xd0, 0x01, 0, 4, 0, 0x95, 0, 0xcd, 0xab, 0x34, 0x12]
    );
    let response = event(cookie.get());
    assert_eq!(check(echo::reply(&response))?, cookie.get());
    assert_eq!(check(echo::reply(&event(0)))?, 0);
    for extent in 0..response.len() {
        assert!(echo::reply(&response[..extent]).is_err());
    }
    assert_eq!(
        echo::reply(&calibration_fixture::REPORT),
        Err(echo::Error::Message)
    );
    assert_eq!(
        echo::reply(&echo::command(cookie)),
        Err(echo::Error::Record)
    );
    let mut duplicate = response.to_vec();
    duplicate.extend_from_slice(&response[4..]);
    assert_eq!(echo::reply(&duplicate), Err(echo::Error::Record));
    let mut wrong = response;
    wrong[4] = 0;
    assert!(echo::reply(&wrong).is_err());
    Ok(())
}

#[test]
fn replies_require_actual_publication_and_the_original_route() -> Result<(), String> {
    let (mut transport, endpoint, other) = acknowledged(BOOT)?;
    let initial = transport.available(endpoint);
    let frame = check(transport.prepare_echo())?;
    let ticket = frame.ticket();
    assert_eq!(ticket.boot(), BOOT);
    assert_eq!(ticket.endpoint(), endpoint);
    assert_eq!(&frame.bytes()[8..], &echo::command(ticket.cookie()));
    assert_eq!(transport.echo_state(ticket), State::Prepared);
    assert_eq!(
        transport.prepare_echo().err(),
        Some(Error::Echo(echo::Error::Busy))
    );
    assert_eq!(transport.available(endpoint), initial - 1);
    let reply = wmi_fixture::htc_event(endpoint, &event(ticket.cookie().get()))?;
    let unmatched = Inbound::Echo {
        receipt: None,
        poll_tx_pipe: 3,
    };
    assert_eq!(check(transport.receive(BOOT, 2, &reply, None))?, unmatched);
    assert_eq!(transport.echo_state(ticket), State::Prepared);
    assert!(!transport.echo_timeout_if_pending(ticket));
    assert_eq!(transport.take_echo_receipt(ticket), None);
    check(transport.published(frame.into_reservation(), None))?;
    assert_eq!(transport.echo_state(ticket), State::Awaiting);
    assert_eq!(transport.reserved(endpoint), 0);
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    let other_reply = wmi_fixture::htc_event(other, &event(ticket.cookie().get()))?;
    assert_eq!(
        transport.receive(BOOT, 2, &other_reply, None),
        Err(Error::InvalidService)
    );
    assert_eq!(
        transport.receive(OLD_BOOT, 2, &reply, None),
        Err(Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(BOOT, 1, &reply, None),
        Err(Error::WrongPipe)
    );
    let incorrect = wmi_fixture::htc_event(endpoint, &event(0))?;
    assert_eq!(
        check(transport.receive(BOOT, 2, &incorrect, None))?,
        unmatched
    );
    let bad = wmi_fixture::htc_event(endpoint, &echo::command(ticket.cookie()))?;
    assert_eq!(
        transport.receive(BOOT, 2, &bad, None),
        Err(Error::Echo(echo::Error::Record))
    );
    assert_eq!(transport.echo_state(ticket), State::Awaiting);
    let Inbound::Echo {
        receipt: Some(receipt),
        poll_tx_pipe: 3,
    } = check(transport.receive(BOOT, 2, &reply, None))?
    else {
        return Err("original reply was not retained".into());
    };
    assert_eq!(receipt.ticket(), ticket);
    assert_eq!(transport.echo_state(ticket), State::Received(receipt));
    assert!(!transport.echo_timeout_if_pending(ticket));
    assert_eq!(check(transport.receive(BOOT, 2, &reply, None))?, unmatched);
    assert_eq!(transport.echo_state(ticket), State::Received(receipt));
    // A competing request must not overwrite an uncollected reply.
    assert_eq!(
        transport.prepare_echo().err(),
        Some(Error::Echo(echo::Error::Busy))
    );
    assert_eq!(transport.take_echo_receipt(ticket), Some(receipt));
    assert_eq!(transport.take_echo_receipt(ticket), None);
    let next = check(transport.prepare_echo())?;
    assert_ne!(next.ticket().cookie(), ticket.cookie());
    assert_eq!(transport.take_echo_receipt(ticket), None);
    check(transport.cancel(next.into_reservation(), None))?;
    Ok(())
}

#[test]
fn cancel_timeout_and_new_boot_cannot_reuse_old_receipts() -> Result<(), String> {
    let (mut transport, endpoint, other) = acknowledged(BOOT)?;
    let initial = transport.available(endpoint);
    let first = check(transport.prepare_echo())?;
    let cancelled = first.ticket();
    check(transport.cancel(first.into_reservation(), None))?;
    assert_eq!(transport.echo_state(cancelled), State::Cancelled);
    assert_eq!(transport.available(endpoint), initial);
    let second = check(transport.prepare_echo())?;
    let expired = second.ticket();
    assert_ne!(expired.cookie(), cancelled.cookie());
    check(transport.published(second.into_reservation(), None))?;
    assert!(transport.echo_timeout_if_pending(expired));
    assert_eq!(transport.echo_state(expired), State::TimedOut);
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    let third = check(transport.prepare_echo())?;
    let current = third.ticket();
    assert_ne!(current.cookie(), expired.cookie());
    assert_ne!(current.cookie(), cancelled.cookie());
    check(transport.published(third.into_reservation(), None))?;
    let unmatched = Inbound::Echo {
        receipt: None,
        poll_tx_pipe: 3,
    };
    for old in [cancelled, expired] {
        let late = wmi_fixture::htc_event(endpoint, &event(old.cookie().get()))?;
        assert_eq!(check(transport.receive(BOOT, 2, &late, None))?, unmatched);
        assert_eq!(transport.echo_state(old), State::Unknown);
        assert!(!transport.echo_timeout_if_pending(old));
    }
    // Ordinary service publication remains available while echo awaits.
    let payload = [0x20, 0, 0, 0];
    let unrelated = check(transport.prepare(endpoint, &payload))?;
    check(transport.published(unrelated, None))?;
    assert_eq!(transport.echo_state(current), State::Awaiting);
    // Raw requests cannot create an untracked echo on any WMI endpoint.
    for eid in [endpoint, other] {
        assert_eq!(
            transport
                .prepare(eid, &echo::command(current.cookie()))
                .err(),
            Some(Error::ControlState)
        );
    }
    let reply = wmi_fixture::htc_event(endpoint, &event(current.cookie().get()))?;
    let Inbound::Echo {
        receipt: Some(receipt),
        ..
    } = check(transport.receive(BOOT, 2, &reply, None))?
    else {
        return Err("missing current receipt".into());
    };
    assert_eq!(receipt.ticket(), current);
    assert_eq!(transport.take_echo_receipt(expired), None);
    assert_eq!(transport.take_echo_receipt(current), Some(receipt));

    let (mut rebooted, new_endpoint, _) = acknowledged(OLD_BOOT)?;
    let new_frame = check(rebooted.prepare_echo())?;
    let new = new_frame.ticket();
    assert_eq!(new.cookie(), cancelled.cookie());
    assert_ne!(new, cancelled);
    check(rebooted.published(new_frame.into_reservation(), None))?;
    assert_eq!(rebooted.echo_state(cancelled), State::Unknown);
    assert!(!rebooted.echo_timeout_if_pending(cancelled));
    let new_reply = wmi_fixture::htc_event(new_endpoint, &event(new.cookie().get()))?;
    assert_eq!(
        rebooted.receive(BOOT, 2, &new_reply, None),
        Err(Error::WrongBoot)
    );
    assert_eq!(rebooted.echo_state(new), State::Awaiting);
    let Inbound::Echo {
        receipt: Some(receipt),
        ..
    } = check(rebooted.receive(OLD_BOOT, 2, &new_reply, None))?
    else {
        return Err("missing new boot receipt".into());
    };
    assert_eq!(receipt.ticket(), new);
    Ok(())
}

#[test]
fn reply_during_unrelated_control_response_wait() -> Result<(), String> {
    let (mut transport, endpoint, _) = acknowledged(BOOT)?;
    let echo = check(transport.prepare_echo())?;
    let ticket = echo.ticket();
    check(transport.published(echo.into_reservation(), None))?;
    let version = check(transport.prepare_htt_version(wireless_ath12k::htt::MetadataVersion::V2))?;
    let version_ticket = version.ticket();
    check(transport.published(version.into_reservation(), None))?;
    assert_eq!(transport.awaiting_control(), Some(version_ticket));
    let reply = wmi_fixture::htc_event(endpoint, &event(ticket.cookie().get()))?;
    let Inbound::Echo {
        receipt: Some(receipt),
        ..
    } = check(transport.receive(BOOT, 2, &reply, None))?
    else {
        return Err("missing concurrent reply".into());
    };
    assert_eq!(transport.echo_state(ticket), State::Received(receipt));
    assert_eq!(transport.awaiting_control(), Some(version_ticket));
    Ok(())
}
