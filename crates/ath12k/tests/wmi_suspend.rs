// SPDX-License-Identifier: GPL-2.0-only
//! Original WMI suspend and unsequenced HTC control notification ownership.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    htc::{Control, Endpoint, Ready, Service},
    transport::{BootIdentity, ControlPhase, Error, Inbound, Transport, TransportSlot},
};

#[expect(dead_code, reason = "reuse actual acknowledged firmware boot fixture")]
#[path = "support/calibration.rs"]
mod calibration_fixture;
#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(dead_code, reason = "reuse actual discovery and INIT fixtures")]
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
const ACK: [u8; 12] = [0, 0, 4, 0, 0, 0, 0, 0, 6, 0, 0, 0];
const NACK: [u8; 12] = [0, 0, 4, 0, 0, 0, 0, 0, 7, 0, 0, 0];
const WAKE: [u8; 12] = [0, 0, 4, 0, 0, 0, 0, 0, 8, 0, 0, 0];
// Pinned ath12k WMI fixed command header, PDEV 1 and disable-interrupt
// suspend option. Independently recovered firmware dispatcher uses both.
const SUSPEND: [u8; 16] = [1, 0x10, 1, 0, 8, 0, 0x73, 0, 1, 0, 0, 0, 1, 0, 0, 0];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn ready_pdev(chip: Chip, pdev: u16) -> Result<(Transport, Endpoint), String> {
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        BOOT,
        Ready {
            credits: 128,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        1,
        htc_fixture::configuration(3),
    ))?;
    let endpoint = check(htc_fixture::install(transport, BOOT, Service::WMI, 1, 2048))?;
    check(htc_fixture::finish(transport, BOOT))?;
    assert_eq!(
        transport.prepare_pdev_suspend().err(),
        Some(Error::RadioNotReady)
    );
    calibration_fixture::acknowledge_pdev(transport, BOOT, endpoint, chip, false, pdev)?;
    Ok((slot.into_transport().ok_or("active transport")?, endpoint))
}

fn ready(chip: Chip) -> Result<(Transport, Endpoint), String> {
    ready_pdev(chip, 1)
}

#[test]
fn suspend_rejects_nonlocal_or_unsupported_pdev_selector() -> Result<(), String> {
    // The deployed dispatch accepts only 0 (broadcast) and 1 (local).
    let (mut transport, _) = ready_pdev(Chip::Ipq5332, 42)?;
    assert_eq!(
        transport.prepare_pdev_suspend().err(),
        Some(Error::WrongRadioPlan)
    );
    Ok(())
}

#[test]
fn suspend_requires_publication_and_keeps_command_lane_closed_after_ack() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let (mut transport, endpoint) = ready(chip)?;
        let initial = transport.available(endpoint);
        // No arbitrary WMI suspend/resume publication or concurrent reservation.
        assert_eq!(
            transport.prepare(endpoint, &SUSPEND).err(),
            Some(Error::ControlState)
        );
        assert_eq!(
            transport.prepare(endpoint, &[2, 0x10, 1, 0]).err(),
            Some(Error::ControlState)
        );
        let outstanding = check(transport.prepare_echo())?;
        assert_eq!(
            transport.prepare_pdev_suspend().err(),
            Some(Error::ControlState)
        );
        check(transport.cancel(outstanding.into_reservation(), None))?;
        let frame = check(transport.prepare_pdev_suspend())?;
        let ticket = frame.ticket();
        assert_eq!(&frame.bytes()[8..], &SUSPEND);
        assert_eq!(transport.available(endpoint), initial - 1);
        assert_eq!(transport.control_phase(), ControlPhase::Prepared);
        assert!(!transport.suspend_acknowledged(ticket));
        assert!(transport.awaiting_control().is_none());
        assert!(transport.prepare_echo().is_err());
        assert!(transport.timeout(ticket).is_err());
        // A service event received after terminal admission closes cannot
        // enter an upper protocol owner, even while the command is reserved.
        let ordinary = wmi_fixture::htc_event(endpoint, &calibration_fixture::REPORT)?;
        assert_eq!(
            check(transport.receive(BOOT, 2, &ordinary, None))?,
            Inbound::Discard
        );
        check(transport.published(frame.into_reservation(), None))?;
        assert_eq!(
            check(transport.receive(BOOT, 2, &ordinary, None))?,
            Inbound::Discard
        );
        assert_eq!(transport.awaiting_control(), Some(ticket));
        assert_eq!(transport.reserved(endpoint), 0);
        assert_eq!(
            transport.receive(OLD_BOOT, 1, &ACK, None),
            Err(Error::WrongBoot)
        );
        assert_eq!(
            transport.receive(BOOT, 2, &ACK, None),
            Err(Error::WrongPipe)
        );
        assert!(!transport.suspend_acknowledged(ticket));
        assert_eq!(
            check(transport.receive(BOOT, 1, &ACK, None))?,
            Inbound::Control(Control::SuspendAck)
        );
        assert_eq!(transport.control_phase(), ControlPhase::Suspended);
        assert!(transport.suspend_acknowledged(ticket));
        assert_eq!(
            check(transport.receive(BOOT, 2, &ordinary, None))?,
            Inbound::Discard
        );
        assert!(transport.awaiting_control().is_none());
        assert!(transport.timeout(ticket).is_err());
        assert!(transport.radio_ready().is_none());
        assert!(transport.prepare_pdev_suspend().is_err());
        assert!(transport.prepare(endpoint, &[0; 4]).is_err());
        assert!(transport.prepare_echo().is_err());
        assert_eq!(
            check(transport.receive(BOOT, 1, &WAKE, None))?,
            Inbound::Control(Control::Wakeup)
        );
        assert!(!transport.suspend_acknowledged(ticket));
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    }
    Ok(())
}

#[test]
fn cancellation_before_publication_is_retryable_but_premature_ack_is_not() -> Result<(), String> {
    let (mut transport, endpoint) = ready(Chip::Ipq5332)?;
    let initial = transport.available(endpoint);
    let first = check(transport.prepare_pdev_suspend())?;
    let cancelled = first.ticket();
    check(transport.cancel(first.into_reservation(), None))?;
    assert_eq!(transport.available(endpoint), initial);
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    let second = check(transport.prepare_pdev_suspend())?;
    let current = second.ticket();
    assert_ne!(cancelled, current);
    assert_eq!(
        transport.receive(BOOT, 1, &ACK, None),
        Err(Error::ControlState)
    );
    assert!(!transport.suspend_acknowledged(current));
    assert_eq!(transport.control_phase(), ControlPhase::Faulted);
    check(transport.cancel(second.into_reservation(), None))?;
    assert_eq!(transport.available(endpoint), initial);
    assert!(transport.prepare_pdev_suspend().is_err());
    Ok(())
}

#[test]
fn nack_timeout_malformed_or_duplicate_ack_never_authorizes_reuse() -> Result<(), String> {
    for action in 0..4 {
        let (mut transport, _) = ready(Chip::Qcn6432)?;
        let frame = check(transport.prepare_pdev_suspend())?;
        let ticket = frame.ticket();
        check(transport.published(frame.into_reservation(), None))?;
        match action {
            0 => assert_eq!(
                check(transport.receive(BOOT, 1, &NACK, None))?,
                Inbound::Control(Control::SuspendNack)
            ),
            1 => {
                check(transport.timeout(ticket))?;
                assert!(transport.receive(BOOT, 1, &ACK, None).is_err());
            }
            2 => {
                let mut malformed = ACK.to_vec();
                malformed[2] = 5;
                malformed.push(0);
                assert!(transport.receive(BOOT, 1, &malformed, None).is_err());
            }
            _ => {
                check(transport.receive(BOOT, 1, &ACK, None))?;
                assert!(transport.suspend_acknowledged(ticket));
                assert!(transport.receive(BOOT, 1, &ACK, None).is_err());
            }
        }
        assert!(!transport.suspend_acknowledged(ticket));
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
        assert!(transport.prepare_pdev_suspend().is_err());
    }
    Ok(())
}

#[test]
fn damaged_original_control_notification_invalidates_every_suspend_phase() -> Result<(), String> {
    // Truncated control body, truncated HTC envelope, and an ACK with
    // an invalid trailer length on the original control CE.
    for damaged in [
        &[0, 0, 2, 0, 0, 0, 0, 0, 8, 0][..],
        &ACK[..10],
        &[0, 2, 4, 0, 5, 0, 0, 0, 6, 0, 0, 0][..],
    ] {
        for phase in [
            ControlPhase::Prepared,
            ControlPhase::Awaiting,
            ControlPhase::Suspended,
        ] {
            let (mut transport, _) = ready(Chip::Ipq5332)?;
            let frame = check(transport.prepare_pdev_suspend())?;
            let ticket = frame.ticket();
            let reservation = if phase == ControlPhase::Prepared {
                Some(frame.into_reservation())
            } else {
                check(transport.published(frame.into_reservation(), None))?;
                None
            };
            if phase == ControlPhase::Suspended {
                check(transport.receive(BOOT, 1, &ACK, None))?;
                assert!(transport.suspend_acknowledged(ticket));
            }
            assert_eq!(transport.control_phase(), phase);
            // Foreign traffic must not invalidate this owner's receipt.
            assert_eq!(
                transport.receive(OLD_BOOT, 1, damaged, None),
                Err(Error::WrongBoot)
            );
            assert_eq!(transport.control_phase(), phase);
            assert!(transport.receive(BOOT, 2, damaged, None).is_err());
            assert_eq!(transport.control_phase(), phase);
            assert!(transport.receive(BOOT, 1, damaged, None).is_err());
            assert_eq!(transport.control_phase(), ControlPhase::Faulted);
            assert!(!transport.suspend_acknowledged(ticket));
            assert!(transport.receive(BOOT, 1, &ACK, None).is_err());
            if let Some(reservation) = reservation {
                check(transport.cancel(reservation, None))?;
            }
            assert!(transport.prepare_pdev_suspend().is_err());
        }
    }
    Ok(())
}
