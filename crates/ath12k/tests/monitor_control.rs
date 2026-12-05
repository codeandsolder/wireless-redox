// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    monitor_control::{Interface, InterfaceError},
    transport::{BootIdentity, Radio, VifTarget},
};

const FIRST: VifTarget = VifTarget {
    radio: Radio {
        boot: BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        firmware_pdev: 1,
    },
    vdev: 0,
    incarnation: NonZeroU64::MIN,
};
const NEXT: VifTarget = VifTarget {
    incarnation: NonZeroU64::MIN.saturating_add(1),
    ..FIRST
};
const OTHER_BOOT: VifTarget = VifTarget {
    radio: Radio {
        boot: BootIdentity {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..FIRST.radio.boot
        },
        ..FIRST.radio
    },
    ..FIRST
};

#[test]
fn administrative_stop_cannot_reopen_before_exact_retirement() -> Result<(), InterfaceError> {
    let mut interface = Interface::Down;
    interface.open()?;
    interface.binding(true)?;
    assert_eq!(interface, Interface::Active);
    interface.stop();
    assert_eq!(interface, Interface::Closing);
    assert_eq!(interface.binding(true), Err(InterfaceError::State));
    assert_eq!(interface.open(), Err(InterfaceError::Busy));
    interface.await_drain(FIRST)?;
    interface.stop();
    for wrong in [NEXT, OTHER_BOOT] {
        assert_eq!(interface.drained(wrong), Err(InterfaceError::State));
        assert_eq!(interface.retired(Some(wrong)), Err(InterfaceError::State));
        assert_eq!(interface, Interface::AwaitDrain(FIRST));
    }
    assert_eq!(interface.retired(None), Err(InterfaceError::State));
    assert_eq!(interface.open(), Err(InterfaceError::Busy));
    interface.drained(FIRST)?;
    assert_eq!(interface, Interface::Release(FIRST));
    assert_eq!(interface.retired(None), Err(InterfaceError::State));
    assert_eq!(interface.retired(Some(NEXT)), Err(InterfaceError::State));
    assert_eq!(interface.open(), Err(InterfaceError::Busy));
    interface.retired(Some(FIRST))?;
    interface.open()?;
    interface.binding(true)?;
    interface.stop();
    interface.await_drain(NEXT)?;
    assert_eq!(interface.drained(FIRST), Err(InterfaceError::State));
    interface.drained(NEXT)?;
    interface.retired(Some(NEXT))?;
    assert_eq!(interface, Interface::Down);
    Ok(())
}

#[test]
fn stop_before_worker_reservation_never_creates_a_firmware_session() -> Result<(), InterfaceError> {
    let mut interface = Interface::Down;
    interface.open()?;
    interface.stop();
    assert_eq!(interface.open(), Err(InterfaceError::Busy));
    assert_eq!(interface.binding(false), Err(InterfaceError::State));
    interface.retired(None)?;
    assert_eq!(interface, Interface::Down);
    interface.open()?;
    assert_eq!(interface, Interface::Opening);
    Ok(())
}

#[test]
fn lost_binding_updates_carrier_without_administrative_reopen() -> Result<(), InterfaceError> {
    let mut interface = Interface::Down;
    interface.open()?;
    interface.binding(true)?;
    interface.binding(false)?;
    assert_eq!(interface, Interface::Opening);
    assert_eq!(interface.open(), Err(InterfaceError::Busy));
    interface.binding(true)?;
    assert_eq!(interface, Interface::Active);
    interface.stop();
    assert_eq!(interface.binding(false), Err(InterfaceError::State));
    Ok(())
}

#[test]
fn fault_and_remove_are_terminal_until_original_owner_retires() {
    for original in [
        Interface::Down,
        Interface::Opening,
        Interface::Active,
        Interface::Closing,
        Interface::AwaitDrain(FIRST),
        Interface::Release(FIRST),
    ] {
        let mut interface = original;
        interface.fail();
        interface.stop();
        assert_eq!(interface, Interface::Failed);
        assert_eq!(interface.open(), Err(InterfaceError::Busy));
        assert_eq!(interface.binding(true), Err(InterfaceError::State));
        assert_eq!(interface.drained(FIRST), Err(InterfaceError::State));
        assert_eq!(interface.retired(Some(FIRST)), Err(InterfaceError::State));
        interface.remove();
        interface.stop();
        assert_eq!(interface, Interface::Removed);
        assert_eq!(interface.open(), Err(InterfaceError::Busy));
        assert_eq!(interface.retired(None), Err(InterfaceError::State));
    }
}
