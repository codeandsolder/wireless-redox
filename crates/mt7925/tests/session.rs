// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    mcu::{Command, Error as WireError, Operation, Response},
    session::{CommandAdmission, Epoch, Error, Ingress, Reply, Session},
};

const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const CMD: Command = Command::Unified {
    id: 3,
    operation: Operation::Set,
};

const fn response(sequence: u8, cid: u8) -> [u8; 52] {
    let mut packet = [0; 52];
    packet[36] = 1;
    packet[37] = sequence;
    packet[38] = 2;
    packet[44] = cid;
    packet
}

#[test]
fn publication_and_event_routing() -> Result<(), Error> {
    let mut session = Session::new(EPOCH);
    let mut header = [0xff; 48];
    assert_eq!(
        session.prepare(CMD, Reply::Expected, 0, &mut header[..47]),
        Err(Error::Wire(WireError::BufferTooShort))
    );
    assert_eq!(header, [0xff; 48]);
    let ticket = session.prepare(CMD, Reply::Expected, 0, &mut header)?;
    assert_eq!(ticket.sequence().get(), 1);
    let seq = ticket.sequence().get();
    assert_eq!(
        session.prepare(CMD, Reply::Expected, 0, &mut header),
        Err(Error::Busy)
    );
    assert_eq!(
        session.receive(EPOCH, &response(seq, 3))?,
        Ingress::Unmatched
    );
    session.published(ticket)?;
    assert_eq!(session.cancel_unpublished(ticket), Err(Error::WrongTicket));
    let mut event = response(seq, 3);
    event[36] = 0x27;
    event[38] = 6;
    assert_eq!(
        session.receive(EPOCH, &event[..43]),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    let Ingress::Event(event) = session.receive(EPOCH, &event)? else {
        return Err(Error::WrongTicket);
    };
    assert_eq!(event.id, 0x27);
    assert_eq!(event.payload.len(), 8);
    assert_eq!(
        session.receive(EPOCH, &response(seq + 1, 3))?,
        Ingress::Unmatched
    );
    assert_eq!(
        session.receive(EPOCH, &response(seq, 4))?,
        Ingress::Unmatched
    );
    assert_eq!(
        session.receive(EPOCH, &response(seq, 3)[..51]),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    assert_eq!(
        session.receive(EPOCH, &response(seq, 3))?,
        Ingress::Completed {
            ticket,
            response: Response::Status(0)
        }
    );
    assert_eq!(
        session.receive(EPOCH, &response(seq, 3))?,
        Ingress::Unmatched
    );
    assert_eq!(session.fail(ticket), Err(Error::WrongTicket));
    Ok(())
}

#[test]
fn reset_fence_and_stale_tickets() -> Result<(), Error> {
    let mut session = Session::new(EPOCH);
    let mut header = [0; 48];
    let ticket = session.prepare(CMD, Reply::Expected, 0, &mut header)?;
    session.published(ticket)?;
    session.fail(ticket)?;
    assert_eq!(
        session.prepare(CMD, Reply::Expected, 0, &mut header),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(
        session.receive(EPOCH, &response(1, 3)),
        Err(Error::RecoveryRequired)
    );
    assert_eq!(session.restart_after_fence(EPOCH), Err(Error::WrongEpoch));
    let next = Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    };
    let other = Epoch {
        device: next.generation,
        ..next
    };
    assert_eq!(session.restart_after_fence(other), Err(Error::WrongEpoch));
    session.restart_after_fence(next)?;
    let new = session.prepare(CMD, Reply::Expected, 0, &mut header)?;
    assert_eq!(new.sequence(), ticket.sequence());
    assert_ne!(new, ticket);
    assert_eq!(session.published(ticket), Err(Error::WrongTicket));
    session.published(new)?;
    assert_eq!(
        session.receive(EPOCH, &response(1, 3)),
        Err(Error::WrongEpoch)
    );
    assert_eq!(
        session.receive(next, &response(1, 3))?,
        Ingress::Completed {
            ticket: new,
            response: Response::Status(0)
        }
    );
    Ok(())
}

#[test]
fn cancellation_scatter_and_wrap() -> Result<(), Error> {
    let mut session = Session::new(EPOCH);
    assert_eq!(
        session.prepare(Command::FirmwareScatter, Reply::Expected, 10, &mut []),
        Err(Error::ScatterReply)
    );
    let mut header = [0; 48];
    let first = session.prepare(CMD, Reply::Expected, 0, &mut header)?;
    session.cancel_unpublished(first)?;
    for seq in 2..=15 {
        let ticket = session.prepare(Command::FirmwareScatter, Reply::None, 1024, &mut [])?;
        assert_eq!(ticket.sequence().get(), seq);
        session.published(ticket)?;
    }
    let next = session.prepare(CMD, Reply::Expected, 0, &mut header)?;
    assert_eq!(next.sequence(), first.sequence());
    assert_ne!(next, first);
    assert_eq!(session.cancel_unpublished(first), Err(Error::WrongTicket));
    session.fail(next)?;
    assert_eq!(session.published(next), Err(Error::WrongTicket));
    Ok(())
}

#[test]
fn explicit_event_match_and_short_patch() -> Result<(), Error> {
    use wireless_mt7925::mcu::{Destination, LegacyKind};
    let mut session = Session::new(EPOCH);
    let mut header = [0; 64];
    let ticket = session.prepare(CMD, Reply::Event(1), 0, &mut header)?;
    session.published(ticket)?;
    let mut packet = response(ticket.sequence().get(), 3);
    packet[36] = 2;
    assert_eq!(session.receive(EPOCH, &packet)?, Ingress::Unmatched);
    packet[36] = 1;
    assert_eq!(
        session.receive(EPOCH, &packet)?,
        Ingress::Completed {
            ticket,
            response: Response::Status(0)
        }
    );
    let patch = Command::Legacy {
        id: 0x10,
        kind: LegacyKind::Basic,
        destination: Destination::Network,
    };
    let ticket = session.prepare(patch, Reply::Expected, 4, &mut header)?;
    session.published(ticket)?;
    let mut short = [0; 41];
    short[37] = ticket.sequence().get();
    short[40] = 2;
    assert_eq!(
        session.receive(EPOCH, &short[..40]),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    short[38] = 4;
    assert_eq!(
        session.receive(EPOCH, &short),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    short[38] = 0;
    assert_eq!(
        session.receive(EPOCH, &short)?,
        Ingress::Completed {
            ticket,
            response: Response::PatchStatus(2)
        }
    );
    Ok(())
}

#[test]
fn ftm_excludes_ordinary_commands_and_hif_until_exact_release() -> Result<(), Error> {
    let mut gate = CommandAdmission::new(EPOCH);
    let first = gate.reserve_ftm(EPOCH, NonZeroU64::MIN)?;
    assert!(!gate.ordinary());
    assert!(!gate.suspended());
    assert!(gate.ftm_current(first));
    assert!(!gate.tx_allowed(None));
    assert!(gate.tx_allowed(Some(first)));
    assert_eq!(gate.suspend(), Err(Error::Busy));
    assert_eq!(gate.resume(), Err(Error::WrongTicket));
    assert_eq!(gate.reserve_ftm(EPOCH, NonZeroU64::MIN), Err(Error::Busy));
    gate.release_ftm(first)?;
    assert!(gate.ordinary());
    assert!(!gate.ftm_current(first));
    assert_eq!(
        gate.reserve_ftm(EPOCH, NonZeroU64::MIN),
        Err(Error::WrongTicket)
    );

    gate.suspend()?;
    assert!(!gate.ordinary());
    assert!(gate.suspended());
    assert!(!gate.tx_allowed(None));
    assert!(!gate.tx_allowed(Some(first)));
    assert_eq!(gate.release_ftm(first), Err(Error::WrongTicket));
    assert_eq!(gate.reserve_ftm(EPOCH, NonZeroU64::MAX), Err(Error::Busy));
    gate.resume()?;
    let second = gate.reserve_ftm(EPOCH, NonZeroU64::MAX)?;
    assert_eq!(gate.release_ftm(first), Err(Error::WrongTicket));
    assert!(gate.ftm_current(second));
    assert!(gate.tx_allowed(Some(second)));
    assert!(!gate.tx_allowed(Some(first)));
    gate.release_ftm(second)?;
    assert!(gate.ordinary());
    Ok(())
}

#[test]
fn terminal_close_and_boot_identity_prevent_reopening() -> Result<(), Error> {
    let other = Epoch {
        generation: NonZeroU64::MAX,
        ..EPOCH
    };
    let mut gate = CommandAdmission::new(EPOCH);
    assert_eq!(
        gate.reserve_ftm(other, NonZeroU64::MIN),
        Err(Error::WrongEpoch)
    );
    let ticket = gate.reserve_ftm(EPOCH, NonZeroU64::MIN)?;
    gate.close();
    assert!(!gate.ordinary());
    assert!(!gate.ftm_current(ticket));
    assert!(!gate.tx_allowed(None));
    assert!(!gate.tx_allowed(Some(ticket)));
    assert_eq!(gate.release_ftm(ticket), Err(Error::WrongTicket));
    assert_eq!(gate.resume(), Err(Error::WrongTicket));
    assert_eq!(gate.reserve_ftm(EPOCH, NonZeroU64::MAX), Err(Error::Busy));

    let mut next = CommandAdmission::new(other);
    let fresh = next.reserve_ftm(other, NonZeroU64::MIN)?;
    assert_eq!(next.release_ftm(ticket), Err(Error::WrongTicket));
    assert!(next.ftm_current(fresh));
    next.release_ftm(fresh)?;
    next.suspend()?;
    next.close();
    assert_eq!(next.resume(), Err(Error::WrongTicket));
    assert!(!next.ordinary());
    Ok(())
}
