// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_mt7925::{
    mcu::{Command, Error as WireError, Operation, Response},
    session::{Epoch, Error, Ingress, Reply, Session},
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
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(seq, 3)
        )?,
        Ingress::Unmatched
    );
    session.published(ticket)?;
    assert_eq!(session.cancel_unpublished(ticket), Err(Error::WrongTicket));
    let mut event = response(seq, 3);
    event[36] = 0x27;
    event[38] = 6;
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &event[..43]),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    let Ingress::Event(event) =
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &event)?
    else {
        return Err(Error::WrongTicket);
    };
    assert_eq!(event.id, 0x27);
    assert_eq!(event.payload.len(), 8);
    assert_eq!(
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(seq + 1, 3)
        )?,
        Ingress::Unmatched
    );
    assert_eq!(
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(seq, 4)
        )?,
        Ingress::Unmatched
    );
    assert_eq!(
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(seq, 3)[..51]
        ),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    assert_eq!(
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(seq, 3)
        )?,
        Ingress::Completed {
            ticket,
            response: Response::Status(0)
        }
    );
    assert_eq!(
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(seq, 3)
        )?,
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
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(1, 3)
        ),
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
        session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &response(1, 3)
        ),
        Err(Error::WrongEpoch)
    );
    assert_eq!(
        session.receive(next, wireless_mt7925::pci::RingKind::RxMcu, &response(1, 3))?,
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
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &packet)?,
        Ingress::Unmatched
    );
    packet[36] = 1;
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &packet)?,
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
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &short[..40]),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    short[38] = 4;
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &short),
        Err(Error::Wire(WireError::TruncatedResponse))
    );
    short[38] = 0;
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &short)?,
        Ingress::Completed {
            ticket,
            response: Response::PatchStatus(2)
        }
    );
    Ok(())
}

#[test]
fn ordered_result_requires_the_original_receive_stream() -> Result<(), Error> {
    use wireless_mt7925::pci::RingKind;
    let mut session = Session::new(EPOCH);
    let mut header = [0; 48];
    let ticket = session.prepare(CMD, Reply::UnifiedMcuResult, 4, &mut header)?;
    session.published(ticket)?;
    let seq = ticket.sequence().get();
    let mut legacy_collision = response(seq, 3);
    legacy_collision[38] = 0;
    assert_eq!(
        session.receive(EPOCH, RingKind::RxMcu, &legacy_collision)?,
        Ingress::Unmatched
    );
    assert!(!session.is_idle());
    assert_eq!(
        session.receive(EPOCH, RingKind::RxData, &response(seq, 4))?,
        Ingress::Unmatched
    );
    let mut event = response(seq, 3);
    event[36] = 0x0e;
    event[38] = 6;
    let Ingress::Event(event) = session.receive(EPOCH, RingKind::RxData, &event)? else {
        return Err(Error::WrongTicket);
    };
    assert_eq!(event.ring, RingKind::RxData);
    assert_eq!(
        session.receive(EPOCH, RingKind::RxData, &response(seq, 3)),
        Err(Error::WrongRing)
    );
    assert!(!session.is_idle());
    assert_eq!(
        session.receive(EPOCH, RingKind::TxMcu, &response(seq, 3)),
        Err(Error::WrongRing)
    );
    assert_eq!(
        session.receive(EPOCH, RingKind::RxMcu, &response(seq, 3))?,
        Ingress::Completed {
            ticket,
            response: Response::Status(0)
        }
    );
    let other = session.prepare(CMD, Reply::UnifiedResult, 0, &mut header)?;
    session.published(other)?;
    assert_eq!(
        session.receive(
            EPOCH,
            RingKind::RxData,
            &response(other.sequence().get(), 3)
        )?,
        Ingress::Completed {
            ticket: other,
            response: Response::Status(0)
        }
    );
    Ok(())
}

#[test]
fn hif_reserves_one_original_unsolicited_completion() -> Result<(), Error> {
    use wireless_mt7925::{hif, pci::RingKind};
    let mut session = Session::new(EPOCH);
    let mut header = [0; 48];
    let reply = Reply::UnsolicitedMcuEvent(hif::EVENT);
    let request = hif::request(hif::Interface::Pcie, true);
    for (command, policy, len) in [
        (hif::COMMAND, Reply::None, request.len()),
        (hif::COMMAND, Reply::Expected, request.len()),
        (hif::COMMAND, Reply::Event(hif::EVENT), request.len()),
        (hif::COMMAND, Reply::UnsolicitedMcuEvent(4), request.len()),
        (hif::COMMAND, reply, request.len() + 12),
        (
            Command::Unified {
                id: 7,
                operation: Operation::Query,
            },
            reply,
            request.len(),
        ),
    ] {
        assert_eq!(
            session.prepare(command, policy, len, &mut header),
            Err(Error::ReplyPolicy)
        );
        assert!(session.is_idle());
    }
    let ticket = session.prepare(hif::COMMAND, reply, request.len(), &mut header)?;
    assert_eq!(ticket.sequence().get(), 1);
    session.published(ticket)?;
    assert!(!session.is_idle());
    assert_eq!(
        session.prepare(CMD, Reply::None, 0, &mut header),
        Err(Error::Busy)
    );
    let mut frame = response(ticket.sequence().get(), 7);
    frame[36] = hif::EVENT;
    assert_eq!(
        session.receive(EPOCH, RingKind::RxMcu, &frame)?,
        Ingress::Unmatched
    );
    frame[38] = 6;
    assert!(matches!(
        session.receive(EPOCH, RingKind::RxMcu, &frame)?,
        Ingress::Event(_)
    ));
    // Routing the event is not the command-specific validation boundary.
    assert!(!session.is_idle());
    session.fail(ticket)?;
    assert_eq!(
        session.prepare(CMD, Reply::None, 0, &mut header),
        Err(Error::RecoveryRequired)
    );
    Ok(())
}
