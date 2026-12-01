// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    qmi::{self, Datagram, Header, Kind, MessageId},
    qmi_session::{Endpoint, Error, Identity, Session, Status},
    transport::BootIdentity,
};

const ORIGIN: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    endpoint: Endpoint { node: 1, port: 3 },
    incarnation: NonZeroU64::MIN,
};

const fn reply(header: Header) -> Datagram<'static> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            ..header
        },
        payload: &[2, 4, 0, 0, 0, 0, 0],
    }
}

#[test]
fn response_is_bound_to_connection_transaction_command_and_publication() -> Result<(), Error> {
    let mut session = Session::new(ORIGIN);
    let ticket = session.prepare(MessageId::HOST_CAPABILITY)?;
    let response = reply(ticket.header());
    assert_eq!(session.prepare(MessageId::RESPOND_MEMORY), Err(Error::Busy));
    assert_eq!(
        session.response(ORIGIN, response, |_| Ok(())),
        Err(Error::NotPublished)
    );
    session.publish(ticket)?;
    assert_eq!(session.publish(ticket), Err(Error::AlreadyPublished));
    assert_eq!(
        session.cancel_prepared(ticket),
        Err(Error::AlreadyPublished)
    );
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        session.response(stale, response, |_| Ok(())),
        Err(Error::WrongService)
    );
    let old = Datagram {
        header: Header {
            transaction: 7,
            ..response.header
        },
        ..response
    };
    assert_eq!(
        session.response(ORIGIN, old, |_| Ok(())),
        Err(Error::WrongTransaction)
    );
    let wrong = Datagram {
        header: Header {
            message: MessageId::RESPOND_MEMORY,
            ..response.header
        },
        ..response
    };
    assert_eq!(
        session.response(ORIGIN, wrong, |_| Ok(())),
        Err(Error::WrongMessage)
    );
    let indication = Datagram {
        header: Header {
            kind: Kind::Indication,
            message: MessageId::REQUEST_MEMORY,
            ..response.header
        },
        payload: &[],
    };
    assert_eq!(session.indication(ORIGIN, indication), Ok(indication));
    assert_eq!(
        session.response(ORIGIN, indication, |_| Ok(())),
        Err(Error::WrongKind)
    );
    assert_eq!(session.response(ORIGIN, response, |_| Ok(123)), Ok(123));
    assert_eq!(
        session.response(ORIGIN, response, |_| Ok(())),
        Err(Error::NoPending)
    );
    let second = session.prepare(MessageId::HOST_CAPABILITY)?;
    assert_ne!(ticket, second);
    session.publish(second)?;
    assert_eq!(
        session.response(ORIGIN, response, |_| Ok(())),
        Err(Error::WrongTransaction)
    );
    Ok(())
}

#[test]
fn malformed_correlated_response_faults_without_recycling() -> Result<(), Error> {
    let mut session = Session::new(ORIGIN);
    let ticket = session.prepare(MessageId::HOST_CAPABILITY)?;
    session.publish(ticket)?;
    assert_eq!(
        session.response(ORIGIN, reply(ticket.header()), |_| Err::<(), _>(
            qmi::Error::Truncated
        )),
        Err(Error::Wire(qmi::Error::Truncated))
    );
    assert_eq!(session.status(), Status::Faulted);
    assert_eq!(
        session.prepare(MessageId::RESPOND_MEMORY),
        Err(Error::Inactive(Status::Faulted))
    );
    assert_eq!(
        session.response(ORIGIN, reply(ticket.header()), |_| Ok(())),
        Err(Error::Inactive(Status::Faulted))
    );
    Ok(())
}

#[test]
fn uncertain_send_and_service_loss_reject_late_callbacks() -> Result<(), Error> {
    let mut session = Session::new(ORIGIN);
    let ticket = session.prepare(MessageId::RESPOND_MEMORY)?;
    assert_eq!(session.fault_published(ticket), Err(Error::NotPublished));
    session.publish(ticket)?;
    session.fault_published(ticket)?;
    assert_eq!(session.status(), Status::Faulted);
    let newer = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(session.service_lost(newer), Err(Error::WrongService));
    session.service_lost(ORIGIN)?;
    assert_eq!(session.status(), Status::Lost);
    assert_eq!(
        session.response(ORIGIN, reply(ticket.header()), |_| Ok(())),
        Err(Error::Inactive(Status::Lost))
    );
    let mut successor = Session::new(newer);
    let next = successor.prepare(MessageId::RESPOND_MEMORY)?;
    successor.publish(next)?;
    assert_eq!(
        successor.response(ORIGIN, reply(ticket.header()), |_| Ok(())),
        Err(Error::WrongService)
    );
    assert_eq!(
        successor.response(newer, reply(next.header()), |_| Ok(())),
        Ok(())
    );
    Ok(())
}

#[test]
fn transaction_namespace_is_exhausted_without_wrapping() -> Result<(), Error> {
    let mut session = Session::new(ORIGIN);
    for id in 0..=u16::MAX {
        let ticket = session.prepare(MessageId::HOST_CAPABILITY)?;
        assert_eq!(ticket.header().transaction, id);
        session.cancel_prepared(ticket)?;
    }
    assert_eq!(
        session.prepare(MessageId::HOST_CAPABILITY),
        Err(Error::Exhausted)
    );
    Ok(())
}
