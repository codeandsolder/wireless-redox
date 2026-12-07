// SPDX-License-Identifier: GPL-2.0-only
//! Drive provisioning against the actual transport lifecycle and credits.

use super::{PIPE, check, regulatory_fixture, vdev_response, vdev_runtime, with_peer_registry};
use wireless_ath12k::{
    data_vdev::{Action, Config, Error, Session},
    vdev::{Command, Phase},
    wmi::MessageId,
    wmi_vdev::{DataFormat, Kind, Parameter, Streams},
};

const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];

fn provision(
    transport: &mut wireless_ath12k::transport::Transport,
    endpoint: wireless_ath12k::htc::Endpoint,
    peers: &mut wireless_ath12k::peer::Registry<'_>,
    session: &Session,
    config: Config,
    kind: Kind,
) -> Result<(), String> {
    let target = session.target();
    let mut count = 0;
    loop {
        let snapshot = check(transport.vdev_snapshot(target))?;
        let action = check(session.next(&snapshot, false))?;
        let Action::Command(command) = action else {
            assert_eq!(action, Action::Configured);
            assert!(config.matches(&snapshot));
            assert_eq!(snapshot.state.phase, Phase::Created);
            assert!(transport.tx_config(target).is_err());
            break;
        };
        if let Command::Create(create) = command {
            assert_eq!(create.kind, kind);
            assert_eq!(create.address, ADDRESS);
            assert_eq!(create.streams_2g, Streams { tx: 2, rx: 1 });
            assert_eq!(create.streams_5g, Streams { tx: 4, rx: 3 });
        }
        // Failed publication cannot satisfy even one parameter.
        let pending = check(transport.prepare_vdev(command, Some(peers)))?;
        assert_eq!(
            check(session.next(&check(transport.vdev_snapshot(target))?, false))?,
            Action::Wait,
        );
        check(transport.cancel(pending.into_reservation(), Some(peers)))?;
        assert_eq!(
            check(session.next(&check(transport.vdev_snapshot(target))?, false))?,
            action,
        );
        let pending = check(transport.prepare_vdev(command, Some(peers)))?;
        let reservation = pending.into_reservation();
        let credits = reservation.credits();
        check(transport.published(reservation, Some(peers)))?;
        regulatory_fixture::credits(transport, endpoint, credits)?;
        count += 1;
        if count > 5 {
            return Err("unbounded provisioning".into());
        }
    }
    assert_eq!(count, 5);
    let snapshot = check(transport.vdev_snapshot(target))?;
    assert!(
        snapshot
            .parameters
            .contains(Parameter::TxEncap(DataFormat::Ethernet))
    );
    assert!(
        snapshot
            .parameters
            .contains(Parameter::RxDecap(DataFormat::NativeWifi))
    );
    assert!(snapshot.parameters.contains(Parameter::SpatialStreams(
        core::num::NonZeroU8::new(4).ok_or("nss")?
    )));
    assert!(
        snapshot
            .parameters
            .contains(Parameter::RtsThreshold(u32::MAX))
    );
    Ok(())
}

#[test]
fn provisioning_uses_committed_parameters_and_releases_only_after_delete() -> Result<(), String> {
    for kind in [Kind::Ap, Kind::Station] {
        with_peer_registry(|peers| {
            let (mut transport, endpoint) = vdev_runtime()?;
            let ready = transport.radio_ready().ok_or("radio")?;
            let config = check(Config::new(
                ready.plan(),
                kind,
                ADDRESS,
                DataFormat::Ethernet,
                u32::MAX,
            ))?;
            let target = check(transport.allocate_vdev())?;
            let mut session = check(Session::new(target, config))?;
            provision(&mut transport, endpoint, peers, &session, config, kind)?;
            super::publish_vdev_start(&mut transport, target, endpoint)?;
            let snapshot = check(transport.vdev_snapshot(target))?;
            assert_eq!(check(session.next(&snapshot, false))?, Action::Configured);
            session.close();
            assert_eq!(check(session.next(&snapshot, false))?, Action::Stop);
            assert_eq!(check(session.next(&snapshot, true))?, Action::Stop);
            let stop = check(transport.prepare_vdev(Command::Stop(target), Some(peers)))?;
            let reservation = stop.into_reservation();
            let credits = reservation.credits();
            check(transport.published(reservation, Some(peers)))?;
            regulatory_fixture::credits(&mut transport, endpoint, credits)?;
            let stopped = vdev_response(endpoint, MessageId::VDEV_STOPPED, 41, &[target.vdev])?;
            check(transport.receive(PIPE.boot, 2, &stopped, None))?;
            let snapshot = check(transport.vdev_snapshot(target))?;
            assert_eq!(check(session.next(&snapshot, false))?, Action::Drain);
            assert!(transport.release_vdev_drained(target, peers).is_err());
            let Action::Command(delete) = check(session.next(&snapshot, true))? else {
                return Err("drained deletion".into());
            };
            let pending = check(transport.prepare_vdev(delete, Some(peers)))?;
            check(transport.published(pending.into_reservation(), Some(peers)))?;
            assert!(transport.release_vdev_drained(target, peers).is_err());
            assert_eq!(
                check(session.next(&check(transport.vdev_snapshot(target))?, true))?,
                Action::Wait,
            );
            let event = vdev_response(endpoint, MessageId::VDEV_DELETED, 450, &[target.vdev])?;
            check(transport.receive(PIPE.boot, 2, &event, None))?;
            assert_eq!(
                check(session.next(&check(transport.vdev_snapshot(target))?, true))?,
                Action::Retire,
            );
            check(transport.release_vdev_drained(target, peers))?;
            let reused = check(transport.allocate_vdev())?;
            assert_eq!(reused.vdev, target.vdev);
            assert_ne!(reused, target);
            assert_eq!(
                session.next(&check(transport.vdev_snapshot(reused))?, true),
                Err(Error::Foreign)
            );
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn canceled_creation_can_retire_without_issuing_delete() -> Result<(), String> {
    with_peer_registry(|peers| {
        let (mut transport, _) = vdev_runtime()?;
        let ready = transport.radio_ready().ok_or("radio")?;
        assert_eq!(
            Config::new(
                ready.plan(),
                Kind::Monitor,
                ADDRESS,
                DataFormat::NativeWifi,
                100
            ),
            Err(Error::Configuration)
        );
        assert_eq!(
            Config::new(ready.plan(), Kind::Ap, ADDRESS, DataFormat::Raw, 100),
            Err(Error::Configuration)
        );
        let config = check(Config::new(
            ready.plan(),
            Kind::Ap,
            ADDRESS,
            DataFormat::NativeWifi,
            100,
        ))?;
        let target = check(transport.allocate_vdev())?;
        let mut session = check(Session::new(target, config))?;
        let Action::Command(create) =
            check(session.next(&check(transport.vdev_snapshot(target))?, false))?
        else {
            return Err("creation".into());
        };
        let pending = check(transport.prepare_vdev(create, Some(peers)))?;
        session.close();
        assert_eq!(
            check(session.next(&check(transport.vdev_snapshot(target))?, false))?,
            Action::Wait
        );
        check(transport.cancel(pending.into_reservation(), Some(peers)))?;
        assert_eq!(
            check(session.next(&check(transport.vdev_snapshot(target))?, false))?,
            Action::Retire
        );
        check(transport.release_vdev_drained(target, peers))?;
        Ok(())
    })
}
