// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use wireless_ath12k::{
    htc::{Endpoint, Ready, Service, Trailer},
    transport::{BootIdentity, ControlPhase, Error, TransportSlot},
};

#[path = "support/htc.rs"]
mod fixture;

use fixture::{configuration, finish, install, response};

const READY: Ready = Ready {
    credits: 128,
    credit_size: 512,
    max_endpoints: 9,
    extended: None,
};

fn boot(device: u64, generation: u64) -> Result<BootIdentity, Error> {
    Ok(BootIdentity {
        device: NonZeroU64::new(device).ok_or(Error::InvalidReady)?,
        generation: NonZeroU64::new(generation).ok_or(Error::InvalidReady)?,
    })
}

#[test]
fn credit_allocation_and_endpoint_admission() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    for count in 1..=3 {
        let mut transport_slot = TransportSlot::EMPTY;
        let transport = transport_slot.configure(identity, READY, count, configuration(3))?;
        assert_eq!(
            transport
                .binding(Endpoint::CONTROL)
                .map(|binding| binding.service),
            Some(Service::CONTROL)
        );
        let services = [Service::WMI, Service::WMI_MAC1, Service::WMI_MAC2];
        for (index, service) in services.into_iter().enumerate() {
            if index >= usize::from(count) {
                assert_eq!(
                    transport.prepare_connect(service).err(),
                    Some(Error::InvalidService)
                );
                continue;
            }
            let request = transport.prepare_connect(service)?;
            assert_eq!(
                u16::from_le_bytes([request.bytes()[12], request.bytes()[13]]),
                (128 / u16::from(count)) << 8
            );
            transport
                .cancel(request.into_reservation(), None)
                .map_err(|failure| failure.reason)?;
            let eid = u8::try_from(index + 1).map_err(|_| Error::InvalidReady)?;
            let endpoint = install(transport, identity, service, eid, 1536)?;
            assert_eq!(transport.available(endpoint), 128 / u32::from(count));
            assert_eq!(
                transport.prepare_connect(service).err(),
                Some(Error::ServiceAlreadyBound)
            );
        }
        let htt = transport.prepare_connect(Service::HTT)?;
        assert_eq!(&htt.bytes()[12..14], &[8, 0]);
        transport
            .cancel(htt.into_reservation(), None)
            .map_err(|failure| failure.reason)?;
        assert_eq!(
            transport.prepare_connect(Service(0)).err(),
            Some(Error::InvalidService)
        );
        assert_eq!(
            transport.prepare_connect(Service::CONTROL).err(),
            Some(Error::InvalidService)
        );
        finish(transport, identity)?;
        assert_eq!(transport.control_phase(), ControlPhase::Running);
    }
    let mut invalid_slot = TransportSlot::EMPTY;
    assert!(matches!(
        invalid_slot.configure(boot(1, 1)?, READY, 0, configuration(3)),
        Err(Error::InvalidWmiCount)
    ));
    assert!(matches!(
        invalid_slot.configure(boot(1, 1)?, READY, 4, configuration(3)),
        Err(Error::InvalidWmiCount)
    ));
    assert!(matches!(
        invalid_slot.configure(
            boot(1, 1)?,
            Ready {
                credits: 256,
                ..READY
            },
            1,
            configuration(3)
        ),
        Err(Error::CreditAllocationOverflow)
    ));
    assert!(matches!(
        invalid_slot.configure(
            boot(1, 1)?,
            Ready {
                credit_size: 0,
                ..READY
            },
            1,
            configuration(3)
        ),
        Err(Error::InvalidReady)
    ));
    Ok(())
}

#[test]
fn prepare_publish_cancel_and_reports() -> Result<(), Error> {
    let ready = Ready {
        credits: 3,
        ..READY
    };
    let mut transport_slot = TransportSlot::EMPTY;
    let transport = transport_slot.configure(boot(1, 1)?, ready, 1, configuration(3))?;
    let endpoint = install(transport, boot(1, 1)?, Service::WMI, 1, 2048)?;
    finish(transport, boot(1, 1)?)?;
    let first = transport.prepare(endpoint, &[0; 504])?;
    let second = transport.prepare(endpoint, &[0; 505])?;
    assert_eq!(first.credits(), 1);
    assert_eq!(second.credits(), 2);
    assert_eq!(first.header().control, [0, 0]);
    assert_eq!(second.header().control, [0, 1]);
    assert_eq!(transport.available(endpoint), 0);
    assert_eq!(transport.reserved(endpoint), 3);
    assert_eq!(
        transport.prepare(endpoint, &[0; 1]).err(),
        Some(Error::NoCredits {
            required: 1,
            available: 0
        })
    );
    // A credit report can arrive while a different packet is being staged.
    let bytes = [1, 4, 0, 0, 1, 4, 0, 0];
    transport.apply_credits(Trailer::parse(&bytes)?)?;
    assert_eq!(transport.available(endpoint), 4);
    transport
        .published(first, None)
        .map_err(|error| error.reason)?;
    assert_eq!(transport.available(endpoint), 4);
    assert_eq!(transport.reserved(endpoint), 2);
    transport
        .cancel(second, None)
        .map_err(|error| error.reason)?;
    assert_eq!(transport.available(endpoint), 6);
    assert_eq!(transport.reserved(endpoint), 0);
    let next = transport.prepare(endpoint, &[0; 2048])?;
    assert_eq!(next.credits(), 5);
    assert_eq!(next.header().control, [0, 2]);
    transport.cancel(next, None).map_err(|error| error.reason)?;
    assert_eq!(
        transport.prepare(endpoint, &[0; 2049]).err(),
        Some(Error::MessageTooLong)
    );
    assert_eq!(transport.available(endpoint), 6);
    Ok(())
}

#[test]
fn no_flow_and_sequence_wrap() -> Result<(), Error> {
    let mut transport_slot = TransportSlot::EMPTY;
    let transport = transport_slot.configure(boot(1, 1)?, READY, 1, configuration(3))?;
    let endpoint = install(transport, boot(1, 1)?, Service::HTT, 8, u16::MAX)?;
    finish(transport, boot(1, 1)?)?;
    assert_eq!(transport.available(endpoint), 0);
    for sequence in 0u8..=u8::MAX {
        let prepared = transport.prepare(endpoint, &[0x10; 4088])?;
        assert_eq!(prepared.credits(), 0);
        assert_eq!(prepared.header().flags, 0);
        assert_eq!(prepared.header().control, [0, sequence]);
        transport
            .published(prepared, None)
            .map_err(|error| error.reason)?;
    }
    let prepared = transport.prepare(endpoint, &[0; 0])?;
    assert_eq!(prepared.header().control, [0, 0]);
    transport
        .cancel(prepared, None)
        .map_err(|error| error.reason)?;
    assert_eq!(
        transport.prepare(endpoint, &[0x10; 4089]).err(),
        Some(Error::Wire(wireless_ath12k::htc::Error::FrameTooLong))
    );
    assert_eq!(
        transport.prepare(Endpoint::CONTROL, &[0; 257]).err(),
        Some(Error::ControlState)
    );
    assert_eq!(
        transport
            .prepare(Endpoint::new(5).ok_or(Error::UnboundEndpoint)?, &[])
            .err(),
        Some(Error::UnboundEndpoint)
    );
    Ok(())
}

#[test]
fn wrong_boot_or_device_cannot_retire_a_reservation() -> Result<(), Error> {
    let mut original_slot = TransportSlot::EMPTY;
    let original = original_slot.configure(boot(1, 1)?, READY, 1, configuration(3))?;
    let endpoint = install(original, boot(1, 1)?, Service::WMI, 1, 1536)?;
    finish(original, boot(1, 1)?)?;
    let token = original.prepare(endpoint, &[0; 512])?;
    let mut other_slot = TransportSlot::EMPTY;
    let other = other_slot.configure(boot(2, 1)?, READY, 1, configuration(3))?;
    let mut next_slot = TransportSlot::EMPTY;
    let next = next_slot.configure(boot(1, 2)?, READY, 1, configuration(3))?;
    install(other, boot(2, 1)?, Service::WMI, 1, 1536)?;
    finish(other, boot(2, 1)?)?;
    install(next, boot(1, 2)?, Service::WMI, 1, 1536)?;
    finish(next, boot(1, 2)?)?;
    let error = other
        .cancel(token, None)
        .err()
        .ok_or(Error::InvalidReservation)?;
    assert_eq!(error.reason, Error::WrongBoot);
    let error = next
        .published(error.reservation, None)
        .err()
        .ok_or(Error::InvalidReservation)?;
    assert_eq!(error.reason, Error::WrongBoot);
    assert_eq!(other.available(endpoint), 128);
    assert_eq!(next.available(endpoint), 128);
    assert_eq!(original.reserved(endpoint), 2);
    original
        .cancel(error.reservation, None)
        .map_err(|error| error.reason)?;
    assert_eq!(original.available(endpoint), 128);
    assert_eq!(original.reserved(endpoint), 0);
    Ok(())
}

#[test]
fn control_publication_orders_connections_and_setup() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let mut transport_slot = TransportSlot::EMPTY;
    let transport = transport_slot.configure(identity, READY, 1, configuration(3))?;
    assert_eq!(transport.next_required_service(), Some(Service::HTT));
    assert_eq!(transport.prepare_setup().err(), Some(Error::MissingService));
    let prepared = transport.prepare_connect(Service::HTT)?;
    let first = prepared.ticket();
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert_eq!(
        transport.prepare_connect(Service::WMI).err(),
        Some(Error::ControlState)
    );
    assert_eq!(transport.timeout(first), Err(Error::ControlState));
    transport
        .cancel(prepared.into_reservation(), None)
        .map_err(|failure| failure.reason)?;
    let prepared = transport.prepare_connect(Service::HTT)?;
    let second = prepared.ticket();
    assert_ne!(first, second);
    transport
        .published(prepared.into_reservation(), None)
        .map_err(|failure| failure.reason)?;
    assert_eq!(transport.control_phase(), ControlPhase::Awaiting);
    assert_eq!(transport.timeout(first), Err(Error::ControlState));
    assert_eq!(
        transport.receive(boot(1, 2)?, 1, &response(Service::HTT, 8, 256), None),
        Err(Error::WrongBoot)
    );
    assert_eq!(
        transport.receive(identity, 2, &response(Service::HTT, 8, 256), None),
        Err(Error::WrongPipe)
    );
    let endpoint = Endpoint::new(8).ok_or(Error::UnboundEndpoint)?;
    assert!(transport.binding(endpoint).is_none());
    assert_eq!(
        transport.receive(identity, 1, &response(Service::HTT, 8, 256), None)?,
        wireless_ath12k::transport::Inbound::Connected {
            endpoint,
            service: Service::HTT
        }
    );
    assert_eq!(
        transport.binding(endpoint).map(|binding| binding.tx_pipe),
        Some(4)
    );
    assert_eq!(
        transport.prepare(endpoint, &[0; 4]).err(),
        Some(Error::ControlState)
    );
    assert_eq!(transport.next_required_service(), Some(Service::WMI));
    install(transport, identity, Service::WMI, 1, 1536)?;
    assert_eq!(transport.next_required_service(), None);
    let setup = transport.prepare_setup()?;
    assert_eq!(&setup.bytes()[8..], &wireless_ath12k::htc::SETUP_COMPLETE);
    assert_eq!(
        transport.prepare(endpoint, &[0; 4]).err(),
        Some(Error::ControlState)
    );
    transport
        .published(setup.into_reservation(), None)
        .map_err(|failure| failure.reason)?;
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    let packet = transport.prepare(endpoint, &[0x10; 4])?;
    transport
        .cancel(packet, None)
        .map_err(|failure| failure.reason)?;
    assert_eq!(transport.prepare_setup().err(), Some(Error::ControlState));
    Ok(())
}

#[test]
fn control_timeout_and_uncorrelated_responses_fault_without_binding() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    for fault in 0..3 {
        let mut transport_slot = TransportSlot::EMPTY;
        let transport = transport_slot.configure(identity, READY, 1, configuration(3))?;
        let prepared = transport.prepare_connect(Service::HTT)?;
        let ticket = prepared.ticket();
        if fault == 0 {
            assert_eq!(
                transport.receive(identity, 1, &response(Service::HTT, 8, 256), None),
                Err(Error::ControlState)
            );
            transport
                .cancel(prepared.into_reservation(), None)
                .map_err(|failure| failure.reason)?;
        } else {
            transport
                .published(prepared.into_reservation(), None)
                .map_err(|failure| failure.reason)?;
            if fault == 1 {
                transport.timeout(ticket)?;
            } else {
                assert_eq!(
                    transport.receive(identity, 1, &response(Service::WMI, 8, 256), None),
                    Err(Error::Wire(wireless_ath12k::htc::Error::WrongService))
                );
            }
        }
        assert_eq!(transport.control_phase(), ControlPhase::Faulted);
        assert!(
            transport
                .binding(Endpoint::new(8).ok_or(Error::UnboundEndpoint)?)
                .is_none()
        );
        assert_eq!(
            transport.receive(identity, 1, &response(Service::HTT, 8, 256), None),
            Err(Error::ControlState)
        );
        assert_eq!(
            transport.prepare_connect(Service::HTT).err(),
            Some(Error::ControlState)
        );
    }
    Ok(())
}

#[test]
fn htc_ready_deadlines_poll_once_then_expire_and_cannot_restart()
-> Result<(), wireless_ath12k::htc_startup::Error> {
    use wireless_ath12k::htc_startup::{Clock, Due, Error as ClockError};
    let mut clock = Clock::new();
    assert_eq!(clock.deadline(), None);
    assert_eq!(clock.ready(), Err(ClockError::State));
    assert_eq!(clock.start(u64::MAX), Err(ClockError::Time));
    clock.start(100)?;
    assert_eq!(clock.start(101), Err(ClockError::State));
    assert_eq!(clock.deadline(), Some(1100));
    assert_eq!(clock.due(1099), Due::Wait);
    assert_eq!(clock.polled(1099), Err(ClockError::State));
    assert_eq!(clock.due(1100), Due::PollReady);
    // A delayed worker starts the second wait after the actual poll.
    clock.polled(1300)?;
    assert_eq!(clock.deadline(), Some(2300));
    assert_eq!(clock.due(2299), Due::Wait);
    assert_eq!(clock.due(2300), Due::ReadyTimeout);
    assert_eq!(clock.polled(2300), Err(ClockError::State));
    clock.ready()?;
    assert_eq!(clock.deadline(), None);
    assert_eq!(clock.start(2300), Err(ClockError::State));
    Ok(())
}

#[test]
fn startup_clock_tracks_actual_publication_and_exact_connection_receipts() -> Result<(), String> {
    use wireless_ath12k::htc_startup::{Clock, Due, Error as ClockError};
    let err = |e| format!("{e:?}");
    let identity = boot(1, 1).map_err(err)?;
    let mut transport_slot = TransportSlot::EMPTY;
    let transport = transport_slot
        .configure(identity, READY, 1, configuration(3))
        .map_err(err)?;
    let mut clock = Clock::new();
    clock.start(0).map_err(|e| format!("{e:?}"))?;
    clock.ready().map_err(|e| format!("{e:?}"))?;
    for (index, service) in [Service::HTT, Service::WMI].into_iter().enumerate() {
        let start = 10 + u64::try_from(index).map_err(|e| format!("{e:?}"))? * 2500;
        let command = transport.prepare_connect(service).map_err(err)?;
        let ticket = command.ticket();
        assert_eq!(transport.awaiting_control(), None);
        clock
            .prepared(ticket, start)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(clock.due(start), Due::Publish(ticket));
        clock.retry(ticket, start).map_err(|e| format!("{e:?}"))?;
        assert_eq!(clock.due(start), Due::Wait);
        assert_eq!(clock.deadline(), Some(start + 1));
        assert_eq!(clock.due(start + 1), Due::Publish(ticket));
        clock
            .retry(ticket, start + 999)
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(clock.due(start + 1000), Due::PublicationTimeout(ticket));
        assert_eq!(transport.awaiting_control(), None);
        // Actual publication in the retry budget starts a fresh deadline.
        transport
            .published(command.into_reservation(), None)
            .map_err(|e| format!("{:?}", e.reason))?;
        let published = start + 999;
        clock
            .published(
                ticket,
                published,
                Some(wireless_ath12k::htc_startup::Response::Connect),
            )
            .map_err(|e| format!("{e:?}"))?;
        assert_eq!(transport.awaiting_control(), Some(ticket));
        assert_eq!(clock.response(), Some(ticket));
        assert_eq!(clock.deadline(), Some(published + 1000));
        assert_eq!(clock.due(published + 999), Due::Wait);
        assert_eq!(clock.due(published + 1000), Due::ResponseTimeout(ticket));
        let eid = u8::try_from(index + 1).map_err(|e| format!("{e:?}"))?;
        transport
            .receive(identity, 1, &response(service, eid, 2048), None)
            .map_err(err)?;
        // A scheduled timeout can run after the accepted response.
        assert_eq!(transport.awaiting_control(), None);
        assert_eq!(transport.timeout(ticket), Err(Error::ControlState));
        clock.completed(ticket).map_err(|e| format!("{e:?}"))?;
        assert_eq!(clock.completed(ticket), Err(ClockError::State));
    }
    let setup = transport.prepare_setup().map_err(err)?;
    let ticket = setup.ticket();
    clock.prepared(ticket, 5000).map_err(|e| format!("{e:?}"))?;
    transport
        .published(setup.into_reservation(), None)
        .map_err(|e| format!("{:?}", e.reason))?;
    assert_eq!(transport.control_phase(), ControlPhase::Running);
    assert_eq!(transport.awaiting_control(), None);
    clock
        .published(ticket, 5001, None)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(clock.due(6001), Due::Idle);
    assert_eq!(clock.deadline(), None);
    Ok(())
}

#[test]
fn spatial_reuse_commands_cannot_bypass_typed_authorization() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let mut slot = TransportSlot::EMPTY;
    let transport = slot.configure(identity, READY, 1, configuration(3))?;
    let endpoint = install(transport, identity, Service::WMI, 1, 1536)?;
    install(transport, identity, Service::HTT, 2, 1536)?;
    finish(transport, identity)?;
    let initial = transport.available(endpoint);
    for id in [
        0x40001_u32,
        0x40002,
        0x403b,
        0x403c,
        0x403d,
        0x403e,
        0x403f,
        0x4040,
    ] {
        assert_eq!(
            transport.prepare(endpoint, &id.to_le_bytes()).err(),
            Some(Error::ControlState)
        );
    }
    for parameter in [0xbc_u32, 0xbe, 0xc6, 1, 2, 3] {
        let mut bytes = [0; 20];
        bytes[..4].copy_from_slice(&0x4003_u32.to_le_bytes());
        bytes[4..8].copy_from_slice(&0x0052_000c_u32.to_le_bytes());
        bytes[12..16].copy_from_slice(&parameter.to_le_bytes());
        assert_eq!(
            transport.prepare(endpoint, &bytes).err(),
            Some(Error::ControlState)
        );
    }
    assert_eq!(transport.available(endpoint), initial);
    // Other PDEV parameters must retain their normal transport path.
    let mut bytes = [0; 20];
    bytes[..4].copy_from_slice(&0x4003_u32.to_le_bytes());
    bytes[4..8].copy_from_slice(&0x0052_000c_u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&0x5_u32.to_le_bytes());
    let token = transport.prepare(endpoint, &bytes)?;
    transport
        .cancel(token, None)
        .map_err(|error| error.reason)?;
    assert_eq!(transport.available(endpoint), initial);
    Ok(())
}

#[test]
fn manual_ul_triggers_cannot_bypass_experimental_scheduler() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let mut slot = TransportSlot::EMPTY;
    let transport = slot.configure(identity, READY, 3, configuration(3))?;
    let endpoints = [
        install(transport, identity, Service::WMI, 1, 1536)?,
        install(transport, identity, Service::WMI_MAC1, 2, 1536)?,
        install(transport, identity, Service::WMI_MAC2, 3, 1536)?,
    ];
    finish(transport, identity)?;
    // Real recovered command shapes. Also cover upper-byte metadata:
    // it must not turn a restricted command into generic traffic.
    let su = [
        0x4d001_u32,
        0x048c_0024,
        7,
        0x0302_0102,
        0x0504,
        3,
        3,
        1023,
        9,
        2,
        0xffff_ffbf,
    ];
    let mu = [
        0x4d002_u32,
        0x048d_0008,
        7,
        3,
        0x0013_0010,
        0x0302_0102,
        0x0504,
        0x0302_0102,
        0x0604,
    ];
    for endpoint in endpoints {
        let initial = transport.available(endpoint);
        for words in [&su[..], &mu[..]] {
            let mut payload: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            for upper in [0, 0x5a, 0xff] {
                payload[3] = upper;
                assert_eq!(
                    transport.prepare(endpoint, &payload).err(),
                    Some(Error::ControlState)
                );
            }
        }
        assert_eq!(transport.available(endpoint), initial);
        assert_eq!(transport.reserved(endpoint), 0);
        // Unrelated service traffic still uses the generic path.
        let token = transport.prepare(endpoint, &[0; 4])?;
        assert_eq!(token.header().control, [0, 0]);
        transport
            .cancel(token, None)
            .map_err(|error| error.reason)?;
        assert_eq!(transport.available(endpoint), initial);
    }
    Ok(())
}

#[test]
fn slot_admits_once_without_resetting_live_transport() -> Result<(), Error> {
    let identity = boot(1, 1)?;
    let mut slot = TransportSlot::EMPTY;
    assert!(slot.get().is_none());
    assert!(slot.get_mut().is_none());
    assert!(matches!(
        slot.configure(identity, READY, 0, configuration(3)),
        Err(Error::InvalidWmiCount)
    ));
    assert!(slot.get().is_none());
    let transport = slot.configure(identity, READY, 1, configuration(3))?;
    let request = transport.prepare_connect(Service::WMI)?;
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    assert!(matches!(
        slot.configure(boot(1, 2)?, READY, 1, configuration(3)),
        Err(Error::ControlState)
    ));
    let transport = slot.get_mut().ok_or(Error::ControlState)?;
    assert_eq!(transport.control_phase(), ControlPhase::Prepared);
    transport
        .cancel(request.into_reservation(), None)
        .map_err(|failure| failure.reason)?;
    assert_eq!(transport.control_phase(), ControlPhase::Connecting);
    Ok(())
}
