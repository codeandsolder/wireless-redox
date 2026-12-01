// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use wireless_ath12k::{
    htc::{ConnectResponse, Endpoint, Ready, Service, Trailer},
    transport::{BootIdentity, Error, Transport},
};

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

const fn response(service: Service, endpoint: u8, max_message: u16) -> ConnectResponse<'static> {
    ConnectResponse {
        service,
        status: 0,
        endpoint,
        max_message,
        metadata: &[],
    }
}

fn install(
    transport: &mut Transport,
    service: Service,
    eid: u8,
    max_message: u16,
) -> Result<Endpoint, Error> {
    let resp = response(service, eid, max_message);
    assert_eq!(transport.check_response(service, resp)?.get(), eid);
    transport.bind(service, resp, (2, 3))
}

#[test]
fn credit_allocation_and_endpoint_admission() -> Result<(), Error> {
    for count in 1..=3 {
        let mut transport = Transport::new(boot(1, 1)?, READY, count, (0, 1))?;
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
                    transport.connect_request(service),
                    Err(Error::InvalidService)
                );
                continue;
            }
            let request = transport.connect_request(service)?;
            assert_eq!(request.flags, ((128 / u16::from(count)) << 8));
            let eid = u8::try_from(index + 1).map_err(|_| Error::InvalidReady)?;
            let endpoint = install(&mut transport, service, eid, 1536)?;
            assert_eq!(transport.available(endpoint), 128 / u32::from(count));
            assert_eq!(
                transport.connect_request(service),
                Err(Error::ServiceAlreadyBound)
            );
        }
        let htt = transport.connect_request(Service::HTT)?;
        assert_eq!(htt.flags, 8);
        assert_eq!(
            transport.check_response(Service::HTT, response(Service::WMI, 7, 1536)),
            Err(Error::Wire(wireless_ath12k::htc::Error::WrongService))
        );
        assert_eq!(
            transport.check_response(Service::HTT, response(Service::HTT, 1, 1536)),
            Err(Error::EndpointAlreadyBound)
        );
        assert_eq!(
            transport.connect_request(Service(0)),
            Err(Error::InvalidService)
        );
        assert_eq!(
            transport.connect_request(Service::CONTROL),
            Err(Error::InvalidService)
        );
    }
    assert!(matches!(
        Transport::new(boot(1, 1)?, READY, 0, (0, 1)),
        Err(Error::InvalidWmiCount)
    ));
    assert!(matches!(
        Transport::new(boot(1, 1)?, READY, 4, (0, 1)),
        Err(Error::InvalidWmiCount)
    ));
    assert!(matches!(
        Transport::new(
            boot(1, 1)?,
            Ready {
                credits: 256,
                ..READY
            },
            1,
            (0, 1)
        ),
        Err(Error::CreditAllocationOverflow)
    ));
    assert!(matches!(
        Transport::new(
            boot(1, 1)?,
            Ready {
                credit_size: 0,
                ..READY
            },
            1,
            (0, 1)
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
    let mut transport = Transport::new(boot(1, 1)?, ready, 1, (0, 1))?;
    let endpoint = install(&mut transport, Service::WMI, 1, 2048)?;
    let first = transport.prepare(endpoint, 504)?;
    let second = transport.prepare(endpoint, 505)?;
    assert_eq!(first.credits(), 1);
    assert_eq!(second.credits(), 2);
    assert_eq!(first.header().control, [0, 0]);
    assert_eq!(second.header().control, [0, 1]);
    assert_eq!(transport.available(endpoint), 0);
    assert_eq!(transport.reserved(endpoint), 3);
    assert_eq!(
        transport.prepare(endpoint, 1).err(),
        Some(Error::NoCredits {
            required: 1,
            available: 0
        })
    );
    // A credit report can arrive while a different packet is being staged.
    let bytes = [1, 4, 0, 0, 1, 4, 0, 0];
    transport.apply_credits(Trailer::parse(&bytes)?)?;
    assert_eq!(transport.available(endpoint), 4);
    transport.published(first).map_err(|error| error.reason)?;
    assert_eq!(transport.available(endpoint), 4);
    assert_eq!(transport.reserved(endpoint), 2);
    transport.cancel(second).map_err(|error| error.reason)?;
    assert_eq!(transport.available(endpoint), 6);
    assert_eq!(transport.reserved(endpoint), 0);
    let next = transport.prepare(endpoint, 2048)?;
    assert_eq!(next.credits(), 5);
    assert_eq!(next.header().control, [0, 2]);
    transport.cancel(next).map_err(|error| error.reason)?;
    assert_eq!(
        transport.prepare(endpoint, 2049).err(),
        Some(Error::MessageTooLong)
    );
    assert_eq!(transport.available(endpoint), 6);
    Ok(())
}

#[test]
fn no_flow_and_sequence_wrap() -> Result<(), Error> {
    let mut transport = Transport::new(boot(1, 1)?, READY, 1, (0, 1))?;
    let endpoint = install(&mut transport, Service::HTT, 8, u16::MAX)?;
    assert_eq!(transport.available(endpoint), 0);
    for sequence in 0u8..=u8::MAX {
        let prepared = transport.prepare(endpoint, 4088)?;
        assert_eq!(prepared.credits(), 0);
        assert_eq!(prepared.header().flags, 0);
        assert_eq!(prepared.header().control, [0, sequence]);
        transport
            .published(prepared)
            .map_err(|error| error.reason)?;
    }
    let prepared = transport.prepare(endpoint, 0)?;
    assert_eq!(prepared.header().control, [0, 0]);
    transport.cancel(prepared).map_err(|error| error.reason)?;
    assert_eq!(
        transport.prepare(endpoint, 4089).err(),
        Some(Error::Wire(wireless_ath12k::htc::Error::FrameTooLong))
    );
    assert_eq!(
        transport.prepare(Endpoint::CONTROL, 257).err(),
        Some(Error::MessageTooLong)
    );
    assert_eq!(
        transport
            .prepare(Endpoint::new(5).ok_or(Error::UnboundEndpoint)?, 0)
            .err(),
        Some(Error::UnboundEndpoint)
    );
    Ok(())
}

#[test]
fn wrong_boot_or_device_cannot_retire_a_reservation() -> Result<(), Error> {
    let mut original = Transport::new(boot(1, 1)?, READY, 1, (0, 1))?;
    let endpoint = install(&mut original, Service::WMI, 1, 1536)?;
    let token = original.prepare(endpoint, 512)?;
    let mut other = Transport::new(boot(2, 1)?, READY, 1, (0, 1))?;
    let mut next = Transport::new(boot(1, 2)?, READY, 1, (0, 1))?;
    install(&mut other, Service::WMI, 1, 1536)?;
    install(&mut next, Service::WMI, 1, 1536)?;
    let error = other.cancel(token).err().ok_or(Error::InvalidReservation)?;
    assert_eq!(error.reason, Error::WrongBoot);
    let error = next
        .published(error.reservation)
        .err()
        .ok_or(Error::InvalidReservation)?;
    assert_eq!(error.reason, Error::WrongBoot);
    assert_eq!(other.available(endpoint), 128);
    assert_eq!(next.available(endpoint), 128);
    assert_eq!(original.reserved(endpoint), 2);
    original
        .cancel(error.reservation)
        .map_err(|error| error.reason)?;
    assert_eq!(original.available(endpoint), 128);
    assert_eq!(original.reserved(endpoint), 0);
    Ok(())
}
