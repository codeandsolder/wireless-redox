// SPDX-License-Identifier: GPL-2.0-only
//! Common wire-level connection fixture. Simulates only completed CE
//! publication; endpoint assignment always traverses the actual RX parser.

use wireless_ath12k::{
    ce_profile,
    htc::{Endpoint, Service},
    qmi_wlan::{Configuration, Direction, ServicePipe},
    transport::{BootIdentity, Error, Inbound, Transport},
};

const fn route(service: Service, direction: Direction, pipe: u32) -> ServicePipe {
    ServicePipe {
        service: service.0 as u32,
        direction,
        pipe,
    }
}

const fn services(wmi_tx: u32) -> [ServicePipe; 10] {
    [
        route(Service::CONTROL, Direction::OUT, 0),
        route(Service::CONTROL, Direction::IN, 1),
        route(Service::HTT, Direction::OUT, 4),
        route(Service::HTT, Direction::IN, 1),
        route(Service::WMI, Direction::OUT, wmi_tx),
        route(Service::WMI, Direction::IN, 2),
        route(Service::WMI_MAC1, Direction::OUT, 3),
        route(Service::WMI_MAC1, Direction::IN, 2),
        route(Service::WMI_MAC2, Direction::OUT, 3),
        route(Service::WMI_MAC2, Direction::IN, 2),
    ]
}

const NORMAL: [ServicePipe; 10] = services(3);
const ALTERNATE: [ServicePipe; 10] = services(4);

pub const fn configuration(wmi_tx: u8) -> Configuration<'static> {
    Configuration {
        target: &ce_profile::TARGET,
        services: if wmi_tx == 4 { &ALTERNATE } else { &NORMAL },
        shadow_v3: None,
    }
}

pub const fn response(service: Service, endpoint: u8, max_message: u16) -> [u8; 20] {
    let [s0, s1] = service.0.to_le_bytes();
    let [m0, m1] = max_message.to_le_bytes();
    [
        0, 0, 12, 0, 0, 0, 0, 0, 3, 0, s0, s1, 0, endpoint, m0, m1, 0, 0, 0, 0,
    ]
}

pub fn install(
    transport: &mut Transport,
    boot: BootIdentity,
    service: Service,
    eid: u8,
    max_message: u16,
) -> Result<Endpoint, Error> {
    let prepared = transport.prepare_connect(service)?;
    transport
        .published(prepared.into_reservation(), None)
        .map_err(|error| error.reason)?;
    let endpoint = Endpoint::new(eid).ok_or(Error::UnboundEndpoint)?;
    assert_eq!(
        transport.receive(boot, 1, &response(service, eid, max_message), None)?,
        Inbound::Connected { endpoint, service }
    );
    Ok(endpoint)
}

pub fn finish(transport: &mut Transport, boot: BootIdentity) -> Result<(), Error> {
    while let Some(service) = transport.next_required_service() {
        let endpoint = (1..9)
            .filter_map(Endpoint::new)
            .find(|endpoint| transport.binding(*endpoint).is_none())
            .ok_or(Error::UnboundEndpoint)?;
        install(transport, boot, service, endpoint.get(), 2048)?;
    }
    let setup = transport.prepare_setup()?;
    transport
        .published(setup.into_reservation(), None)
        .map_err(|error| error.reason)
}
