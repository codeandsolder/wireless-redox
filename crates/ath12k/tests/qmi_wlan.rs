// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    ce_profile,
    htc::Service,
    qmi::{Datagram, Error, MessageId},
    qmi_wlan::{
        self, Configuration, Direction, MAX_CONFIG_DATAGRAM, Mode, OperatingMode, Route,
        RouteError, ServicePipe, TargetPipe,
    },
};

#[test]
fn logging_and_mode_commands_match_wire_schema() -> Result<(), Error> {
    let mut out = [0xaa; 19];
    for enabled in [false, true] {
        assert_eq!(qmi_wlan::logging(0x1234, enabled, &mut out)?, 11);
        assert_eq!(
            &out[..11],
            &[0, 0x34, 0x12, 0x2f, 0, 4, 0, 0x10, 1, 0, u8::from(enabled)]
        );
        assert_eq!(out[11], 0xaa);
    }
    for (mode, number) in [
        (Mode::On(OperatingMode::Normal), 0),
        (Mode::On(OperatingMode::FactoryTest), 1),
        (Mode::Off, 4),
    ] {
        assert_eq!(mode.encode(0x1234, &mut out)?, 18);
        assert_eq!(
            &out[..18],
            &[
                0, 0x34, 0x12, 0x22, 0, 11, 0, 1, 4, 0, number, 0, 0, 0, 0x10, 1, 0, 0
            ]
        );
        assert_eq!(out[18], 0xaa);
    }
    Ok(())
}

#[test]
fn profile_has_exact_target_service_and_host_geometry() -> Result<(), Error> {
    let mut out = [0xaa; MAX_CONFIG_DATAGRAM];
    let length =
        ce_profile::configuration(wireless_ath12k::ce_hw::Chip::Qcn6432).encode(2, &mut out)?;
    let datagram = Datagram::parse(&out[..length])?;
    assert_eq!(datagram.header.message, MessageId::WLAN_CONFIG);
    let bytes = datagram.payload;
    assert_eq!(&bytes[..6], b"\x10\x03\x00WIN");
    assert_eq!(&bytes[6..10], &[0x11, 241, 0, 12]);
    let (targets, _) = bytes[10..250].as_chunks::<20>();
    assert_eq!(
        targets[4],
        [4, 0, 0, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 8, 0, 0, 0]
    );
    assert_eq!(
        targets[10],
        [10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(&bytes[250..254], &[0x12, 229, 0, 19]);
    assert_eq!(&bytes[bytes.len() - 12..], &[0; 12]);
    assert_eq!(length, 489);
    assert_eq!(out[length], 0xaa);
    let length =
        ce_profile::configuration(wireless_ath12k::ce_hw::Chip::Ipq5332).encode(2, &mut out)?;
    let datagram = Datagram::parse(&out[..length])?;
    assert_eq!(&datagram.payload[250..254], &[0x12, 217, 0, 18]);
    assert_eq!(length, 477);
    assert_eq!(ce_profile::HOST[4].source_entries, 2048);
    assert_eq!(ce_profile::HOST[1].destination_entries, 512);
    Ok(())
}

#[test]
fn configuration_validates_bounds_before_mutation() -> Result<(), Error> {
    let target = [ce_profile::TARGET[0]; 12];
    let services = [ce_profile::SERVICES[0]; 24];
    let shadow = [0x1234_5678; 60];
    let config = Configuration {
        target: &target,
        services: &services,
        shadow_v3: Some(&shadow),
    };
    let mut out = [0xaa; MAX_CONFIG_DATAGRAM];
    let length = config.encode(1, &mut out)?;
    assert_eq!(length, 793);
    assert_eq!(&out[length - 244..length - 240], &[0x17, 241, 0, 60]);
    assert_eq!(&out[length - 4..length], &0x1234_5678u32.to_le_bytes());
    assert_eq!(out[length], 0xaa);
    let old = out;
    for invalid in [
        Configuration {
            target: &[target[0]; 13],
            ..config
        },
        Configuration {
            services: &[services[0]; 25],
            ..config
        },
        Configuration {
            shadow_v3: Some(&[0; 61]),
            ..config
        },
    ] {
        assert_eq!(invalid.encode(1, &mut out), Err(Error::CountOutOfRange));
        assert_eq!(out, old);
    }
    assert_eq!(
        config.encode(1, &mut out[..length - 1]),
        Err(Error::BufferTooShort)
    );
    assert_eq!(out, old);
    let empty = Configuration {
        target: &[],
        services: &[],
        shadow_v3: Some(&[]),
    };
    let size = empty.encode(1, &mut out)?;
    assert_eq!(
        &out[size - 12..size],
        &[0x11, 1, 0, 0, 0x12, 1, 0, 0, 0x17, 1, 0, 0]
    );
    Ok(())
}

#[test]
fn service_routes_preserve_directions_and_reject_ambiguous_mappings() -> Result<(), RouteError> {
    let cfg = ce_profile::configuration(wireless_ath12k::ce_hw::Chip::Qcn6432);
    assert_eq!(cfg.route(Service::CONTROL)?.paired()?, (0, 1));
    assert_eq!(cfg.route(Service::WMI)?.paired()?, (3, 2));
    assert_eq!(cfg.route(Service::HTT)?.paired()?, (4, 1));
    assert_eq!(
        cfg.route(Service(0x600))?,
        Route {
            tx: None,
            rx: Some(5)
        }
    );
    assert_eq!(
        cfg.route(Service(0x600))?.paired(),
        Err(RouteError::Missing)
    );
    assert_eq!(cfg.route(Service::WMI_MAC1), Err(RouteError::Missing));
    let entry = ServicePipe {
        service: 1,
        direction: Direction::OUT,
        pipe: 0,
    };
    assert_eq!(
        Configuration {
            services: &[entry, entry],
            ..cfg
        }
        .route(Service::CONTROL),
        Err(RouteError::DuplicateDirection)
    );
    assert_eq!(
        Configuration {
            services: &[ServicePipe { pipe: 10, ..entry }],
            ..cfg
        }
        .route(Service::CONTROL),
        Err(RouteError::InvalidPipe)
    );
    assert_eq!(
        Configuration {
            services: &[ServicePipe { pipe: 1, ..entry }],
            ..cfg
        }
        .route(Service::CONTROL),
        Err(RouteError::InvalidDirection)
    );
    let target = TargetPipe {
        direction: Direction::INOUT,
        ..ce_profile::TARGET[0]
    };
    let both = Configuration {
        target: &[target],
        services: &[ServicePipe {
            direction: Direction::INOUT,
            ..entry
        }],
        shadow_v3: None,
    };
    assert_eq!(both.route(Service::CONTROL)?.paired()?, (0, 0));
    Ok(())
}
