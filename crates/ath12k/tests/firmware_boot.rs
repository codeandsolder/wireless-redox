// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use std::fmt::Debug;
use wireless_ath12k::{
    firmware_boot::{
        Boot, Calibration, Error, Grants, HostSettings, M3Loader, MemoryMode, Phase, Policy,
    },
    firmware_memory::{Bus, FixedLayout, Reservation, Reservations, Span},
    qmi::{Datagram, FirmwareResult, Header, Kind, MemoryGrant, MemoryType, MessageId},
    qmi_download::{BoardKind, File, MAX_DATAGRAM_BYTES},
    qmi_group::{Group, Member},
    qmi_session::{self, Endpoint, Identity, Ticket},
    qmi_target::Image,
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
const MEMBER: Member = Member {
    origin: ORIGIN,
    chip_id: 1,
    wsi_index: 0,
    default_radios: NonZeroU8::MIN,
    firmware_mlo: Some(false),
    max_peers: 64,
};
const POLICY: Policy = Policy {
    calibration: Calibration::Optional,
    memory: MemoryMode::Dynamic,
    auxiliary: true,
    m3: M3Loader::Remoteproc,
};
const HOST: HostSettings = HostSettings {
    memory_mode: 2,
    calibration_done: 0,
    internal_sleep_clock: false,
    features: None,
};
const GOOD: &[u8] = &[2, 4, 0, 0, 0, 0, 0];
const PHY: &[u8] = &[2, 4, 0, 0, 0, 0, 0, 0x10, 1, 0, 1];
const REQUEST: &[u8] = &[1, 10, 0, 1, 0, 16, 0, 0, 1, 0, 0, 0, 0];
const DENIED: &[u8] = &[2, 4, 0, 1, 0, 23, 0];
const GRANT: MemoryGrant = MemoryGrant {
    address: 0x10_0000,
    size: 4096,
    kind: MemoryType::DDR,
    restore: 0,
};

fn check<T, E: Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}

const fn indication(message: MessageId, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Indication,
            transaction: 0,
            message,
        },
        payload,
    }
}
const fn reply(ticket: Ticket, payload: &[u8]) -> Datagram<'_> {
    Datagram {
        header: Header {
            kind: Kind::Response,
            ..ticket.header()
        },
        payload,
    }
}
const fn memory_request() -> Datagram<'static> {
    indication(MessageId::REQUEST_MEMORY, REQUEST)
}
const fn memory_ready() -> Datagram<'static> {
    indication(MessageId::MEMORY_READY, &[])
}
const fn firmware_ready() -> Datagram<'static> {
    indication(MessageId::FIRMWARE_READY, &[])
}

fn accept(boot: &mut Boot<'_>, ticket: Ticket, payload: &[u8]) -> Result<(), String> {
    check(boot.publish(ticket))?;
    check(boot.response(ORIGIN, reply(ticket, payload)))?;
    Ok(())
}

fn discover(policy: Policy) -> Result<Boot<'static>, String> {
    let mut boot = Boot::new(ORIGIN, policy);
    let mut group = check(Group::new(0, &[MEMBER], false))?;
    let mut out = [0; 268];
    assert_eq!(
        boot.prepare_registration(&mut out),
        Err(Error::WrongPhase(Phase::Phy))
    );
    let (ticket, _) = check(boot.prepare_phy(&mut out))?;
    accept(&mut boot, ticket, PHY)?;
    let (ticket, _) = check(boot.prepare_registration(&mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    assert!(matches!(
        boot.prepare_host(&group, HOST, &mut out),
        Err(Error::Group(_))
    ));
    assert_eq!(
        check(boot.observe_group(&mut group))?.radios,
        NonZeroU8::MIN
    );
    check(group.seal())?;
    let (ticket, _) = check(boot.prepare_host(&group, HOST, &mut out))?;
    assert_eq!(
        boot.memory_request(ORIGIN, memory_request()).err(),
        Some(Error::WrongPhase(Phase::Group))
    );
    check(boot.publish(ticket))?;
    assert_eq!(
        boot.memory_request(ORIGIN, memory_request()).err(),
        Some(Error::Deferred)
    );
    check(boot.response(ORIGIN, reply(ticket, GOOD)))?;
    assert_eq!(boot.phase(), Phase::AwaitMemory);
    Ok(boot)
}

fn target(boot: &mut Boot<'_>, payload: &[u8]) -> Result<(), String> {
    check(boot.ready_indication(ORIGIN, memory_ready()))?;
    let mut out = [0; 7];
    let (ticket, _) = check(boot.prepare_target(&mut out))?;
    check(boot.publish(ticket))?;
    let target = check(boot.response(ORIGIN, reply(ticket, payload)))?.ok_or("missing target")?;
    assert_eq!(target.resolved_board_id(), 0xff);
    assert_eq!(boot.phase(), Phase::Regdb);
    Ok(())
}

fn file(boot: &mut Boot<'static>, kind: BoardKind) -> Result<(), String> {
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind,
        bytes: &[1, 2, 3],
    }))?;
    let mut out = [0; MAX_DATAGRAM_BYTES];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    accept(boot, ticket, GOOD)
}

#[test]
fn dynamic_split_retry_and_early_indications_preserve_order() -> Result<(), String> {
    let mut boot = discover(POLICY)?;
    let mut out = [0; 128];
    let first = check(boot.memory_request(ORIGIN, memory_request()))?;
    assert_eq!(
        boot.prepare_memory(&first, Grants::Dynamic(&[]), &mut out),
        Err(Error::InvalidGrants)
    );
    let (ticket, _) = check(boot.prepare_memory(&first, Grants::SplitRetry, &mut out))?;
    check(boot.publish(ticket))?;
    assert_eq!(
        boot.memory_request(ORIGIN, memory_request()).err(),
        Some(Error::Deferred)
    );
    check(boot.response(ORIGIN, reply(ticket, &[2, 4, 0, 1, 0, 0, 0])))?;
    assert_eq!(boot.phase(), Phase::AwaitMemory);
    let second = check(boot.memory_request(ORIGIN, memory_request()))?;
    assert_eq!(
        boot.prepare_memory(&first, Grants::Dynamic(&[GRANT]), &mut out),
        Err(Error::WrongRequest)
    );
    let wrong = MemoryGrant {
        size: 8192,
        ..GRANT
    };
    assert_eq!(
        boot.prepare_memory(&second, Grants::Dynamic(&[wrong]), &mut out),
        Err(Error::InvalidGrants)
    );
    let (ticket, _) = check(boot.prepare_memory(&second, Grants::Dynamic(&[GRANT]), &mut out))?;
    check(boot.publish(ticket))?;
    assert_eq!(
        boot.ready_indication(ORIGIN, memory_ready()),
        Err(Error::Deferred)
    );
    check(boot.response(ORIGIN, reply(ticket, GOOD)))?;
    assert_eq!(boot.phase(), Phase::AwaitMemoryReady);
    target(&mut boot, GOOD)?;
    assert_eq!(
        boot.ready_indication(ORIGIN, firmware_ready()),
        Err(Error::Deferred)
    );
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Binary,
            bytes: &[1]
        }),
        Err(Error::WrongFile)
    );
    file(&mut boot, BoardKind::Regdb)?;
    file(&mut boot, BoardKind::Elf)?;
    check(boot.skip_calibration())?;
    let (ticket, _) = check(boot.prepare_image(Image::RemoteprocM3, &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    assert_eq!(boot.phase(), Phase::Auxiliary);
    assert_eq!(
        boot.ready_indication(ORIGIN, firmware_ready()),
        Err(Error::Deferred)
    );
    let span = Span {
        address: NonZeroU64::new(0x20_0000).ok_or("address")?,
        size: NonZeroU32::new(4096).ok_or("size")?,
    };
    let (ticket, _) = check(boot.prepare_image(Image::Auxiliary(span), &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    check(boot.ready_indication(ORIGIN, firmware_ready()))?;
    assert_eq!(boot.phase(), Phase::Ready);
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        boot.service_lost(stale),
        Err(Error::Session(qmi_session::Error::WrongService))
    );
    check(boot.service_lost(ORIGIN))?;
    assert_eq!(boot.phase(), Phase::Lost);
    assert_eq!(
        boot.ready_indication(ORIGIN, firmware_ready()),
        Err(Error::Session(qmi_session::Error::Inactive(
            qmi_session::Status::Lost
        )))
    );
    Ok(())
}

fn fixed_target(policy: Policy, payload: &[u8]) -> Result<Boot<'static>, String> {
    let mut boot = discover(Policy {
        memory: MemoryMode::Fixed,
        ..policy
    })?;
    let token = check(boot.memory_request(ORIGIN, memory_request()))?;
    let address = NonZeroU64::new(GRANT.address).ok_or("address")?;
    let regions = Reservations {
        bus: Bus::HybridQ6,
        host_ddr: check(Reservation::new(
            address,
            NonZeroU64::new(65536).ok_or("size")?,
        ))?,
        bdf_address: address,
        m3_dump: None,
        mlo_global: None,
    };
    let layout = check(FixedLayout::new(token.request(), regions))?;
    let mut out = [0; 128];
    assert_eq!(
        boot.prepare_memory(&token, Grants::SplitRetry, &mut out),
        Err(Error::InvalidGrants)
    );
    assert_eq!(
        boot.prepare_memory(
            &token,
            Grants::Fixed {
                layout,
                grants: &[MemoryGrant {
                    address: 0,
                    ..GRANT
                }]
            },
            &mut out
        ),
        Err(Error::InvalidGrants)
    );
    let (ticket, _) = check(boot.prepare_memory(
        &token,
        Grants::Fixed {
            layout,
            grants: &[GRANT],
        },
        &mut out,
    ))?;
    accept(&mut boot, ticket, GOOD)?;
    target(&mut boot, payload)?;
    file(&mut boot, BoardKind::Regdb)?;
    file(&mut boot, BoardKind::Binary)?;
    Ok(boot)
}

#[test]
fn fixed_layout_eeprom_selection_and_optional_calibration_rejection() -> Result<(), String> {
    let mut boot = fixed_target(POLICY, &[2, 4, 0, 0, 0, 0, 0, 0x19, 4, 0, 1, 0, 0, 0])?;
    assert_eq!(boot.phase(), Phase::Calibration);
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Calibration,
            bytes: &[1]
        }),
        Err(Error::WrongFile)
    );
    check(boot.start_file(File::Eeprom { board_id: 0xff }))?;
    let mut out = [0; 128];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    accept(&mut boot, ticket, DENIED)?;
    assert_eq!(boot.phase(), Phase::M3);
    assert_eq!(
        boot.calibration_rejection(),
        Some(FirmwareResult {
            result: 1,
            error: 23
        })
    );
    Ok(())
}

#[test]
fn required_calibration_and_uncertain_publication_are_terminal() -> Result<(), String> {
    let mut boot = fixed_target(
        Policy {
            calibration: Calibration::Required,
            ..POLICY
        },
        GOOD,
    )?;
    assert_eq!(boot.skip_calibration(), Err(Error::WrongFile));
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind: BoardKind::Calibration,
        bytes: &[1],
    }))?;
    let mut out = [0; 128];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    check(boot.publish(ticket))?;
    check(boot.fault(ticket))?;
    assert_eq!(boot.phase(), Phase::Faulted);
    assert_eq!(
        boot.response(ORIGIN, reply(ticket, GOOD)),
        Err(Error::WrongPhase(Phase::Faulted))
    );
    assert!(boot.prepare_file(&mut out).is_err());
    Ok(())
}
