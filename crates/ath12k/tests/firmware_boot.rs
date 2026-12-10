// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use std::fmt::Debug;
use wireless_ath12k::{
    ce_hw::{self, Chip},
    firmware_boot::{
        Boot, Calibration, CalibrationState, Error, Grants, HostSettings, M3Loader, MemoryMode,
        Phase, Policy,
    },
    firmware_memory::{Bus, FixedLayout, Reservation, Reservations, Span},
    platform_lifecycle::{Inventory, MAX_DEVICES},
    qmi::{Datagram, FirmwareResult, Header, Kind, MemoryGrant, MemoryType, MessageId},
    qmi_download::{self, BoardKind, CHUNK_BYTES, DownloadKind, File, MAX_DATAGRAM_BYTES},
    qmi_group::{Group, Member},
    qmi_session::{self, Endpoint, Identity, Ticket},
    qmi_target::Image,
    transport::BootIdentity,
};

#[path = "support/calibration.rs"]
mod calibration_fixture;
#[path = "support/cookie_hw.rs"]
mod cookie_fixture;
#[expect(
    dead_code,
    reason = "use the physical boot routing, not fixture routing"
)]
#[path = "support/htc.rs"]
mod htc_fixture;
#[expect(
    dead_code,
    reason = "reuse actual boot fixtures, not unrelated PHY exercises"
)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const ORIGIN: Identity = Identity {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    endpoint: Endpoint { node: 1, port: 3 },
    incarnation: NonZeroU64::MIN,
};
const MEMBER: Member = Member {
    boot: ORIGIN.boot,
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
    chip: Chip::Ipq5332,
};
const HOST: HostSettings<'static> = HostSettings {
    memory_mode: 2,
    calibration_done: 0,
    internal_sleep_clock: false,
    features: None,
    platform_name: None,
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

fn accept(boot: &mut Boot<&[u8]>, ticket: Ticket, payload: &[u8]) -> Result<(), String> {
    check(boot.publish(ticket))?;
    check(boot.response(ORIGIN, reply(ticket, payload)))?;
    Ok(())
}

fn discover(policy: Policy) -> Result<Boot<&'static [u8]>, String> {
    let mut boot = Boot::new(ORIGIN, policy);
    let mut slots = [None; MAX_DEVICES];
    slots[usize::from(MEMBER.wsi_index)] = Some(ORIGIN.boot);
    let physical = check(Inventory::new(&slots))?;
    let mut group = check(Group::new(0, &physical, &[MEMBER], false))?;
    check(group.connect(ORIGIN))?;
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
    assert_eq!(
        boot.phase(),
        if policy.platform().ini {
            Phase::Ini
        } else {
            Phase::AwaitMemory
        }
    );
    Ok(boot)
}

fn target(boot: &mut Boot<&[u8]>, payload: &[u8]) -> Result<(), String> {
    check(boot.ready_indication(ORIGIN, memory_ready()))?;
    let mut out = [0; 7];
    let (ticket, _) = check(boot.prepare_target(&mut out))?;
    check(boot.publish(ticket))?;
    let target = check(boot.response(ORIGIN, reply(ticket, payload)))?.ok_or("missing target")?;
    assert_eq!(target.resolved_board_id(), 0xff);
    assert!(matches!(boot.phase(), Phase::Regdb | Phase::DeviceInfo));
    Ok(())
}

// A complete valid raw file with distinct metadata/content. The fixture
// checksum is calculated independently of the parser.
const fn raw<const N: usize>(mask: u8, revision: u8) -> [u8; N] {
    let mut bytes = [0; N];
    let length = N.to_le_bytes();
    bytes[8] = length[0];
    bytes[9] = length[1];
    bytes[10] = length[2];
    bytes[11] = length[3];
    bytes[0x11] = revision;
    bytes[0x159] = 1;
    bytes[0x192] = mask;
    let mut checksum = u16::MAX;
    let mut i = 0;
    while i < N {
        checksum ^= u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        i += 2;
    }
    let checksum = checksum.to_le_bytes();
    bytes[12] = checksum[0];
    bytes[13] = checksum[1];
    bytes
}
static IPQ_BOARD: [u8; 0xf800] = raw(1, 0x26);
static IPQ_CAL: [u8; 0xf800] = raw(1, 0x10);
static BAD_CAL: [u8; 0xf800] = {
    let mut bytes = raw(1, 0x10);
    bytes[0x4000] ^= 1;
    bytes
};
static QCN_BOARD: [u8; 0x18800] = raw(2, 0x13);

fn finish_file(boot: &mut Boot<&[u8]>, payload: &[u8]) -> Result<Ticket, String> {
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let mut last = None;
    while boot.file_active() {
        let (ticket, _) = check(boot.prepare_file(&mut out))?;
        accept(boot, ticket, payload)?;
        last = Some(ticket);
    }
    last.ok_or_else(|| "no file transfer".into())
}

fn file(boot: &mut Boot<&'static [u8]>, kind: BoardKind) -> Result<(), String> {
    let bytes: &[u8] = match (kind, boot.policy().chip) {
        (BoardKind::Binary, Chip::Ipq5332) => &IPQ_BOARD,
        (BoardKind::Binary, Chip::Qcn6432) => &QCN_BOARD,
        _ => &[1, 2, 3],
    };
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind,
        bytes,
    }))?;
    finish_file(boot, GOOD).map(|_| ())
}

fn validate_optional_board(boot: &mut Boot<&'static [u8]>) -> Result<(), String> {
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Elf,
            bytes: b"\x7fELF",
        }),
        Err(Error::UnsupportedBoardFormat)
    );
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Binary,
            bytes: &[1],
        }),
        Err(Error::BoardData(
            wireless_ath12k::board_data::Error::Truncated
        ))
    );
    assert!(check(boot.board_provenance())?.is_none());
    file(boot, BoardKind::Binary)?;
    check(boot.skip_calibration())?;
    let provenance = check(boot.board_provenance())?.ok_or("missing board")?;
    assert_eq!(provenance.calibration, CalibrationState::Missing);
    assert_eq!(provenance.profile.board().bytes(), &IPQ_BOARD);
    assert!(provenance.profile.calibration().is_none());
    Ok(())
}

#[test]
fn dynamic_split_retry_and_early_indications_preserve_order() -> Result<(), String> {
    let mut boot = discover(POLICY)?;
    let mut out = [0; 128];
    let first = check(boot.memory_request(ORIGIN, memory_request()))?;
    check(boot.check_memory_request(&first))?;
    assert_eq!(
        boot.prepare_memory(&first, Grants::Dynamic(&[]), &mut out),
        Err(Error::InvalidGrants)
    );
    let (ticket, _) = check(boot.prepare_memory(&first, Grants::SplitRetry, &mut out))?;
    assert_eq!(boot.check_memory_request(&first), Err(Error::Busy));
    check(boot.publish(ticket))?;
    assert_eq!(
        boot.memory_request(ORIGIN, memory_request()).err(),
        Some(Error::Deferred)
    );
    check(boot.response(ORIGIN, reply(ticket, &[2, 4, 0, 1, 0, 0, 0])))?;
    assert_eq!(boot.phase(), Phase::AwaitMemory);
    let second = check(boot.memory_request(ORIGIN, memory_request()))?;
    assert_eq!(boot.check_memory_request(&first), Err(Error::WrongRequest));
    check(boot.check_memory_request(&second))?;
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
    validate_optional_board(&mut boot)?;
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

fn fixed_target_before_board(
    policy: Policy,
    payload: &[u8],
) -> Result<Boot<&'static [u8]>, String> {
    let mut boot = discover(Policy {
        memory: MemoryMode::Fixed,
        ..policy
    })?;
    let token = check(boot.memory_request(ORIGIN, memory_request()))?;
    let address = NonZeroU64::new(GRANT.address).ok_or("address")?;
    let regions = Reservations {
        bus: Bus::HybridQ6,
        host_ddr: check(Reservation::new(address.get(), 65536))?,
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
    Ok(boot)
}

fn fixed_target(policy: Policy, payload: &[u8]) -> Result<Boot<&'static [u8]>, String> {
    let mut boot = fixed_target_before_board(policy, payload)?;
    file(&mut boot, BoardKind::Binary)?;
    Ok(boot)
}

#[test]
fn rejected_board_receipt_borrows_complete_original_artifact() -> Result<(), String> {
    let mut boot = fixed_target_before_board(POLICY, GOOD)?;
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind: BoardKind::Binary,
        bytes: &IPQ_BOARD,
    }))?;
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let (first, _) = check(boot.prepare_file(&mut out))?;
    accept(&mut boot, first, GOOD)?;
    let (terminal, _) = check(boot.prepare_file(&mut out))?;
    check(boot.publish(terminal))?;
    assert_eq!(
        boot.response(ORIGIN, reply(terminal, DENIED)),
        Err(Error::Download(qmi_download::Error::Rejected(
            FirmwareResult {
                result: 1,
                error: 23,
            }
        )))
    );
    let (receipt, source) = boot.failed_file().ok_or("missing board rejection")?;
    assert_eq!(receipt.ticket(), terminal);
    assert_eq!(receipt.acknowledged_bytes(), u32::from(CHUNK_BYTES));
    assert!(core::ptr::eq(
        *source.ok_or("missing original board")?,
        IPQ_BOARD.as_slice()
    ));
    assert!(check(boot.board_provenance())?.is_none());
    Ok(())
}

#[test]
fn rejected_required_eeprom_has_no_host_artifact() -> Result<(), String> {
    let mut boot = fixed_target(
        Policy {
            calibration: Calibration::Required,
            ..POLICY
        },
        &[2, 4, 0, 0, 0, 0, 0, 0x19, 4, 0, 1, 0, 0, 0],
    )?;
    check(boot.start_file(File::Eeprom { board_id: 0xff }))?;
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    check(boot.publish(ticket))?;
    assert_eq!(
        boot.response(ORIGIN, reply(ticket, DENIED)),
        Err(Error::Download(qmi_download::Error::Rejected(
            FirmwareResult {
                result: 1,
                error: 23,
            }
        )))
    );
    let (receipt, source) = boot.failed_file().ok_or("missing EEPROM rejection")?;
    assert_eq!(receipt.kind(), DownloadKind::Eeprom { board_id: 0xff });
    assert_eq!(receipt.ticket(), ticket);
    assert_eq!(receipt.acknowledged_bytes(), 0);
    assert!(source.is_none());
    Ok(())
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
    assert_eq!(boot.skip_calibration(), Err(Error::WrongFile));
    check(boot.start_file(File::Eeprom { board_id: 0xff }))?;
    let mut out = [0; 128];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    accept(&mut boot, ticket, DENIED)?;
    assert_eq!(boot.phase(), Phase::M3);
    let provenance = check(boot.board_provenance())?.ok_or("missing board")?;
    let CalibrationState::EepromRejected(receipt) = provenance.calibration else {
        return Err("missing EEPROM rejection receipt".into());
    };
    assert_eq!(receipt.ticket(), ticket);
    assert_eq!(
        receipt.result(),
        FirmwareResult {
            result: 1,
            error: 23
        }
    );
    assert_eq!(receipt.acknowledged_bytes(), 0);
    assert_eq!(receipt.acknowledged_segments(), 0);
    assert!(provenance.profile.calibration().is_none());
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
        bytes: &IPQ_CAL,
    }))?;
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    check(boot.publish(ticket))?;
    check(boot.fault(ticket))?;
    assert_eq!(boot.phase(), Phase::Faulted);
    assert_eq!(
        boot.response(ORIGIN, reply(ticket, GOOD)),
        Err(Error::WrongPhase(Phase::Faulted))
    );
    assert!(boot.prepare_file(&mut out).is_err());
    assert_eq!(boot.failed_file(), None);
    Ok(())
}

#[test]
fn required_rejection_keeps_terminal_receipt_without_claiming_completion() -> Result<(), String> {
    let mut boot = fixed_target(
        Policy {
            calibration: Calibration::Required,
            ..POLICY
        },
        GOOD,
    )?;
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind: BoardKind::Calibration,
        bytes: &IPQ_CAL,
    }))?;
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let (first, _) = check(boot.prepare_file(&mut out))?;
    accept(&mut boot, first, GOOD)?;
    assert_eq!(boot.failed_file(), None);
    let (terminal, _) = check(boot.prepare_file(&mut out))?;
    check(boot.publish(terminal))?;
    let result = FirmwareResult {
        result: 1,
        error: 23,
    };
    assert_eq!(
        boot.response(ORIGIN, reply(terminal, DENIED)),
        Err(Error::Download(qmi_download::Error::Rejected(result)))
    );
    assert_eq!(boot.phase(), Phase::Faulted);
    let (receipt, source) = boot.failed_file().ok_or("missing required rejection")?;
    assert!(core::ptr::eq(
        *source.ok_or("missing original failed artifact")?,
        IPQ_CAL.as_slice()
    ));
    assert_eq!(receipt.ticket(), terminal);
    assert_eq!(
        receipt.kind(),
        DownloadKind::Board {
            board_id: 0xff,
            kind: BoardKind::Calibration
        }
    );
    assert_eq!(receipt.result(), result);
    assert_eq!(receipt.total_bytes() as usize, IPQ_CAL.len());
    assert_eq!(receipt.acknowledged_bytes(), u32::from(CHUNK_BYTES));
    assert_eq!(receipt.acknowledged_segments(), 1);
    let provenance = check(boot.board_provenance())?.ok_or("missing board")?;
    assert_eq!(
        provenance.calibration,
        CalibrationState::HostRejected(receipt)
    );
    assert!(core::ptr::eq(
        *provenance
            .calibration_source
            .ok_or("missing rejected source")?,
        IPQ_CAL.as_slice()
    ));
    Ok(())
}

// Patch 712 INI precedes memory negotiation; patch 701 BAR precedes BDF,
// and the GIC MSI completion precedes host runtime initialization.
#[test]
fn qcn6432_hybrid_boot_requires_ini_bar_mapping_and_msi() -> Result<(), String> {
    let policy = Policy {
        chip: Chip::Qcn6432,
        calibration: Calibration::None,
        auxiliary: false,
        ..POLICY
    };
    let mut boot = discover(policy)?;
    let mut out = [0; 128];
    assert_eq!(
        boot.memory_request(ORIGIN, memory_request()).err(),
        Some(Error::Deferred)
    );
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Regdb,
            bytes: &[1]
        }),
        Err(Error::WrongFile)
    );
    check(boot.start_file(File::Ini(&[1, 2, 3])))?;
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    assert_eq!(ticket.header().message, MessageId::INI_DOWNLOAD);
    accept(&mut boot, ticket, GOOD)?;
    let memory = check(boot.memory_request(ORIGIN, memory_request()))?;
    let (ticket, _) = check(boot.prepare_memory(&memory, Grants::Dynamic(&[GRANT]), &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    target(&mut boot, GOOD)?;
    assert_eq!(boot.phase(), Phase::DeviceInfo);
    let (ticket, _) = check(boot.prepare_device(&mut out))?;
    let bar = [
        2, 4, 0, 0, 0, 0, 0, 0x10, 8, 0, 0, 0, 0, 0x80, 1, 0, 0, 0, 0x11, 4, 0, 0, 0, 0x20, 0,
    ];
    accept(&mut boot, ticket, &bar)?;
    assert_eq!(boot.phase(), Phase::MapBar);
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Regdb,
            bytes: &[1]
        }),
        Err(Error::WrongFile)
    );
    let expected = boot.pending_bar().ok_or("missing BAR")?;
    assert_eq!(expected.address.get(), 0x1_8000_0000);
    assert_eq!(expected.size.get(), 0x20_0000);
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        boot.confirm_bar(stale, expected),
        Err(Error::Session(qmi_session::Error::WrongService))
    );
    assert_eq!(
        boot.confirm_bar(
            ORIGIN,
            Span {
                size: NonZeroU32::MIN,
                ..expected
            }
        ),
        Err(Error::WrongBar)
    );
    check(boot.confirm_bar(ORIGIN, expected))?;
    file(&mut boot, BoardKind::Regdb)?;
    file(&mut boot, BoardKind::Binary)?;
    let (ticket, _) = check(boot.prepare_image(Image::RemoteprocM3, &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    assert_eq!(
        boot.confirm_msi(ORIGIN),
        Err(Error::WrongPhase(Phase::AwaitFirmwareReady))
    );
    check(boot.ready_indication(ORIGIN, firmware_ready()))?;
    assert_eq!(boot.phase(), Phase::AwaitMsi);
    assert_eq!(
        boot.confirm_msi(stale),
        Err(Error::Session(qmi_session::Error::WrongService))
    );
    check(boot.confirm_msi(ORIGIN))?;
    assert_eq!(boot.phase(), Phase::Ready);
    Ok(())
}

fn runtime_ready() -> Result<Boot<&'static [u8]>, String> {
    let policy = Policy {
        calibration: Calibration::None,
        auxiliary: false,
        ..POLICY
    };
    let mut boot = fixed_target(policy, GOOD)?;
    let mut out = [0; 128];
    let (ticket, _) = check(boot.prepare_image(Image::RemoteprocM3, &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    check(boot.ready_indication(ORIGIN, firmware_ready()))?;
    Ok(boot)
}

#[test]
fn wlan_acknowledgments_gate_htc_start_and_shutdown() -> Result<(), String> {
    use wireless_ath12k::{
        htc,
        qmi_wlan::{MAX_CONFIG_DATAGRAM, OperatingMode},
        transport::{ReadyEvent, TransportSlot},
    };
    let mut boot = runtime_ready()?;
    let mut out = [0; MAX_CONFIG_DATAGRAM];
    let frame = [
        0, 2, 16, 0, 8, 0, 0, 0, 1, 0, 16, 0, 0, 1, 9, 0, 1, 4, 0, 0, 0, 3, 0, 0,
    ];
    let mut ready = Some(check(ReadyEvent::parse(ORIGIN.boot, 1, &frame))?);
    let mut slot = TransportSlot::EMPTY;
    assert_eq!(boot.running_identity(), None);
    assert!(matches!(
        boot.start_transport(ORIGIN, &mut ready, &mut slot),
        Err(Error::WrongPhase(Phase::Ready))
    ));
    assert_eq!(
        boot.prepare_start(OperatingMode::Normal, &mut out),
        Err(Error::WrongPhase(Phase::Ready))
    );
    let (logging, _) = check(boot.prepare_logging(true, &mut out))?;
    accept(&mut boot, logging, GOOD)?;
    let (config, _) = check(boot.prepare_configuration(&mut out))?;
    check(boot.cancel(config))?;
    let (config, _) = check(boot.prepare_configuration(&mut out))?;
    assert!(config.header().transaction > logging.header().transaction);
    accept(&mut boot, config, GOOD)?;
    let (start, _) = check(boot.prepare_start(OperatingMode::Normal, &mut out))?;
    check(boot.publish(start))?;
    assert_eq!(boot.running_identity(), None);
    assert_eq!(
        boot.response(ORIGIN, reply(config, GOOD)),
        Err(Error::Session(qmi_session::Error::WrongTransaction))
    );
    check(boot.response(ORIGIN, reply(start, GOOD)))?;
    assert_eq!(boot.phase(), Phase::AwaitHif);
    assert_eq!(boot.running_identity(), None);
    assert!(matches!(
        boot.start_transport(ORIGIN, &mut ready, &mut slot),
        Err(Error::WrongPhase(Phase::AwaitHif))
    ));
    let wrong_boot = BootIdentity {
        generation: ORIGIN.boot.generation.saturating_add(1),
        ..ORIGIN.boot
    };
    assert_eq!(
        boot.confirm_hif(ORIGIN, hif_ready(wrong_boot, Chip::Ipq5332)?),
        Err(Error::WrongHif)
    );
    assert_eq!(
        boot.confirm_hif(ORIGIN, hif_ready(ORIGIN.boot, Chip::Qcn6432)?),
        Err(Error::WrongHif)
    );
    check(boot.confirm_hif(ORIGIN, hif_ready(ORIGIN.boot, Chip::Ipq5332)?))?;
    assert_eq!(boot.running_identity(), Some(ORIGIN));
    assert_eq!(
        check(boot.service_pipes(ORIGIN, htc::Service::HTT))?,
        (4, 1)
    );
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert!(matches!(
        boot.start_transport(stale, &mut ready, &mut slot),
        Err(Error::Session(qmi_session::Error::WrongService))
    ));
    assert!(ready.is_some());
    verify_ready_origin(&mut boot, wrong_boot, &frame)?;
    check(boot.start_transport(ORIGIN, &mut ready, &mut slot))?;
    let transport = slot.get().ok_or("inactive transport")?;
    assert!(ready.is_none());
    assert_eq!(transport.available(htc::Endpoint::CONTROL), 3);
    let binding = transport
        .binding(htc::Endpoint::CONTROL)
        .ok_or("missing control binding")?;
    assert_eq!((binding.tx_pipe, binding.rx_pipe), (0, 1));
    assert!(matches!(
        boot.start_transport(ORIGIN, &mut ready, &mut slot),
        Err(Error::TransportStarted)
    ));
    assert_eq!(boot.off(), None);
    let (stop, _) = check(boot.prepare_stop(&mut out))?;
    assert_eq!(boot.running_identity(), None);
    assert_eq!(boot.off(), None);
    check(boot.cancel(stop))?;
    assert_eq!(boot.running_identity(), Some(ORIGIN));
    assert_eq!(boot.off(), None);
    let (stop, _) = check(boot.prepare_stop(&mut out))?;
    accept(&mut boot, stop, GOOD)?;
    assert_eq!(boot.phase(), Phase::Stopped);
    assert_eq!(boot.running_identity(), None);
    assert!(boot.service_pipes(ORIGIN, htc::Service::HTT).is_err());
    let off = boot.off().ok_or("missing correlated OFF acknowledgement")?;
    assert_eq!(off.identity(), ORIGIN);
    assert_eq!(off.chip(), Chip::Ipq5332);
    check(boot.service_lost(ORIGIN))?;
    assert_eq!(boot.off(), None);
    Ok(())
}

fn verify_ready_origin(
    boot: &mut Boot<&[u8]>,
    wrong_boot: BootIdentity,
    frame: &[u8],
) -> Result<(), String> {
    use wireless_ath12k::transport::{self, ReadyEvent, TransportSlot};
    let mut slot = TransportSlot::EMPTY;
    let mut wrong_pipe = Some(check(ReadyEvent::parse(ORIGIN.boot, 2, frame))?);
    assert!(matches!(
        boot.start_transport(ORIGIN, &mut wrong_pipe, &mut slot),
        Err(Error::Transport(transport::Error::WrongPipe))
    ));
    assert!(wrong_pipe.is_some());
    let mut wrong_epoch = Some(check(ReadyEvent::parse(wrong_boot, 1, frame))?);
    assert!(matches!(
        boot.start_transport(ORIGIN, &mut wrong_epoch, &mut slot),
        Err(Error::Transport(transport::Error::WrongBoot))
    ));
    assert!(wrong_epoch.is_some());
    Ok(())
}

#[test]
fn wlan_rejection_and_uncertain_mode_publication_never_authorize_runtime() -> Result<(), String> {
    use wireless_ath12k::qmi_wlan::{MAX_CONFIG_DATAGRAM, OperatingMode};
    let mut boot = runtime_ready()?;
    let mut out = [0; MAX_CONFIG_DATAGRAM];
    let (logging, _) = check(boot.prepare_logging(true, &mut out))?;
    accept(&mut boot, logging, GOOD)?;
    let (config, _) = check(boot.prepare_configuration(&mut out))?;
    check(boot.publish(config))?;
    assert_eq!(
        boot.response(ORIGIN, reply(config, DENIED)),
        Err(Error::Rejected(FirmwareResult {
            result: 1,
            error: 23
        }))
    );
    assert_eq!(boot.phase(), Phase::Faulted);
    assert_eq!(boot.running_identity(), None);

    let mut boot = runtime_ready()?;
    let (logging, _) = check(boot.prepare_logging(true, &mut out))?;
    accept(&mut boot, logging, GOOD)?;
    let (config, _) = check(boot.prepare_configuration(&mut out))?;
    accept(&mut boot, config, GOOD)?;
    let (start, _) = check(boot.prepare_start(OperatingMode::Normal, &mut out))?;
    check(boot.publish(start))?;
    check(boot.fault(start))?;
    assert_eq!(boot.phase(), Phase::Faulted);
    assert_eq!(boot.running_identity(), None);
    Ok(())
}

#[path = "support/ce_fixture.rs"]
mod ce_fixture;

#[derive(Debug)]
struct MockRegisters;

impl wireless_ath12k::srng_hw::Io for MockRegisters {
    type Error = core::convert::Infallible;
    fn write32(
        &mut self,
        _: wireless_ath12k::srng_hw::Register,
        _: u32,
    ) -> Result<(), Self::Error> {
        Ok(())
    }
    fn read32(&mut self, _: wireless_ath12k::srng_hw::Register) -> Result<u32, Self::Error> {
        Ok(0)
    }
    fn zero_dma(&mut self, _: wireless_ath12k::srng_hw::DmaRegion) -> Result<(), Self::Error> {
        Ok(())
    }
    fn publish_dma(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

fn hif_ready(boot: BootIdentity, chip: Chip) -> Result<ce_hw::Ready, String> {
    let setup = check(ce_fixture::device_setup(boot, chip))?;
    let mut slots = core::array::from_fn(|_| None);
    let mut device =
        check(check(ce_hw::DevicePlan::new(&setup))?.initialize(&mut MockRegisters, &mut slots))?;
    // This synthetic adapter has no DMA or IRQs, so taking the witnesses
    // models its successful owner construction and HIF start.
    for pipe in 0..ce_hw::PIPE_COUNT {
        let _ = check(device.take(check(u8::try_from(pipe))?))?;
    }
    check(device.confirm_hif_started())
}

#[test]
fn ingress_retains_ready_until_hif_and_drives_required_connections() -> Result<(), String> {
    use wireless_ath12k::{
        htc::{Endpoint, Service},
        htc_ingress::{self, Ingress},
        qmi_wlan::{MAX_CONFIG_DATAGRAM, OperatingMode},
        transport::{ControlPhase, ReadyEvent},
    };
    let frame = [
        0, 2, 16, 0, 8, 0, 0, 0, 1, 0, 16, 0, 0, 1, 9, 0, 1, 4, 0, 0, 0, 3, 0, 0,
    ];
    let mut boot = runtime_ready()?;
    let mut ingress = check(Ingress::new(
        ORIGIN.boot,
        Box::new(wireless_ath12k::transport::TransportSlot::EMPTY),
    ))?;
    assert!(!check(ingress.activate(&mut boot, ORIGIN))?);
    check(ingress.retain_ready(check(ReadyEvent::parse(ORIGIN.boot, 1, &frame))?))?;
    assert_eq!(
        ingress.activate(&mut boot, ORIGIN),
        Err(htc_ingress::Error::Boot(Error::WrongPhase(Phase::Ready)))
    );
    let mut out = [0; MAX_CONFIG_DATAGRAM];
    let (logging, _) = check(boot.prepare_logging(true, &mut out))?;
    accept(&mut boot, logging, GOOD)?;
    let (config, _) = check(boot.prepare_configuration(&mut out))?;
    accept(&mut boot, config, GOOD)?;
    let (start, _) = check(boot.prepare_start(OperatingMode::Normal, &mut out))?;
    accept(&mut boot, start, GOOD)?;
    assert_eq!(
        ingress.activate(&mut boot, ORIGIN),
        Err(htc_ingress::Error::Boot(Error::WrongPhase(Phase::AwaitHif)))
    );
    check(boot.confirm_hif(ORIGIN, hif_ready(ORIGIN.boot, Chip::Ipq5332)?))?;
    assert!(check(ingress.activate(&mut boot, ORIGIN))?);
    assert!(!check(ingress.activate(&mut boot, ORIGIN))?);
    assert_eq!(
        check(ingress.transport_mut())?.available(Endpoint::CONTROL),
        3
    );
    for (service, endpoint) in [(Service::HTT, 8), (Service::WMI, 1)] {
        let frame = check(ingress.next_control())?.ok_or("missing connection")?;
        assert_eq!(&frame.bytes()[10..12], &service.0.to_le_bytes());
        assert!(check(ingress.next_control())?.is_none());
        let transport = check(ingress.transport_mut())?;
        check(transport.published(frame.into_reservation(), None))?;
        let mut reply = [
            0, 0, 12, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, endpoint, 0, 8, 0, 0, 0, 0,
        ];
        reply[10..12].copy_from_slice(&service.0.to_le_bytes());
        check(transport.receive(ORIGIN.boot, 1, &reply, None))?;
    }
    let setup = check(ingress.next_control())?.ok_or("setup")?;
    check(check(ingress.transport_mut())?.published(setup.into_reservation(), None))?;
    assert_eq!(
        check(ingress.transport_mut())?.control_phase(),
        ControlPhase::Running
    );
    assert!(check(ingress.next_control())?.is_none());
    ingress.close();
    assert_eq!(
        ingress.next_control().err(),
        Some(htc_ingress::Error::Closed)
    );
    Ok(())
}

#[test]
fn invalid_calibration_never_starts_a_transfer() -> Result<(), String> {
    let mut boot = fixed_target(POLICY, GOOD)?;
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Calibration,
            bytes: &QCN_BOARD,
        }),
        Err(Error::BoardData(
            wireless_ath12k::board_data::Error::BandMismatch
        ))
    );
    assert!(!boot.file_active());
    assert_eq!(boot.phase(), Phase::Calibration);
    assert_eq!(
        boot.start_file(File::Board {
            board_id: 0xff,
            kind: BoardKind::Calibration,
            bytes: &BAD_CAL,
        }),
        Err(Error::BoardData(
            wireless_ath12k::board_data::Error::Checksum
        ))
    );
    assert!(!boot.file_active());
    assert_eq!(boot.phase(), Phase::Calibration);
    assert_eq!(
        check(boot.board_provenance())?
            .ok_or("missing board")?
            .calibration,
        CalibrationState::Pending
    );
    Ok(())
}

#[test]
fn original_calibration_pair_and_receipts_are_retained_until_boot_end() -> Result<(), String> {
    let mut boot = fixed_target(POLICY, GOOD)?;
    let before = check(boot.board_provenance())?.ok_or("missing board")?;
    assert_eq!(before.origin, ORIGIN);
    assert_eq!(before.target.board, 0xff);
    assert_eq!(before.calibration, CalibrationState::Pending);
    let board_bytes = u32::try_from(IPQ_BOARD.len()).map_err(|e| format!("{e:?}"))?;
    assert_eq!(before.board_receipt.acknowledged_bytes(), board_bytes);
    assert_eq!(
        before.board_receipt.acknowledged_segments(),
        board_bytes.div_ceil(u32::from(CHUNK_BYTES))
    );
    assert_eq!(before.board_receipt.result().result, 0);
    let board_receipt = before.board_receipt;
    assert!(core::ptr::eq(
        before.profile.board().bytes(),
        IPQ_BOARD.as_slice()
    ));
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind: BoardKind::Calibration,
        bytes: &IPQ_CAL,
    }))?;
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let (ticket, _) = check(boot.prepare_file(&mut out))?;
    check(boot.publish(ticket))?;
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert!(boot.response(stale, reply(ticket, GOOD)).is_err());
    assert_eq!(
        check(boot.board_provenance())?
            .ok_or("missing board")?
            .calibration,
        CalibrationState::Pending
    );
    check(boot.response(ORIGIN, reply(ticket, GOOD)))?;
    assert_eq!(
        check(boot.board_provenance())?
            .ok_or("missing board")?
            .calibration,
        CalibrationState::Pending
    );
    let terminal = finish_file(&mut boot, GOOD)?;
    let after = check(boot.board_provenance())?.ok_or("missing board")?;
    let CalibrationState::HostAcknowledged(receipt) = after.calibration else {
        return Err("missing calibration acknowledgment".into());
    };
    let calibration_bytes = u32::try_from(IPQ_CAL.len()).map_err(|e| format!("{e:?}"))?;
    assert_eq!(receipt.ticket(), terminal);
    assert_ne!(receipt.ticket(), ticket);
    assert_eq!(receipt.result().result, 0);
    assert_eq!(receipt.acknowledged_bytes(), calibration_bytes);
    assert_eq!(
        receipt.acknowledged_segments(),
        calibration_bytes.div_ceil(u32::from(CHUNK_BYTES))
    );
    assert_eq!(after.board_receipt, board_receipt);
    assert!(core::ptr::eq(
        after.profile.board().bytes(),
        IPQ_BOARD.as_slice()
    ));
    assert!(core::ptr::eq(
        after
            .profile
            .calibration()
            .ok_or("missing calibration")?
            .bytes(),
        IPQ_CAL.as_slice()
    ));
    let (ticket, _) = check(boot.prepare_image(Image::RemoteprocM3, &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    let later = check(boot.board_provenance())?.ok_or("missing board")?;
    assert_eq!(
        later.calibration,
        CalibrationState::HostAcknowledged(receipt)
    );
    assert_eq!(later.board_receipt, board_receipt);
    assert_eq!(
        later
            .profile
            .calibration()
            .ok_or("missing calibration")?
            .bytes(),
        &IPQ_CAL
    );
    Ok(())
}

#[test]
fn rejected_host_bytes_are_retained_without_claiming_application() -> Result<(), String> {
    let mut boot = fixed_target(POLICY, GOOD)?;
    check(boot.start_file(File::Board {
        board_id: 0xff,
        kind: BoardKind::Calibration,
        bytes: &IPQ_CAL,
    }))?;
    let mut out = vec![0; MAX_DATAGRAM_BYTES];
    let (first, _) = check(boot.prepare_file(&mut out))?;
    accept(&mut boot, first, GOOD)?;
    let rejected = finish_file(&mut boot, DENIED)?;
    let provenance = check(boot.board_provenance())?.ok_or("missing board")?;
    let CalibrationState::HostRejected(receipt) = provenance.calibration else {
        return Err("missing rejection receipt".into());
    };
    assert_eq!(receipt.ticket(), rejected);
    assert_ne!(receipt.ticket(), first);
    assert_eq!(
        receipt.result(),
        FirmwareResult {
            result: 1,
            error: 23
        }
    );
    assert_eq!(receipt.acknowledged_bytes(), u32::from(CHUNK_BYTES));
    assert_eq!(receipt.acknowledged_segments(), 1);
    assert_eq!(
        provenance
            .profile
            .calibration()
            .ok_or("missing rejected source")?
            .bytes(),
        &IPQ_CAL
    );
    assert_eq!(boot.phase(), Phase::M3);
    assert_eq!(boot.failed_file(), None);
    let (ticket, _) = check(boot.prepare_image(Image::RemoteprocM3, &mut out))?;
    check(boot.publish(ticket))?;
    check(boot.fault(ticket))?;
    assert_eq!(boot.phase(), Phase::Faulted);
    assert_eq!(boot.failed_file(), None);
    Ok(())
}

fn start_calibration_transport(
    boot: &mut Boot<&'static [u8]>,
    advertised: bool,
) -> Result<
    (
        wireless_ath12k::transport::Transport,
        wireless_ath12k::htc::Endpoint,
    ),
    String,
> {
    use wireless_ath12k::{
        htc::Service,
        qmi_wlan::{MAX_CONFIG_DATAGRAM, OperatingMode},
        transport::{ReadyEvent, TransportSlot},
    };
    let mut out = [0; MAX_CONFIG_DATAGRAM];
    let (logging, _) = check(boot.prepare_logging(true, &mut out))?;
    accept(boot, logging, GOOD)?;
    let (config, _) = check(boot.prepare_configuration(&mut out))?;
    accept(boot, config, GOOD)?;
    let (start, _) = check(boot.prepare_start(OperatingMode::Normal, &mut out))?;
    accept(boot, start, GOOD)?;
    check(boot.confirm_hif(ORIGIN, hif_ready(ORIGIN.boot, Chip::Ipq5332)?))?;

    // HTC READY, 128 credits of size 256, one physical WMI endpoint.
    let frame = [0, 0, 8, 0, 0, 0, 0, 0, 1, 0, 128, 0, 0, 1, 9, 0];
    let mut ready = Some(check(ReadyEvent::parse(ORIGIN.boot, 1, &frame))?);
    let mut slot = TransportSlot::EMPTY;
    check(boot.start_transport(ORIGIN, &mut ready, &mut slot))?;
    let mut transport = slot.into_transport().ok_or("active transport")?;
    let endpoint = check(htc_fixture::install(
        &mut transport,
        ORIGIN.boot,
        Service::WMI,
        1,
        2048,
    ))?;
    check(htc_fixture::finish(&mut transport, ORIGIN.boot))?;
    calibration_fixture::acknowledge(
        &mut transport,
        ORIGIN.boot,
        endpoint,
        Chip::Ipq5332,
        advertised,
    )?;
    Ok((transport, endpoint))
}

#[test]
fn firmware_report_remains_with_the_original_acknowledged_board_owner() -> Result<(), String> {
    use wireless_ath12k::wmi_calibration::{Report, State};
    let mut boot = runtime_ready()?;
    let before = check(boot.board_provenance())?.ok_or("board provenance")?;
    assert_eq!(before.firmware_query, None);
    assert_eq!(before.origin, ORIGIN);
    let calibration = before.calibration;
    let (mut transport, endpoint) = start_calibration_transport(&mut boot, true)?;
    let unsent = transport
        .calibration_version()
        .ok_or("missing initial disposition")?;
    assert_eq!(unsent.boot(), ORIGIN.boot);
    assert_eq!(unsent.state(), State::NotSent);
    assert!(check(boot.observe_calibration_query(unsent))?);
    assert!(!check(boot.observe_calibration_query(unsent))?);
    assert_eq!(
        check(boot.board_provenance())?
            .ok_or("board provenance")?
            .firmware_query,
        Some(unsent)
    );

    let query = check(transport.prepare_calibration_version())?.ok_or("query")?;
    let ticket = query.ticket();
    assert_eq!(transport.calibration_version(), Some(unsent));
    check(transport.published(query.into_reservation(), None))?;
    let awaiting = transport
        .calibration_version()
        .ok_or("missing publication")?;
    assert_eq!(awaiting.state(), State::Awaiting(ticket));
    assert!(check(boot.observe_calibration_query(awaiting))?);
    assert!(boot.observe_calibration_query(unsent).is_err());
    assert_eq!(
        check(boot.board_provenance())?
            .ok_or("board provenance")?
            .firmware_query,
        Some(awaiting)
    );
    check(transport.receive(
        ORIGIN.boot,
        2,
        &wmi_fixture::htc_event(endpoint, &calibration_fixture::REPORT)?,
        None,
    ))?;
    let reported = transport.calibration_version().ok_or("missing report")?;
    let State::Reported(observed) = reported.state() else {
        return Err("missing report".into());
    };
    assert_eq!(observed.publication(), ticket);
    assert!(check(boot.observe_calibration_query(reported))?);
    assert!(!check(boot.observe_calibration_query(reported))?);
    assert!(boot.observe_calibration_query(awaiting).is_err());
    let after = check(boot.board_provenance())?.ok_or("board provenance")?;
    assert_eq!(after.firmware_query, Some(reported));
    assert_eq!(after.origin, ORIGIN);
    assert_eq!(after.calibration, calibration);
    assert_eq!(after.profile.board().bytes().as_ptr(), IPQ_BOARD.as_ptr());
    assert_eq!(
        observed.report(),
        check(Report::parse(&calibration_fixture::REPORT))?
    );

    Ok(())
}

#[test]
fn unsupported_calibration_service_and_foreign_epoch_remain_distinct() -> Result<(), String> {
    use wireless_ath12k::{
        htc::{Ready, Service},
        transport::TransportSlot,
        wmi_calibration::State,
    };
    let mut boot = runtime_ready()?;
    let (mut original, _) = start_calibration_transport(&mut boot, false)?;
    let snapshot = original
        .calibration_version()
        .ok_or("missing service inventory")?;
    assert_eq!(snapshot.state(), State::NotAdvertised);
    assert!(check(boot.observe_calibration_query(snapshot))?);
    assert!(!check(boot.observe_calibration_query(snapshot))?);
    assert!(check(original.prepare_calibration_version())?.is_none());

    let foreign = BootIdentity {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..ORIGIN.boot
    };
    let mut slot = TransportSlot::EMPTY;
    let transport = check(slot.configure(
        foreign,
        Ready {
            credits: 128,
            credit_size: 256,
            max_endpoints: 9,
            extended: None,
        },
        1,
        wireless_ath12k::ce_profile::configuration(Chip::Ipq5332),
    ))?;
    let endpoint = check(htc_fixture::install(
        transport,
        foreign,
        Service::WMI,
        1,
        2048,
    ))?;
    check(htc_fixture::finish(transport, foreign))?;
    calibration_fixture::acknowledge(transport, foreign, endpoint, Chip::Ipq5332, false)?;
    let other = transport
        .calibration_version()
        .ok_or("missing foreign service inventory")?;
    assert_eq!(other.state(), snapshot.state());
    assert_ne!(other.boot(), snapshot.boot());
    assert_eq!(
        boot.observe_calibration_query(other),
        Err(Error::WrongRequest)
    );
    assert_eq!(
        check(boot.board_provenance())?
            .ok_or("board provenance")?
            .firmware_query,
        Some(snapshot)
    );
    let mut inactive = Boot::<&[u8]>::new(ORIGIN, POLICY);
    assert!(inactive.observe_calibration_query(snapshot).is_err());
    Ok(())
}

#[test]
fn diagnostic_commands_use_original_lane_and_end_at_off() -> Result<(), String> {
    use wireless_ath12k::qmi::diagnostic::{
        Command, MloEnable, MloRing, ReadResult, RegisterWord, Reply, TqmCache, TqmPrefetch,
    };
    use wireless_ath12k::qmi_wlan::{MAX_CONFIG_DATAGRAM, OperatingMode};
    let mut boot = runtime_ready()?;
    let mut out = [0; MAX_CONFIG_DATAGRAM];
    let register = RegisterWord::new(0x00a3_c000).ok_or("register")?;
    let read = Command::Read(register);
    assert_eq!(
        boot.prepare_diagnostic(read, &mut out),
        Err(Error::WrongPhase(Phase::Ready))
    );
    let (ticket, _) = check(boot.prepare_logging(true, &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    let (ticket, _) = check(boot.prepare_configuration(&mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    let (ticket, _) = check(boot.prepare_start(OperatingMode::Normal, &mut out))?;
    accept(&mut boot, ticket, GOOD)?;
    assert_eq!(
        boot.prepare_diagnostic(read, &mut out),
        Err(Error::WrongPhase(Phase::AwaitHif))
    );
    check(boot.confirm_hif(ORIGIN, hif_ready(ORIGIN.boot, Chip::Ipq5332)?))?;
    let (first, _) = check(boot.prepare_diagnostic(read, &mut out))?;
    assert_eq!(boot.prepare_stop(&mut out), Err(Error::Busy));
    check(boot.publish(first))?;
    let data = [2, 4, 0, 0, 0, 0, 0, 0x10, 6, 0, 4, 0, 1, 0, 0, 0];
    let stale = Identity {
        incarnation: ORIGIN.incarnation.saturating_add(1),
        ..ORIGIN
    };
    assert_eq!(
        boot.response(stale, reply(first, &data)),
        Err(Error::Session(qmi_session::Error::WrongService))
    );
    assert_eq!(boot.take_diagnostic_reply(first), None);
    check(boot.response(ORIGIN, reply(first, &data)))?;
    assert_eq!(boot.phase(), Phase::Running);
    assert_eq!(boot.prepare_stop(&mut out), Err(Error::Busy));
    assert_eq!(
        boot.take_diagnostic_reply(first),
        Some(Reply::Read(ReadResult::Word(1)))
    );
    let (block, _) = check(boot.prepare_diagnostic(Command::Tqm(TqmPrefetch::Block), &mut out))?;
    accept(&mut boot, block, GOOD)?;
    assert_eq!(boot.take_diagnostic_reply(first), None);
    assert_eq!(
        boot.take_diagnostic_reply(block),
        Some(Reply::Write(FirmwareResult {
            result: 0,
            error: 0
        }))
    );
    let foreign =
        MloEnable::new(MloRing::TqmOut1(Chip::Qcn6432), 0x43, false).ok_or("foreign ring")?;
    assert_eq!(
        boot.prepare_diagnostic(Command::Mlo(foreign), &mut out),
        Err(Error::WrongDiagnosticLayout)
    );
    let local = MloEnable::new(MloRing::TqmOut1(Chip::Ipq5332), 0x43, false).ok_or("local ring")?;
    let (ring, _) = check(boot.prepare_diagnostic(Command::Mlo(local), &mut out))?;
    accept(&mut boot, ring, GOOD)?;
    assert_eq!(
        boot.take_diagnostic_reply(ring),
        Some(Reply::Write(FirmwareResult {
            result: 0,
            error: 0
        }))
    );
    for command in [TqmCache::FlushEntire, TqmCache::Restore] {
        let (ticket, _) = check(boot.prepare_diagnostic(Command::TqmCache(command), &mut out))?;
        assert_eq!(boot.prepare_stop(&mut out), Err(Error::Busy));
        accept(&mut boot, ticket, GOOD)?;
        assert_eq!(boot.prepare_stop(&mut out), Err(Error::Busy));
        assert_eq!(
            boot.take_diagnostic_reply(ticket),
            Some(Reply::Write(FirmwareResult {
                result: 0,
                error: 0,
            }))
        );
        assert_eq!(boot.phase(), Phase::Running);
    }
    let (stop, _) = check(boot.prepare_stop(&mut out))?;
    accept(&mut boot, stop, GOOD)?;
    assert_eq!(
        boot.prepare_diagnostic(read, &mut out),
        Err(Error::WrongPhase(Phase::Stopped))
    );
    assert_eq!(
        boot.prepare_diagnostic(Command::Tqm(TqmPrefetch::Restore), &mut out),
        Err(Error::WrongPhase(Phase::Stopped))
    );
    assert_eq!(
        boot.prepare_diagnostic(Command::TqmCache(TqmCache::Restore), &mut out),
        Err(Error::WrongPhase(Phase::Stopped))
    );
    assert_eq!(boot.take_diagnostic_reply(block), None);
    Ok(())
}
