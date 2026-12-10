// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use std::fmt::Debug;
use wireless_ath12k::{
    ce_hw::{self, Chip},
    firmware_boot::{
        Boot, Calibration, Error, Grants, HostSettings, M3Loader, MemoryMode, Phase, Policy,
    },
    firmware_memory::{Bus, FixedLayout, Reservation, Reservations, Span},
    platform_lifecycle::{Inventory, MAX_DEVICES},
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

fn file(boot: &mut Boot<&'static [u8]>, kind: BoardKind) -> Result<(), String> {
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

fn fixed_target(policy: Policy, payload: &[u8]) -> Result<Boot<&'static [u8]>, String> {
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
