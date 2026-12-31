// SPDX-License-Identifier: GPL-2.0-only
//! Exercise actual profile selection against a register-backed TCL model.
use super::{PIPE, STALE, check, vdev_create, vdev_start, wmi_fixture};
use wireless_ath12k::{
    ce_hw::Chip,
    htc::Endpoint,
    htt::{PeerHardware, PeerMap},
    peer::{Generations, LinkId, LinkSlot, LinkSpec, MLD_COUNT, Registry, StationSlot, WireEvent},
    srng_hw::{Register, Space},
    tcl::{Checksums, Encapsulation, Encryption, ExtensionMode, Search},
    transport::{BootIdentity, Radio, VifTarget},
    tx_bank::{self, Packet, Route, Table},
    vdev::{Command, Lane},
    wmi_assoc::{Association, MAX_BYTES},
    wmi_init::{MemoryProfile, Plan},
    wmi_peer,
    wmi_vdev::{DataFormat, Event, Kind, Parameter, SetParam, Started, Up},
};
use wireless_mac80211::ap::BeaconTemplate;

struct Mmio {
    boot: BootIdentity,
    words: [Option<u32>; 48],
    failure: Option<usize>,
    corrupt: bool,
    operations: usize,
}

impl Mmio {
    const fn new(boot: BootIdentity) -> Self {
        Self {
            boot,
            words: [None; 48],
            failure: None,
            corrupt: false,
            operations: 0,
        }
    }

    fn access(&mut self, register: Register) -> Result<usize, &'static str> {
        if self.failure == Some(self.operations) {
            return Err("bus");
        }
        self.operations += 1;
        if register.space != Space::Device || !register.offset.is_multiple_of(4) {
            return Err("register");
        }
        let offset = register
            .offset
            .checked_sub(tx_bank::BASE)
            .ok_or("register")?;
        usize::try_from(offset / 4).map_err(|_| "register")
    }
}

impl tx_bank::Io for Mmio {
    type Error = &'static str;

    fn boot(&self) -> BootIdentity {
        self.boot
    }

    fn write(&mut self, register: Register, value: u32) -> Result<(), Self::Error> {
        let index = self.access(register)?;
        let word = self.words.get_mut(index).ok_or("register")?;
        // A live bank is immutable, even when a later VDEV wants the
        // same bank number with a different framing contract.
        if word.is_some_and(|prior| prior != value) {
            return Err("bank changed");
        }
        *word = Some(value);
        Ok(())
    }

    fn read(&mut self, register: Register) -> Result<u32, Self::Error> {
        let index = self.access(register)?;
        let word = self
            .words
            .get(index)
            .copied()
            .flatten()
            .ok_or("not programmed")?;
        Ok(if self.corrupt { word ^ 2 } else { word })
    }
}

pub fn initialize(plan: &Plan) -> Result<Table, String> {
    check(Table::initialize(plan, &mut Mmio::new(plan.boot())))
}

fn plan(chip: Chip) -> Result<Plan, String> {
    wmi_fixture::profile_plan_with_pdev(
        PIPE.boot,
        Endpoint::new(1).ok_or("endpoint")?,
        chip,
        MemoryProfile::Default,
        1,
        2,
    )
}

const fn target(table: Table) -> VifTarget {
    VifTarget {
        radio: table.radio(),
        vdev: 7,
        incarnation: core::num::NonZeroU64::MIN,
    }
}

fn publish(lane: &mut Lane, command: Command<'_>) -> Result<(), String> {
    let ticket = check(lane.prepare(command, &mut [0; 512]))?.ticket;
    check(lane.publish(ticket))
}

fn set_format(lane: &mut Lane, format: DataFormat) -> Result<(), String> {
    publish(
        lane,
        Command::SetParam(SetParam {
            target: lane.target(),
            parameter: Parameter::TxEncap(format),
        }),
    )
}

fn up(lane: &mut Lane, kind: Kind) -> Result<(), String> {
    let target = lane.target();
    if kind == Kind::Ap {
        let mut head = [0; 36];
        head[0] = 0x80;
        head[4..10].fill(255);
        head[10..16].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        head[16..22].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
        head[32] = 100;
        let frame = check(BeaconTemplate::new(&head, &[]))?;
        let template = check(wireless_ath12k::wmi_beacon::Template::new(
            target,
            frame,
            &[5, 4, 0, 2, 0, 0],
        ))?;
        publish(lane, Command::Beacon(template))?;
    }
    publish(
        lane,
        Command::Up(Up {
            target,
            aid: u32::from(kind == Kind::Station),
            bssid: [2, 1, 2, 3, 4, 5],
            non_transmitting: None,
        }),
    )
}

fn running(target: VifTarget, kind: Kind, format: DataFormat) -> Result<Lane, String> {
    let mut lane = Lane::new(target);
    let Command::Create(mut create) = vdev_create(target) else {
        return Err("create fixture".into());
    };
    create.kind = kind;
    if kind == Kind::Station {
        create.address = [2, 1, 2, 3, 4, 6];
    }
    publish(&mut lane, Command::Create(create))?;
    assert!(lane.tx_config().is_err());
    publish(&mut lane, vdev_start(target))?;
    check(lane.receive(
        target.radio.boot,
        Event::Started(Started {
            vdev: target.vdev,
            requestor: 0,
            restart: false,
            status: 0,
            chain_mask: 3,
            smps_mode: 0,
            mac_or_pdev: 2,
            tx_streams: 2,
            rx_streams: 2,
            max_allowed_tx_power: 24,
        }),
    ))?;
    up(&mut lane, kind)?;
    assert!(lane.tx_config().is_err());
    set_format(&mut lane, format)?;
    Ok(lane)
}

const fn packet(raw_encryption: Option<Encryption>) -> Packet {
    Packet {
        tid: 5,
        checksums: Checksums::IPV4,
        raw_encryption,
    }
}

const BSSID: [u8; 6] = [2, 1, 2, 3, 4, 5];
const OTHER: [u8; 6] = [2, 1, 2, 3, 4, 7];
const AST: PeerHardware = PeerHardware {
    ast_hash: 0x912b,
    hardware_peer: 0x351,
};

fn with_peers<T>(
    target: VifTarget,
    f: impl FnOnce(&mut Registry<'_>) -> Result<T, String>,
) -> Result<T, String> {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 4];
    let mut by_link = [None; 128];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(target.radio.boot);
    let mut registry = check(Registry::new(
        &mut generations,
        boots,
        128,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    ))?;
    f(&mut registry)
}

fn add_peer(
    registry: &mut Registry<'_>,
    target: VifTarget,
    address: [u8; 6],
    peer: u16,
    hardware: Option<PeerHardware>,
    associate: bool,
) -> Result<LinkId, String> {
    let owner = check(registry.reserve_single(LinkSpec {
        device: 0,
        pdev: 0,
        hardware_link: 1,
        logical_link: 0,
        ieee_link: 0,
        vif: target,
        address,
    }))?;
    let link = owner.link();
    let create = check(registry.prepare_create(link, wmi_peer::Kind::Default, &mut [0; 36]))?;
    check(registry.publication(create.ticket()))?.commit();
    check(registry.map_link(
        0,
        target.radio.boot,
        PeerMap {
            vdev: target.vdev.to_le_bytes()[0],
            peer,
            address,
            hardware,
        },
    ))?;
    if associate {
        associate_peer(registry, link, target, address)?;
    }
    check(registry.activate(link))?;
    Ok(link)
}

fn associate_peer(
    registry: &mut Registry<'_>,
    link: LinkId,
    target: VifTarget,
    address: [u8; 6],
) -> Result<(), String> {
    let ticket = check(registry.prepare_associate(
        link,
        &Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        },
        &mut [0; MAX_BYTES],
    ))?
    .ticket();
    check(registry.publication(ticket))?.commit();
    check(registry.receive(
        target.radio.boot,
        WireEvent::Wmi(wmi_peer::Event::Associated(wmi_peer::Address {
            vdev: target.vdev,
            peer: address,
        })),
    ))?;
    Ok(())
}

fn route(config: wireless_ath12k::vdev::TxConfig) -> Result<Route, String> {
    with_peers(config.target(), |registry| {
        let link = add_peer(
            registry,
            config.target(),
            BSSID,
            42,
            Some(AST),
            config.kind() == Kind::Station,
        )?;
        check(Route::capture(registry, config, link))
    })
}

#[test]
fn profiles_are_programmed_once_and_reject_partial_or_foreign_programming() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let plan = plan(chip)?;
        let mut mmio = Mmio::new(PIPE.boot);
        let table = check(Table::initialize(&plan, &mut mmio))?;
        assert_eq!(
            table.radio(),
            Radio {
                boot: PIPE.boot,
                firmware_pdev: 2
            }
        );
        assert_eq!(
            mmio.words.iter().flatten().count(),
            usize::from(tx_bank::COUNT)
        );
        assert_eq!(mmio.operations, usize::from(tx_bank::COUNT) * 2);
        // Every failed access denies the witness, without writing another
        // register after the failure.
        for fail in 0..mmio.operations {
            let mut failed = Mmio::new(PIPE.boot);
            failed.failure = Some(fail);
            assert_eq!(
                Table::initialize(&plan, &mut failed),
                Err(tx_bank::Error::Io("bus"))
            );
            assert_eq!(failed.operations, fail);
        }
        let mut wrong = Mmio::new(STALE.boot);
        assert_eq!(
            Table::initialize(&plan, &mut wrong),
            Err(tx_bank::Error::Foreign)
        );
        assert_eq!(wrong.operations, 0);
        let mut corrupted = Mmio::new(PIPE.boot);
        corrupted.corrupt = true;
        assert_eq!(
            Table::initialize(&plan, &mut corrupted),
            Err(tx_bank::Error::Readback)
        );
        assert_eq!(corrupted.operations, 2);
    }
    Ok(())
}

#[test]
fn qualified_descriptor_uses_actual_programmed_role_format_and_radio() -> Result<(), String> {
    let mut mmio = Mmio::new(PIPE.boot);
    let table = check(Table::initialize(&plan(Chip::Ipq5332)?, &mut mmio))?;
    let target = target(table);
    for role in [Kind::Ap, Kind::Station] {
        for format in [
            DataFormat::Raw,
            DataFormat::NativeWifi,
            DataFormat::Ethernet,
        ] {
            let lane = running(target, role, format)?;
            let config = check(lane.tx_config())?;
            let metadata = if format == DataFormat::Raw {
                Packet {
                    checksums: Checksums::default(),
                    ..packet(Some(Encryption::Open))
                }
            } else {
                packet(None)
            };
            let route = route(config)?;
            let qualified = check(table.qualify(route, metadata))?;
            let policy = qualified.policy();
            let bank = mmio.words[usize::from(policy.bank)].ok_or("unprogrammed bank")?;
            // Interpret the physical register semantics, not an expected
            // bank-number allocation algorithm.
            assert_eq!((bank >> 1) & 3, format as u32);
            assert_eq!(bank & (1 << 14), 1 << 14);
            assert_eq!(
                bank & ((1 << 9) | (1 << 10) | (1 << 11)),
                if role == Kind::Station {
                    (1 << 9) | (1 << 11)
                } else {
                    1 << 10
                }
            );
            assert_eq!(policy.metadata & 3, 1);
            assert_eq!((policy.metadata >> 3) & 255, 7);
            assert_eq!((policy.metadata >> 11) & 3, 2);
            assert_eq!(policy.classification.vdev, 7);
            assert_eq!(policy.classification.pmac, 0);
            assert_eq!(policy.classification.tid, 5);
            assert_eq!(
                policy.search,
                if role == Kind::Station {
                    Search {
                        index: 0x351,
                        hash: 11,
                        override_lookup: false,
                    }
                } else {
                    Search::default()
                }
            );
            if format == DataFormat::Raw {
                assert_eq!((bank >> 3) & 15, Encryption::Open as u32);
                assert_eq!(
                    table.qualify(route, packet(Some(Encryption::Ccmp128))),
                    Err(tx_bank::Error::Profile)
                );
                let encrypted = check(table.qualify(
                    route,
                    Packet {
                        raw_encryption: Some(Encryption::Gcmp256),
                        ..metadata
                    },
                ))?;
                assert_eq!(
                    encrypted.mode(),
                    ExtensionMode::Override {
                        encapsulation: Encapsulation::Raw,
                        encryption: Encryption::Gcmp256
                    }
                );
            } else {
                assert_eq!(qualified.mode(), ExtensionMode::InheritBank);
                assert_eq!(
                    table.qualify(route, packet(Some(Encryption::Open))),
                    Err(tx_bank::Error::Profile)
                );
            }
        }
    }
    let foreign = running(
        VifTarget {
            radio: Radio {
                boot: STALE.boot,
                ..target.radio
            },
            ..target
        },
        Kind::Station,
        DataFormat::Ethernet,
    )?;
    assert_eq!(
        table.qualify(route(check(foreign.tx_config())?)?, packet(None)),
        Err(tx_bank::Error::Foreign)
    );
    Ok(())
}

#[test]
fn prepared_data_config_cannot_cross_an_aba_format_or_link_transition() -> Result<(), String> {
    let table = check(Table::initialize(
        &plan(Chip::Qcn6432)?,
        &mut Mmio::new(PIPE.boot),
    ))?;
    let target = target(table);
    let mut lane = running(target, Kind::Station, DataFormat::Ethernet)?;
    let original = check(lane.tx_config())?;
    let change = Command::SetParam(SetParam {
        target,
        parameter: Parameter::TxEncap(DataFormat::NativeWifi),
    });
    let reserved = check(lane.prepare(change, &mut [0; 512]))?.ticket;
    assert!(lane.tx_config().is_err());
    check(lane.cancel(reserved))?;
    assert_eq!(check(lane.tx_config())?, original);
    publish(&mut lane, change)?;
    set_format(&mut lane, DataFormat::Ethernet)?;
    assert_ne!(check(lane.tx_config())?, original);
    let second = check(lane.tx_config())?;
    publish(&mut lane, Command::Down(target))?;
    assert!(lane.tx_config().is_err());
    up(&mut lane, Kind::Station)?;
    assert_ne!(check(lane.tx_config())?, second);
    Ok(())
}

#[test]
fn station_tx_requires_original_associated_bss_ast_and_revalidates_at_publication()
-> Result<(), String> {
    let table = check(Table::initialize(
        &plan(Chip::Qcn6432)?,
        &mut Mmio::new(PIPE.boot),
    ))?;
    let target = target(table);
    let mut lane = running(target, Kind::Station, DataFormat::Ethernet)?;
    let config = check(lane.tx_config())?;
    with_peers(target, |registry| {
        let wrong = add_peer(registry, target, OTHER, 43, Some(AST), true)?;
        assert_eq!(
            Route::capture(registry, config, wrong),
            Err(tx_bank::Error::Peer)
        );
        let bss = add_peer(registry, target, BSSID, 42, Some(AST), false)?;
        assert_eq!(
            Route::capture(registry, config, bss),
            Err(tx_bank::Error::Peer)
        );
        associate_peer(registry, bss, target, BSSID)?;
        let original = check(Route::capture(registry, config, bss))?;
        let qualified = check(table.qualify(original, packet(None)))?;
        assert_eq!(
            qualified.policy().search,
            Search {
                index: 0x351,
                hash: 11,
                override_lookup: false
            }
        );
        assert_eq!(qualified.route().link(), bss);
        check(original.validate(registry, config))?;
        // Same live numeric mapping, but a newly reserved association
        // invalidates both during the transition and after its commit.
        let pending = check(registry.prepare_associate(
            bss,
            &Association {
                nss: 1,
                new_assoc: false,
                ..Association::default()
            },
            &mut [0; MAX_BYTES],
        ))?
        .ticket();
        assert!(original.validate(registry, config).is_err());
        check(registry.publication(pending))?.commit();
        check(registry.receive(
            target.radio.boot,
            WireEvent::Wmi(wmi_peer::Event::Associated(wmi_peer::Address {
                vdev: target.vdev,
                peer: BSSID,
            })),
        ))?;
        assert!(original.validate(registry, config).is_err());
        let next = check(Route::capture(registry, config, bss))?;
        check(next.validate(registry, config))?;
        publish(&mut lane, Command::Down(target))?;
        up(&mut lane, Kind::Station)?;
        assert!(next.validate(registry, check(lane.tx_config())?).is_err());
        let live = check(Route::capture(registry, check(lane.tx_config())?, bss))?;
        check(registry.begin_delete(bss))?;
        assert!(live.validate(registry, check(lane.tx_config())?).is_err());
        Ok(())
    })
}

#[test]
fn missing_ast_and_foreign_vdev_never_become_station_route() -> Result<(), String> {
    let table = check(Table::initialize(
        &plan(Chip::Ipq5332)?,
        &mut Mmio::new(PIPE.boot),
    ))?;
    let target = target(table);
    let config = check(running(target, Kind::Station, DataFormat::Ethernet)?.tx_config())?;
    with_peers(target, |registry| {
        let bss = add_peer(registry, target, BSSID, 42, None, true)?;
        assert_eq!(
            Route::capture(registry, config, bss),
            Err(tx_bank::Error::MissingAst)
        );
        let foreign_target = VifTarget {
            incarnation: target.incarnation.saturating_add(1),
            ..target
        };
        let foreign = add_peer(registry, foreign_target, OTHER, 43, Some(AST), true)?;
        assert_eq!(
            Route::capture(registry, config, foreign),
            Err(tx_bank::Error::Foreign)
        );
        Ok(())
    })
}

#[test]
fn ap_default_address_lookup_requires_live_local_or_associated_remote_peer() -> Result<(), String> {
    let table = check(Table::initialize(
        &plan(Chip::Ipq5332)?,
        &mut Mmio::new(PIPE.boot),
    ))?;
    let target = target(table);
    let config = check(running(target, Kind::Ap, DataFormat::Ethernet)?.tx_config())?;
    with_peers(target, |registry| {
        let local = add_peer(registry, target, BSSID, 42, None, false)?;
        let remote = add_peer(registry, target, OTHER, 43, Some(AST), false)?;
        assert_eq!(
            Route::capture(registry, config, remote),
            Err(tx_bank::Error::Peer)
        );
        associate_peer(registry, remote, target, OTHER)?;
        for link in [local, remote] {
            let route = check(Route::capture(registry, config, link))?;
            assert_eq!(
                check(table.qualify(route, packet(None)))?.policy().search,
                Search::default()
            );
            assert_eq!(route.link(), link);
        }
        Ok(())
    })
}

#[test]
fn firmware_clear_eapol_uses_original_role_peer_and_complete_exception_image() -> Result<(), String>
{
    use core::num::{NonZeroU16, NonZeroU32};
    use wireless_ath12k::{
        cookie::Cookie,
        tcl::{self, CommandBuffer, Mapping},
    };
    use wireless_ieee80211::{frame::Frame, qos::Tid, sequence::SequenceControl};

    let table = check(Table::initialize(
        &plan(Chip::Qcn6432)?,
        &mut Mmio::new(PIPE.boot),
    ))?;
    let target = target(table);
    for role in [Kind::Station, Kind::Ap] {
        let config = check(running(target, role, DataFormat::Ethernet)?.tx_config())?;
        let route = with_peers(target, |registry| {
            let address = if role == Kind::Station { BSSID } else { OTHER };
            let peer = add_peer(registry, target, address, 42, Some(AST), true)?;
            check(Route::capture(registry, config, peer))
        })?;
        let destination = OTHER;
        let mut original = Vec::from(destination);
        original.extend_from_slice(&config.address());
        original.extend_from_slice(&[0x88, 0x8e, 2, 1, 0, 0]);
        for tid in [None, Tid::new(7)] {
            let frame = check(tx_bank::ClearControl::new(
                route,
                &original,
                tid,
                SequenceControl::from_wire([0x30, 0x12]),
            ))?;
            let mut wire = vec![0; usize::from(frame.bytes().get())];
            check(frame.encode(&mut wire))?;
            let header = check(Frame::parse(&wire))?;
            let addresses = header.addresses().ok_or("address map")?;
            assert_eq!(
                addresses.receiver,
                if role == Kind::Station {
                    BSSID
                } else {
                    destination
                }
            );
            assert_eq!(addresses.transmitter, config.address());
            assert_eq!(addresses.destination, destination);
            assert_eq!(addresses.source, config.address());
            assert_eq!(header.tid(), tid);
            assert!(!header.control().protected());
            assert_eq!(
                header.sequence_control().ok_or("sequence")?.to_wire(),
                [0x30, 0x12]
            );
            let offset = header.control().fixed_header_len();
            assert_eq!(
                &wire[offset..],
                &[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e, 2, 1, 0, 0]
            );

            let qualified = check(table.qualify_clear_control(&frame))?;
            let payload = check(Mapping::new(
                0x12_3456_7890,
                NonZeroU32::from(frame.bytes()),
            ))?;
            let extension = check(tcl::clear_control_extension(check(
                payload.buffer(0, frame.bytes()),
            )?))?;
            // Independent upstream ath12k ABI: six reserved words, first
            // buffer address, 40-bit address/RAW/OPEN override/length,
            // ten unused words; 28-byte HTT metadata plus 4-byte alignment.
            let mut expected = [0; 104];
            expected[24..28].copy_from_slice(&0x3456_7890_u32.to_le_bytes());
            expected[28..32].copy_from_slice(
                &(0x3912_u32 | (u32::from(frame.bytes().get()) << 16)).to_le_bytes(),
            );
            expected[72..76].copy_from_slice(&[0, 1, 0, 128]);
            assert_eq!(extension, expected);
            let mapping = check(Mapping::new(
                0x00_9876_5430,
                NonZeroU32::new(104).ok_or("extent")?,
            ))?;
            let buffer = CommandBuffer::Extension(check(
                mapping.buffer(0, NonZeroU16::new(104).ok_or("length")?),
            )?);
            let command = check(qualified.policy().command(0, buffer))?;
            let bytes = check(command.encode(check(Cookie::from_raw(0))?))?;
            let metadata = u16::from_le_bytes([bytes[14], bytes[15]]);
            assert_eq!(metadata, 0x103d);
            let flags = u32::from_le_bytes(bytes[16..20].try_into().map_err(|_| "command flags")?);
            assert_eq!(flags, (1 << 21) | 0x68);
            let classification = u32::from_le_bytes(bytes[20..24].try_into().map_err(|_| "class")?);
            assert_eq!(
                classification & 0xf1,
                1 | (u32::from(tid.map_or(0, Tid::get)) << 4)
            );
            assert_eq!(bytes[8] & 2, 2);
            assert_eq!(&original[12..], &[0x88, 0x8e, 2, 1, 0, 0]);
        }
        let mut wrong = original.clone();
        wrong[12..14].copy_from_slice(&[8, 0]);
        assert!(
            tx_bank::ClearControl::new(route, &wrong, None, SequenceControl::from_wire([0; 2]))
                .is_err()
        );
    }
    Ok(())
}
