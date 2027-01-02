// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htt::{MloPeerMap, PeerMap},
    peer::{
        DeletionReceipts, Error, Generations, LinkId, LinkSlot, LinkSpec, MLD_BIT, MLD_COUNT,
        MldReceipt, Mode, Phase, Receipt, Registry, StationSlot, Ticket, Unmap, WireEvent,
    },
    rx_route::Origin,
    rx_wire::{LinkMetadata, PeerMetadata},
    transport::{BootIdentity, Radio, VifTarget},
    wmi_assoc::{Association, LinkFlags, MAX_BYTES, Mlo},
    wmi_peer::{Address, Event, Kind},
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const STRIDE: usize = 1024;
const A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const B: [u8; 6] = [2, 0, 0, 0, 0, 2];
const M: [u8; 6] = [2, 0, 0, 0, 0, 3];
const fn boot(device: u8) -> BootIdentity {
    BootIdentity {
        device: NonZeroU64::MIN.saturating_add(device as u64),
        ..BOOT
    }
}
const fn spec(device: u8, address: [u8; 6]) -> LinkSpec {
    let link = if device == 2 { 5 } else { device };
    LinkSpec {
        device,
        pdev: 0,
        hardware_link: link,
        logical_link: link,
        ieee_link: link,
        vif: VifTarget {
            radio: Radio {
                boot: boot(device),
                firmware_pdev: 0,
            },
            vdev: 10 + device as u32,
            incarnation: NonZeroU64::MIN,
        },
        address,
    }
}
const fn map(spec: LinkSpec, peer: u16) -> PeerMap {
    PeerMap {
        vdev: spec.vif.vdev.to_le_bytes()[0],
        address: spec.address,
        peer,
        hardware: None,
    }
}
const fn origin(spec: LinkSpec) -> Origin {
    Origin {
        device: spec.device,
        boot: boot(spec.device),
        link: Some(spec.hardware_link),
        pdev: Some(spec.pdev),
    }
}
fn with_registry(test: impl FnOnce(&mut Registry<'_>) -> Result<(), Error>) -> Result<(), Error> {
    let mut generations = Generations::default();
    let mut stations = [StationSlot::default(); 4];
    let mut links = [LinkSlot::default(); 8];
    let mut by_link = vec![None; STRIDE * 2];
    let mut by_mld = [None; MLD_COUNT];
    let mut boots = [None; wireless_ath12k::platform_lifecycle::MAX_DEVICES];
    boots[0] = Some(boot(0));
    boots[2] = Some(boot(2));
    let mut table = Registry::new(
        &mut generations,
        boots,
        STRIDE,
        &mut stations,
        &mut links,
        &mut by_link,
        &mut by_mld,
    )?;
    test(&mut table)
}

fn assoc_params(association: bool, ieee_link: u32) -> Association<'static> {
    Association {
        nss: 1,
        new_assoc: true,
        mlo: Some(Mlo {
            address: M,
            flags: LinkFlags {
                association,
                ..LinkFlags::default()
            },
            peer_id: None,
            ieee_link,
            eml_cap: 0,
            partners: &[],
        }),
        ..Association::default()
    }
}
fn confirm(table: &mut Registry<'_>, spec: LinkSpec) -> Result<Receipt, Error> {
    table.receive(
        spec.vif.radio.boot,
        WireEvent::Wmi(Event::Associated(Address {
            vdev: spec.vif.vdev,
            peer: spec.address,
        })),
    )
}
fn publish_assoc(
    table: &mut Registry<'_>,
    link: LinkId,
    parameters: &Association<'_>,
) -> Result<Ticket, Error> {
    let ticket = table
        .prepare_associate(link, parameters, &mut [0; MAX_BYTES])?
        .ticket();
    table.publication(ticket)?.commit();
    Ok(ticket)
}

#[test]
fn firmware_mld_and_device_local_namespaces() -> Result<(), Error> {
    with_registry(|table| {
        let sta = table.create_station(M, Mode::FirmwareMld)?;
        let a = spec(0, A);
        let b = spec(2, B);
        let l0 = table.create_link(sta, a)?;
        let cmd = table.prepare_create(l0, Kind::Default, &mut [0; 36])?;
        table.publication(cmd.ticket())?.commit();
        let l1 = table.create_link(sta, b)?;
        let cmd = table.prepare_create(l1, Kind::Default, &mut [0; 36])?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(table.map_link(0, boot(0), map(a, 42)), Ok(l0));
        assert_eq!(table.activate(l0), Err(Error::MissingMap));
        assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
        assert_eq!(table.map_link(2, boot(2), map(b, 42)), Ok(l1));
        let mld_map = MloPeerMap {
            firmware_id: 17,
            address: M,
        };
        assert_eq!(
            table.map_mld(0, boot(0), mld_map),
            Err(Error::WrongOperation)
        );
        let ticket = publish_assoc(table, l0, &assoc_params(true, 0))?;
        assert_eq!(confirm(table, a), Ok(Receipt::AssociationPending(ticket)));
        assert_eq!(
            table.map_mld(0, boot(0), mld_map),
            Ok(MldReceipt {
                station: sta,
                association: Some(ticket)
            })
        );
        let ticket = publish_assoc(table, l1, &assoc_params(false, 5))?;
        assert_eq!(confirm(table, b), Ok(Receipt::Associated(ticket)));
        table.activate(l0)?;
        table.activate(l1)?;
        assert_eq!(table.map_link(0, boot(0), map(a, 42)), Ok(l0));
        for (spec, link) in [(a, l0), (b, l1)] {
            let resolved = table.resolve(origin(spec), 42)?;
            assert_eq!(resolved.station, sta);
            assert_eq!(resolved.link, link);
            assert_eq!(table.resolve(origin(spec), MLD_BIT | 0x11), Ok(resolved));
            let metadata = PeerMetadata {
                peer: MLD_BIT | 0x11,
                vdev: spec.vif.vdev.to_le_bytes()[0],
                link: Some(LinkMetadata::Logical(spec.logical_link)),
                device: Some(spec.device),
                lmac: None,
            };
            assert_eq!(table.resolve_metadata(origin(spec), metadata), Ok(resolved));
            assert_eq!(
                table.resolve_metadata(
                    origin(spec),
                    PeerMetadata {
                        vdev: 0,
                        ..metadata
                    }
                ),
                Err(Error::MetadataMismatch)
            );
        }
        assert_ne!(l0.generation(), l1.generation());
        assert_eq!(
            table.resolve(
                Origin {
                    link: None,
                    ..origin(a)
                },
                MLD_BIT | 0x11
            ),
            Err(Error::InvalidLink)
        );
        assert_eq!(
            table.resolve(
                Origin {
                    link: Some(5),
                    ..origin(a)
                },
                MLD_BIT | 0x11
            ),
            Err(Error::MetadataMismatch)
        );
        assert_eq!(table.resolve(origin(a), 0x3fff), Err(Error::UnknownStation));
        Ok(())
    })
}

#[test]
fn map_conflicts_and_retirement_before_id_reuse() -> Result<(), Error> {
    with_registry(|table| {
        let s0 = table.create_station(A, Mode::Single)?;
        let s1 = table.create_station(B, Mode::Single)?;
        let a = spec(0, A);
        let b = spec(0, B);
        let l0 = table.create_link(s0, a)?;
        let cmd = table.prepare_create(l0, Kind::Default, &mut [0; 36])?;
        table.publication(cmd.ticket())?.commit();
        let l1 = table.create_link(s1, b)?;
        let cmd = table.prepare_create(l1, Kind::Default, &mut [0; 36])?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(
            table.map_link(0, boot(0), map(a, 1024)),
            Err(Error::InvalidPeer)
        );
        assert_eq!(
            table.map_link(0, boot(2), map(a, 42)),
            Err(Error::WrongBoot)
        );
        table.map_link(0, boot(0), map(a, 42))?;
        assert_eq!(
            table.map_link(0, boot(0), map(b, 42)),
            Err(Error::ConflictingMap)
        );
        table.activate(l0)?;
        assert_eq!(table.retire_link_drained(l0), Err(Error::WrongPhase));
        table.begin_delete(l0)?;
        let cmd = table.prepare_delete(l0, &mut [0; 20])?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
        table.unmap_link(0, boot(0), 42)?;
        assert_eq!(table.retire_link_drained(l0), Err(Error::WrongPhase));
        table.delete_response(
            0,
            boot(0),
            Address {
                vdev: a.vif.vdev,
                peer: a.address,
            },
        )?;
        assert_eq!(
            table.map_link(0, boot(0), map(b, 42)),
            Err(Error::ConflictingMap)
        );
        table.begin_station_delete(s0)?;
        assert_eq!(table.retire_station_quiesced(s0), Err(Error::Busy));
        table.retire_link_drained(l0)?;
        table.retire_station_quiesced(s0)?;
        table.map_link(0, boot(0), map(b, 42))?;
        table.activate(l1)?;
        assert_eq!(table.resolve(origin(b), 42)?.link, l1);
        assert_eq!(table.begin_delete(l0), Err(Error::UnknownLink));
        let recreated = table.create_station(A, Mode::Single)?;
        assert_ne!(recreated, s0);
        let new_link = table.create_link(recreated, a)?;
        assert_ne!(new_link, l0);
        assert_eq!(table.retire_link_drained(l0), Err(Error::UnknownLink));
        Ok(())
    })
}

#[test]
fn host_mld_reservation_and_unexpected_unmap() -> Result<(), Error> {
    with_registry(|table| {
        let station = table.create_station(M, Mode::HostMld(3))?;
        assert_eq!(
            table.create_station(B, Mode::HostMld(3)),
            Err(Error::Duplicate)
        );
        let a = spec(0, A);
        let link = table.create_link(station, a)?;
        let cmd = table.prepare_create(link, Kind::Default, &mut [0; 36])?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(
            table.map_mld(
                2,
                boot(2),
                MloPeerMap {
                    firmware_id: 3,
                    address: M
                }
            ),
            Err(Error::InvalidDevice)
        );
        assert_eq!(
            table.map_mld(
                0,
                boot(0),
                MloPeerMap {
                    firmware_id: 4,
                    address: M
                }
            ),
            Err(Error::ConflictingMap)
        );
        table.map_link(0, boot(0), map(a, 11))?;
        table.activate(link)?;
        assert_eq!(
            table.map_mld(
                0,
                boot(0),
                MloPeerMap {
                    firmware_id: 3,
                    address: M
                }
            ),
            Ok(MldReceipt {
                station,
                association: None
            })
        );
        assert_eq!(
            table.unmap_link(0, boot(0), 11),
            Ok(Unmap {
                link,
                recovery_required: true
            })
        );
        assert_eq!(table.phase(link), Ok(Phase::Faulted));
        assert_eq!(
            table.resolve(origin(a), MLD_BIT | 3),
            Err(Error::WrongPhase)
        );
        assert_eq!(
            table.unmap_link(0, boot(0), 11),
            Ok(Unmap {
                link,
                recovery_required: true
            })
        );
        table.begin_station_delete(station)?;
        assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
        assert_eq!(table.retire_station_quiesced(station), Err(Error::Busy));
        assert_eq!(
            table.create_station(B, Mode::HostMld(3)),
            Err(Error::Duplicate)
        );
        Ok(())
    })
}

#[test]
fn create_requires_publication_and_exact_reservation() -> Result<(), Error> {
    with_registry(|table| {
        let station = table.create_station(A, Mode::Single)?;
        let a = spec(0, A);
        let link = table.create_link(station, a)?;
        assert_eq!(
            table.map_link(0, boot(0), map(a, 42)),
            Err(Error::WrongPhase)
        );
        let first = table
            .prepare_create(link, Kind::Default, &mut [0; 36])?
            .ticket();
        assert_eq!(
            table
                .prepare_create(link, Kind::Default, &mut [0; 36])
                .err(),
            Some(Error::Busy)
        );
        assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
        {
            let _failed_stage = table.publication(first)?;
        }
        assert_eq!(table.phase(link), Ok(Phase::Reserved));
        table.cancel(first)?;
        let second = table
            .prepare_create(link, Kind::Default, &mut [0; 36])?
            .ticket();
        assert_ne!(first, second);
        assert_eq!(table.publication(first).err(), Some(Error::WrongOperation));
        assert_eq!(table.timeout(first), Err(Error::WrongOperation));
        assert_eq!(table.timeout(second), Err(Error::WrongPhase));
        table.publication(second)?.commit();
        assert_eq!(table.cancel(second), Err(Error::WrongPhase));
        assert_eq!(table.map_link(0, boot(0), map(a, 42)), Ok(link));
        assert_eq!(table.timeout(second), Err(Error::WrongOperation));
        table.activate(link)?;
        assert!(table.has_vif(a.vif));
        assert!(!table.has_vif(VifTarget {
            incarnation: NonZeroU64::MAX,
            ..a.vif
        }));
        Ok(())
    })
}

#[test]
fn default_route_follows_map_and_completes_at_publication() -> Result<(), Error> {
    use wireless_ath12k::peer::{Command, Operation, ReceiveRoute};
    with_registry(|table| {
        let a = spec(0, A);
        let link = table.reserve_single(a)?.link();
        let command = Command::DefaultRouting(link);
        let mut bytes = [0; 28];
        assert_eq!(
            table.prepare(command, &mut bytes).err(),
            Some(Error::WrongPhase)
        );
        let create = table
            .prepare_create(link, Kind::Default, &mut [0; 36])?
            .ticket();
        table.publication(create)?.commit();
        assert_eq!(
            table.prepare(command, &mut bytes).err(),
            Some(Error::WrongPhase)
        );
        table.map_link(0, boot(0), map(a, 42))?;
        assert!(table.prepare(command, &mut bytes[..27]).is_err());
        let first = table.prepare(command, &mut bytes)?;
        assert_eq!(first.bytes(), 28);
        assert_eq!(&bytes[12..18], &A);
        assert_eq!(first.ticket().operation(), Operation::DefaultRouting);
        assert_eq!(table.prepare(command, &mut bytes).err(), Some(Error::Busy));
        {
            let _failed_stage = table.publication(first.ticket())?;
        }
        table.cancel(first.ticket())?;
        assert_eq!(
            table.snapshot(link)?.default_routing,
            ReceiveRoute::Unconfigured
        );
        let second = table.prepare(command, &mut bytes)?.ticket();
        assert_eq!(
            table.publication(first.ticket()).err(),
            Some(Error::WrongOperation)
        );
        table.publication(second)?.commit();
        let state = table.snapshot(link)?;
        assert_eq!(state.phase, Phase::Mapped);
        assert_eq!(state.default_routing, ReceiveRoute::HostHash);
        assert!(!state.busy && !state.associated);
        assert_eq!(state.awaiting, None);
        assert_eq!(table.timeout(second), Err(Error::WrongOperation));
        assert_eq!(
            table.prepare(command, &mut bytes).err(),
            Some(Error::WrongPhase)
        );
        assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
        table.begin_delete(link)?;
        Ok(())
    })
}

#[test]
fn delete_requires_both_events_in_either_order() -> Result<(), Error> {
    for ack_first in [false, true] {
        with_registry(|table| {
            let station = table.create_station(A, Mode::Single)?;
            let a = spec(0, A);
            let link = table.create_link(station, a)?;
            let create = table
                .prepare_create(link, Kind::Default, &mut [0; 36])?
                .ticket();
            table.publication(create)?.commit();
            table.map_link(0, boot(0), map(a, 42))?;
            table.activate(link)?;
            let event = Address {
                vdev: a.vif.vdev,
                peer: A,
            };
            table.begin_delete(link)?;
            assert_eq!(
                table.delete_response(0, boot(0), event),
                Err(Error::WrongPhase)
            );
            let first = table.prepare_delete(link, &mut [0; 20])?.ticket();
            table.cancel(first)?;
            assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
            let second = table.prepare_delete(link, &mut [0; 20])?.ticket();
            assert_ne!(first, second);
            assert_eq!(table.publication(first).err(), Some(Error::WrongOperation));
            table.publication(second)?.commit();
            let mut delivered = DeletionReceipts::new(link);
            let ack = WireEvent::Wmi(Event::Deleted(event));
            let unmap = WireEvent::Unmap(42);
            let (early, late) = if ack_first {
                (ack, unmap)
            } else {
                (unmap, ack)
            };
            let first_notice = table.receive(boot(0), early)?;
            assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
            assert!(table.has_vif(a.vif));
            let last_notice = table.receive(boot(0), late)?;
            assert!(table.snapshot(link)?.retirable);
            assert!(!table.snapshot_after(delivered)?.retirable);
            delivered.record(first_notice)?;
            assert!(!table.snapshot_after(delivered)?.retirable);
            delivered.record(last_notice)?;
            assert!(table.snapshot_after(delivered)?.retirable);
            assert_eq!(table.timeout(second), Err(Error::WrongOperation));
            // A duplicate accepted between observing readiness and releasing
            // the owner also has a deferred consumer.
            let duplicate = table.receive(boot(0), early)?;
            assert_eq!(duplicate, first_notice);
            assert!(!table.snapshot_after(delivered)?.retirable);
            let other = table.receive(boot(0), late)?;
            assert_eq!(other, last_notice);
            delivered.record(duplicate)?;
            assert!(!table.snapshot_after(delivered)?.retirable);
            delivered.record(other)?;
            assert!(table.snapshot_after(delivered)?.retirable);
            table.retire_link_drained(link)?;
            assert!(!table.has_vif(a.vif));
            let replacement = table.create_link(station, a)?;
            assert!(table.snapshot_after(delivered).is_err());
            assert_eq!(
                delivered.record(Receipt::Deleted(replacement)),
                Err(Error::WrongOperation)
            );
            let fresh = DeletionReceipts::new(replacement);
            assert!(table.snapshot_after(fresh)?.retirable);
            table.retire_link_drained(replacement)?;
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn published_timeout_fences_vif_until_producer_reset() -> Result<(), Error> {
    use wireless_ath12k::platform_lifecycle::{
        DevicesDrained, GroupDrained, Inventory, MAX_DEVICES, Ops, Quiesced, Recovery, Shutdown,
    };
    struct Backend;
    impl Ops for Backend {
        type Error = Error;
        fn shutdown_group(
            &mut self,
            _: &wireless_ath12k::platform_lifecycle::Inventory,
            _: wireless_ath12k::platform_lifecycle::GroupShutdown,
        ) -> Result<(), Self::Error> {
            Ok(())
        }
        fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), Error> {
            Ok(())
        }
        fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), Error> {
            Ok(())
        }
        fn join_producers(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
            Ok(())
        }
        fn drain_group(&mut self, _: &DevicesDrained<'_>) -> Result<(), Error> {
            Ok(())
        }
        fn release(&mut self, _: BootIdentity, _: &GroupDrained<'_>) -> Result<(), Error> {
            Ok(())
        }
    }
    fn fenced(boots: &[BootIdentity]) -> Result<Recovery, Error> {
        let mut slots = [None; MAX_DEVICES];
        for (slot, boot) in slots.iter_mut().zip(boots) {
            *slot = Some(*boot);
        }
        let inventory = Inventory::new(&slots).map_err(|_| Error::InvalidDevice)?;
        let mut recovery = Recovery::new(&inventory);
        while recovery.quiesced().is_none() {
            recovery
                .advance(&mut Backend)
                .map_err(|failure| failure.reason)?;
        }
        Ok(recovery)
    }
    with_registry(|table| {
        let station = table.create_station(A, Mode::Single)?;
        let a = spec(0, A);
        let link = table.create_link(station, a)?;
        let ticket = table
            .prepare_create(link, Kind::Default, &mut [0; 36])?
            .ticket();
        table.publication(ticket)?.commit();
        table.timeout(ticket)?;
        assert_eq!(table.phase(link), Ok(Phase::Faulted));
        assert_eq!(
            table.map_link(0, boot(0), map(a, 42)),
            Err(Error::WrongPhase)
        );
        assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
        let wrong = fenced(&[boot(2)])?;
        assert_eq!(
            table.retire_link_after_reset(link, wrong.quiesced().ok_or(Error::WrongPhase)?),
            Err(Error::WrongBoot)
        );
        let correct = fenced(&[boot(0), boot(2)])?;
        table.retire_link_after_reset(link, correct.quiesced().ok_or(Error::WrongPhase)?)?;
        assert!(!table.has_vif(a.vif));
        Ok(())
    })
}

#[test]
fn association_requires_exact_published_link_and_handles_reassociation() -> Result<(), Error> {
    with_registry(|table| {
        let station = table.create_station(A, Mode::Single)?;
        let a = spec(0, A);
        let link = table.create_link(station, a)?;
        let create = table
            .prepare_create(link, Kind::Default, &mut [0; 36])?
            .ticket();
        table.publication(create)?.commit();
        table.map_link(0, boot(0), map(a, 42))?;
        let params = Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        };
        assert_eq!(confirm(table, a), Err(Error::WrongOperation));
        assert_eq!(table.associated(link), Ok(false));
        assert_eq!(
            table.prepare_associate(link, &params, &mut [0; 16]).err(),
            Some(Error::Association(
                wireless_ath12k::wmi_assoc::Error::Buffer
            ))
        );
        let first = table
            .prepare_associate(link, &params, &mut [0; MAX_BYTES])?
            .ticket();
        assert_eq!(confirm(table, a), Err(Error::WrongOperation));
        assert_eq!(table.begin_delete(link), Err(Error::Busy));
        assert_eq!(table.activate(link), Err(Error::WrongPhase));
        table.cancel(first)?;
        let second = publish_assoc(table, link, &params)?;
        assert_ne!(first, second);
        assert_eq!(table.timeout(first), Err(Error::WrongOperation));
        assert_eq!(confirm(table, spec(2, A)), Err(Error::UnknownLink));
        assert_eq!(confirm(table, a), Ok(Receipt::Associated(second)));
        assert_eq!(confirm(table, a), Err(Error::WrongOperation));
        assert_eq!(table.associated(link), Ok(true));
        assert_eq!(table.timeout(second), Err(Error::WrongOperation));
        table.activate(link)?;
        let update = Association {
            new_assoc: false,
            ..params
        };
        let third = publish_assoc(table, link, &update)?;
        assert_eq!(table.phase(link), Ok(Phase::Live));
        assert_eq!(table.associated(link), Ok(false));
        assert_eq!(table.resolve(origin(a), 42)?.link, link);
        assert_eq!(table.timeout(second), Err(Error::WrongOperation));
        assert_eq!(confirm(table, a), Ok(Receipt::Associated(third)));
        assert_eq!(table.associated(link), Ok(true));
        let fourth = publish_assoc(table, link, &update)?;
        table.timeout(fourth)?;
        assert_eq!(table.phase(link), Ok(Phase::Faulted));
        assert_eq!(confirm(table, a), Err(Error::WrongPhase));
        assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
        Ok(())
    })
}

fn complete_firmware_association(
    table: &mut Registry<'_>,
    station: wireless_ath12k::peer::StationId,
    link: LinkId,
    a: LinkSpec,
    ticket: Ticket,
    mld: MloPeerMap,
    wmi_first: bool,
) {
    if wmi_first {
        assert_eq!(confirm(table, a), Ok(Receipt::AssociationPending(ticket)));
        assert_eq!(confirm(table, a), Err(Error::WrongOperation));
        assert_eq!(table.associated(link), Ok(false));
        assert_eq!(
            table.map_mld(2, boot(2), mld),
            Ok(MldReceipt {
                station,
                association: Some(ticket)
            })
        );
    } else {
        assert_eq!(
            table.map_mld(2, boot(2), mld),
            Ok(MldReceipt {
                station,
                association: None
            })
        );
        assert_eq!(table.associated(link), Ok(false));
        assert_eq!(table.activate(link), Err(Error::WrongPhase));
        assert_eq!(confirm(table, a), Ok(Receipt::Associated(ticket)));
    }
}

#[test]
fn mld_map_and_wmi_confirmation_in_either_order_across_group() -> Result<(), Error> {
    use wireless_ath12k::wmi_assoc::Partner;
    for wmi_first in [false, true] {
        with_registry(|table| {
            let station = table.create_station(M, Mode::FirmwareMld)?;
            let a = spec(0, A);
            let b = LinkSpec {
                logical_link: 7,
                ieee_link: 3,
                vif: VifTarget {
                    vdev: a.vif.vdev,
                    ..spec(2, B).vif
                },
                ..spec(2, B)
            };
            let l0 = table.create_link(station, a)?;
            let l1 = table.create_link(station, b)?;
            for (link, spec) in [(l0, a), (l1, b)] {
                let c = table
                    .prepare_create(link, Kind::Default, &mut [0; 36])?
                    .ticket();
                table.publication(c)?.commit();
                table.map_link(spec.device, spec.vif.radio.boot, map(spec, 42))?;
            }
            let mut params = assoc_params(true, 0);
            let ml = params.mlo.ok_or(Error::MetadataMismatch)?;
            let partner = Partner {
                vdev: b.vif.vdev,
                hardware_link: 5,
                flags: LinkFlags {
                    logical: Some(7),
                    ..LinkFlags::default()
                },
            };
            let bad = [Partner {
                flags: LinkFlags {
                    logical: Some(3),
                    ..partner.flags
                },
                ..partner
            }];
            params.mlo = Some(Mlo {
                partners: &bad,
                ..ml
            });
            assert_eq!(
                table
                    .prepare_associate(l0, &params, &mut [0; MAX_BYTES])
                    .err(),
                Some(Error::MetadataMismatch)
            );
            let partners = [partner];
            params.mlo = Some(Mlo {
                partners: &partners,
                ..ml
            });
            let mld = MloPeerMap {
                firmware_id: 9,
                address: M,
            };
            let first = table
                .prepare_associate(l0, &params, &mut [0; MAX_BYTES])?
                .ticket();
            assert_eq!(table.map_mld(0, boot(0), mld), Err(Error::WrongOperation));
            assert_eq!(table.begin_delete(l1), Err(Error::Busy));
            assert_eq!(
                table
                    .prepare_associate(l1, &assoc_params(true, 3), &mut [0; MAX_BYTES])
                    .err(),
                Some(Error::Busy)
            );
            table.cancel(first)?;
            let ticket = publish_assoc(table, l0, &params)?;
            assert_eq!(table.begin_delete(l1), Err(Error::Busy));
            complete_firmware_association(table, station, l0, a, ticket, mld, wmi_first);
            assert_eq!(table.associated(l0), Ok(true));
            assert_eq!(table.timeout(ticket), Err(Error::WrongOperation));
            table.activate(l0)?;
            let secondary = publish_assoc(table, l1, &assoc_params(false, 3))?;
            assert_eq!(confirm(table, b), Ok(Receipt::Associated(secondary)));
            table.activate(l1)?;
            assert_eq!(
                table.map_mld(0, boot(0), mld),
                Ok(MldReceipt {
                    station,
                    association: None
                })
            );
            table.begin_delete(l1)?;
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn partner_unmap_invalidates_prepared_association_before_publication() -> Result<(), Error> {
    use wireless_ath12k::wmi_assoc::Partner;
    with_registry(|table| {
        let station = table.create_station(M, Mode::FirmwareMld)?;
        let a = spec(0, A);
        let b = spec(2, B);
        let l0 = table.create_link(station, a)?;
        let l1 = table.create_link(station, b)?;
        for (link, spec) in [(l0, a), (l1, b)] {
            let c = table
                .prepare_create(link, Kind::Default, &mut [0; 36])?
                .ticket();
            table.publication(c)?.commit();
            table.map_link(spec.device, spec.vif.radio.boot, map(spec, 42))?;
        }
        let partners = [Partner {
            vdev: b.vif.vdev,
            hardware_link: 5,
            flags: LinkFlags::default(),
        }];
        let params = assoc_params(true, 0);
        let params = Association {
            mlo: Some(Mlo {
                partners: &partners,
                ..params.mlo.ok_or(Error::MetadataMismatch)?
            }),
            ..params
        };
        let ticket = table
            .prepare_associate(l0, &params, &mut [0; MAX_BYTES])?
            .ticket();
        assert!(table.unmap_link(2, boot(2), 42)?.recovery_required);
        assert_eq!(table.publication(ticket).err(), Some(Error::WrongPhase));
        table.cancel(ticket)?;
        Ok(())
    })
}

#[test]
fn single_peer_reservation_rolls_back_capacity_on_duplicate_and_bad_topology() -> Result<(), Error>
{
    with_registry(|table| {
        let a = spec(0, A);
        let first = table.reserve_single(a)?;
        // More rejected allocations than available station slots must
        // not leak the parent reservation.
        for _ in 0..8 {
            assert_eq!(table.reserve_single(a), Err(Error::Duplicate));
            let bad = LinkSpec {
                hardware_link: 16,
                ..a
            };
            assert_eq!(table.reserve_single(bad), Err(Error::InvalidLink));
        }
        let second = table.reserve_single(spec(0, B))?;
        let third = table.reserve_single(spec(2, A))?;
        let fourth = table.reserve_single(spec(2, B))?;
        assert_eq!(table.reserve_single(spec(2, M)), Err(Error::Full));
        for owner in [first, second, third, fourth] {
            table.retire_single_drained(owner)?;
        }
        assert!(!table.has_vif(a.vif));
        let next = table.reserve_single(a)?;
        assert_ne!(next, first);
        assert!(table.retire_single_drained(first).is_err());
        table.retire_single_drained(next)
    })
}

#[test]
fn single_peer_map_is_available_for_queue_setup_before_admission_and_retirement_waits_for_both_events()
-> Result<(), Error> {
    with_registry(|table| {
        for ack_first in [true, false] {
            let a = spec(0, A);
            let owner = table.reserve_single(a)?;
            let link = owner.link();
            let pending = table
                .prepare_create(link, Kind::Default, &mut [0; 36])?
                .ticket();
            let state = table.snapshot(link)?;
            assert!(state.busy && !state.retirable && state.awaiting.is_none());
            assert!(table.mapped_link(link).is_err());
            assert!(table.retire_single_drained(owner).is_err());
            table.publication(pending)?.commit();
            assert_eq!(table.snapshot(link)?.awaiting, Some(pending));
            let event = PeerMap {
                hardware: Some(wireless_ath12k::htt::PeerHardware {
                    ast_hash: 0x9123,
                    hardware_peer: 55,
                }),
                ..map(a, 42)
            };
            table.map_link(0, boot(0), event)?;
            assert!(table.snapshot(link)?.awaiting.is_none());
            assert_eq!(table.timeout(pending), Err(Error::WrongOperation));
            let resolved = table.mapped_link(link)?;
            assert_eq!(resolved.station, owner.station());
            assert_eq!(resolved.peer, event);
            assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
            let association = publish_assoc(
                table,
                link,
                &Association {
                    nss: 1,
                    new_assoc: true,
                    ..Association::default()
                },
            )?;
            assert_eq!(table.snapshot(link)?.awaiting, Some(association));
            assert_eq!(confirm(table, a), Ok(Receipt::Associated(association)));
            assert!(table.snapshot(link)?.associated);
            assert!(table.snapshot(link)?.awaiting.is_none());
            table.activate(link)?;
            assert_eq!(table.resolve(origin(a), 42), Ok(resolved));
            table.begin_delete(link)?;
            assert!(table.mapped_link(link).is_err());
            assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
            let deletion = table.prepare_delete(link, &mut [0; 36])?.ticket();
            table.publication(deletion)?.commit();
            let address = Address {
                vdev: a.vif.vdev,
                peer: a.address,
            };
            if ack_first {
                table.delete_response(0, boot(0), address)?;
            } else {
                table.unmap_link(0, boot(0), 42)?;
            }
            assert_eq!(table.snapshot(link)?.awaiting, Some(deletion));
            assert!(!table.snapshot(link)?.retirable);
            assert!(table.retire_single_drained(owner).is_err());
            if ack_first {
                table.unmap_link(0, boot(0), 42)?;
            } else {
                table.delete_response(0, boot(0), address)?;
            }
            let state = table.snapshot(link)?;
            assert!(state.retirable && state.awaiting.is_none());
            table.retire_single_drained(owner)?;
            assert!(!table.has_vif(a.vif));
            assert!(table.snapshot(link).is_err());
        }
        Ok(())
    })
}

#[test]
fn management_lookup_includes_pending_peers_and_exact_vdev_incarnation() -> Result<(), Error> {
    with_registry(|registry| {
        let original = spec(0, A);
        assert_eq!(registry.link_for_address(original.vif, A)?, None);
        let reservation = registry.reserve_single(original)?;
        assert_eq!(
            registry.link_for_address(original.vif, A)?,
            Some(reservation.link())
        );
        assert_eq!(registry.link_for_address(original.vif, B)?, None);
        assert_eq!(
            registry.link_for_address(
                VifTarget {
                    incarnation: NonZeroU64::MIN.saturating_add(1),
                    ..original.vif
                },
                A
            )?,
            None
        );
        assert_eq!(registry.link_for_address(spec(2, A).vif, A)?, None);
        Ok(())
    })
}

#[test]
fn drained_disassociation_retains_the_firmware_peer_but_requires_new_association()
-> Result<(), Error> {
    with_registry(|table| {
        let a = spec(0, A);
        let single = table.reserve_single(a)?;
        let link = single.link();
        let create = table
            .prepare_create(link, Kind::Default, &mut [0; 36])?
            .ticket();
        table.publication(create)?.commit();
        table.map_link(0, boot(0), map(a, 42))?;
        let params = Association {
            nss: 1,
            new_assoc: true,
            ..Association::default()
        };
        assert_eq!(table.disassociate_drained(single), Err(Error::WrongPhase));
        let first = publish_assoc(table, link, &params)?;
        assert_eq!(table.disassociate_drained(single), Err(Error::WrongPhase));
        assert_eq!(confirm(table, a), Ok(Receipt::Associated(first)));
        table.activate(link)?;
        let revision = table.tx_revision(link)?;
        let mapped = table.live_link(link)?;
        table.disassociate_drained(single)?;
        assert_eq!(table.phase(link), Ok(Phase::Mapped));
        assert_eq!(table.associated(link), Ok(false));
        assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
        assert_eq!(table.tx_revision(link), Err(Error::WrongPhase));
        assert_eq!(table.mapped_link(link)?, mapped);
        assert_eq!(table.link_for_address(a.vif, a.address)?, Some(link));
        assert_eq!(confirm(table, a), Err(Error::WrongOperation));
        let second = publish_assoc(table, link, &params)?;
        assert_ne!(first, second);
        assert_eq!(confirm(table, a), Ok(Receipt::Associated(second)));
        table.activate(link)?;
        assert!(table.tx_revision(link)? > revision);
        assert_eq!(table.live_link(link)?, mapped);
        Ok(())
    })
}

#[test]
fn retained_vif_links_include_unpublished_and_deleting_peers() -> Result<(), Error> {
    with_registry(|table| {
        let local = table.reserve_single(spec(0, A))?;
        let remote = table.reserve_single(spec(0, B))?;
        let foreign = table.reserve_single(spec(2, M))?;
        let target = spec(0, A).vif;
        let remote_present =
            |table: &Registry<'_>| table.vif_links(target).any(|link| link != local.link());
        assert!(remote_present(table));
        assert_eq!(table.vif_links(spec(2, M).vif).next(), Some(foreign.link()));
        let mut bytes = [0; 36];
        let ticket = table
            .prepare_create(remote.link(), Kind::Default, &mut bytes)?
            .ticket();
        table.publication(ticket)?.commit();
        table.map_link(0, boot(0), map(spec(0, B), 42))?;
        table.activate(remote.link())?;
        table.begin_delete(remote.link())?;
        assert!(remote_present(table));
        let ticket = table.prepare_delete(remote.link(), &mut [0; 20])?.ticket();
        table.publication(ticket)?.commit();
        table.delete_response(
            0,
            boot(0),
            Address {
                vdev: target.vdev,
                peer: B,
            },
        )?;
        table.unmap_link(0, boot(0), 42)?;
        assert!(remote_present(table));
        table.retire_link_drained(remote.link())?;
        assert!(!remote_present(table));
        assert_eq!(table.vif_links(target).next(), Some(local.link()));
        Ok(())
    })
}
