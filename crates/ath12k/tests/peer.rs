// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htt::{MloPeerMap, PeerMap},
    peer::{
        Error, Generations, LinkSlot, LinkSpec, MLD_BIT, MLD_COUNT, Mode, Phase, Registry,
        StationSlot, Unmap,
    },
    rx_route::Origin,
    rx_wire::{LinkMetadata, PeerMetadata},
    transport::{BootIdentity, Radio, VifTarget},
    wmi_peer::{Address, Kind},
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
    LinkSpec {
        device,
        pdev: 0,
        hardware_link: device,
        logical_link: device,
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
    let mut boots = [None; 8];
    boots[0] = Some(boot(0));
    boots[5] = Some(boot(5));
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

#[test]
fn firmware_mld_and_device_local_namespaces() -> Result<(), Error> {
    with_registry(|table| {
        let sta = table.create_station(M, Mode::FirmwareMld)?;
        let a = spec(0, A);
        let b = spec(5, B);
        let l0 = table.create_link(sta, a)?;
        let cmd = table.prepare_create(l0, Kind::Default)?;
        table.publication(cmd.ticket())?.commit();
        let l1 = table.create_link(sta, b)?;
        let cmd = table.prepare_create(l1, Kind::Default)?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(table.map_link(0, boot(0), map(a, 42)), Ok(l0));
        assert_eq!(table.activate(l0), Err(Error::MissingMap));
        assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
        assert_eq!(table.map_link(5, boot(5), map(b, 42)), Ok(l1));
        assert_eq!(
            table.map_mld(
                0,
                boot(0),
                MloPeerMap {
                    firmware_id: 17,
                    address: M
                }
            ),
            Ok(sta)
        );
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
        let cmd = table.prepare_create(l0, Kind::Default)?;
        table.publication(cmd.ticket())?.commit();
        let l1 = table.create_link(s1, b)?;
        let cmd = table.prepare_create(l1, Kind::Default)?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(
            table.map_link(0, boot(0), map(a, 1024)),
            Err(Error::InvalidPeer)
        );
        assert_eq!(
            table.map_link(0, boot(5), map(a, 42)),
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
        let cmd = table.prepare_delete(l0)?;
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
        let cmd = table.prepare_create(link, Kind::Default)?;
        table.publication(cmd.ticket())?.commit();
        assert_eq!(
            table.map_mld(
                5,
                boot(5),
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
            Ok(station)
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
        let first = table.prepare_create(link, Kind::Default)?.ticket();
        assert_eq!(
            table.prepare_create(link, Kind::Default).err(),
            Some(Error::Busy)
        );
        assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
        {
            let _failed_stage = table.publication(first)?;
        }
        assert_eq!(table.phase(link), Ok(Phase::Reserved));
        table.cancel(first)?;
        let second = table.prepare_create(link, Kind::Default)?.ticket();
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
fn delete_requires_both_events_in_either_order() -> Result<(), Error> {
    for ack_first in [false, true] {
        with_registry(|table| {
            let station = table.create_station(A, Mode::Single)?;
            let a = spec(0, A);
            let link = table.create_link(station, a)?;
            let create = table.prepare_create(link, Kind::Default)?.ticket();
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
            let first = table.prepare_delete(link)?.ticket();
            table.cancel(first)?;
            assert_eq!(table.resolve(origin(a), 42), Err(Error::WrongPhase));
            let second = table.prepare_delete(link)?.ticket();
            assert_ne!(first, second);
            assert_eq!(table.publication(first).err(), Some(Error::WrongOperation));
            table.publication(second)?.commit();
            if ack_first {
                table.delete_response(0, boot(0), event)?;
            } else {
                assert!(!table.unmap_link(0, boot(0), 42)?.recovery_required);
            }
            assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
            assert!(table.has_vif(a.vif));
            if ack_first {
                assert!(!table.unmap_link(0, boot(0), 42)?.recovery_required);
            } else {
                table.delete_response(0, boot(0), event)?;
            }
            assert_eq!(table.timeout(second), Err(Error::WrongOperation));
            assert_eq!(table.delete_response(0, boot(0), event), Ok(link));
            assert!(!table.unmap_link(0, boot(0), 42)?.recovery_required);
            table.retire_link_drained(link)?;
            assert!(!table.has_vif(a.vif));
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn published_timeout_fences_vif_until_producer_reset() -> Result<(), Error> {
    use wireless_ath12k::platform_lifecycle::{Ops, Quiesced, Recovery, Shutdown};
    struct Backend;
    impl Ops for Backend {
        type Error = Error;
        fn shutdown(&mut self, _: BootIdentity, _: Shutdown) -> Result<(), Error> {
            Ok(())
        }
        fn drain(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), Error> {
            Ok(())
        }
        fn release(&mut self, _: BootIdentity, _: &Quiesced) -> Result<(), Error> {
            Ok(())
        }
    }
    fn fenced(boots: &[BootIdentity]) -> Result<Recovery, Error> {
        let mut recovery = Recovery::new(boots).map_err(|_| Error::InvalidDevice)?;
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
        let ticket = table.prepare_create(link, Kind::Default)?.ticket();
        table.publication(ticket)?.commit();
        table.timeout(ticket)?;
        assert_eq!(table.phase(link), Ok(Phase::Faulted));
        assert_eq!(
            table.map_link(0, boot(0), map(a, 42)),
            Err(Error::WrongPhase)
        );
        assert_eq!(table.retire_link_drained(link), Err(Error::WrongPhase));
        let wrong = fenced(&[boot(5)])?;
        assert_eq!(
            table.retire_link_after_reset(link, wrong.quiesced().ok_or(Error::WrongPhase)?),
            Err(Error::WrongBoot)
        );
        let correct = fenced(&[boot(0), boot(5)])?;
        table.retire_link_after_reset(link, correct.quiesced().ok_or(Error::WrongPhase)?)?;
        assert!(!table.has_vif(a.vif));
        Ok(())
    })
}
