// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::{cell::RefCell, rc::Rc};
use wireless_ath12k::{
    ce_owner::RxIo,
    direct_buffer::{self as db, cfr, wire},
    srng::{Geometry, RemoteIo, Slot, Source, SourceIo},
    transport::{BootIdentity, Radio},
    wmi::{Message, Tag, Tlv},
};

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    firmware_pdev: 1,
};
const CAP: wire::Capability = wire::Capability {
    pdev: 1,
    module: db::Module::Spectral,
    entries: 3,
    bytes: 256,
    alignment: 64,
};
const CONFIG: wire::Config = wire::Config {
    base: 0x1000,
    head: 0x2000,
    tail: 0x2004,
    entries: 3,
    bytes: 256,
    responses: 2,
    timeout_ms: 20,
};

#[derive(Debug, Default)]
struct State {
    tail: u32,
    writes: Vec<(u32, [u8; 8])>,
    heads: Vec<u32>,
    fail: bool,
}
#[derive(Clone, Debug, Default)]
struct Backend(Rc<RefCell<State>>);
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.0.borrow().tail
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.0.borrow_mut().heads.push(words);
    }
}
impl RxIo for Backend {
    type Error = ();
    fn write_destination(&mut self, slot: Slot, bytes: [u8; 8]) -> Result<(), ()> {
        if self.0.borrow().fail {
            return Err(());
        }
        self.0.borrow_mut().writes.push((slot.index(), bytes));
        Ok(())
    }
}

fn append(bytes: &mut Vec<u8>, tag: u16, payload: &[u8]) -> Result<(), String> {
    let len = u16::try_from(payload.len()).map_err(|e| e.to_string())?;
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(&tag.to_le_bytes());
    bytes.extend_from_slice(payload);
    Ok(())
}
fn release_packet(descriptors: &[wire::Descriptor]) -> Result<Vec<u8>, String> {
    let count = u32::try_from(descriptors.len()).map_err(|e| e.to_string())?;
    let mut packet = vec![0x1c, 0x40, 0, 0];
    let fixed: Vec<_> = [1_u32, 0, count, count]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    append(&mut packet, 0x2c2, &fixed)?;
    let mut entries = Vec::new();
    let mut metadata = Vec::new();
    for d in descriptors {
        let low = u32::try_from(d.address & 0xffff_ffff).map_err(|e| e.to_string())?;
        let high = u32::try_from(d.address >> 32).map_err(|e| e.to_string())?
            | (d.cookie << 12)
            | (u32::from(d.manager) << 8);
        let mut words = low.to_le_bytes().to_vec();
        words.extend_from_slice(&high.to_le_bytes());
        append(&mut entries, 0x2c3, &words)?;
        let raw: Vec<_> = [0xffff_ff9c_u32, 0, 0, 0, 0, 0, 0, 0, 5, 5180, 0, 80]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        append(&mut metadata, 0x2e7, &raw)?;
    }
    append(&mut packet, 18, &entries)?;
    append(&mut packet, 18, &metadata)?;
    append(&mut packet, 18, &[])?;
    append(&mut packet, 18, &[])?;
    Ok(packet)
}
fn parse_release(packet: &[u8]) -> Result<wire::Release<'_>, String> {
    let message = Message::parse(packet).map_err(|e| format!("{e:?}"))?;
    wire::Release::parse(message, None).map_err(|e| format!("{e:?}"))
}
const fn buffer(address: u64, owner: u32) -> db::Buffer<u32> {
    db::Buffer {
        address,
        bytes: 256,
        owner,
    }
}

#[test]
fn config_and_spectral_wire() -> Result<(), db::Error> {
    let cap_bytes = [1, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 0, 0, 64, 0, 0, 0];
    assert_eq!(
        wire::Capability::parse(Tlv {
            tag: Tag(0x2bf),
            value: &cap_bytes
        })?,
        CAP
    );
    let command = CONFIG.encode(CAP)?;
    assert_eq!(
        command,
        [
            0x34, 0x40, 0, 0, 0x30, 0, 0xc0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0,
            0, 0x20, 0, 0, 0, 0, 0, 0, 4, 0x20, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 0, 0, 2, 0, 0,
            0, 20, 0, 0, 0,
        ]
    );
    assert!(
        wire::Config {
            head: 0x1008,
            ..CONFIG
        }
        .encode(CAP)
        .is_err()
    );
    let scan = wire::SpectralConfig {
        vdev: 3,
        parameters: core::array::from_fn(|i| {
            [
                10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
            ][i]
        }),
        mode: 2,
        center1: 5210,
        width: 4,
        channel: 5180,
        extension: 99,
    }
    .encode();
    assert_eq!(&scan[..12], &[1, 0x50, 1, 0, 100, 0, 0x8d, 0, 3, 0, 0, 0]);
    assert_eq!(
        &scan[84..],
        &[
            2, 0, 0, 0, 0x5a, 0x14, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0x3c, 0x14, 0, 0, 99, 0, 0, 0
        ]
    );
    assert_eq!(
        wire::spectral_enable(3, wire::Toggle::Off, wire::Toggle::Unchanged, 2),
        [
            2, 0x50, 1, 0, 16, 0, 0x8e, 0, 3, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0
        ]
    );
    Ok(())
}

const fn invalid_releases(
    d0: wire::Descriptor,
    d1: wire::Descriptor,
) -> [[wire::Descriptor; 2]; 5] {
    [
        [d0, d0],
        [
            d0,
            wire::Descriptor {
                cookie: d1.cookie | (1 << 19),
                ..d1
            },
        ],
        [d0, wire::Descriptor { manager: 1, ..d1 }],
        [
            d0,
            wire::Descriptor {
                address: d1.address | (1 << 32),
                ..d1
            },
        ],
        [
            d0,
            wire::Descriptor {
                address: 0x6000,
                ..d1
            },
        ],
    ]
}

#[test]
fn release_is_atomic_and_tail_is_not_completion() -> Result<(), String> {
    let backend = Backend::default();
    let mut ring = Some(Source::new(
        Geometry::new(3, 8).map_err(|e| format!("{e:?}"))?,
        backend.clone(),
    ));
    let mut slots = [db::Slot::default(), db::Slot::default()];
    let mut owner =
        db::Owner::new(&mut ring, RADIO, CAP, CONFIG, &mut slots).map_err(|e| format!("{e:?}"))?;
    backend.0.borrow_mut().fail = true;
    let mut a = Some(buffer(0x4000, 10));
    assert_eq!(owner.post(&mut a), Err(db::PostError::Io(())));
    assert!(a.is_some());
    assert_eq!(backend.0.borrow().heads, [] as [u32; 0]);
    backend.0.borrow_mut().fail = false;
    let d0 = owner.post(&mut a).map_err(|e| format!("{e:?}"))?;
    let d1 = owner
        .post(&mut Some(buffer(0x5000, 11)))
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(backend.0.borrow().writes[0].1, [0, 0x40, 0, 0, 0, 0, 0, 0]);
    assert_eq!(backend.0.borrow().heads, [2, 4]);
    backend.0.borrow_mut().tail = 4;
    assert_eq!(owner.refresh().map_err(|e| format!("{e:?}"))?, 2);
    let mut extra = Some(buffer(0x6000, 12));
    assert_eq!(
        owner.post(&mut extra),
        Err(db::PostError::Owner(db::Error::Full))
    );
    let mut delivered = Vec::new();
    for batch in invalid_releases(d0, d1) {
        let packet = release_packet(&batch)?;
        let event = parse_release(&packet)?;
        assert_eq!(
            owner.release(RADIO, event, |r, _| delivered.push(r.buffer.owner)),
            Err(db::Error::Release)
        );
    }
    assert_eq!(delivered, [] as [u32; 0]);
    let packet = release_packet(&[d1, d0])?;
    let event = parse_release(&packet)?;
    owner
        .release(RADIO, event, |r, m| {
            delivered.push(r.buffer.owner);
            assert_eq!(
                m.primary
                    .and_then(|m| wire::SpectralMetadata::parse(m).ok())
                    .map(|m| m.noise[0]),
                Some(-100)
            );
        })
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(delivered, [11, 10]);
    let d2 = owner
        .post(&mut Some(buffer(0x4000, 20)))
        .map_err(|e| format!("{e:?}"))?;
    assert_ne!(d0.cookie, d2.cookie);
    let old = release_packet(&[d0])?;
    let old = parse_release(&old)?;
    assert_eq!(
        owner.release(RADIO, old, |r, _| delivered.push(r.buffer.owner)),
        Err(db::Error::Release)
    );
    owner.stop();
    assert_eq!(
        owner.post(&mut extra),
        Err(db::PostError::Owner(db::Error::Stopped))
    );
    let packet = release_packet(&[d2])?;
    let event = parse_release(&packet)?;
    let stale = Radio {
        boot: BootIdentity {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..RADIO.boot
        },
        ..RADIO
    };
    assert_eq!(
        owner.release(stale, event, |r, _| delivered.push(r.buffer.owner)),
        Err(db::Error::Identity)
    );
    owner
        .release(RADIO, event, |r, _| delivered.push(r.buffer.owner))
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(delivered, [11, 10, 20]);
    Ok(())
}

#[test]
fn cfr_extent_and_pairing() -> Result<(), db::Error> {
    let mut bytes = [0; 32];
    bytes[1] = 5;
    bytes[2] = 1;
    bytes[6] = 0x34;
    bytes[7] = 0x12;
    bytes[8] = 3;
    bytes[10] = 9;
    bytes[20..23].copy_from_slice(&[9, 8, 7]);
    let frame = cfr::Frame::parse(&bytes)?;
    assert_eq!(frame.samples, &[9, 8, 7]);
    assert_eq!(frame.ppdu, 0x1234);
    assert!(cfr::Frame::parse(&bytes[..22]).is_err());
    let key = cfr::Key {
        radio: RADIO,
        generation: NonZeroU64::MIN,
        ppdu: frame.ppdu,
        descriptor: wire::Descriptor {
            address: 0x4000,
            cookie: 2,
            manager: 0,
        },
    };
    let mut pair = Some(cfr::Pair::new(key));
    let mut metadata = Some(42);
    pair.as_mut()
        .ok_or(db::Error::Identity)?
        .metadata(key, &mut metadata)?;
    assert_eq!(cfr::Pair::finish(&mut pair), None);
    let mut sample = Some(frame.samples);
    let wrong = cfr::Key { ppdu: 0, ..key };
    assert!(
        pair.as_mut()
            .ok_or(db::Error::Identity)?
            .sample(wrong, &mut sample)
            .is_err()
    );
    assert!(sample.is_some());
    pair.as_mut()
        .ok_or(db::Error::Identity)?
        .sample(key, &mut sample)?;
    assert_eq!(cfr::Pair::finish(&mut pair), Some((&[9, 8, 7][..], 42)));
    assert!(pair.is_none());
    Ok(())
}

#[test]
fn rcc_groups_and_phase_tables_preserve_wire_fields() -> Result<(), String> {
    let cfg = cfr::Rcc {
        pdev: 1,
        filter: 0x42,
        interval: 0x0012_3456,
        duration: 0x00ab_cdef,
        control: 0xfedc_ba98,
        selector: 17,
        flags: 0x101,
        count: 0x3456,
        count_flag: true,
    };
    let group = cfr::Group {
        id: 15,
        valid: 0x1ff,
        addresses: [[1, 2, 3, 4, 5, 6], [255; 6], [7, 8, 9, 10, 11, 12], [0; 6]],
        bandwidth_nss: 0x00ab_003f,
        subtypes: [0x1234, 0xabcd, 0x5678],
    };
    let mut bytes = [0xaa; 108];
    assert_eq!(
        cfg.encode(&[group, group], &mut bytes),
        Err(db::Error::Geometry)
    );
    assert_eq!(bytes, [0xaa; 108]);
    assert_eq!(cfg.encode(&[group], &mut bytes), Ok(108));
    assert_eq!(
        &bytes[..48],
        &[
            1, 0x40, 4, 0, 36, 0, 0x42, 3, 1, 0, 0, 0, 0x42, 0, 0, 0, 0x56, 0x34, 0x12, 0, 0xef,
            0xcd, 0xab, 0, 0, 0x80, 0, 0, 0x98, 0xba, 0xdc, 0xfe, 17, 0, 0, 0, 1, 1, 0, 0, 0x56,
            0x34, 1, 0, 60, 0, 18, 0,
        ]
    );
    assert_eq!(
        &bytes[48..],
        &[
            56, 0, 0x43, 3, 15, 0, 0, 0, 0xff, 1, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0, 255, 255, 255, 255,
            255, 255, 0, 0, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x3f, 0, 0xab, 0,
            0x34, 0x12, 0, 0, 0xcd, 0xab, 0, 0, 0x78, 0x56, 0, 0,
        ]
    );
    let mut event = vec![0x2f, 0x40, 0, 0];
    let fixed: Vec<_> = [
        0x1122_3344_u32,
        1,
        0x0082_0002,
        0,
        10,
        20,
        30,
        40,
        50,
        60,
        70,
        80,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    append(&mut event, 0x4ae, &fixed)?;
    // Gain table deliberately precedes phase table.
    let mut descriptors = Vec::new();
    append(&mut descriptors, 0x4af, &[1, 1, 0x34, 0x12])?;
    append(&mut descriptors, 0x4af, &[0, 1, 0x78, 0x56])?;
    append(&mut event, 18, &descriptors)?;
    append(&mut event, 16, &[10, 0, 20, 0, 3, 0, 255, 255])?;
    let calibration = cfr::Aoa::parse(Message::parse(&event).map_err(|e| format!("{e:?}"))?)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(calibration.logical_chain(1), Some(1));
    assert_eq!(calibration.logical_chain(7), Some(7));
    assert_eq!(calibration.logical_chain(2), None);
    assert_eq!(calibration.phases, [3, 0, 255, 255]);
    assert_eq!(calibration.gains, [10, 0, 20, 0]);
    assert_eq!(calibration.auxiliary, [0x5678, 0x1234]);
    assert_eq!(
        cfr::correction(10, 1023, &[10, 20], &[3, 0xffff]),
        Ok(Some(2))
    );
    assert_eq!(cfr::correction(11, 1023, &[10, 20], &[3, 0xffff]), Ok(None));
    assert_eq!(cfr::correction(21, 1023, &[10, 20], &[3, 4]), Ok(None));
    assert_eq!(
        cfr::correction(10, 1023, &[20, 10], &[3, 4]),
        Err(db::Error::Wire)
    );
    Ok(())
}

#[test]
fn freeze_versions_bound_optional_records_and_preserve_timestamp_ambiguity() -> Result<(), db::Error>
{
    let mut v5 = [0; 116];
    v5[1] = 28;
    v5[2] = 1;
    v5[8] = 4;
    v5[11] = 0x5c;
    v5[12] = 1;
    v5[22..34].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    v5[34..42].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    v5[48..112].fill(0xa3);
    v5[112..].fill(0x55);
    let frame = cfr::Frame::parse(&v5)?;
    let ext = frame.extensions(None)?;
    assert_eq!(frame.samples, &[0x55; 4]);
    assert_eq!(ext.users, &[0xa3; 64]);
    assert_eq!(ext.stride, 64);
    let freeze = ext.freeze.ok_or(db::Error::Wire)?;
    assert_eq!(
        freeze.addresses,
        [[1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]]
    );
    assert_eq!(freeze.time, cfr::FreezeTime::Full(0x8877_6655_4433_2211));
    let mut v3 = [0; 64];
    v3[1] = 16;
    v3[2] = 1;
    v3[11] = 0x3c;
    v3[12] = 1;
    v3[22..34].copy_from_slice(&[5, 6, 3, 4, 1, 2, 11, 12, 9, 10, 7, 8]);
    v3[34..42].copy_from_slice(&[0x77, 0x88, 0x55, 0x66, 0x33, 0x44, 0x11, 0x22]);
    let frame = cfr::Frame::parse(&v3)?;
    let ext = frame.extensions(None)?;
    assert_eq!(ext.users.len(), 16);
    let freeze = ext.freeze.ok_or(db::Error::Wire)?;
    assert_eq!(
        freeze.addresses,
        [[1, 2, 3, 4, 5, 6], [7, 8, 9, 10, 11, 12]]
    );
    assert_eq!(
        freeze.time,
        cfr::FreezeTime::Multiplexed {
            low: 0x6655_4433_2211,
            upper: 0x8877
        }
    );
    v3[12] = 2;
    assert_eq!(
        cfr::Frame::parse(&v3)?.extensions(None),
        Err(db::Error::Wire)
    );
    v3[11] = 0x78;
    assert_eq!(
        cfr::Frame::parse(&v3)?.extensions(None),
        Err(db::Error::Wire)
    );
    Ok(())
}

#[derive(Debug)]
struct FenceOps;
impl wireless_ath12k::platform_lifecycle::Ops for FenceOps {
    type Error = ();
    fn shutdown_group(
        &mut self,
        _: &wireless_ath12k::platform_lifecycle::Inventory,
        _: wireless_ath12k::platform_lifecycle::GroupShutdown,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    fn shutdown(
        &mut self,
        _: BootIdentity,
        _: wireless_ath12k::platform_lifecycle::Shutdown,
    ) -> Result<(), ()> {
        Ok(())
    }
    fn drain(
        &mut self,
        _: BootIdentity,
        _: &wireless_ath12k::platform_lifecycle::Quiesced,
    ) -> Result<(), ()> {
        Ok(())
    }
    fn join_producers(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn join_group_callbacks(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn drain_group(
        &mut self,
        _: &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    ) -> Result<(), ()> {
        Ok(())
    }
    fn release(
        &mut self,
        _: BootIdentity,
        _: &wireless_ath12k::platform_lifecycle::GroupDrained<'_>,
    ) -> Result<(), ()> {
        Ok(())
    }
}
fn fence(boot: BootIdentity) -> Result<wireless_ath12k::platform_lifecycle::Recovery, String> {
    use wireless_ath12k::platform_lifecycle::{Inventory, MAX_DEVICES, Recovery};
    let mut boots = [None; MAX_DEVICES];
    boots[0] = Some(boot);
    let inventory = Inventory::new(&boots).map_err(|e| format!("{e:?}"))?;
    let mut recovery = Recovery::new(&inventory);
    while recovery.quiesced().is_none() {
        recovery
            .advance(&mut FenceOps)
            .map_err(|e| format!("{e:?}"))?;
    }
    Ok(recovery)
}
#[test]
fn retirement_requires_exact_physical_fence() -> Result<(), String> {
    let backend = Backend::default();
    let mut ring = Some(Source::new(
        Geometry::new(3, 8).map_err(|e| format!("{e:?}"))?,
        backend.clone(),
    ));
    let mut slots = [db::Slot::default(), db::Slot::default()];
    let mut owner = Some(
        db::Owner::new(&mut ring, RADIO, CAP, CONFIG, &mut slots).map_err(|e| format!("{e:?}"))?,
    );
    let mut overlaps = Some(buffer(0x1000, 3));
    assert_eq!(
        owner.as_mut().ok_or("owner")?.post(&mut overlaps),
        Err(db::PostError::Owner(db::Error::Geometry))
    );
    assert!(overlaps.is_some());
    owner
        .as_mut()
        .ok_or("owner")?
        .post(&mut Some(buffer(0x4000, 42)))
        .map_err(|e| format!("{e:?}"))?;
    let wrong = fence(BootIdentity {
        generation: NonZeroU64::MAX,
        ..RADIO.boot
    })?;
    let mut recovered = Vec::new();
    assert!(matches!(
        db::Owner::retire(&mut owner, wrong.quiesced().ok_or("fence")?, |b| recovered
            .push(b.owner)),
        Err(db::Error::Identity)
    ));
    assert_eq!(recovered, [] as [u32; 0]);
    assert!(owner.is_some());
    let right = fence(RADIO.boot)?;
    let original = db::Owner::retire(&mut owner, right.quiesced().ok_or("fence")?, |b| {
        recovered.push(b.owner);
    })
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(recovered, [42]);
    assert!(Rc::ptr_eq(&original.0, &backend.0));
    assert!(owner.is_none());
    let next_radio = Radio {
        boot: BootIdentity {
            generation: NonZeroU64::MIN.saturating_add(1),
            ..RADIO.boot
        },
        ..RADIO
    };
    let mut new_ring = Some(Source::new(
        Geometry::new(3, 8).map_err(|e| format!("{e:?}"))?,
        Backend::default(),
    ));
    let mut next = db::Owner::new(&mut new_ring, next_radio, CAP, CONFIG, &mut slots)
        .map_err(|e| format!("{e:?}"))?;
    let descriptor = next
        .post(&mut Some(buffer(0x4000, 99)))
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(descriptor.cookie, 0);
    let packet = release_packet(&[descriptor])?;
    let event = parse_release(&packet)?;
    assert_eq!(
        next.release(RADIO, event, |b, _| recovered.push(b.buffer.owner)),
        Err(db::Error::Identity)
    );
    next.release(next_radio, event, |b, _| recovered.push(b.buffer.owner))
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(recovered, [42, 99]);
    Ok(())
}

#[test]
fn sounding_release_delivers_metadata_with_original_mapping() -> Result<(), String> {
    let backend = Backend::default();
    let mut ring = Some(Source::new(
        Geometry::new(3, 8).map_err(|e| format!("{e:?}"))?,
        backend,
    ));
    let mut slots = [db::Slot::default(), db::Slot::default()];
    let mut owner = db::Owner::new(
        &mut ring,
        RADIO,
        wire::Capability {
            module: db::Module::Sounding,
            ..CAP
        },
        CONFIG,
        &mut slots,
    )
    .map_err(|e| format!("{e:?}"))?;
    owner
        .post(&mut Some(buffer(0x4000, 10)))
        .map_err(|e| format!("{e:?}"))?;
    owner
        .post(&mut Some(buffer(0x5000, 11)))
        .map_err(|e| format!("{e:?}"))?;
    // Two actual posted descriptors, in reverse order, with distinguishable CV
    // records. Nested tag numbers are synthetic, not a hardware assertion.
    let tags = wire::FeedbackTags {
        cv: Tag(0x701),
        cqi: Tag(0x702),
    };
    let mut packet = vec![0x1c, 0x40, 0, 0];
    append(
        &mut packet,
        0x2c2,
        &[1, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0],
    )?;
    let entries = [
        8, 0, 0xc3, 2, 0, 0x50, 0, 0, 0, 0x10, 0, 0, 8, 0, 0xc3, 2, 0, 0x40, 0, 0, 0, 0, 0, 0,
    ];
    append(&mut packet, 18, &entries)?;
    append(&mut packet, 18, &[])?;
    let mut cv = Vec::new();
    append(&mut cv, 0x701, &[11; 28])?;
    append(&mut cv, 0x701, &[10; 28])?;
    append(&mut packet, 18, &cv)?;
    append(&mut packet, 18, &[])?;
    append(&mut packet, 18, &[])?;
    let event = wire::Release::parse(
        Message::parse(&packet).map_err(|e| format!("{e:?}"))?,
        Some(tags),
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut delivered = Vec::new();
    owner
        .release(RADIO, event, |r, m| {
            delivered.push((r.buffer.owner, m.cv.and_then(|t| t.value.first().copied())));
        })
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(delivered, [(11, Some(11)), (10, Some(10))]);
    assert_eq!(
        owner.release(RADIO, event, |_, _| {}),
        Err(db::Error::Release)
    );
    Ok(())
}

#[test]
fn wave7_dma_aperture_rejects_high_and_crossing_extents() -> Result<(), String> {
    let backend = Backend::default();
    let mut ring = Some(Source::new(
        Geometry::new(3, 8).map_err(|e| format!("{e:?}"))?,
        backend,
    ));
    let mut slots = [db::Slot::default(), db::Slot::default()];
    for config in [
        wire::Config {
            base: 0xffff_fff0,
            ..CONFIG
        },
        wire::Config {
            head: 1 << 32,
            ..CONFIG
        },
        wire::Config {
            tail: 1 << 37,
            ..CONFIG
        },
    ] {
        assert!(matches!(
            db::Owner::new(&mut ring, RADIO, CAP, config, &mut slots),
            Err(db::Error::Geometry)
        ));
        assert!(ring.is_some());
    }
    let mut owner =
        db::Owner::new(&mut ring, RADIO, CAP, CONFIG, &mut slots).map_err(|e| format!("{e:?}"))?;
    for address in [0xffff_ffc0, 1 << 32, 1 << 37] {
        let mut input = Some(buffer(address, 17));
        assert_eq!(
            owner.post(&mut input),
            Err(db::PostError::Owner(db::Error::Geometry))
        );
        assert!(input.is_some());
    }
    let last = owner
        .post(&mut Some(buffer(0xffff_ff00, 18)))
        .map_err(|e| format!("{e:?}"))?;
    let packet = release_packet(&[last])?;
    let mut delivered = None;
    owner
        .release(RADIO, parse_release(&packet)?, |r, _| {
            delivered = Some(r.buffer.owner);
        })
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(delivered, Some(18));
    Ok(())
}

#[test]
fn all_oem_contexts_are_used_once_without_aliasing() -> Result<(), String> {
    // One slot, one mapping: the exact same physical address is reused
    // after each returned event. Exercise the entire actual wire domain.
    let backend = Backend::default();
    let mut ring = Some(Source::new(
        Geometry::new(2, 8).map_err(|e| format!("{e:?}"))?,
        backend.clone(),
    ));
    let mut slots = [db::Slot::default()];
    let mut owner = db::Owner::new(
        &mut ring,
        RADIO,
        wire::Capability { entries: 2, ..CAP },
        wire::Config {
            entries: 2,
            responses: 1,
            ..CONFIG
        },
        &mut slots,
    )
    .map_err(|e| format!("{e:?}"))?;
    let mut input = Some(buffer(0x4000, 19));
    let mut packet = release_packet(&[wire::Descriptor {
        address: 0x4000,
        cookie: 0,
        manager: 0,
    }])?;
    let mut seen = vec![false; 1 << 19];
    for _ in 0..seen.len() {
        let desc = owner.post(&mut input).map_err(|e| format!("{e:?}"))?;
        let index = usize::try_from(desc.cookie).map_err(|e| e.to_string())?;
        assert!(!seen[index]);
        seen[index] = true;
        // Extract the real published bytes rather than manufacturing a
        // different descriptor for the release.
        {
            let mut state = backend.0.borrow_mut();
            let (_, bytes) = state.writes.pop().ok_or("missing posted descriptor")?;
            packet[32..40].copy_from_slice(&bytes);
            state.tail = state.heads.pop().ok_or("missing published head")?;
        }
        owner.refresh().map_err(|e| format!("{e:?}"))?;
        owner
            .release(RADIO, parse_release(&packet)?, |r, _| {
                input = Some(r.buffer);
            })
            .map_err(|e| format!("{e:?}"))?;
    }
    assert!(seen.iter().all(|&value| value));
    assert_eq!(
        owner.post(&mut input),
        Err(db::PostError::Owner(db::Error::Exhausted))
    );
    assert!(input.is_some());
    Ok(())
}
