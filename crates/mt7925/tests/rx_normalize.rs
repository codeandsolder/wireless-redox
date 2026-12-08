// SPDX-License-Identifier: GPL-2.0-only
use core::{cell::Cell, num::NonZeroUsize};
use wireless_ieee80211::frame::FrameControl;
use wireless_mt7925::{
    descriptor::RxCompletion,
    mac_rx::{self, Error},
    rx::{Assembler, Fragment, Progress},
    rx_normalize::{Context, Format, Frame, Plan},
};

const CONTEXT: Context = Context {
    local: [2, 1, 2, 3, 4, 5],
    peer: [4, 6, 7, 8, 9, 10],
    bssid: [6, 11, 12, 13, 14, 15],
};
const DA: [u8; 6] = [8, 21, 22, 23, 24, 25];
const SA: [u8; 6] = [10, 31, 32, 33, 34, 35];
const PN: [u8; 8] = [1, 2, 0, 0xa0, 3, 4, 5, 6];

fn descriptor(group: u32, flags: u32, aggregate: u32) -> Vec<u8> {
    [
        2 << 27,
        group << 16 | 7 | (2 << 21),
        flags,
        (36 << 8) | (1 << 16) | (3 << 26),
        aggregate,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

fn words(bytes: &mut Vec<u8>, values: &[u32]) {
    bytes.extend(values.iter().flat_map(|value| value.to_le_bytes()));
}

fn ethernet(protocol: u16) -> Vec<u8> {
    let mut bytes = Vec::from(DA);
    bytes.extend(SA);
    bytes.extend(protocol.to_be_bytes());
    bytes.extend(0x10..0x30);
    bytes
}

fn native(control: u16) -> Vec<u8> {
    let len = FrameControl::from_wire(control.to_le_bytes()).fixed_header_len();
    let mut bytes: Vec<_> = (0_u8..).take(len).collect();
    bytes[..2].copy_from_slice(&control.to_le_bytes());
    bytes
}

fn normalized(bytes: &[u8], context: Option<Context>) -> Result<(Plan, Vec<u8>), Error> {
    let metadata = mac_rx::parse(core::iter::once(bytes))?;
    let plan = Plan::build(&metadata, core::iter::once(bytes), context)?;
    let output = plan
        .chunks(core::iter::once(bytes))?
        .flatten()
        .copied()
        .collect();
    Ok((plan, output))
}

fn all_splits(bytes: &[u8], expected: &[u8], context: Option<Context>) -> Result<(), Error> {
    let (baseline, output) = normalized(bytes, context)?;
    assert_eq!(output, expected);
    assert_eq!(baseline.len(), expected.len());
    for split in 0..=bytes.len() {
        let fragments = [&bytes[..split], &[][..], &bytes[split..]];
        let metadata = mac_rx::parse(fragments.into_iter())?;
        let plan = Plan::build(&metadata, fragments.into_iter(), context)?;
        assert_eq!(plan.format(), baseline.format());
        assert_eq!(plan.len(), expected.len());
        let output: Vec<_> = plan
            .chunks(fragments.into_iter())?
            .flatten()
            .copied()
            .collect();
        assert_eq!(output, expected);
    }
    let metadata = mac_rx::parse(bytes.chunks(1))?;
    let plan = Plan::build(&metadata, bytes.chunks(1), context)?;
    assert_eq!(plan.format(), baseline.format());
    assert_eq!(plan.len(), expected.len());
    assert_eq!(
        plan.chunks(bytes.chunks(1))?
            .flatten()
            .copied()
            .collect::<Vec<_>>(),
        expected
    );
    Ok(())
}

#[test]
fn no_edit_path_has_no_replacement_prefix() -> Result<(), Error> {
    for control in [0x0008, 0x0088, 0x8388, 0x0080, 0x00d4] {
        let mut frame = native(control);
        frame.extend(0x30..0x60);
        let mut bytes = descriptor(0, 3 << 13, 0);
        bytes.extend([0xcc; 6]);
        bytes.extend(&frame);
        all_splits(&bytes, &frame, None)?;
        let (plan, _) = normalized(&bytes, None)?;
        assert_eq!(plan.prefix(), []);
        assert_eq!(plan.tail_offset(), 38);
        assert_eq!(plan.format(), Format::Native { restored_iv: false });
    }
    Ok(())
}

#[test]
fn native_padding_and_extended_iv_are_composed_in_wire_order() -> Result<(), Error> {
    for control in [0x4008, 0x4088, 0xc388] {
        let header = native(control);
        let body: Vec<_> = (0x80..0xc0).collect();
        for aggregate in 0..4 {
            for cipher in [0, 4, 9, 10] {
                let mut bytes = descriptor(1, (cipher << 16) | (1 << 27) | (2 << 13), aggregate);
                words(&mut bytes, &[0x0403_0201, 0x0000_0605, 0, 0]);
                bytes.extend([0xee; 4]);
                bytes.extend(&header);
                if aggregate != 0 {
                    bytes.extend([0xde, 0xad]);
                }
                bytes.extend(&body);
                let mut expected = header.clone();
                if cipher != 0 {
                    expected.extend(PN);
                }
                expected.extend(&body);
                all_splits(&bytes, &expected, None)?;
                let (plan, _) = normalized(&bytes, None)?;
                assert_eq!(
                    plan.format(),
                    Format::Native {
                        restored_iv: cipher != 0
                    }
                );
            }
        }
    }
    let mut no_pn = descriptor(0, (4 << 16) | (1 << 27), 0);
    no_pn.extend(native(0x4408));
    assert_eq!(mac_rx::parse(no_pn.chunks(1)), Err(Error::Security));
    Ok(())
}

#[test]
fn translated_vlan_pad_is_removed_but_ordinary_ethernet_is_borrowed() -> Result<(), Error> {
    for protocol in [0x8100, 0x88a8, 0x0800, 0x0064] {
        let original = ethernet(protocol);
        let mut bytes = descriptor(0, (1 << 7) | (1 << 25), 0);
        if protocol == 0x8100 {
            bytes.extend(&original[..16]);
            bytes.extend([0x00, 0x20]);
            bytes.extend(&original[16..]);
        } else {
            bytes.extend(&original);
        }
        all_splits(&bytes, &original, None)?;
        let (plan, _) = normalized(&bytes, None)?;
        assert_eq!(plan.format(), Format::Ethernet);
        assert_eq!(plan.prefix().len(), if protocol == 0x8100 { 16 } else { 0 });
    }
    let mut short = descriptor(0, (1 << 7) | (1 << 25), 0);
    short.extend(&ethernet(0x8100)[..19]);
    assert_eq!(mac_rx::parse(short.chunks(1)), Err(Error::Truncated));
    Ok(())
}

fn translated_first(control: u16, protocol: u16, cipher: u32) -> Vec<u8> {
    let mut bytes = descriptor(
        8 | u32::from(cipher != 0),
        (1 << 7) | (cipher << 16) | (u32::from(cipher != 0) << 27),
        0,
    );
    words(
        &mut bytes,
        &[u32::from(control), 0, 0x7654_abc0, 0x1234_5678],
    );
    if cipher != 0 {
        words(&mut bytes, &[0x0403_0201, 0x0000_0605, 0, 0]);
    }
    bytes.extend(ethernet(protocol));
    bytes
}

fn recovered(control: u16, protocol: u16, cipher: u32) -> Vec<u8> {
    let mut expected = Vec::new();
    expected.extend(control.to_le_bytes());
    expected.extend([0; 2]);
    expected.extend(CONTEXT.local);
    expected.extend(CONTEXT.peer);
    expected.extend(match (control >> 8) & 3 {
        0 => CONTEXT.bssid,
        2 => SA,
        _ => DA,
    });
    expected.extend(0xabc0_u16.to_le_bytes());
    if control & 0x300 == 0x300 {
        expected.extend(SA);
    }
    if control & 0x80 != 0 {
        expected.extend(0x7654_u16.to_le_bytes());
        if control & 0x8000 != 0 {
            expected.extend(0x1234_5678_u32.to_le_bytes());
        }
    }
    if cipher != 0 {
        expected.extend(PN);
    }
    if protocol >= 0x600 {
        expected.extend([
            0xaa,
            0xaa,
            3,
            0,
            0,
            if matches!(protocol, 0x80f3 | 0x8137) {
                0xf8
            } else {
                0
            },
        ]);
        expected.extend(protocol.to_be_bytes());
    }
    expected.extend(0x10..0x30);
    expected
}

#[test]
fn reverse_translation_all_distribution_layouts_and_snap_classes() -> Result<(), Error> {
    for ds in 0..4 {
        for layout in [0x0008, 0x0088, 0x8088, 0x8008] {
            for protocol in [0x0800, 0x86dd, 0x80f3, 0x8137, 0x0600, 0x05ff, 0] {
                for cipher in [0, 4] {
                    let control =
                        layout | (ds << 8) | 0x0400 | if cipher != 0 { 0x4000 } else { 0 };
                    let bytes = translated_first(control, protocol, cipher);
                    all_splits(&bytes, &recovered(control, protocol, cipher), Some(CONTEXT))?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn impossible_reverse_context_and_inconsistent_geometry_rejected() -> Result<(), Error> {
    let valid = translated_first(0x0688, 0x0800, 0);
    assert_eq!(normalized(&valid, None), Err(Error::Context));
    let mut metadata = mac_rx::parse(valid.chunks(3))?;
    metadata.address_type = 0;
    assert_eq!(
        Plan::build(&metadata, valid.chunks(3), Some(CONTEXT)),
        Err(Error::Hardware)
    );
    metadata = mac_rx::parse(valid.chunks(3))?;
    metadata.header.as_mut().ok_or(Error::Context)?.sequence |= 1;
    assert_eq!(
        Plan::build(&metadata, valid.chunks(3), Some(CONTEXT)),
        Err(Error::Hardware)
    );
    let bad = translated_first(0x0480, 0x0800, 0);
    assert_eq!(normalized(&bad, Some(CONTEXT)), Err(Error::Hardware));
    let bad = translated_first(0x0448, 0x0800, 0);
    assert_eq!(normalized(&bad, Some(CONTEXT)), Err(Error::Hardware));
    let mut missing_header = descriptor(0, (1 << 7) | (1 << 27), 0);
    missing_header.extend(ethernet(0x0800));
    assert_eq!(
        mac_rx::parse(missing_header.chunks(3)),
        Err(Error::Hardware)
    );
    let mut subsequent = translated_first(0x0088, 0x0800, 0);
    subsequent[40] |= 1;
    assert_eq!(mac_rx::parse(subsequent.chunks(3)), Err(Error::Hardware));
    let metadata = mac_rx::parse(valid.chunks(3))?;
    assert_eq!(
        Plan::build(&metadata, valid[..valid.len() - 1].chunks(3), Some(CONTEXT)),
        Err(Error::Truncated)
    );
    Ok(())
}

#[derive(Debug)]
struct Owner<'a> {
    bytes: &'a [u8],
    drops: &'a Cell<usize>,
}
impl Drop for Owner<'_> {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}
impl AsRef<[u8]> for Owner<'_> {
    fn as_ref(&self) -> &[u8] {
        self.bytes
    }
}

#[test]
fn normalized_owner_transfer_keeps_original_fragment_ranges() -> Result<(), String> {
    let raw = translated_first(0xc788, 0x0800, 4);
    let expected = recovered(0xc788, 0x0800, 4);
    for extent in 1..=raw.len() {
        let drops = Cell::new(0);
        let count = raw.len().div_ceil(extent);
        let slots = (0..count).map(|_| None).collect::<Vec<_>>();
        let mut slots = slots;
        let mut assembler = Assembler::new(
            slots.as_mut_slice(),
            NonZeroUsize::new(raw.len()).ok_or("length")?,
        )
        .map_err(|(error, _)| format!("{error:?}"))?;
        for (index, bytes) in raw.chunks(extent).enumerate() {
            let last = index + 1 == count;
            let completion = RxCompletion {
                len: u16::try_from(bytes.len()).map_err(|error| error.to_string())?,
                last,
                drop: false,
                info: 0,
            };
            assert_eq!(
                assembler
                    .push(Fragment {
                        owner: Owner {
                            bytes,
                            drops: &drops
                        },
                        completion
                    })
                    .map_err(|_| "push")?,
                if last {
                    Progress::Complete
                } else {
                    Progress::Pending
                }
            );
        }
        let mut frame = assembler.take_ready().ok_or("frame")?;
        let normalized =
            Frame::parse(&mut frame, |_| Some(CONTEXT)).map_err(|error| format!("{error:?}"))?;
        assert_eq!(
            normalized
                .chunks()
                .map_err(|error| format!("{error:?}"))?
                .flatten()
                .copied()
                .collect::<Vec<_>>(),
            expected
        );
        let (plan, owners) = normalized
            .into_parts()
            .map_err(|error| format!("{error:?}"))?;
        let mut output = plan.prefix().to_vec();
        let mut position = plan.tail_offset();
        let owners: Vec<_> = owners.collect();
        for range in &owners {
            let bytes = &range.fragment.owner.bytes[range.range()];
            assert_eq!(bytes.as_ptr(), raw[position..].as_ptr());
            output.extend(bytes);
            position += bytes.len();
        }
        assert_eq!(position, raw.len());
        assert_eq!(output, expected);
        assert_eq!(drops.get(), count - owners.len());
        drop(frame);
        assert_eq!(drops.get(), count - owners.len());
        drop(owners);
        assert_eq!(drops.get(), count);
    }
    Ok(())
}

#[test]
fn malformed_owner_geometry_does_not_transfer_any_fragment() -> Result<(), String> {
    let bytes = descriptor(0, 1 << 7, 0);
    let drops = Cell::new(0);
    let mut assembler = Assembler::new([None], NonZeroUsize::new(64).ok_or("limit")?)
        .map_err(|(error, _)| format!("{error:?}"))?;
    let fragment = Fragment {
        owner: Owner {
            bytes: &bytes,
            drops: &drops,
        },
        completion: RxCompletion {
            len: 31,
            last: true,
            drop: false,
            info: 0,
        },
    };
    assert_eq!(
        assembler.push(fragment).map_err(|_| "push")?,
        Progress::Complete
    );
    let mut frame = assembler.take_ready().ok_or("frame")?;
    assert_eq!(
        Frame::parse(&mut frame, |_| None).err(),
        Some(Error::Truncated)
    );
    assert_eq!(drops.get(), 0);
    drop(frame);
    assert_eq!(drops.get(), 1);
    Ok(())
}

#[test]
fn detached_management_linear_view_survives_ring_reuse() -> Result<(), String> {
    let mut expected = native(0x0080);
    expected.extend(0x30..0x60);
    let mut raw = descriptor(0, 3 << 13, 0);
    raw.extend([0xcc; 6]);
    raw.extend(&expected);
    let error = |error: Error| format!("{error:?}");

    for extent in 1..=raw.len() {
        let drops = Cell::new(0);
        let count = raw.len().div_ceil(extent);
        let mut slots = (0..count).map(|_| None).collect::<Vec<_>>();
        let mut assembler = Assembler::new(
            slots.as_mut_slice(),
            NonZeroUsize::new(raw.len()).ok_or("length")?,
        )
        .map_err(|(error, _)| format!("{error:?}"))?;
        for (index, bytes) in raw.chunks(extent).enumerate() {
            assembler
                .push(Fragment {
                    owner: Owner {
                        bytes,
                        drops: &drops,
                    },
                    completion: RxCompletion {
                        len: u16::try_from(bytes.len()).map_err(|e| e.to_string())?,
                        last: index + 1 == count,
                        drop: false,
                        info: 0,
                    },
                })
                .map_err(|_| "push")?;
        }
        let mut frame = assembler.take_ready().ok_or("frame")?;
        let normalized = Frame::parse(&mut frame, |_| None).map_err(error)?;
        let storage = (0..count).map(|_| None).collect::<Vec<_>>();
        let detached = normalized.detach(storage).map_err(error)?;
        drop(frame);
        let contiguous = detached.contiguous().map_err(error)?;
        // The known 38-byte descriptor/padding is removed. If all the
        // surviving wire bytes occupy one original fragment, borrow them.
        if 38 / extent == (raw.len() - 1) / extent {
            let bytes = contiguous.ok_or("original contiguous frame")?;
            assert_eq!(bytes, expected);
            assert_eq!(bytes.as_ptr(), raw[38..].as_ptr());
        } else {
            assert!(contiguous.is_none());
        }
        let mut linearized = vec![0; expected.len()];
        detached.copy_into(&mut linearized).map_err(error)?;
        assert_eq!(linearized, expected);
        assert_eq!(
            detached.copy_into(&mut linearized[..expected.len() - 1]),
            Err(Error::Truncated)
        );
        let mut oversized = vec![0; expected.len() + 1];
        assert_eq!(detached.copy_into(&mut oversized), Err(Error::Truncated));
        // Repeated later reads (e.g. effect construction after admission)
        // use the same prepared bytes; no original owner was consumed.
        assert_eq!(linearized, expected);
        assert_eq!(drops.get(), 38 / extent);
        drop(detached);
        assert_eq!(drops.get(), count);
    }
    Ok(())
}

#[test]
fn firmware_forwarded_mac_frames_share_normalization_but_events_do_not() -> Result<(), Error> {
    let mut frame = native(0x0080);
    frame.extend(0x30..0x60);
    let mut bytes = descriptor(0, 0, 0);
    bytes.extend(&frame);
    // Connac3 normal (2), normal MCU (8), and the observed scan
    // software-frame override (type 7, flag 1).
    for header in [0x1000_0000_u32, 0x4000_0000, 0x3801_0000] {
        bytes[..4].copy_from_slice(&header.to_le_bytes());
        all_splits(&bytes, &frame, None)?;
    }
    // A type-7 ordinary command/event record must never enter MAC parsing.
    bytes[..4].copy_from_slice(&0x3800_0000_u32.to_le_bytes());
    assert_eq!(mac_rx::parse(bytes.chunks(1)), Err(Error::PacketType));
    Ok(())
}
