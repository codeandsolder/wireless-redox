// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    mgmt_tx::{
        COMMAND_BYTES, Completion, Error, Frequency, Intent, LinkSelection, MapError, Mapping,
        Request, Slot, Status, Table,
    },
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Header, Message, MessageId, Tag},
};
const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const RADIO: Radio = Radio {
    boot: BOOT,
    firmware_pdev: 7,
};
const TARGET: VifTarget = VifTarget {
    radio: RADIO,
    vdev: 12,
    incarnation: NonZeroU64::MIN,
};
const INTENT: Intent = Intent {
    target: TARGET,
    frequency: Frequency::Current,
    link: LinkSelection::Explicit,
    no_ack: false,
};
type TestResult = Result<(), String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|e| format!("{e:?}"))
}
fn frame(length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    bytes[0] = 0xd0;
    bytes[4..10].copy_from_slice(&[2, 1, 2, 3, 4, 5]);
    bytes[10..16].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    bytes[16..22].copy_from_slice(&[2, 6, 7, 8, 9, 10]);
    bytes[24..].fill(0x5a);
    bytes
}
fn mapping(bytes: &[u8]) -> Result<Mapping, String> {
    check(Mapping::new(
        NonZeroU64::new(0x1234_5678_9abc).ok_or("address")?,
        u32::try_from(bytes.len()).map_err(|e| e.to_string())?,
    ))
}
const fn event(descriptor: u16, status: u32) -> Completion {
    Completion {
        descriptor,
        status,
        firmware_pdev: 7,
        ppdu: 11,
        ack_rssi: -42,
    }
}

#[test]
fn command_prefix_padding_dma_extent_and_mlo_tlvs_are_exact() -> TestResult {
    for length in 26..=260 {
        let bytes = frame(length);
        for link in [LinkSelection::Explicit, LinkSelection::Agnostic] {
            let intent = Intent {
                link,
                frequency: Frequency::RemainOnChannel(NonZeroU32::new(5180).ok_or("frequency")?),
                ..INTENT
            };
            let request = Request {
                intent,
                mapping: mapping(&bytes)?,
            };
            let mut out = [0xaa; COMMAND_BYTES + 1];
            let prefix = length.min(64);
            let aligned = prefix.next_multiple_of(4);
            let expected = 44
                + aligned
                + if link == LinkSelection::Agnostic {
                    24
                } else {
                    0
                };
            assert_eq!(
                request.encode(511, &bytes, &mut out[..expected - 1]),
                Err(Error::ShortOutput)
            );
            assert_eq!(out, [0xaa; COMMAND_BYTES + 1]);
            assert_eq!(check(request.encode(511, &bytes, &mut out))?, expected);
            assert_eq!(&out[44..44 + prefix], &bytes[..prefix]);
            assert!(out[44 + prefix..44 + aligned].iter().all(|b| *b == 0));
            assert!(out[expected..].iter().all(|b| *b == 0xaa));
            let message = check(Message::parse(&out[..expected]))?;
            assert_eq!(message.header.id, MessageId::MGMT_TX);
            let tlvs = message.tlvs.iter().collect::<Vec<_>>();
            assert_eq!(tlvs[0].tag, Tag::MGMT_TX);
            assert_eq!(
                check(tlvs[0].words())?.collect::<Vec<_>>(),
                [
                    12,
                    511,
                    5180,
                    0x5678_9abc,
                    0x1234,
                    u32::try_from(length).map_err(|e| e.to_string())?,
                    u32::try_from(prefix).map_err(|e| e.to_string())?,
                    0
                ]
            );
            assert_eq!(tlvs[1].tag, Tag::ARRAY_BYTE);
            assert_eq!(tlvs[1].value.len(), aligned);
            if link == LinkSelection::Agnostic {
                assert_eq!(tlvs.len(), 4);
                assert_eq!(tlvs[2].tag, Tag::TX_SEND_PARAMS);
                assert_eq!(tlvs[2].value, [0; 8]);
                let nested = check(tlvs[3].nested())?.iter().collect::<Vec<_>>();
                assert_eq!(nested.len(), 1);
                assert_eq!(nested[0].tag, Tag::MLO_TX_SEND_PARAMS);
                assert_eq!(nested[0].value, &u32::MAX.to_le_bytes());
            } else {
                assert_eq!(tlvs.len(), 2);
            }
        }
    }
    let bytes = frame(26);
    let request = Request {
        intent: INTENT,
        mapping: mapping(&bytes)?,
    };
    assert_eq!(
        request.encode(512, &bytes, &mut [0; COMMAND_BYTES]),
        Err(Error::Descriptor)
    );
    assert_eq!(
        request.encode(0, &bytes[..25], &mut [0; COMMAND_BYTES]),
        Err(Error::Extent)
    );
    assert_eq!(Mapping::new(NonZeroU64::MAX, 2), Err(Error::Extent));
    assert_eq!(Mapping::new(NonZeroU64::MIN, 0), Err(Error::Extent));
    for single in [false, true] {
        for offchannel in [false, true] {
            for roc in [None, NonZeroU32::new(5180)] {
                assert_eq!(
                    Frequency::select(single, offchannel, roc),
                    match (single, offchannel, roc) {
                        (true, true, Some(f)) => Frequency::RemainOnChannel(f),
                        _ => Frequency::Current,
                    }
                );
            }
        }
    }
    Ok(())
}

#[test]
fn queue_mapping_and_publication_keep_one_original_owner() -> TestResult {
    let mut slots = [Slot::vacant(), Slot::vacant()];
    let mut table = check(Table::new(RADIO, &mut slots))?;
    let first = check(table.reserve(INTENT, frame(29)))?;
    let second = check(table.reserve(
        Intent {
            no_ack: true,
            ..INTENT
        },
        frame(99),
    ))?;
    assert_eq!(table.pending(), 2);
    let err = table.reserve(INTENT, frame(40)).err().ok_or("full")?;
    assert_eq!(err.reason, Error::Exhausted);
    assert_eq!(err.owner.len(), 40);
    let first = table
        .publish(first)
        .err()
        .ok_or("unmapped publication")?
        .reservation;
    assert_eq!(
        table
            .complete(BOOT, event(first.identity().descriptor, 0))
            .err(),
        Some(Error::NotPublished)
    );
    assert_eq!(
        table.map(&first, |_| Err::<Mapping, _>("map error")),
        Err(MapError::Mapping("map error"))
    );
    assert_eq!(table.pending(), 2);
    check(table.map(&first, |bytes| mapping(bytes)))?;
    assert_eq!(
        table.map(&first, |_| Err::<Mapping, _>("must not remap")),
        Err(MapError::State(Error::AlreadyMapped))
    );
    check(table.map(&second, |bytes| mapping(bytes)))?;
    let mut output = [0; COMMAND_BYTES];
    check(table.encode(&first, Vec::as_slice, &mut output))?;
    assert_eq!(output[44..73], frame(29));
    let identity = check(table.publish(first))?;
    let second = check(table.publish(second))?;
    assert_eq!(
        table
            .complete(
                BootIdentity {
                    generation: NonZeroU64::MAX,
                    ..BOOT
                },
                event(identity.descriptor, 0)
            )
            .err(),
        Some(Error::WrongRadio)
    );
    assert_eq!(
        table
            .complete(
                BOOT,
                Completion {
                    firmware_pdev: 8,
                    ..event(identity.descriptor, 0)
                }
            )
            .err(),
        Some(Error::WrongRadio)
    );
    let retired = check(table.complete(BOOT, event(second.descriptor, 0)))?;
    assert_eq!(retired.owner, frame(99));
    assert_eq!(retired.status, Status::NoAckTransmitted);
    assert_eq!(retired.mapping, Some(mapping(&retired.owner)?));
    assert_eq!(table.pending(), 1);
    let retired = check(table.complete(BOOT, event(identity.descriptor, 0)))?;
    assert_eq!(retired.identity, identity);
    assert_eq!(retired.status, Status::Acked { rssi: -42 });
    assert_eq!(retired.owner, frame(29));
    assert_eq!(
        table.complete(BOOT, event(identity.descriptor, 0)).err(),
        Some(Error::NotPublished)
    );
    assert_eq!(table.pending(), 0);
    Ok(())
}

#[test]
fn cancellation_and_quiesced_drain_retain_mapping_and_incarnation() -> TestResult {
    let mut slots = [Slot::vacant(), Slot::vacant(), Slot::vacant()];
    let mut table = check(Table::new(RADIO, &mut slots))?;
    let first = check(table.reserve(INTENT, frame(26)))?;
    check(table.map(&first, |bytes| mapping(bytes)))?;
    let retired = check(table.cancel(first))?;
    assert_eq!(retired.status, Status::Cancelled);
    assert_eq!(retired.mapping, Some(mapping(&retired.owner)?));
    let first = check(table.reserve(INTENT, frame(32)))?;
    let second = check(table.reserve(INTENT, frame(64)))?;
    let _third = check(table.reserve(
        Intent {
            target: VifTarget {
                incarnation: NonZeroU64::MAX,
                ..TARGET
            },
            ..INTENT
        },
        frame(128),
    ))?;
    check(table.map(&first, |bytes| mapping(bytes)))?;
    check(table.map(&second, |bytes| mapping(bytes)))?;
    let id = check(table.publish(first))?;
    let _second = check(table.publish(second))?;
    // A real terminal firmware error is still a DMA retirement.
    assert_eq!(
        check(table.complete(BOOT, event(id.descriptor, 19)))?.status,
        Status::Failed {
            firmware_status: 19
        }
    );
    assert_eq!(table.pending(), 2);
    let mut drained = Vec::new();
    let recovery = check(quiescence::fenced(BOOT))?;
    let proof = recovery.quiesced().ok_or("missing fence")?;
    check(table.drain_quiesced(proof, |owner| drained.push(owner)))?;
    assert_eq!(drained.len(), 2);
    assert!(drained.iter().all(|p| p.status == Status::Reset));
    assert!(
        drained
            .iter()
            .any(|p| p.owner.len() == 64 && p.mapping.is_some())
    );
    assert!(drained.iter().any(|p| p.owner.len() == 128
        && p.mapping.is_none()
        && p.identity.target.incarnation == NonZeroU64::MAX));
    Ok(())
}

#[test]
fn completion_decode_checks_tlv_boundaries_and_descriptor_namespace() -> TestResult {
    let mut out = [0; 28];
    out[..4].copy_from_slice(
        &Header {
            id: MessageId::MGMT_TX_COMPLETE,
            upper: 0,
        }
        .to_wire(),
    );
    out[4..8].copy_from_slice(&((u32::from(Tag::MGMT_TX_COMPLETE.0) << 16) | 0x14).to_le_bytes());
    for (word, value) in
        out[8..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([511, 0, 7, 11, (-42i32).cast_unsigned()])
    {
        *word = value.to_le_bytes();
    }
    assert_eq!(check(Completion::parse(&out))?, event(511, 0));
    for n in 0..28 {
        assert!(Completion::parse(&out[..n]).is_err());
    }
    let mut duplicate = out.to_vec();
    duplicate.extend_from_slice(&out[4..]);
    assert_eq!(
        Completion::parse(&duplicate),
        Err(Error::DuplicateCompletion)
    );
    out[8..12].copy_from_slice(&512u32.to_le_bytes());
    assert_eq!(Completion::parse(&out), Err(Error::Descriptor));
    Ok(())
}

#[path = "support/quiescence.rs"]
mod quiescence;
