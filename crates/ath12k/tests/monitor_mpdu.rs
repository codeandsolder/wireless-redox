// SPDX-License-Identifier: GPL-2.0-only
use std::{cell::Cell, rc::Rc};

use wireless_ath12k::{
    monitor::{End, Record},
    monitor_mpdu::{
        Assembly, Frame, MPDU_END, MPDU_START, MSDU_END, MsduEnd, MsduRecord, Parts, Report,
        Segment, Start, Summary,
    },
    monitor_status::{BUFFER_ADDRESS, Cursor, Discard, Event, PacketAddress, Tlv, VisitError},
    rx_decap::Format,
};

const PPDU: u32 = 0x1234_5678;
const PHY: u32 = 0xabcd;

const fn tlv(tag: u16, user: u8, value: &[u8]) -> Tlv<'_> {
    Tlv {
        header: 0,
        tag,
        declared: 0,
        user,
        value,
    }
}

fn words<const N: usize>(values: [u32; N]) -> Vec<u8> {
    values.into_iter().flat_map(u32::to_le_bytes).collect()
}

fn start() -> Vec<u8> {
    let mut values = [0; 30];
    values[9] = PHY << 16;
    values[10] = (2 << 30) | (0x1234 << 16) | 0x777;
    values[13] = 0x456;
    words(values)
}

fn end(format: u32, errors: u32) -> Vec<u8> {
    let mut values = [0; 32];
    values[19] = format << 8;
    values[30] = errors;
    words(values)
}

fn address(length: u16, continuation: bool, truncated: bool) -> Result<PacketAddress, String> {
    let mut bytes = [0; 16];
    bytes[8..10].copy_from_slice(&length.to_le_bytes());
    bytes[10] = u8::from(continuation);
    bytes[11] = u8::from(truncated);
    tlv(BUFFER_ADDRESS, 0, &bytes)
        .packet()
        .map_err(|error| format!("{error:?}"))?
        .ok_or_else(|| "missing capture".into())
}

#[derive(Debug)]
struct Owner {
    drops: Rc<Cell<usize>>,
    data: Vec<u8>,
}

impl Drop for Owner {
    fn drop(&mut self) {
        self.drops.set(self.drops.get() + 1);
    }
}

fn bytes(owner: &Owner) -> &[u8] {
    &owner.data
}

type TestAssembly<const N: usize, const F: usize> =
    Assembly<Owner, [Option<Segment<Owner>>; N], [Option<Frame>; F], [Option<MsduRecord>; N]>;

fn assembly<const N: usize, const F: usize>() -> TestAssembly<N, F> {
    Assembly::new(core::array::from_fn(|_| None), [None; F], [None; N], bytes)
}

fn capture(addr: PacketAddress, value: u8, drops: &Rc<Cell<usize>>) -> Segment<Owner> {
    let mut data = vec![value; usize::from(addr.extent())];
    let prefix = data.len().min(8);
    data[..prefix].fill(0xff);
    Segment::new(
        addr,
        Owner {
            drops: Rc::clone(drops),
            data,
        },
    )
}

fn no_report<const N: usize, const F: usize>(assembly: &mut TestAssembly<N, F>, event: Event<'_>) {
    let mut called = false;
    assembly.observe(event, |_| called = true);
    assert!(!called);
}

fn status<const N: usize, const F: usize>(
    assembly: &mut TestAssembly<N, F>,
    tag: u16,
    value: &[u8],
) {
    no_report(
        assembly,
        Event::Tlv {
            ppdu: PPDU,
            tlv: tlv(tag, 7, value),
        },
    );
}

fn begin<const N: usize, const F: usize>(assembly: &mut TestAssembly<N, F>) {
    no_report(assembly, Event::Begin(PPDU));
}

fn complete<const N: usize, const F: usize>(
    assembly: &mut TestAssembly<N, F>,
    callback: impl FnOnce(Report<'_, Owner>),
) {
    let mut called = false;
    assembly.observe(Event::Complete(PPDU), |report| {
        called = true;
        callback(report);
    });
    assert!(called);
}

#[test]
fn original_mpdu_and_msdu_wire_offsets() -> Result<(), String> {
    let data = start();
    let result = Start::decode(tlv(MPDU_START, 7, &data)).ok_or("start")?;
    assert_eq!(
        result,
        Start {
            user: 7,
            phy_ppdu: PHY,
            peer: 0x1234,
            device: 2,
            advertised: 0x456,
            header: Some(wireless_ath12k::monitor_mpdu::HeaderEvidence {
                validity: 0,
                routing: 0,
                classification: 0x456,
                fields: [0; 36],
            }),
        }
    );
    assert!(Start::decode(tlv(MPDU_START, 7, &data[..55])).is_none());
    for (code, format) in [
        Format::Raw,
        Format::NativeWifi,
        Format::EthernetII,
        Format::Ethernet8023,
    ]
    .into_iter()
    .enumerate()
    {
        let data = end(u32::try_from(code).map_err(|e| e.to_string())?, u32::MAX);
        assert_eq!(
            MsduEnd::decode(tlv(MSDU_END, 0, &data)),
            Some(MsduEnd {
                format,
                errors: MsduEnd::ERROR_MASK
            })
        );
        assert!(MsduEnd::decode(tlv(MSDU_END, 0, &data[..123])).is_none());
    }
    let addr = address(11, true, true)?;
    assert!(addr.continuation());
    assert!(addr.truncated());
    assert_eq!(addr.extent(), 16);
    assert_eq!(addr.payload(&[1; 16]), Some(&[1; 8][..]));
    assert_eq!(addr.payload(&[0; 15]), None);
    assert_eq!(address(2, false, false)?.payload(&[0; 7]), None);
    Ok(())
}

#[test]
fn scatter_payloads_and_per_mpdu_errors_publish_only_on_ppdu_end() -> Result<(), String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<8, 8>();
    begin(&mut a);
    status(&mut a, MPDU_START, &start());
    a.capture(PPDU, capture(address(11, true, false)?, 1, &drops));
    a.capture(PPDU, capture(address(19, false, false)?, 2, &drops));
    status(&mut a, MSDU_END, &end(0, 1 << 31));
    a.capture(PPDU, capture(address(7, false, false)?, 3, &drops));
    status(&mut a, MSDU_END, &end(0, 1 << 29));
    status(&mut a, MPDU_END, &[]);
    status(&mut a, MPDU_START, &start());
    a.capture(PPDU, capture(address(11, false, false)?, 4, &drops));
    status(&mut a, MSDU_END, &end(1, 0));
    status(&mut a, MPDU_END, &[]);
    assert_eq!(drops.get(), 0);
    complete(&mut a, |report| {
        assert_eq!(
            report.summary,
            Summary {
                ppdu: PPDU,
                frames: 2,
                dropped: 0,
                orphan_captures: 0,
                exhausted: false
            }
        );
        let frames: Vec<_> = report.frames().collect();
        assert_eq!(frames.len(), 2);
        let (first, parts) = &frames[0];
        assert_eq!(first.format, Some(Format::Raw));
        assert_eq!(first.errors, (1 << 31) | (1 << 29));
        assert_eq!((first.msdus, first.bytes), (2, 28));
        assert_eq!(parts.count(), 3);
        assert_eq!(parts.part(0).map(|part| part.bytes), Some(&[1; 8][..]));
        assert_eq!(parts.msdu(0).map(|record| record.after_segments), Some(2));
        assert_eq!(parts.part(1).map(|part| part.bytes), Some(&[2; 16][..]));
        assert_eq!(parts.msdu(0).map(|record| record.end.errors), Some(1 << 31));
        assert_eq!(parts.part(2).map(|part| part.bytes), Some(&[3; 4][..]));
        assert_eq!(parts.msdu(1).map(|record| record.end.errors), Some(1 << 29));
        assert!(parts.part(3).is_none());
        let (second, parts) = &frames[1];
        assert_eq!(second.format, Some(Format::NativeWifi));
        assert_eq!(second.errors, 0);
        assert_eq!(parts.part(0).map(|part| part.bytes), Some(&[4; 8][..]));
        assert_eq!(drops.get(), 0);
    });
    assert_eq!(drops.get(), 4);
    Ok(())
}

#[test]
fn malformed_chains_do_not_contaminate_other_mpdus_or_cookie_retirement() -> Result<(), String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<6, 6>();
    begin(&mut a);
    a.capture(PPDU, capture(address(11, false, false)?, 1, &drops));
    for (n, continuation, truncated) in [(0, true, false), (1, false, true), (2, false, false)] {
        status(&mut a, MPDU_START, &start());
        a.capture(
            PPDU,
            capture(address(11, continuation, truncated)?, 2, &drops),
        );
        if n != 2 {
            status(&mut a, MSDU_END, &end(0, 0));
        }
        status(&mut a, MPDU_END, &[]);
    }
    // A PHY-only MPDU is not a lost captured packet.
    status(&mut a, MPDU_START, &start());
    status(&mut a, MSDU_END, &end(0, 0));
    status(&mut a, MPDU_END, &[]);
    status(&mut a, MPDU_START, &start());
    a.capture(PPDU, capture(address(11, false, false)?, 3, &drops));
    status(&mut a, MSDU_END, &end(2, 0));
    status(&mut a, MPDU_END, &[]);
    assert_eq!(drops.get(), 4);
    complete(&mut a, |report| {
        assert_eq!(
            report.summary,
            Summary {
                ppdu: PPDU,
                frames: 1,
                dropped: 3,
                orphan_captures: 1,
                exhausted: false
            }
        );
        assert_eq!(
            report.frames().next().map(|(frame, _)| frame.format),
            Some(Some(Format::EthernetII))
        );
    });
    assert_eq!(drops.get(), 5);
    Ok(())
}

#[test]
fn capacity_and_discard_release_all_returned_owners() -> Result<(), String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<2, 1>();
    begin(&mut a);
    status(&mut a, MPDU_START, &start());
    a.capture(PPDU, capture(address(11, false, false)?, 1, &drops));
    status(&mut a, MSDU_END, &end(0, 0));
    status(&mut a, MPDU_END, &[]);
    status(&mut a, MPDU_START, &start());
    a.capture(PPDU, capture(address(11, true, false)?, 2, &drops));
    a.capture(PPDU, capture(address(11, false, false)?, 3, &drops));
    status(&mut a, MSDU_END, &end(0, 0));
    status(&mut a, MPDU_END, &[]);
    assert_eq!(drops.get(), 2);
    complete(&mut a, |report| {
        assert_eq!(report.summary.frames, 1);
        assert_eq!(report.summary.dropped, 1);
        assert!(report.summary.exhausted);
    });
    assert_eq!(drops.get(), 3);
    for reason in [Discard::Flush, Discard::Truncated, Discard::Replaced] {
        begin(&mut a);
        status(&mut a, MPDU_START, &start());
        a.capture(PPDU, capture(address(11, false, false)?, 4, &drops));
        status(&mut a, MSDU_END, &end(0, 0));
        status(&mut a, MPDU_END, &[]);
        no_report(&mut a, Event::Discard { ppdu: PPDU, reason });
        no_report(&mut a, Event::Complete(PPDU));
    }
    assert_eq!(drops.get(), 6);
    Ok(())
}

fn append_tlv(bytes: &mut Vec<u8>, tag: u16, value: &[u8]) -> Result<(), String> {
    let length = u64::try_from(value.len()).map_err(|e| e.to_string())?;
    bytes.extend(((u64::from(tag) << 1) | (length << 10) | (7 << 26)).to_le_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(8), 0);
    Ok(())
}

#[test]
fn real_status_cursor_retains_owners_across_fragments() -> Result<(), String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<4, 4>();
    let mut cursor = Cursor::default();
    let mut first = Vec::new();
    append_tlv(&mut first, MPDU_START, &start())?;
    let mut address_bytes = [0; 16];
    address_bytes[8..10].copy_from_slice(&11_u16.to_le_bytes());
    append_tlv(&mut first, BUFFER_ADDRESS, &address_bytes)?;
    let mut second = Vec::new();
    append_tlv(&mut second, MSDU_END, &end(0, 0))?;
    append_tlv(&mut second, MPDU_END, &[])?;
    let mut delivered = 0;
    for (end, bytes) in [(End::Full, first), (End::Ppdu, second)] {
        let record = Record {
            id: 0,
            ppdu: PPDU,
            bytes: u16::try_from(bytes.len()).map_err(|e| e.to_string())?,
            end,
            initiator: true,
            ring: 184,
            loops: 0,
        };
        cursor
            .visit(record, &bytes, |event| {
                a.observe(event, |report| {
                    delivered += report.summary.frames;
                    assert_eq!(
                        report.frames().next().map(|(_, parts)| parts
                            .part(0)
                            .is_some_and(|part| part.bytes == [9; 8])),
                        Some(true)
                    );
                    assert_eq!(drops.get(), 0);
                });
                if let Event::Tlv { ppdu, tlv } = event
                    && let Some(addr) = tlv.packet()?
                {
                    a.capture(ppdu, capture(addr, 9, &drops));
                }
                Ok::<_, wireless_ath12k::monitor_status::Error>(())
            })
            .map_err(|e: VisitError<_>| format!("{e:?}"))?;
        if end == End::Full {
            assert_eq!(delivered, 0);
            assert_eq!(drops.get(), 0);
        }
    }
    assert_eq!(delivered, 1);
    assert_eq!(drops.get(), 1);
    Ok(())
}

#[test]
fn independent_status_order_and_mixed_formats_are_preserved() -> Result<(), String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<4, 4>();
    begin(&mut a);
    status(&mut a, MPDU_START, &start());
    status(&mut a, MSDU_END, &end(1, 0));
    a.capture(PPDU, capture(address(11, true, false)?, 1, &drops));
    status(&mut a, MSDU_END, &end(2, 1 << 31));
    a.capture(PPDU, capture(address(19, false, false)?, 2, &drops));
    status(&mut a, MPDU_END, &[]);
    complete(&mut a, |report| {
        assert_eq!(report.summary.frames, 1);
        assert_eq!(report.summary.dropped, 0);
        let frames: Vec<_> = report.frames().collect();
        assert_eq!(frames.len(), 1);
        let (frame, parts) = &frames[0];
        assert_eq!(frame.format, None);
        assert_eq!(frame.msdus, 2);
        assert_eq!(frame.bytes, 24);
        assert_eq!(
            parts.msdu(0),
            Some(MsduRecord {
                after_segments: 0,
                end: MsduEnd {
                    format: Format::NativeWifi,
                    errors: 0
                }
            })
        );
        assert_eq!(
            parts.msdu(1),
            Some(MsduRecord {
                after_segments: 1,
                end: MsduEnd {
                    format: Format::EthernetII,
                    errors: 1 << 31
                }
            })
        );
        assert!(parts.msdu(2).is_none());
    });
    assert_eq!(drops.get(), 2);
    Ok(())
}

fn output_frame(format: u32, errors: u32) -> Result<Frame, String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<2, 2>();
    begin(&mut a);
    status(&mut a, MPDU_START, &start());
    a.capture(PPDU, capture(address(11, false, false)?, 1, &drops));
    status(&mut a, MSDU_END, &end(format, errors));
    status(&mut a, MPDU_END, &[]);
    let mut frame = None;
    complete(&mut a, |report| {
        frame = report.frames().next().map(|(frame, _)| frame);
    });
    frame.ok_or_else(|| "missing frame".into())
}

#[test]
fn monitor_output_never_changes_original_format_or_guesses_fcs() -> Result<(), String> {
    use wireless_ath12k::monitor_output::{self, Error, Fcs, Policy, Signal};
    let frame = output_frame(0, 1 << 31)?;
    let mut output = [0xff; monitor_output::HEADER_BYTES];
    assert_eq!(
        monitor_output::encode(frame, None, Policy::default(), &mut output),
        Err(Error::UnknownFcs)
    );
    let policy = Policy {
        fcs: Fcs::Included,
        signal: Signal::Unknown,
        native: None,
    };
    assert_eq!(
        monitor_output::encode(frame, None, policy, &mut output),
        Ok(&[0, 0, 9, 0, 2, 0, 0, 0, 0x50][..])
    );
    for format in 1..=3 {
        assert_eq!(
            monitor_output::encode(output_frame(format, 0)?, None, policy, &mut output),
            Err(Error::Decapped)
        );
    }
    assert_eq!(
        monitor_output::encode(frame, None, policy, &mut output[..8]),
        Err(Error::Extent)
    );
    Ok(())
}

#[test]
fn raw_wlan_bt_timestamp_is_retained_but_not_exported_as_mac_tsft() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_output::{self, Fcs, Policy, Signal},
        monitor_telemetry::{self as telem, Completed},
    };
    let mut users = Box::<[telem::User; telem::USERS]>::try_from(
        vec![telem::User::default(); telem::USERS].into_boxed_slice(),
    )
    .map_err(|_| "monitor users")?;
    let mut state = telem::State::default();
    assert!(state.observe(&mut users, Event::Begin(PPDU)).is_none());
    let start = words([
        PHY,
        (2412 << 16) | 1,
        0x89ab_cdef,
        0x1234_5678,
        0x7654_3210,
        0,
    ]);
    let mut timing = [0; 28];
    timing[0] = 0x0123_4567;
    timing[1] = 0xfedc_ba98;
    timing[9] = 42;
    for (tag, bytes) in [(telem::START, start), (telem::TIMING, words(timing))] {
        assert!(
            state
                .observe(
                    &mut users,
                    Event::Tlv {
                        ppdu: PPDU,
                        tlv: tlv(tag, 0, &bytes)
                    }
                )
                .is_none()
        );
    }
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(PPDU)) else {
        return Err("missing report".into());
    };
    assert_eq!(
        report.common.start.ok_or("start")?.timestamp,
        0x1234_5678_89ab_cdef
    );
    assert_eq!(
        report.common.timing.ok_or("WB")?.wb_timestamp,
        0xfedc_ba98_0123_4567
    );
    let frame = output_frame(0, 0)?;
    let policy = Policy {
        fcs: Fcs::Stripped,
        signal: Signal::Unknown,
        native: None,
    };
    let mut raw = [0xff; monitor_output::HEADER_BYTES];
    let mut absent = [0xff; monitor_output::HEADER_BYTES];
    let prefix = monitor_output::encode(frame, Some(report), policy, &mut raw)
        .map_err(|e| format!("{e:?}"))?;
    // The TSFT present bit must stay clear, although both raw hardware
    // counters are available. All other metadata remains intact.
    assert_eq!(prefix[4] & 1, 0);
    let common = telem::Common {
        timing: None,
        ..*report.common
    };
    let without = monitor_output::encode(
        frame,
        Some(telem::Report {
            common: &common,
            ..report
        }),
        policy,
        &mut absent,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(prefix, without);
    assert_ne!(prefix[4] & 8, 0); // original channel retained
    Ok(())
}

#[test]
fn usig_preserves_320_placements_tail_and_integrity() {
    use wireless_ath12k::monitor_output::usig;
    for bw in [4, 5] {
        let common = (bw << 3) | (1 << 26) | (0x15 << 20);
        let specific = 1 | (0x1f << 3) | (0xf << 16) | (0x2a << 21) | (1 << 31);
        let [flags, value, mask] = usig([common, specific]);
        assert_eq!((flags >> 15) & 7, bw);
        assert_eq!(flags & 0x20, 0);
        assert_eq!(value & 0x3f, 0x35);
        assert_eq!(value >> 26, 0x2a);
        assert_eq!((value >> 22) & 15, 15);
        assert_eq!(mask, u32::MAX);
        assert_eq!(usig([common, specific & !(1 << 31)])[0] & 0x20, 0x20);
    }
    let [_, value, mask] = usig([(0x3f << 20) | (1 << 6), (0x3f << 20) | (1 << 31)]);
    assert_eq!(value & 0x3f, 0x3f);
    assert_eq!(value >> 26, 0x3f);
    assert_eq!(mask, u32::MAX);
    assert_eq!(usig([1, 0])[2], 0);
    assert_eq!(usig([0, 3])[2], 0);
}

#[test]
fn per_user_eht_metadata_and_raw_scatter_output() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_output::{self, Fcs, Policy, Signal},
        monitor_telemetry::{self as telem, Completed},
    };
    let mut users = Box::<[telem::User; telem::USERS]>::try_from(
        vec![telem::User::default(); telem::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    let mut state = telem::State::default();
    assert!(state.observe(&mut users, Event::Begin(PPDU)).is_none());
    let start = words([PHY, (6115 << 16) | 0x21, 0, 0, 0, 0]);
    let phy = words([
        PHY | (0xd8 << 16) | (6 << 24),
        0xd | (4 << 16),
        (1 << 8) | (1 << 15),
        0,
        0,
        0,
        0,
        0,
    ]);
    let usig = words([5 << 3, 1 << 31]);
    let common = words([0, 0, (1 << 16) | (2 << 18), 0]);
    for (tag, user, bytes) in [
        (telem::START, 0, start),
        (telem::USER_PHY, 7, phy),
        (telem::USIG, 0, usig),
        (telem::COMMON_PHY, 0, common),
    ] {
        assert!(
            state
                .observe(
                    &mut users,
                    Event::Tlv {
                        ppdu: PPDU,
                        tlv: tlv(tag, user, &bytes)
                    }
                )
                .is_none()
        );
    }
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(PPDU)) else {
        return Err("missing report".into());
    };
    let frame = output_frame(0, 0)?;
    let mut storage = [0xff; monitor_output::HEADER_BYTES];
    let policy = Policy {
        fcs: Fcs::Stripped,
        signal: Signal::Dbm,
        native: None,
    };
    let prefix = monitor_output::encode(frame, Some(report), policy, &mut storage)
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(prefix.len(), 80);
    assert_eq!(prefix[..8], [0, 0, 80, 0, 0x2a, 0, 0, 0x10]);
    // 6 GHz primary frequency 6115 MHz and signed -40 dBm.
    assert_eq!(prefix[10..16], [0xe3, 0x17, 0x40, 0x01, 0xd8, 0]);
    assert_eq!(prefix[16..20], [33, 0, 12, 0]);
    assert_eq!(prefix[32..36], [34, 0, 44, 0]);
    assert_eq!(prefix[36..40], [4, 0, 0, 0]);
    assert_eq!(prefix[40..44], [0x80, 0x06, 0, 0]);
    assert_eq!(prefix[76..80], [0x96, 0, 0xd8, 0x01]);
    // A different PPDU cannot leak channel, signal or PHY metadata.
    let mismatched = telem::Report {
        ppdu: PPDU + 1,
        ..report
    };
    assert_eq!(
        monitor_output::encode(frame, Some(mismatched), policy, &mut storage),
        Ok(&[0, 0, 9, 0, 2, 0, 0, 0, 0][..])
    );
    Ok(())
}

#[test]
fn legacy_ht_vht_and_he_use_the_actual_user_and_qualified_rssi() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_output::{self, Fcs, Policy, Signal},
        monitor_telemetry::{self as telem, Completed},
    };
    let frame = output_frame(0, 0)?;
    let policy = Policy {
        fcs: Fcs::Stripped,
        signal: Signal::AboveNoise(-95),
        native: None,
    };
    let mut storage = [0; monitor_output::HEADER_BYTES];
    for (kind, tag, sig, phy_fields, expected) in [
        (
            0,
            telem::LSIG_A,
            vec![8],
            0,
            vec![0, 0, 11, 0, 0x26, 0, 0, 0, 0, 96, 0xc4],
        ),
        (
            1,
            telem::LSIG_B,
            vec![6],
            0,
            vec![0, 0, 11, 0, 0x26, 0, 0, 0, 2, 11, 0xc4],
        ),
        (
            2,
            telem::LSIG_A,
            vec![8],
            7 | (1 << 4) | (1 << 16),
            vec![0, 0, 13, 0, 0x22, 0, 8, 0, 0, 0xc4, 0x17, 0x15, 15],
        ),
        (
            3,
            telem::LSIG_A,
            vec![8],
            9 | (1 << 4) | (3 << 16),
            vec![
                0, 0, 22, 0, 0x22, 0, 0x20, 0, 0, 0xc4, 0x45, 0, 4, 11, 0x92, 0, 0, 0, 1, 0, 0, 0,
            ],
        ),
        (
            4,
            telem::HE_SIG_A_SU,
            vec![
                1 | (11 << 3) | (2 << 19) | (2 << 21) | (1 << 23),
                (1 << 7) | (1 << 31),
            ],
            0xb | (2 << 4) | (2 << 16),
            vec![
                0, 0, 22, 0, 0x22, 0, 0x80, 0, 0, 0xc4, 0xfc, 0xc7, 0x7e, 0, 0, 0x2b, 0, 0, 0x92,
                1, 2, 0,
            ],
        ),
    ] {
        let mut users = Box::<[telem::User; telem::USERS]>::try_from(
            vec![telem::User::default(); telem::USERS].into_boxed_slice(),
        )
        .unwrap_or_else(|_| unreachable!());
        let mut state = telem::State::default();
        assert!(state.observe(&mut users, Event::Begin(PPDU)).is_none());
        let sig: Vec<u8> = sig.into_iter().flat_map(u32::to_le_bytes).collect();
        let phy = words([
            PHY | (35 << 16) | (kind << 24),
            phy_fields,
            (1 << 8) | (1 << 15),
            0,
            0,
            0,
            0,
            0,
        ]);
        for (tag, user, bytes) in [(tag, 0, sig), (telem::USER_PHY, 7, phy)] {
            assert!(
                state
                    .observe(
                        &mut users,
                        Event::Tlv {
                            ppdu: PPDU,
                            tlv: tlv(tag, user, &bytes)
                        }
                    )
                    .is_none()
            );
        }
        let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(PPDU))
        else {
            return Err("missing report".into());
        };
        assert_eq!(
            monitor_output::encode(frame, Some(report), policy, &mut storage),
            Ok(expected.as_slice())
        );
    }
    Ok(())
}

#[test]
fn eht_radiotap_uses_selected_user_and_fourth_segment_ru() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_eht,
        monitor_output::{self, Fcs, Policy, Signal},
        monitor_telemetry::{self as telem, Completed},
    };
    let mut users = Box::<[telem::User; telem::USERS]>::try_from(
        vec![telem::User::default(); telem::USERS].into_boxed_slice(),
    )
    .unwrap_or_else(|_| unreachable!());
    let mut state = telem::State::default();
    assert!(state.observe(&mut users, Event::Begin(PPDU)).is_none());
    // User 7 occupies the fourth 80 MHz segment, 242-tone RU index 13.
    // User 8 has a different allocation and must not overwrite it.
    for (tag, user, bytes) in [
        (telem::USIG, 0, words([5 << 3, 1 << 31])),
        (
            telem::USER_PHY,
            7,
            words([
                PHY | (6 << 24) | (2 << 29),
                5 | (4 << 16),
                0x5fff_8100,
                1 << 24,
                0,
                0,
                0,
                0,
            ]),
        ),
        (
            telem::USER_PHY,
            8,
            words([
                PHY | (6 << 24) | (2 << 29),
                7 | (4 << 16),
                0xfff5_8000,
                2,
                0,
                0,
                0,
                0,
            ]),
        ),
        (
            monitor_eht::TAG,
            7,
            words([0x12, 0, 0, 0, 0x7b | (5 << 11) | (1 << 16) | (1 << 21)]),
        ),
        (
            monitor_eht::TAG,
            8,
            words([0x12, 0, 0, 0, 0x1c8 | (7 << 11) | (1 << 21)]),
        ),
    ] {
        assert!(
            state
                .observe(
                    &mut users,
                    Event::Tlv {
                        ppdu: PPDU,
                        tlv: tlv(tag, user, &bytes)
                    }
                )
                .is_none()
        );
    }
    let Some(Completed::Report(report)) = state.observe(&mut users, Event::Complete(PPDU)) else {
        return Err("missing report".into());
    };
    let frame = output_frame(0, 0)?;
    let mut storage = [0; monitor_output::HEADER_BYTES];
    let prefix = monitor_output::encode(
        frame,
        Some(report),
        Policy {
            fcs: Fcs::Stripped,
            signal: Signal::Unknown,
            native: None,
        },
        &mut storage,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert_eq!(prefix.len(), 76);
    assert_eq!(prefix[28..32], [34, 0, 44, 0]);
    let known = u32::from_le_bytes(prefix[32..36].try_into().map_err(|_| "known")?);
    let data1 = u32::from_le_bytes(prefix[40..44].try_into().map_err(|_| "data1")?);
    let user = u32::from_le_bytes(prefix[72..76].try_into().map_err(|_| "user")?);
    assert_eq!(known & 0x00c0_0000, 0x00c0_0000);
    assert_eq!(data1 & 0x1fff, 3 | (13 << 5));
    assert_eq!(user, 0xb7 | (123 << 8) | (1 << 19) | (5 << 20) | (1 << 24));
    Ok(())
}

fn native_start(control: u16, advertised: usize) -> Result<Vec<u8>, String> {
    let mut data = start();
    data[44..48].copy_from_slice(&0x1ff_u32.to_le_bytes());
    data[48..52].copy_from_slice(&0x400_u32.to_le_bytes());
    data[52..56].copy_from_slice(
        &u32::try_from(advertised)
            .map_err(|e| e.to_string())?
            .to_le_bytes(),
    );
    data[56..58].copy_from_slice(&control.to_le_bytes());
    data[58..60].copy_from_slice(&[0x12, 0x34]);
    for (offset, octets) in [
        (60, [2, 1, 2, 3, 4, 5]),
        (66, [4, 6, 7, 8, 9, 10]),
        (72, [6, 11, 12, 13, 14, 15]),
        (80, [8, 16, 17, 18, 19, 20]),
    ] {
        data[offset..offset + 6].copy_from_slice(&octets);
    }
    data[78..80].copy_from_slice(&[0x30, 0x12]);
    data[86..88].copy_from_slice(&[0x03, 0x10]);
    data[88..92].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
    Ok(data)
}

fn expected_mac(data: &[u8], control: u16) -> Vec<u8> {
    let mut header = control.to_le_bytes().to_vec();
    header.extend_from_slice(&data[58..80]);
    if control & 0x300 == 0x300 {
        header.extend_from_slice(&data[80..86]);
    }
    if control & 0x80 != 0 {
        header.extend_from_slice(&data[86..88]);
        if control & 0x8000 != 0 {
            header.extend_from_slice(&data[88..92]);
        }
    }
    header
}

fn native_report(
    start_data: &[u8],
    data: &[u8],
    split: usize,
    callback: impl FnOnce(Frame, &dyn Parts) -> Result<(), String>,
) -> Result<(), String> {
    let drops = Rc::new(Cell::new(0));
    let mut a = assembly::<2, 1>();
    begin(&mut a);
    status(&mut a, MPDU_START, start_data);
    let slices = [&data[..split], &data[split..]];
    let count = slices.iter().filter(|s| !s.is_empty()).count();
    for (index, slice) in slices.into_iter().filter(|s| !s.is_empty()).enumerate() {
        let addr = address(
            u16::try_from(slice.len() + 3).map_err(|e| e.to_string())?,
            index + 1 < count,
            false,
        )?;
        let mut segment = capture(addr, 0, &drops);
        segment.owner.data[8..].copy_from_slice(slice);
        a.capture(PPDU, segment);
    }
    status(&mut a, MSDU_END, &end(1, 0));
    status(&mut a, MPDU_END, &[]);
    let mut result = Err("missing native MPDU".into());
    complete(&mut a, |report| {
        if let Some((frame, parts)) = report.frames().next() {
            result = callback(frame, &parts);
        }
    });
    assert_eq!(drops.get(), count);
    result
}

#[test]
fn original_header_validity_and_wire_order() -> Result<(), String> {
    for control in [0x0008, 0x0308, 0x0088, 0x0388, 0x8088, 0x8388] {
        let data = native_start(control, 100)?;
        let start = Start::decode(tlv(MPDU_START, 7, &data)).ok_or("start")?;
        let evidence = start.header.ok_or("header")?;
        let expected = expected_mac(&data, control);
        assert_eq!(evidence.data_header().ok_or("MAC")?.bytes(), expected);
        for bit in 0..9 {
            let mut invalid = evidence;
            invalid.validity &= !(1 << bit);
            let required = match bit {
                5 => control & 0x300 == 0x300,
                7 => control & 0x80 != 0,
                8 => control & 0x8080 == 0x8080,
                _ => true,
            };
            assert_eq!(
                invalid.data_header().is_none(),
                required,
                "{control:04x} bit {bit}"
            );
        }
        let short = Start::decode(tlv(MPDU_START, 7, &data[..91])).ok_or("short start")?;
        assert_eq!(short.header, None);
    }
    Ok(())
}

#[test]
fn native_mac_reconstruction_every_header_split_and_fcs_layout() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_capture::NativeLayout,
        monitor_output::{self, Fcs, Policy, Signal},
    };
    let body = [0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 0x11, 0x22, 0x33];
    for control in [0x0008, 0x0308, 0x0088, 0x0388, 0x8088, 0x8388] {
        for removed in [0, 0x80, 0x8000, 0x8080] {
            for fcs in [Fcs::Included, Fcs::Stripped] {
                for advertised_includes_fcs in [false, true] {
                    let layout = NativeLayout {
                        fcs,
                        advertised_includes_fcs,
                    };
                    let mut data = native_start(control, 0)?;
                    let mut expected = expected_mac(&data, control);
                    let advertised =
                        expected.len() + body.len() + if advertised_includes_fcs { 4 } else { 0 };
                    data[52..56].copy_from_slice(
                        &u32::try_from(advertised)
                            .map_err(|e| e.to_string())?
                            .to_le_bytes(),
                    );
                    expected.extend_from_slice(&body);
                    let mut native = expected_mac(&data, control & !removed);
                    native.extend_from_slice(&body);
                    if fcs == Fcs::Included {
                        expected.extend_from_slice(&[1, 2, 3, 4]);
                        native.extend_from_slice(&[1, 2, 3, 4]);
                    }
                    for split in 0..=native.len() {
                        native_report(&data, &native, split, |frame, parts| {
                            let mut output = [0; monitor_output::HEADER_BYTES];
                            let capture = monitor_output::prepare(
                                frame,
                                parts,
                                None,
                                Policy {
                                    fcs: Fcs::Unknown,
                                    signal: Signal::Unknown,
                                    native: Some(layout),
                                },
                                &mut output,
                            )
                            .map_err(|e| format!("{e:?}"))?;
                            assert!(capture.payload.reconstructed());
                            assert_eq!(capture.payload.len(), expected.len());
                            assert_eq!(
                                capture.payload.restored_header(),
                                Some(expected_mac(&data, control).as_slice())
                            );
                            check_layout(&capture.payload, parts, 36, 1)?;
                            assert_eq!(
                                capture
                                    .payload
                                    .chunks()
                                    .flatten()
                                    .copied()
                                    .collect::<Vec<_>>(),
                                expected
                            );
                            assert_eq!(
                                capture.radiotap[8],
                                if fcs == Fcs::Included { 0x10 } else { 0 }
                            );
                            assert_eq!(
                                (0..parts.count())
                                    .filter_map(|i| parts.part(i))
                                    .flat_map(|p| p.bytes)
                                    .copied()
                                    .collect::<Vec<_>>(),
                                native
                            );
                            Ok(())
                        })?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn native_reconstruction_requires_original_evidence() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_capture::{Error, NativeLayout, Payload},
        monitor_output::{self, Fcs, Policy},
    };
    let mut data = native_start(0x8388, 44)?;
    let mut native = expected_mac(&data, 0x0308);
    native.extend_from_slice(&[1, 2, 3, 4]);
    let layout = NativeLayout {
        fcs: Fcs::Stripped,
        advertised_includes_fcs: true,
    };
    native_report(&data, &native, 3, |frame, parts| {
        let mut output = [0; monitor_output::HEADER_BYTES];
        assert_eq!(
            monitor_output::prepare(frame, parts, None, Policy::default(), &mut output).err(),
            Some(monitor_output::Error::Capture(Error::Unqualified))
        );
        assert_eq!(Payload::native(frame, parts, layout).err(), None);
        let mut bad = frame;
        bad.start.header = None;
        assert_eq!(
            Payload::native(bad, parts, layout).err(),
            Some(Error::Header)
        );
        bad = frame;
        bad.start.advertised += 1;
        assert_eq!(
            Payload::native(bad, parts, layout).err(),
            Some(Error::Length)
        );
        bad = frame;
        bad.errors = 1 << 12;
        assert_eq!(
            Payload::native(bad, parts, layout).err(),
            Some(Error::TransformedBody)
        );
        bad = frame;
        bad.msdus = 2;
        assert_eq!(
            Payload::native(bad, parts, layout).err(),
            Some(Error::TransformedBody)
        );
        Ok(())
    })?;
    for (offset, mask) in [
        (57, 0x40),
        (57, 0x04),
        (78, 0x01),
        (86, 0x80),
        (49, 0x10),
        (55, 0x40),
    ] {
        data[offset] |= mask;
        native_report(&data, &native, 3, |frame, parts| {
            assert_eq!(
                Payload::native(frame, parts, layout).err(),
                Some(Error::TransformedBody)
            );
            Ok(())
        })?;
        data[offset] &= !mask;
    }
    native[9] ^= 1;
    native_report(&data, &native, 3, |frame, parts| {
        assert_eq!(
            Payload::native(frame, parts, layout).err(),
            Some(Error::Header)
        );
        Ok(())
    })?;
    Ok(())
}

fn check_layout(
    payload: &wireless_ath12k::monitor_capture::Payload<'_>,
    parts: &dyn Parts,
    raw_linear: usize,
    capacity: usize,
) -> Result<(), String> {
    use std::num::NonZeroUsize;
    use wireless_ath12k::monitor_capture::Piece;
    let limit = NonZeroUsize::new(capacity).ok_or("capacity")?;
    let layout = payload.layout(raw_linear, limit);
    let mut actual = Vec::new();
    let mut linear = 0;
    let mut fragments = 0;
    for piece in layout.pieces() {
        let span = match piece {
            Piece::Restored(bytes) => {
                assert_eq!(actual, [] as [u8; 0]);
                assert_eq!(payload.restored_header(), Some(bytes));
                linear += bytes.len();
                actual.extend_from_slice(bytes);
                continue;
            }
            Piece::Linear(span) => {
                assert_eq!(fragments, 0);
                assert_eq!(payload.restored_header(), None);
                linear += span.bytes.len();
                span
            }
            Piece::Page { span, group } => {
                assert_eq!(group, fragments / capacity);
                fragments += 1;
                span
            }
        };
        let original = parts.part(span.index).ok_or("span source")?;
        assert!(core::ptr::eq(
            &raw const original.bytes[span.offset..span.offset + span.bytes.len()],
            span.bytes
        ));
        actual.extend_from_slice(span.bytes);
    }
    assert_eq!(linear, layout.linear_bytes());
    assert_eq!(
        linear,
        payload
            .restored_header()
            .map_or_else(|| raw_linear.min(payload.len()), <[u8]>::len)
    );
    assert_eq!(actual.len(), payload.len());
    assert_eq!(
        actual,
        payload.chunks().flatten().copied().collect::<Vec<_>>()
    );
    Ok(())
}

#[test]
fn raw_capture_spans_keep_distinct_page_owners_even_for_equal_bytes() -> Result<(), String> {
    use wireless_ath12k::monitor_capture::Payload;
    let drops = Rc::new(Cell::new(0));
    // More segments than the usual Linux MAX_SKB_FRAGS. Every page is
    // equal byte-for-byte, so content equality cannot establish identity.
    let mut a = assembly::<40, 1>();
    begin(&mut a);
    status(&mut a, MPDU_START, &start());
    for i in 0..40 {
        a.capture(PPDU, capture(address(11, i != 39, false)?, 0x55, &drops));
    }
    status(&mut a, MSDU_END, &end(0, 0));
    status(&mut a, MPDU_END, &[]);
    let mut result = Err("no raw frame".into());
    complete(&mut a, |report| {
        let Some((frame, parts)) = report.frames().next() else {
            return;
        };
        result = (|| {
            let payload = Payload::raw(frame, &parts).map_err(|e| format!("{e:?}"))?;
            assert_eq!(payload.restored_header(), None);
            assert_eq!(payload.len(), 320);
            let mut count = 0;
            for (index, span) in payload.spans().enumerate() {
                let owner = parts.segment(index).ok_or("missing source")?;
                let expected = owner.address.payload(&owner.owner.data).ok_or("payload")?;
                assert_eq!(span.index, index);
                assert_eq!(span.offset, 0);
                assert!(core::ptr::eq(span.bytes, expected));
                if index > 0 {
                    let previous = parts.part(index - 1).ok_or("previous")?;
                    assert!(!core::ptr::eq(span.bytes, previous.bytes));
                }
                count += 1;
            }
            assert_eq!(count, 40);
            for capacity in 1..=40 {
                for linear in 0..=320 {
                    check_layout(&payload, &parts, linear, capacity)?;
                }
            }
            assert_eq!(drops.get(), 0);
            Ok(())
        })();
    });
    assert_eq!(drops.get(), 40);
    result
}
