// SPDX-License-Identifier: GPL-2.0-only
use wireless_mt7925::hminfo::{self, Error, Line, Lines, Selector};

fn response(data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 336];
    bytes[..16].copy_from_slice(&[
        9, 8, 7, 6, 2, 0, 0x4c, 1, 0x34, 0x12, 1, 3, 0, 0, 0x56, 0x78,
    ]);
    let len = u16::try_from(data.len()).unwrap_or_default();
    bytes[12..14].copy_from_slice(&len.to_le_bytes());
    bytes[16..16 + data.len()].copy_from_slice(data);
    bytes
}

#[test]
fn response_keeps_raw_header_and_tail_but_only_declared_data() -> Result<(), Error> {
    let text = b"\n\nMode=1, UL=2, Threshold=250, TimerInterval = 500\n";
    let mut bytes = response(text);
    bytes[335] = 0xfe;
    // An unknown TLV remains compatible with the observed response.
    bytes.splice(4..4, [99, 0, 5, 0, 0xab]);
    let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
    assert_eq!(record.prefix, [9, 8, 7, 6]);
    assert_eq!(record.id, 0x1234);
    assert_eq!((record.kind, record.response_type), (1, 3));
    assert_eq!(record.reserved, [0x56, 0x78]);
    assert_eq!(record.data, text);
    assert_eq!(record.body[327], 0xfe);
    assert_eq!(
        Lines::new(Selector::Airtime, record.text()?).collect::<Result<Vec<_>, _>>()?,
        [Line::AirtimeMode([1, 2, 250, 500])]
    );
    Ok(())
}

#[test]
fn extent_and_entire_tlv_stream_are_validated() -> Result<(), Error> {
    let full = response(&[b'x'; 320]);
    assert_eq!(
        hminfo::decode(&full)?.ok_or(Error::Geometry)?.data.len(),
        320
    );
    for extent in 0..full.len() {
        let result = hminfo::decode(&full[..extent]);
        if extent == 4 {
            assert_eq!(result, Ok(None));
        } else {
            assert!(result.is_err());
        }
    }
    let mut long = full.clone();
    long[12..14].copy_from_slice(&321_u16.to_le_bytes());
    assert_eq!(hminfo::decode(&long), Err(Error::Extent));
    let mut duplicate = full.clone();
    duplicate.extend_from_slice(&full[4..]);
    assert_eq!(hminfo::decode(&duplicate), Err(Error::Duplicate));
    let mut malformed = full.clone();
    malformed.extend_from_slice(&[0x99, 0, 8, 0]);
    assert!(matches!(hminfo::decode(&malformed), Err(Error::Wire(_))));
    assert_eq!(hminfo::decode(&[0, 0, 0, 0, 5, 0, 4, 0]), Ok(None));
    let mut short_body = full[..335].to_vec();
    short_body[6..8].copy_from_slice(&331_u16.to_le_bytes());
    assert_eq!(hminfo::decode(&short_body), Err(Error::Geometry));
    Ok(())
}

#[test]
fn no_binary_or_truncated_text_becomes_a_complete_observation() -> Result<(), Error> {
    for data in [&b""[..], b"x\0y", b"x\0\0", b"\xff", b"\r"] {
        let bytes = response(data);
        let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
        assert_eq!(record.text(), Err(Error::Text));
    }
    let bytes = response(b"BandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=9\n\0");
    let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
    assert_eq!(
        Lines::new(Selector::Airtime, record.text()?).collect::<Result<Vec<_>, _>>()?,
        [Line::Airtime([0, 7, 9])]
    );
    let incomplete = "BandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=9";
    assert_eq!(
        Lines::new(Selector::Airtime, incomplete).next(),
        Some(Err(Error::Format))
    );
    for line in [
        "BandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=9extra\n",
        "BandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=2147483648\n",
        "BandIdx=0, TxAirTimeInMs=, RxAirTimeInMs=9\n",
        "BandIdx=0, RxAirTimeInMs=7, TxAirTimeInMs=9\n",
    ] {
        assert_eq!(
            Lines::new(Selector::Airtime, line).next(),
            Some(Err(Error::Format))
        );
    }
    assert_eq!(
        Lines::new(
            Selector::Throughput,
            "2gAirTimeRatio=1, 5gRxPhyRate=2, 2gTput=3\n"
        )
        .next(),
        Some(Err(Error::Format))
    );
    assert_eq!(
        Lines::new(
            Selector::Global,
            "BandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=9\n"
        )
        .next(),
        Some(Err(Error::Format))
    );
    Ok(())
}

#[test]
fn original_firmware_formats_preserve_signed_and_unsigned_fields() -> Result<(), Error> {
    // Synthetic numeric values inserted into the exact recovered format strings.
    let global = concat!(
        "\n\nHmTimerEn=1, HmAlgMode=2, SuppLink=0xffffffff, LinkSts=3\n",
        "ForcePlan=4, ForceObss=5,ForceBT=6\n",
        "plan=7, OBSS_Pcng=8, BT_Pcng=9/100, Noise_Pcng=10\n",
        "CurrPlan=11, LastPlan=12, BtRatio=13\n",
        "BcnRssiOffset[25/26/56]=-14/15/-16\n",
        "Timer is Pending 17\n"
    );
    assert_eq!(
        Lines::new(Selector::Global, global).collect::<Result<Vec<_>, _>>()?,
        [
            Line::Global {
                timer: 1,
                algorithm: 2,
                supported: u32::MAX,
                state: 3
            },
            Line::Forced([4, 5, 6]),
            Line::Plan([7, 8, 9, 10]),
            Line::Current([11, 12, 13]),
            Line::BeaconOffsets([-14, 15, -16]),
            Line::Timer(17)
        ]
    );
    let station = concat!(
        "WlanIdx = 20, RfBand = 2, IsLongRange = 1 \n",
        "Beacon Rssi = -42, Data Rssi = -43, RxPhyRate = 100, TxPhyRate = 200, ",
        "LongRangePhyRate = 30, BcnRssiBk4Probe=-44, BcnRssiBk4LngRange=-45, BcnRssiBk4PeakRange=-46\n"
    );
    assert_eq!(
        Lines::new(Selector::Station, station).collect::<Result<Vec<_>, _>>()?,
        [
            Line::Station([20, 2, 1]),
            Line::StationMetrics([-42, -43, 100, 200, 30, -44, -45, -46])
        ]
    );
    let interference = concat!(
        "\nObssAlgEn=1, ChkCnt=2, PcngThrd[25/26/56]=3/4/5, Obss[2/5/6]=6/7/8\n",
        "\nNoiseAlgEn=9, ChkCnt=10, NoiseThrd=-11, PcngThrd[25/26/56]=12/13/14, Noise[2/5/6]=15/16/17\n",
        "IpiStart[2/5/6]=18/19/20, IpiResults[2/5/6]=21/22/23\n"
    );
    assert_eq!(
        Lines::new(Selector::Interference, interference).collect::<Result<Vec<_>, _>>()?,
        [
            Line::Obss([1, 2, 3, 4, 5, 6, 7, 8]),
            Line::Noise([9, 10, -11, 12, 13, 14, 15, 16, 17]),
            Line::Ipi([18, 19, 20, 21, 22, 23])
        ]
    );
    let throughput = concat!(
        "\n\n2gAirTimeRatio=1, 2gRxPhyRate=2, 2gTput=3\n",
        "5gAirTimeRatio=4, 5gRxPhyRate=5, 5gTput=6\n",
        "6gAirTimeRatio=7, 6gRxPhyRate=8, 6gTput=9\n"
    );
    assert_eq!(
        Lines::new(Selector::Throughput, throughput).collect::<Result<Vec<_>, _>>()?,
        [
            Line::Throughput {
                band: 2,
                values: [1, 2, 3]
            },
            Line::Throughput {
                band: 5,
                values: [4, 5, 6]
            },
            Line::Throughput {
                band: 6,
                values: [7, 8, 9]
            }
        ]
    );
    Ok(())
}

#[test]
fn exact_physical_transport_control_and_independent_sequence() -> Result<(), Error> {
    use wireless_mt7925::mcu::Sequence;
    let capture = include_bytes!("fixtures/chip-config-test0.bin");
    assert_eq!(&capture[..4], &380_u32.to_le_bytes());
    let raw = &capture[4..];
    let sequence = Sequence::new(8).ok_or(Error::Sequence)?;
    let record = hminfo::captured_response(raw, sequence)?;
    assert_eq!(record.data, b"string\0");
    assert_eq!(record.text()?, "string");
    assert_eq!((record.id, record.kind, record.response_type), (0, 1, 3));
    assert_eq!(
        hminfo::captured_response(raw, sequence.next()),
        Err(Error::Sequence)
    );
    for len in 0..raw.len() {
        assert!(hminfo::captured_response(&raw[..len], sequence).is_err());
    }
    for (offset, value) in [(0, 0), (32, 0), (36, 8), (38, 6), (52, 1), (54, 0), (55, 2)] {
        let mut changed = raw.to_vec();
        changed[offset] = value;
        assert!(hminfo::captured_response(&changed, sequence).is_err());
    }
    Ok(())
}

#[test]
fn a_valid_envelope_must_also_match_the_requested_diagnostic() -> Result<(), Error> {
    use wireless_mt7925::{hminfo::Probe, mcu::Sequence};

    let capture = include_bytes!("fixtures/chip-config-test0.bin");
    let sequence = Sequence::new(8).ok_or(Error::Sequence)?;
    let raw = &capture[4..];
    assert_eq!(
        Probe::Control.decode_response(raw, sequence)?.data,
        b"string\0"
    );
    assert!(Probe::Global.decode_response(raw, sequence).is_err());

    // Keep the original RX envelope but supply an unrelated control result.
    let mut changed = raw.to_vec();
    changed[60] = b'X';
    assert_eq!(
        Probe::Control.decode_response(&changed, sequence),
        Err(Error::Snapshot)
    );
    Ok(())
}

#[test]
fn fixed_lab_probe_payload_and_native_header_match_stock_envelope() -> Result<(), Error> {
    use wireless_mt7925::{
        hminfo::{Probe, ProbeBand},
        mcu::Sequence,
    };
    for (probe, expected) in [
        (Probe::Control, &b"test 0\0"[..]),
        (Probe::Global, &b"hminfo 0\0"[..]),
        (Probe::Station(ProbeBand::Zero), &b"hminfo 1 0\0"[..]),
        (Probe::Station(ProbeBand::One), &b"hminfo 1 1\0"[..]),
        (Probe::Station(ProbeBand::Two), &b"hminfo 1 2\0"[..]),
        (Probe::Airtime, &b"hminfo 2\0"[..]),
        (Probe::Interference, &b"hminfo 3\0"[..]),
        (Probe::Throughput, &b"hminfo 4\0"[..]),
    ] {
        let payload = probe.encode();
        assert_eq!(&payload[..12], &[0, 0, 0, 0, 2, 0, 0x4c, 1, 0, 0, 1, 0]);
        assert_eq!(
            usize::from(u16::from_le_bytes([payload[12], payload[13]])),
            expected.len()
        );
        assert_eq!(&payload[14..16], &[0, 0]);
        assert_eq!(&payload[16..16 + expected.len()], expected);
        assert!(payload[16 + expected.len()..].iter().all(|&b| b == 0));
        let mut header = [0; 48];
        let size = hminfo::PROBE_COMMAND
            .encode_header(Sequence::FIRST, payload.len(), &mut header)
            .map_err(|_| Error::Envelope)?;
        assert_eq!(size, 48);
        assert_eq!(header[34], 0x0e);
        assert_eq!(header[39], 1);
        assert_eq!(header[43], 6);
        assert_eq!(u16::from_le_bytes([header[32], header[33]]), 352);
    }
    Ok(())
}

#[test]
fn complete_snapshot_is_not_a_valid_prefix_or_duplicate_band() -> Result<(), Error> {
    use hminfo::Snapshot;
    let fixtures: [(Selector, &[u8], usize); 5] = [
        (Selector::Global, b"\n\nHmTimerEn=1, HmAlgMode=2, SuppLink=0x5, LinkSts=3\nForcePlan=0, ForceObss=0,ForceBT=0\nplan=0, OBSS_Pcng=1, BT_Pcng=2/100, Noise_Pcng=3\nCurrPlan=1, LastPlan=2, BtRatio=3\nBcnRssiOffset[25/26/56]=-1/2/-3\nTimer is Pending 1\n", 6),
        (Selector::Station, b"WlanIdx = 20, RfBand = 2, IsLongRange = 1 \nBeacon Rssi = -42, Data Rssi = -43, RxPhyRate = 100, TxPhyRate = 200, LongRangePhyRate = 30, BcnRssiBk4Probe=-44, BcnRssiBk4LngRange=-45, BcnRssiBk4PeakRange=-46\n", 2),
        (Selector::Airtime, b"\n\nMode=1, UL=2, Threshold=250, TimerInterval = 500\nBandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=9\nBandIdx=1, TxAirTimeInMs=10, RxAirTimeInMs=11\nBandIdx=2, TxAirTimeInMs=12, RxAirTimeInMs=13\n", 4),
        (Selector::Interference, b"\nObssAlgEn=1, ChkCnt=2, PcngThrd[25/26/56]=3/4/5, Obss[2/5/6]=6/7/8\n\nNoiseAlgEn=9, ChkCnt=10, NoiseThrd=-11, PcngThrd[25/26/56]=12/13/14, Noise[2/5/6]=15/16/17\nIpiStart[2/5/6]=18/19/20, IpiResults[2/5/6]=21/22/23\n", 3),
        (Selector::Throughput, b"\n\n2gAirTimeRatio=1, 2gRxPhyRate=2, 2gTput=3\n5gAirTimeRatio=4, 5gRxPhyRate=5, 5gTput=6\n6gAirTimeRatio=7, 6gRxPhyRate=8, 6gTput=9\n", 3),
    ];
    for (selector, text, count) in fixtures {
        let bytes = response(text);
        let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
        let Snapshot::Complete(lines) = record.snapshot(selector)? else {
            return Err(Error::Snapshot);
        };
        assert_eq!(lines.collect::<Result<Vec<_>, _>>()?.len(), count);
        // Every nonempty proper byte prefix, including line boundaries,
        // must fail complete-snapshot admission.
        for len in 1..text.len() {
            let bytes = response(&text[..len]);
            let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
            assert!(record.snapshot(selector).is_err(), "{selector:?} at {len}");
        }
        let mut appended = text.to_vec();
        let first = text
            .split(|&byte| byte == b'\n')
            .find(|line| !line.is_empty())
            .ok_or(Error::Format)?;
        appended.extend_from_slice(first);
        appended.push(b'\n');
        if appended.len() <= hminfo::DATA_CAPACITY {
            let bytes = response(&appended);
            let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
            assert!(record.snapshot(selector).is_err());
        }
    }
    let bytes = response(b"");
    let empty = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
    assert!(matches!(
        empty.snapshot(Selector::Station),
        Ok(Snapshot::EmptyStation)
    ));
    assert!(empty.snapshot(Selector::Global).is_err());
    let bytes = response(b"Mode=1, UL=2, Threshold=250, TimerInterval = 500\nBandIdx=0, TxAirTimeInMs=7, RxAirTimeInMs=9\nBandIdx=0, TxAirTimeInMs=10, RxAirTimeInMs=11\nBandIdx=2, TxAirTimeInMs=12, RxAirTimeInMs=13\n");
    let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
    assert!(matches!(
        record.snapshot(Selector::Airtime),
        Err(Error::Snapshot)
    ));
    let bytes = response(b"5gAirTimeRatio=4, 5gRxPhyRate=5, 5gTput=6\n2gAirTimeRatio=1, 2gRxPhyRate=2, 2gTput=3\n6gAirTimeRatio=7, 6gRxPhyRate=8, 6gTput=9\n");
    let record = hminfo::decode(&bytes)?.ok_or(Error::Geometry)?;
    assert!(matches!(
        record.snapshot(Selector::Throughput),
        Err(Error::Snapshot)
    ));
    Ok(())
}

#[test]
fn numeric_fields_consume_exact_delimiters_and_reject_non_numeric_text() {
    assert_eq!(
        Lines::new(
            Selector::Global,
            "BcnRssiOffset[25/26/56]=-2147483648/0/2147483647\n"
        )
        .next(),
        Some(Ok(Line::BeaconOffsets([i32::MIN, 0, i32::MAX])))
    );
    for malformed in [
        "BcnRssiOffset[25/26/56]=−1/2/3\n",
        "BcnRssiOffset[25/26/56]=1/é/3\n",
        "BcnRssiOffset[25/26/56]=1//3\n",
        "BcnRssiOffset[25/26/56]=1/2/3/4\n",
        "BcnRssiOffset[25/26/56]=1/2/\n",
        "BcnRssiOffset[25/26/56]=1/2/3suffix\n",
    ] {
        assert_eq!(
            Lines::new(Selector::Global, malformed).next(),
            Some(Err(Error::Format))
        );
    }
}

fn decode_physical(raw: &[u8], seq: u8, probe: hminfo::Probe) -> Result<hminfo::Record<'_>, Error> {
    let (extent, packet) = raw.split_first_chunk::<4>().ok_or(Error::Geometry)?;
    assert_eq!(u32::from_le_bytes(*extent), 380);
    let seq = wireless_mt7925::mcu::Sequence::new(seq).ok_or(Error::Sequence)?;
    probe.decode_response(packet, seq)
}
fn physical_lines(raw: &[u8], seq: u8, probe: hminfo::Probe) -> Result<Vec<Line>, Error> {
    match decode_physical(raw, seq, probe)?.snapshot(probe.selector().ok_or(Error::Snapshot)?)? {
        hminfo::Snapshot::Complete(lines) => lines.collect(),
        hminfo::Snapshot::EmptyStation => Err(Error::Snapshot),
    }
}

#[test]
fn original_stock_idle_snapshots_across_wire_sequence_wrap() -> Result<(), Error> {
    use wireless_mt7925::hminfo::Snapshot;
    let control = include_bytes!("fixtures/hminfo-stock-idle-20261210/control.bin");
    assert_eq!(
        decode_physical(control, 11, hminfo::Probe::Control)?.data,
        b"string\0"
    );
    let global = include_bytes!("fixtures/hminfo-stock-idle-20261210/global.bin");
    assert_eq!(
        physical_lines(global, 12, hminfo::Probe::Global)?,
        [
            Line::Global {
                timer: 0,
                algorithm: 2,
                supported: 5,
                state: 0
            },
            Line::Forced([0, 0, 0]),
            Line::Plan([0, 0, 0, 0]),
            Line::Current([2, 2, 0]),
            Line::BeaconOffsets([7, 10, 3]),
            Line::Timer(1),
        ]
    );
    for (seq, band, raw) in [
        (
            13,
            hminfo::ProbeBand::Zero,
            include_bytes!("fixtures/hminfo-stock-idle-20261210/station-0.bin"),
        ),
        (
            14,
            hminfo::ProbeBand::One,
            include_bytes!("fixtures/hminfo-stock-idle-20261210/station-1.bin"),
        ),
        (
            15,
            hminfo::ProbeBand::Two,
            include_bytes!("fixtures/hminfo-stock-idle-20261210/station-2.bin"),
        ),
    ] {
        let record = decode_physical(raw, seq, hminfo::Probe::Station(band))?;
        assert_eq!(record.data, []);
        assert!(record.body[8..].starts_with(b"hminfo\0"));
        assert!(matches!(
            record.snapshot(Selector::Station),
            Ok(Snapshot::EmptyStation)
        ));
        assert!(record.snapshot(Selector::Global).is_err());
    }
    let airtime = include_bytes!("fixtures/hminfo-stock-idle-20261210/airtime.bin");
    assert_eq!(
        physical_lines(airtime, 1, hminfo::Probe::Airtime)?,
        [
            Line::AirtimeMode([0, 0, 250, 500]),
            Line::Airtime([0, 0, 0]),
            Line::Airtime([1, 0, 0]),
            Line::Airtime([2, 0, 0]),
        ]
    );
    let interference = include_bytes!("fixtures/hminfo-stock-idle-20261210/interference.bin");
    assert_eq!(
        physical_lines(interference, 2, hminfo::Probe::Interference)?,
        [
            Line::Obss([1, 0, 50, 50, 50, 0, 0, 0]),
            Line::Noise([1, 0, 0, 50, 50, 50, 0, 0, 0]),
            Line::Ipi([0; 6]),
        ]
    );
    let throughput = include_bytes!("fixtures/hminfo-stock-idle-20261210/throughput.bin");
    assert_eq!(
        physical_lines(throughput, 3, hminfo::Probe::Throughput)?,
        [
            Line::Throughput {
                band: 2,
                values: [100, 0, 0]
            },
            Line::Throughput {
                band: 5,
                values: [100, 0, 0]
            },
            Line::Throughput {
                band: 6,
                values: [100, 0, 0]
            },
        ]
    );
    assert_eq!(
        decode_physical(airtime, 15, hminfo::Probe::Airtime),
        Err(Error::Sequence)
    );
    Ok(())
}

macro_rules! captures {
    ($dir:literal) => {
        [
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/control.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/global.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/station-0.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/station-1.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/station-2.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/airtime.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/interference.bin"
            )),
            include_bytes!(concat!(
                "fixtures/hminfo-stock-associated-20261210/",
                $dir,
                "/throughput.bin"
            )),
        ]
    };
}

#[test]
fn original_associated_snapshots_are_not_traffic_measurements() -> Result<(), Error> {
    use wireless_mt7925::hminfo::Snapshot;
    for (mlo, seqs, packets) in [
        (true, [3, 4, 5, 6, 7, 8, 9, 10], captures!("mlo-before")),
        (true, [14, 15, 1, 2, 3, 4, 5, 6], captures!("mlo-after")),
        (
            false,
            [8, 9, 10, 11, 12, 13, 14, 15],
            captures!("single-before"),
        ),
        (false, [2, 3, 4, 5, 6, 7, 8, 9], captures!("single-after")),
    ] {
        assert_eq!(
            decode_physical(packets[0], seqs[0], hminfo::Probe::Control)?.data,
            b"string\0"
        );
        let global = decode_physical(packets[1], seqs[1], hminfo::Probe::Global)?;
        let Snapshot::Complete(lines) = global.snapshot(Selector::Global)? else {
            return Err(Error::Snapshot);
        };
        assert_eq!(
            lines.collect::<Result<Vec<_>, _>>()?,
            [
                Line::Global {
                    timer: 0,
                    algorithm: 2,
                    supported: 5,
                    state: 0
                },
                Line::Forced([0, 0, 0]),
                Line::Plan([0, 0, 0, 0]),
                Line::Current([2, 2, 0]),
                Line::BeaconOffsets([7, 10, 3]),
                Line::Timer(0),
            ]
        );
        for (index, identity) in [
            (2, Some([if mlo { 2 } else { 1 }, 2_407_000, 0])),
            (3, None),
            (4, mlo.then_some([1, 5_950_000, 0])),
        ] {
            let band = [
                hminfo::ProbeBand::Zero,
                hminfo::ProbeBand::One,
                hminfo::ProbeBand::Two,
            ][index - 2];
            let record =
                decode_physical(packets[index], seqs[index], hminfo::Probe::Station(band))?;
            assert_eq!(
                record.station_label()?,
                identity.map(|[wlan, rf_band, long_range]| hminfo::StationLabel {
                    wlan,
                    rf_band,
                    long_range
                })
            );
            match (identity, record.snapshot(Selector::Station)?) {
                (Some(identity), Snapshot::Complete(lines)) => assert_eq!(
                    lines.collect::<Result<Vec<_>, _>>()?,
                    [
                        Line::Station(identity),
                        Line::StationMetrics([-127, -127, 0, 0, 344, -127, -127, -127])
                    ]
                ),
                (None, Snapshot::EmptyStation) => {}
                _ => return Err(Error::Snapshot),
            }
        }
        // Both actual ping trials moved substantial traffic. The sampled
        // algorithm fields nevertheless remained identical to idle.
        for (index, probe, idle, idle_seq) in [
            (
                5,
                hminfo::Probe::Airtime,
                include_bytes!("fixtures/hminfo-stock-idle-20261210/airtime.bin"),
                1,
            ),
            (
                6,
                hminfo::Probe::Interference,
                include_bytes!("fixtures/hminfo-stock-idle-20261210/interference.bin"),
                2,
            ),
            (
                7,
                hminfo::Probe::Throughput,
                include_bytes!("fixtures/hminfo-stock-idle-20261210/throughput.bin"),
                3,
            ),
        ] {
            let record = decode_physical(packets[index], seqs[index], probe)?;
            let idle = decode_physical(idle, idle_seq, probe)?;
            assert_eq!(record.data, idle.data);
            assert!(matches!(
                record.snapshot(probe.selector().ok_or(Error::Snapshot)?)?,
                Snapshot::Complete(_)
            ));
        }
    }
    Ok(())
}

#[test]
fn original_native_idle_replies_preserve_preinterface_firmware_state() -> Result<(), Error> {
    use hminfo::Snapshot;
    let control = include_bytes!("fixtures/hminfo-native-idle-20261210/control.bin");
    assert_eq!(
        decode_physical(control, 9, hminfo::Probe::Control)?.data,
        b"string\0"
    );
    let global = include_bytes!("fixtures/hminfo-native-idle-20261210/global.bin");
    assert_eq!(
        physical_lines(global, 10, hminfo::Probe::Global)?,
        [
            Line::Global {
                timer: 0,
                algorithm: 2,
                supported: 0,
                state: 0
            },
            Line::Forced([0, 0, 0]),
            Line::Plan([0, 0, 0, 0]),
            Line::Current([0, 0, 0]),
            Line::BeaconOffsets([0; 3]),
            Line::Timer(0),
        ]
    );
    for (seq, band, raw) in [
        (
            11,
            hminfo::ProbeBand::Zero,
            include_bytes!("fixtures/hminfo-native-idle-20261210/station-0.bin"),
        ),
        (
            12,
            hminfo::ProbeBand::One,
            include_bytes!("fixtures/hminfo-native-idle-20261210/station-1.bin"),
        ),
        (
            13,
            hminfo::ProbeBand::Two,
            include_bytes!("fixtures/hminfo-native-idle-20261210/station-2.bin"),
        ),
    ] {
        let record = decode_physical(raw, seq, hminfo::Probe::Station(band))?;
        assert_eq!(record.data, []);
        assert!(matches!(
            record.snapshot(Selector::Station),
            Ok(Snapshot::EmptyStation)
        ));
    }
    for (native, seq, stock, stock_seq, probe) in [
        (
            include_bytes!("fixtures/hminfo-native-idle-20261210/airtime.bin"),
            14,
            include_bytes!("fixtures/hminfo-stock-idle-20261210/airtime.bin"),
            1,
            hminfo::Probe::Airtime,
        ),
        (
            include_bytes!("fixtures/hminfo-native-idle-20261210/interference.bin"),
            15,
            include_bytes!("fixtures/hminfo-stock-idle-20261210/interference.bin"),
            2,
            hminfo::Probe::Interference,
        ),
        (
            include_bytes!("fixtures/hminfo-native-idle-20261210/throughput.bin"),
            1,
            include_bytes!("fixtures/hminfo-stock-idle-20261210/throughput.bin"),
            3,
            hminfo::Probe::Throughput,
        ),
    ] {
        // Independent drivers and transaction sequences preserve identical
        // declared diagnostic data and the same complete interpretation.
        assert_eq!(
            decode_physical(native, seq, probe)?.data,
            decode_physical(stock, stock_seq, probe)?.data
        );
        assert_eq!(
            physical_lines(native, seq, probe)?,
            physical_lines(stock, stock_seq, probe)?
        );
    }
    assert_eq!(
        decode_physical(global, 9, hminfo::Probe::Global),
        Err(Error::Sequence)
    );
    Ok(())
}

#[test]
fn original_native_bss_retirement_diagnostics_do_not_imply_hmlo_activity() -> Result<(), Error> {
    let baseline = include_bytes!("fixtures/hminfo-native-idle-20261210/global.bin");
    let expected = physical_lines(baseline, 10, hminfo::Probe::Global)?;
    for (seq, first, second) in [
        (
            9,
            include_bytes!("fixtures/cnm-native-retirement-20261210/device-1-stage-0.bin"),
            include_bytes!("fixtures/cnm-native-retirement-20261210/device-2-stage-0.bin"),
        ),
        (
            12,
            include_bytes!("fixtures/cnm-native-retirement-20261210/device-1-stage-1.bin"),
            include_bytes!("fixtures/cnm-native-retirement-20261210/device-2-stage-1.bin"),
        ),
        (
            15,
            include_bytes!("fixtures/cnm-native-retirement-20261210/device-1-stage-2.bin"),
            include_bytes!("fixtures/cnm-native-retirement-20261210/device-2-stage-2.bin"),
        ),
    ] {
        assert_eq!(first, second);
        assert_eq!(physical_lines(first, seq, hminfo::Probe::Global)?, expected);
        assert_eq!(
            decode_physical(first, seq, hminfo::Probe::Global)?.data,
            decode_physical(baseline, 10, hminfo::Probe::Global)?.data
        );
    }
    Ok(())
}

#[test]
fn station_response_is_qualified_against_the_original_band_request() -> Result<(), Error> {
    use hminfo::{Probe, ProbeBand, Snapshot};
    use wireless_mt7925::mcu::Sequence;

    // Original associated two-link receipts, independent request sequences.
    // The packet shape and the sequence alone cannot distinguish the two bands.
    for (raw, seq, expected) in [
        (
            include_bytes!("fixtures/hminfo-stock-associated-20261210/mlo-before/station-0.bin"),
            5,
            ProbeBand::Zero,
        ),
        (
            include_bytes!("fixtures/hminfo-stock-associated-20261210/mlo-before/station-2.bin"),
            7,
            ProbeBand::Two,
        ),
    ] {
        let sequence = Sequence::new(seq).ok_or(Error::Sequence)?;
        for band in [ProbeBand::Zero, ProbeBand::One, ProbeBand::Two] {
            let result = Probe::Station(band).decode_response(&raw[4..], sequence);
            if band == expected {
                assert!(matches!(
                    result?.snapshot(Selector::Station)?,
                    Snapshot::Complete(_)
                ));
            } else {
                assert_eq!(result, Err(Error::Band));
            }
        }
    }

    // The exact firmware mapping admits two distinct raw 5 GHz values.
    // Exercise both with the original response geometry and station metrics.
    let original =
        include_bytes!("fixtures/hminfo-stock-associated-20261210/mlo-before/station-0.bin");
    let sequence = Sequence::new(5).ok_or(Error::Sequence)?;
    let template = Probe::Station(ProbeBand::Zero).decode_response(&original[4..], sequence)?;
    for (raw_band, expected) in [
        (2_407_000, Some(ProbeBand::Zero)),
        (5_000_000, Some(ProbeBand::One)),
        (5_002_500, Some(ProbeBand::One)),
        (5_950_000, Some(ProbeBand::Two)),
        (2_407_001, None),
        (5_000_001, None),
        (5_002_499, None),
        (5_950_001, None),
        (5_180_000, None),
        (-1, None),
    ] {
        let text = template
            .text()?
            .replace("RfBand = 2407000", &format!("RfBand = {raw_band}"));
        let mut packet = original[4..].to_vec();
        let data = hminfo::DATA_CAPACITY;
        let start = packet.len() - data;
        let length = u16::try_from(text.len()).map_err(|_| Error::Extent)?;
        packet[start - 4..start - 2].copy_from_slice(&length.to_le_bytes());
        packet[start..].fill(0);
        packet[start..start + text.len()].copy_from_slice(text.as_bytes());
        // Generic syntax remains observable even for unknown raw RF values.
        assert!(matches!(
            hminfo::captured_response(&packet, sequence)?.snapshot(Selector::Station)?,
            Snapshot::Complete(_)
        ));
        for band in [ProbeBand::Zero, ProbeBand::One, ProbeBand::Two] {
            let result = Probe::Station(band).decode_response(&packet, sequence);
            if Some(band) == expected {
                assert!(result.is_ok(), "{raw_band} {band:?}");
            } else {
                assert_eq!(result, Err(Error::Band), "{raw_band} {band:?}");
            }
        }
    }

    // Empty declared text is still tied to the band by the in-place
    // tokenized request. These are original stock packets, not generated
    // response shapes. The raw syntax-only decoder retains empty data.
    for (raw, seq, expected) in [
        (
            include_bytes!("fixtures/hminfo-stock-idle-20261210/station-0.bin"),
            13,
            ProbeBand::Zero,
        ),
        (
            include_bytes!("fixtures/hminfo-stock-idle-20261210/station-1.bin"),
            14,
            ProbeBand::One,
        ),
        (
            include_bytes!("fixtures/hminfo-stock-idle-20261210/station-2.bin"),
            15,
            ProbeBand::Two,
        ),
    ] {
        let sequence = Sequence::new(seq).ok_or(Error::Sequence)?;
        for band in [ProbeBand::Zero, ProbeBand::One, ProbeBand::Two] {
            let result = Probe::Station(band).decode_response(&raw[4..], sequence);
            if band == expected {
                assert!(matches!(
                    result?.snapshot(Selector::Station)?,
                    Snapshot::EmptyStation
                ));
            } else {
                assert_eq!(result, Err(Error::Band));
            }
        }
        let mut malformed = raw[4..].to_vec();
        let data = malformed.len() - hminfo::DATA_CAPACITY;
        malformed[data..].fill(0);
        assert!(matches!(
            hminfo::captured_response(&malformed, sequence)?.snapshot(Selector::Station)?,
            Snapshot::EmptyStation
        ));
        assert_eq!(
            Probe::Station(expected).decode_response(&malformed, sequence),
            Err(Error::Band)
        );
    }
    Ok(())
}

#[test]
fn throughput_probe_checks_the_original_formatter_calculation() -> Result<(), Error> {
    use wireless_mt7925::{hminfo::Probe, mcu::Sequence};
    let original = include_bytes!("fixtures/hminfo-stock-idle-20261210/throughput.bin");
    let sequence = Sequence::new(3).ok_or(Error::Sequence)?;
    assert!(
        Probe::Throughput
            .decode_response(&original[4..], sequence)
            .is_ok()
    );

    // Explicit synthetic response data, not a purported measured traffic rate.
    // The second row demonstrates RV32 wrapping before unsigned division;
    // a signed interpretation or a widened multiplication gives a different result.
    let valid = concat!(
        "2gAirTimeRatio=33, 2gRxPhyRate=101, 2gTput=33\n",
        "5gAirTimeRatio=100, 5gRxPhyRate=-1, 5gTput=42949671\n",
        "6gAirTimeRatio=0, 6gRxPhyRate=5000, 6gTput=0\n",
    );
    for (text, expected) in [
        (valid.to_owned(), Ok(())),
        (valid.replace("2gTput=33", "2gTput=34"), Err(Error::Derived)),
        (
            valid.replace("5gTput=42949671", "5gTput=-1"),
            Err(Error::Derived),
        ),
        (
            valid.replace("6gAirTimeRatio=0", "6gAirTimeRatio=256"),
            Err(Error::Derived),
        ),
        (
            valid.replace("6gAirTimeRatio=0", "6gAirTimeRatio=-1"),
            Err(Error::Derived),
        ),
    ] {
        let mut packet = original[4..].to_vec();
        let start = packet.len() - hminfo::DATA_CAPACITY;
        let length = u16::try_from(text.len()).map_err(|_| Error::Extent)?;
        packet[start - 4..start - 2].copy_from_slice(&length.to_le_bytes());
        packet[start..].fill(0);
        packet[start..start + text.len()].copy_from_slice(text.as_bytes());
        // The unqualified syntax-only decoder preserves the original fields.
        assert!(
            hminfo::captured_response(&packet, sequence)?
                .snapshot(Selector::Throughput)
                .is_ok()
        );
        assert_eq!(
            Probe::Throughput
                .decode_response(&packet, sequence)
                .map(|_| ()),
            expected
        );
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct ReassociationCapture {
    packet: &'static [u8],
    sequence: &'static str,
}

impl ReassociationCapture {
    fn decode(self, probe: hminfo::Probe) -> Result<hminfo::Record<'static>, Error> {
        let sequence = self.sequence.trim().parse().map_err(|_| Error::Sequence)?;
        decode_physical(self.packet, sequence, probe)
    }

    fn lines(self, probe: hminfo::Probe) -> Result<Vec<Line>, Error> {
        let sequence = self.sequence.trim().parse().map_err(|_| Error::Sequence)?;
        physical_lines(self.packet, sequence, probe)
    }
}

fn check_reassociation_station(
    current: ReassociationCapture,
    absent: ReassociationCapture,
    present: bool,
) -> Result<(), Error> {
    use hminfo::{Probe, ProbeBand, Snapshot};

    let station = current.decode(Probe::Station(ProbeBand::Zero))?;
    if present {
        assert_eq!(
            station.station_label()?,
            Some(hminfo::StationLabel {
                wlan: 1,
                rf_band: 2_407_000,
                long_range: 1
            })
        );
        assert_eq!(
            current.lines(Probe::Station(ProbeBand::Zero))?,
            [
                Line::Station([1, 2_407_000, 1]),
                Line::StationMetrics([-38, -127, 2868, 2868, 344, -38, -127, -127])
            ]
        );
    } else {
        assert!(matches!(
            station.snapshot(Selector::Station)?,
            Snapshot::EmptyStation
        ));
    }
    let absent = absent.decode(Probe::Station(ProbeBand::Two))?;
    assert_eq!(absent.station_label()?, None);
    assert!(matches!(
        absent.snapshot(Selector::Station)?,
        Snapshot::EmptyStation
    ));
    Ok(())
}

#[test]
fn original_reassociation_label_and_retained_estimates_are_independent() -> Result<(), Error> {
    use hminfo::Probe;

    // Attach the original independent BPF sequence, not the wire echo,
    // to each packet. A current label cannot qualify the retained metrics.
    macro_rules! capture {
        ($phase:literal, $name:literal) => {
            ReassociationCapture {
                packet: include_bytes!(concat!(
                    "fixtures/hminfo-stock-reassociated-20261213/",
                    $phase,
                    "/",
                    $name,
                    ".bin"
                )),
                sequence: include_str!(concat!(
                    "fixtures/hminfo-stock-reassociated-20261213/",
                    $phase,
                    "/",
                    $name,
                    ".seq"
                )),
            }
        };
    }
    macro_rules! phase {
        ($name:literal, $present:literal, $pending:literal) => {
            (
                capture!($name, "global"),
                capture!($name, "station-0"),
                capture!($name, "station-2"),
                capture!($name, "airtime"),
                capture!($name, "throughput"),
                $present,
                $pending,
            )
        };
    }
    for (global, sta0, sta2, air, rate, present, pending) in [
        phase!("idle", false, 1),
        phase!("associated", true, 0),
        phase!("settled", true, 0),
        phase!("disconnected", false, 1),
    ] {
        assert_eq!(
            global.lines(Probe::Global)?,
            [
                Line::Global {
                    timer: 0,
                    algorithm: 2,
                    supported: 5,
                    state: 0
                },
                Line::Forced([0, 0, 0]),
                Line::Plan([0, 0, 0, 0]),
                Line::Current([2, 0, 0]),
                Line::BeaconOffsets([7, 10, 3]),
                Line::Timer(pending),
            ]
        );
        check_reassociation_station(sta0, sta2, present)?;
        assert_eq!(
            air.lines(Probe::Airtime)?,
            [
                Line::AirtimeMode([0, 0, 250, 500]),
                Line::Airtime([0, 9, 16]),
                Line::Airtime([1, 0, 0]),
                Line::Airtime([2, 0, 0]),
            ]
        );
        assert_eq!(
            rate.lines(Probe::Throughput)?,
            [
                Line::Throughput {
                    band: 2,
                    values: [100, 2868, 2868]
                },
                Line::Throughput {
                    band: 5,
                    values: [100, 0, 0]
                },
                Line::Throughput {
                    band: 6,
                    values: [100, 28824, 28824]
                },
            ]
        );
    }
    Ok(())
}

struct StreamRecord<'a> {
    ticks: u64,
    kind: u32,
    sequence: u32,
    packet: &'a [u8],
}

fn stream_record<'a>(input: &mut &'a [u8]) -> Result<StreamRecord<'a>, Error> {
    let (header, bytes) = input.split_first_chunk::<28>().ok_or(Error::Geometry)?;
    let word = |offset: usize| {
        header[offset..offset + 4]
            .try_into()
            .map(u32::from_le_bytes)
            .map_err(|_| Error::Geometry)
    };
    let extent = usize::try_from(word(0)?).map_err(|_| Error::Geometry)?;
    let length = usize::try_from(word(20)?).map_err(|_| Error::Geometry)?;
    let ticks = u64::from_le_bytes(header[4..12].try_into().map_err(|_| Error::Geometry)?);
    let kind = word(12)?;
    let sequence = word(16)?;
    if extent.checked_sub(24) != Some(length) || word(24)? != 0 {
        return Err(Error::Geometry);
    }
    let (packet, remaining) = bytes.split_at_checked(length).ok_or(Error::Geometry)?;
    *input = remaining;
    Ok(StreamRecord {
        ticks,
        kind,
        sequence,
        packet,
    })
}

#[test]
fn original_tx_and_complete_ingress_stream_match_across_three_sequence_wraps() -> Result<(), Error>
{
    use wireless_mt7925::{
        hminfo::{Probe, ProbeBand},
        mcu::{Sequence, UNIFIED_HEADER_LEN},
    };
    let mut input = &include_bytes!("fixtures/hminfo-stock-reply-stream-20261213/stream.bin")[..];
    let probes = [
        Probe::Control,
        Probe::Global,
        Probe::Station(ProbeBand::Zero),
        Probe::Station(ProbeBand::One),
        Probe::Station(ProbeBand::Two),
        Probe::Airtime,
        Probe::Interference,
        Probe::Throughput,
    ];
    let mut last_time = 0;
    let mut last_sequence = None;
    let mut seen = [false; 16];
    let mut wraps = 0;
    for _ in 0..6 {
        for probe in probes {
            let tx = stream_record(&mut input)?;
            let ingress = stream_record(&mut input)?;
            let parser = stream_record(&mut input)?;
            assert_eq!([tx.kind, ingress.kind, parser.kind], [2, 0, 1]);
            assert!(
                last_time < tx.ticks && tx.ticks < ingress.ticks && ingress.ticks < parser.ticks
            );
            last_time = parser.ticks;
            let seq = u8::try_from(tx.sequence).map_err(|_| Error::Sequence)?;
            let sequence = Sequence::new(seq).ok_or(Error::Sequence)?;
            assert_eq!(ingress.sequence, 0);
            assert_eq!(parser.sequence, tx.sequence);
            if let Some(previous) = last_sequence {
                assert_eq!(sequence, Sequence::next(previous));
                if seq < previous.get() {
                    wraps += 1;
                }
            }
            last_sequence = Some(sequence);
            seen[usize::from(seq)] = true;
            let payload = probe.encode();
            let mut header = [0; UNIFIED_HEADER_LEN];
            hminfo::PROBE_COMMAND
                .encode_header(sequence, payload.len(), &mut header)
                .map_err(|_| Error::Envelope)?;
            let (original_header, original_payload) = tx
                .packet
                .split_first_chunk::<UNIFIED_HEADER_LEN>()
                .ok_or(Error::Geometry)?;
            assert_eq!(original_header, &header);
            assert_eq!(original_payload, payload);
            assert_eq!(ingress.packet, parser.packet);
            let record = probe.decode_response(ingress.packet, sequence)?;
            for other in probes {
                if other != probe {
                    assert!(other.decode_response(ingress.packet, sequence).is_err());
                }
            }
            if matches!(probe, Probe::Station(_)) {
                assert_eq!(record.station_label()?, None);
            }
        }
    }
    assert!(input.is_empty());
    assert_eq!(wraps, 3);
    assert!(!seen[0] && seen[1..].iter().all(|&value| value));
    Ok(())
}
