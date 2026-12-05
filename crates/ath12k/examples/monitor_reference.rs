// SPDX-License-Identifier: GPL-2.0-only
//! Compare monitor wire fields against original C HAL definitions.

use std::io::{self, Write};
use wireless_ath12k::{
    monitor::{self, Completion, End},
    monitor_status::{BUFFER_ADDRESS, Fragment, PPDU_END, Tlv},
    monitor_telemetry::{self as telemetry, Sample},
    rx_wire::Window,
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

fn sources(out: &mut impl Write) -> io::Result<()> {
    for n in 0..4096_u32 {
        let address = 0x12_3456_0000 + u64::from(n) * 0x800;
        let id = (n * 97) & 0x3_ffff;
        for byte in monitor::source(Window::new(address).map_err(error)?, id).map_err(error)? {
            write!(out, "{byte:02x}")?;
        }
        writeln!(out)?;
    }
    Ok(())
}

fn destinations(out: &mut impl Write) -> io::Result<()> {
    for n in 0..65_536_u32 {
        let info =
            (n & 0x7ff) | (((n >> 11) & 0xf) << 16) | ((n & 0xff) << 20) | (((n >> 8) & 0xf) << 28);
        let mut bytes = [0; monitor::BYTES];
        bytes[..4].copy_from_slice(&((n * 97) | 0xfffc_0000).to_le_bytes());
        bytes[8..12].copy_from_slice(&(n * 257).to_le_bytes());
        bytes[12..].copy_from_slice(&info.to_le_bytes());
        match monitor::destination(bytes).map_err(error)? {
            Completion::Empty => writeln!(out, "empty")?,
            Completion::Buffer(record) => {
                let reason = match record.end {
                    End::Full => 0,
                    End::Flush => 1,
                    End::Ppdu => 2,
                    End::Truncated => 3,
                };
                writeln!(
                    out,
                    "{} {} {} {reason} {} {} {}",
                    record.id,
                    record.ppdu,
                    record.bytes,
                    u8::from(record.initiator),
                    record.ring,
                    record.loops,
                )?;
            }
        }
    }
    Ok(())
}

fn status(out: &mut impl Write) -> io::Result<()> {
    let mut bytes = Vec::with_capacity(4104);
    for tag in 0..512_u16 {
        for n in 0..64_u16 {
            let length = if tag == BUFFER_ADDRESS {
                16
            } else {
                (tag * 13 + n * 31) & 0xfff
            };
            let header = (u64::from(tag) << 1)
                | (u64::from(length) << 10)
                | (u64::from(n) << 26)
                | 0x9876_5432_0000_0000;
            bytes.clear();
            bytes.extend(header.to_le_bytes());
            if tag == BUFFER_ADDRESS {
                bytes.extend((0x1234_5678_fffc_0000_u64 | (u64::from(n) * 97)).to_le_bytes());
                bytes.extend((n * 31).to_le_bytes());
                bytes.extend([u8::from(n & 1 != 0), u8::from(n & 2 != 0)]);
            }
            let physical = if tag == PPDU_END {
                4
            } else {
                usize::from(length)
            };
            bytes.resize((8 + physical).next_multiple_of(8), 0);
            let record = Fragment::parse(&bytes)
                .map_err(error)?
                .iter()
                .next()
                .ok_or_else(|| error("missing record"))?;
            writeln!(
                out,
                "{} {} {} {}",
                record.tag,
                record.declared,
                record.user,
                record.value.len()
            )?;
            if let Some(address) = record.packet().map_err(error)? {
                writeln!(
                    out,
                    "{} {} {} {} {} {} {}",
                    address.cookie(),
                    address.id(),
                    address.dma_length(),
                    address.extent(),
                    u8::from(address.continuation()),
                    u8::from(address.truncated()),
                    wireless_ath12k::monitor_status::PACKET_OFFSET
                )?;
            }
        }
    }
    Ok(())
}

fn emit(out: &mut impl Write, values: impl IntoIterator<Item = u32>) -> io::Result<()> {
    for value in values {
        write!(out, "{value} ")?;
    }
    Ok(())
}

fn phy_fields(out: &mut impl Write, v: telemetry::UserPhy) -> io::Result<()> {
    emit(
        out,
        [
            v.phy_id,
            v.rssi,
            v.packet_type,
            v.reception,
            v.mcs,
            v.gi,
            u32::from(v.ranging),
            v.stream_bitmap,
            v.bandwidth,
            v.dl_user,
            u32::from(v.content_channel),
            v.nss,
            v.stream_offset,
            u32::from(v.coding.stbc),
            u32::from(v.coding.dcm),
            u32::from(v.coding.ldpc),
        ],
    )?;
    for ru in v.ru {
        emit(out, [ru.kind, ru.start])?;
    }
    emit(out, v.fd_rssi)
}

fn stats_fields(out: &mut impl Write, v: telemetry::UserStats) -> io::Result<()> {
    emit(
        out,
        [
            v.peer,
            v.device,
            v.fcs_ok,
            v.fcs_error,
            v.packet_type,
            v.ast,
        ],
    )?;
    for field in [v.frame_control, v.qos_control, v.ht_control] {
        let value = field.map_or(u64::MAX, u64::from);
        write!(out, "{value} ")?;
    }
    emit(out, v.bitmap)?;
    emit(out, [v.udp, v.tcp, v.other, v.tcp_ack])?;
    emit(out, v.response)?;
    emit(out, [v.tid, v.eosp, v.good_bytes, v.bad_bytes])
}

fn telemetry_vectors(out: &mut impl Write) -> io::Result<()> {
    for seed in 0..256_u32 {
        for (tag, count) in [
            (telemetry::START, 6),
            (telemetry::RSSI, 42),
            (telemetry::TIMING, 28),
            (telemetry::COMMON_PHY, 4),
            (telemetry::USER_PHY, 8),
            (telemetry::USER_STATS, 24),
            (telemetry::USER_STATS_EXT, 8),
        ] {
            let bytes: Vec<u8> = (0..count)
                .flat_map(|i: u32| {
                    seed.wrapping_mul(0x9e37_79b9)
                        .wrapping_add(i.wrapping_mul(0x85eb_ca6b))
                        .to_le_bytes()
                })
                .collect();
            let tlv = Tlv {
                header: 0,
                tag,
                declared: 0,
                user: 0,
                value: &bytes,
            };
            let sample = telemetry::decode(tlv)
                .map_err(error)?
                .ok_or_else(|| error("missing telemetry"))?;
            match sample {
                Sample::Start(v) => {
                    emit(out, [v.phy_id, v.channel, v.frequency])?;
                    write!(out, "{} ", v.timestamp)?;
                }
                Sample::Rssi(v) => emit(out, [v.reception, v.bandwidth, v.combined])?,
                Sample::Timing(v) => {
                    write!(out, "{} ", v.tsft)?;
                    emit(out, [v.duration])?;
                }
                Sample::CommonPhy(v) => emit(out, [v.cp, v.ltf])?,
                Sample::UserPhy(_, v) => phy_fields(out, v)?,
                Sample::UserStats(_, v) => stats_fields(out, v)?,
                Sample::Bitmap(_, v) => emit(out, v)?,
                Sample::LsigA(v) | Sample::LsigB(v) | Sample::HeB1(_, v) => emit(out, [v])?,
                Sample::HeSu(v) | Sample::HeMu(v) | Sample::HeTb(v) | Sample::Usig(v) => {
                    emit(out, v)?;
                }
                Sample::HeB2Mu(_, v) | Sample::HeB2Ofdma(_, v) => emit(out, [v.raw])?,
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

fn mpdu_vectors(out: &mut impl Write) -> io::Result<()> {
    use wireless_ath12k::{
        monitor_mpdu::{self, MsduEnd, Start},
        rx_decap::Format,
    };
    for seed in 0..256_u32 {
        let bytes: Vec<u8> = (0..32_u32)
            .flat_map(|i| {
                seed.wrapping_mul(0x9e37_79b9)
                    .wrapping_add(i.wrapping_mul(0x85eb_ca6b))
                    .to_le_bytes()
            })
            .collect();
        let tlv = |tag| Tlv {
            header: 0,
            tag,
            declared: 0,
            user: 0,
            value: &bytes,
        };
        let start =
            Start::decode(tlv(monitor_mpdu::MPDU_START)).ok_or_else(|| error("missing start"))?;
        let end =
            MsduEnd::decode(tlv(monitor_mpdu::MSDU_END)).ok_or_else(|| error("missing end"))?;
        let format = match end.format {
            Format::Raw => 0,
            Format::NativeWifi => 1,
            Format::EthernetII => 2,
            Format::Ethernet8023 => 3,
        };
        emit(
            out,
            [
                start.phy_ppdu,
                start.peer,
                start.device,
                start.advertised,
                format,
                end.errors,
            ],
        )?;
        writeln!(out)?;
    }
    Ok(())
}

fn header_vectors(out: &mut impl Write) -> io::Result<()> {
    use wireless_ath12k::monitor_mpdu::{MPDU_START, Start};
    for (kind, control) in [
        0x0008_u16, 0x0108, 0x0208, 0x0308, 0x0088, 0x0188, 0x0288, 0x0388, 0x8088, 0x8188, 0x8288,
        0x8388,
    ]
    .into_iter()
    .enumerate()
    {
        for mask in 0..512_u32 {
            let seed = u32::try_from(kind).map_err(error)? * 512 + mask;
            let mut words = core::array::from_fn::<_, 30, _>(|i| {
                seed.wrapping_mul(0x9e37_79b9).wrapping_add(
                    u32::try_from(i)
                        .unwrap_or_default()
                        .wrapping_mul(0x85eb_ca6b),
                )
            });
            words[11] = (words[11] & !511) | mask;
            words[14] = (words[14] & 0xffff_0000) | u32::from(control);
            let bytes: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
            let start = Start::decode(Tlv {
                header: 0,
                tag: MPDU_START,
                declared: 120,
                user: 0,
                value: &bytes,
            })
            .ok_or_else(|| error("missing start"))?;
            let evidence = start
                .header
                .ok_or_else(|| error("missing header evidence"))?;
            emit(
                out,
                [evidence.validity, evidence.routing, evidence.classification],
            )?;
            for byte in evidence.fields {
                write!(out, "{byte:02x}")?;
            }
            write!(out, " ")?;
            if let Some(header) = evidence.data_header() {
                for byte in header.bytes() {
                    write!(out, "{byte:02x}")?;
                }
                writeln!(out)?;
            } else {
                writeln!(out, "none")?;
            }
        }
    }
    Ok(())
}

fn usig_vectors(out: &mut impl Write) -> io::Result<()> {
    for seed in 0..16_384_u32 {
        let first = (seed.wrapping_mul(0x9e37_79b9) & !(7 | (1 << 6)))
            | (seed & 7)
            | (((seed >> 3) & 1) << 6);
        let second =
            (seed.wrapping_mul(0x9e37_79b9).wrapping_add(0x85eb_ca6b) & !3) | ((seed >> 4) & 3);
        let bytes = [first, second].map(u32::to_le_bytes).concat();
        let sample = telemetry::decode(Tlv {
            header: 0,
            tag: telemetry::USIG,
            declared: 8,
            user: 0,
            value: &bytes,
        })
        .map_err(error)?;
        let Some(Sample::Usig(words)) = sample else {
            return Err(error("missing U-SIG"));
        };
        emit(out, wireless_ath12k::monitor_output::usig(words))?;
        writeln!(out)?;
    }
    Ok(())
}

fn eht_vectors(out: &mut impl Write) -> io::Result<()> {
    use wireless_ath12k::monitor_eht::{Aggregate, SignalUser};
    for seed in 0..4096_u32 {
        let bytes: Vec<u8> = (0..5_u32)
            .flat_map(|i| {
                seed.wrapping_mul(0x9e37_79b9)
                    .wrapping_add(i.wrapping_mul(0x85eb_ca6b))
                    .to_le_bytes()
            })
            .collect();
        let usig = match seed % 9 {
            0 => [0, 1],
            1 => [0, 1 | (1 << 9)],
            2 => [0, 2],
            n => [(n - 3) << 3, 0],
        };
        let mut a = Aggregate::default();
        a.append(&bytes).map_err(error)?;
        let s = a
            .decode(usig)
            .map_err(error)?
            .ok_or_else(|| error("EHT layout"))?;
        emit(out, [s.common.known])?;
        emit(out, s.common.data)?;
        let raw = s.user_word.unwrap_or(0);
        emit(
            out,
            [
                raw,
                SignalUser {
                    raw,
                    mu_mimo: false,
                }
                .radiotap(),
                SignalUser { raw, mu_mimo: true }.radiotap(),
            ],
        )?;
        writeln!(out)?;
    }
    Ok(())
}

fn mru_vectors(out: &mut impl Write) -> io::Result<()> {
    use wireless_ath12k::{
        monitor_eht::Allocation,
        monitor_telemetry::{Ru, UserPhy},
    };
    fn packed_ru(phy: UserPhy) -> u64 {
        phy.ru
            .into_iter()
            .enumerate()
            .filter(|(_, r)| r.kind != 15)
            .fold(0, |v, (i, r)| {
                v | (u64::from(r.kind)
                    << (16 * i + 4 * usize::try_from(r.start).unwrap_or_default()))
            })
    }
    for (width, kind, starts) in [(2, 8, &[0, 2][..]), (3, 9, &[0, 1][..]), (4, 10, &[0][..])] {
        for &first in starts {
            for half in 0..width {
                for start in [1, 0] {
                    let mut ru = [Ru { kind: 15, start: 0 }; 4];
                    ru[first..first + width].fill(Ru { kind, start: 0 });
                    ru[first + half] = Ru { kind: 6, start };
                    let mut words = [0; 8];
                    words[0] = (6 << 24) | (2 << 29);
                    words[1] = 4 << 16;
                    for (i, r) in ru.into_iter().enumerate() {
                        words[2] |= r.kind << (16 + 4 * i);
                        words[3] |= r.start << (8 * i);
                    }
                    let bytes = words
                        .into_iter()
                        .flat_map(u32::to_le_bytes)
                        .collect::<Vec<_>>();
                    let Some(Sample::UserPhy(_, phy)) = telemetry::decode(Tlv {
                        header: 0,
                        tag: telemetry::USER_PHY,
                        declared: 32,
                        user: 0,
                        value: &bytes,
                    })
                    .map_err(error)?
                    else {
                        return Err(error("missing RU PHY"));
                    };
                    let allocation =
                        Allocation::from_phy(phy).ok_or_else(|| error("missing MRU"))?;
                    let packed = packed_ru(phy);
                    write!(out, "{packed} ")?;
                    emit(
                        out,
                        [
                            allocation.size,
                            allocation.index.ok_or_else(|| error("missing index"))?,
                        ],
                    )?;
                    writeln!(out)?;
                }
            }
        }
    }

    Ok(())
}

fn he_vectors(out: &mut impl Write) -> io::Result<()> {
    use wireless_ath12k::{
        monitor_he::{self, SignalB},
        monitor_telemetry::{Coding, Common, Ru, Signals, User, UserPhy},
    };
    use wireless_ieee80211::radiotap::Phy;
    for n in 0..4096_u32 {
        let r = n.wrapping_mul(0x9e37_79b9);
        let bw = n % 8;
        let a = ((r & 0x03ff_ffff) & !((1 << 22) | (7 << 15))) | (bw << 15);
        let b = ((r >> 8) & 0xefff) | (1 << 31);
        let raw = (r & 0x7ff) | (1 << 31) | (1 << 20) | (1 << 14) | (1 << 11) | (5 << 15);
        let width = match bw {
            4 | 5 => 2,
            6 | 7 => 3,
            _ => bw,
        };
        let empty = Ru { kind: 15, start: 0 };
        let phy = UserPhy {
            phy_id: 0,
            rssi: 0,
            packet_type: 4,
            reception: 2,
            mcs: 5,
            gi: [0, 0, 2, 3][usize::try_from((a >> 23) & 3).map_err(error)?],
            ranging: false,
            stream_bitmap: 3,
            bandwidth: width,
            dl_user: 0,
            content_channel: false,
            nss: 2,
            stream_offset: 0,
            coding: Coding {
                stbc: false,
                dcm: false,
                ldpc: true,
            },
            ru: [Ru { kind: 5, start: 0 }, empty, empty, empty],
            fd_rssi: [0; 4],
        };
        let common = Common {
            signals: Signals {
                he_mu: Some([a, b]),
                he_b1_20mhz: Some(0x99),
                ..Signals::default()
            },
            ..Common::default()
        };
        let user = User {
            he_b2_ofdma: Some(SignalB {
                raw,
                extension: None,
            }),
            ..User::default()
        };
        let Some(Phy::He { data, mu: Some(mu) }) = monitor_he::metadata(phy, common, &user) else {
            return Err(error("missing HE-MU"));
        };
        emit(out, data.map(u32::from))?;
        emit(
            out,
            [
                u32::from(u16::from_le_bytes([mu[0], mu[1]])),
                u32::from(u16::from_le_bytes([mu[2], mu[3]])),
                u32::from(mu[4]),
            ],
        )?;
        writeln!(out)?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    sources(&mut out)?;
    destinations(&mut out)?;
    status(&mut out)?;
    telemetry_vectors(&mut out)?;
    mpdu_vectors(&mut out)?;
    header_vectors(&mut out)?;
    usig_vectors(&mut out)?;
    eht_vectors(&mut out)?;
    mru_vectors(&mut out)?;
    he_vectors(&mut out)?;
    out.flush()
}
