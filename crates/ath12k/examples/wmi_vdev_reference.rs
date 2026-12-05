// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use std::io::{self, Write};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi_vdev::{
        Channel, Create, DataFormat, Kind, Mbssid, MultiLink, NonTransmitting, Parameter, Partner,
        SetParam, Simple, Start, StartKind, Streams, Subtype, Up,
    },
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for i in 0_u32..528 {
        sample(i, &mut stdout)?;
    }
    Ok(())
}

fn sample(i: u32, stdout: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let mac = [2, 3, 4, 5, 6, 7];
    let mld = [2, 8, 9, 10, 11, 12];
    let ssid: Vec<u8> = (0..32).collect();
    let partners = [0, 1, 2, 3].map(|link| Partner {
        vdev: i % 64,
        hardware_link: link,
        address: mld,
    });
    let mut buffer = [0; 248];
    let flag = |bit| i & bit != 0;
    let small = |modulus| u8::try_from(i % modulus);
    let target = VifTarget {
        radio: Radio {
            boot: BootIdentity {
                device: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            firmware_pdev: 1 + i % 3,
        },
        vdev: i % 64,
        incarnation: NonZeroU64::MIN,
    };
    let mbssid = Mbssid {
        flags: 1 << (i % 5),
        transmitting_vdev: 100 + i,
    };
    write_create(i, target, mbssid, stdout, &mut buffer)?;
    let flags = [
        (1, 7),
        (2, 8),
        (4, 11),
        (8, 12),
        (16, 6),
        (32, 10),
        (64, 16),
        (128, 17),
    ]
    .into_iter()
    .fold(0, |bits, (source, dest)| {
        bits | (u32::from(flag(source)) << dest)
    });
    let start = Start {
        target,
        kind: StartKind::Initial {
            ssid: &ssid[..usize::from(small(33)?)],
            hidden: flag(1),
            pmf: flag(2),
            multi_link: flag(2).then_some(MultiLink {
                association_link: flag(4),
                multicast_link: flag(8),
                link_add: flag(16),
                partners: &partners[..usize::from(small(5)?)],
            }),
        },
        channel: Channel {
            primary_mhz: if flag(1) { 6115 } else { 6095 },
            center_mhz: 6105,
            mode: small(33)?,
            flags,
            max_power: small(64)?,
            max_reg_power: small(32)?,
            max_antenna_gain: small(16)?,
        },
        beacon_interval: 100 + i,
        dtim_period: 1 + i % 3,
        beacon_tx_rate: i % 12,
        streams: Streams {
            tx: small(8)?,
            rx: small(4)?,
        },
        he_ops: i * 7,
        cac_duration_ms: i * 100,
        regdomain: i % 17,
        mbssid,
        punct_bitmap: i * 123,
    };
    let len = start.write(&mut buffer).map_err(|e| format!("{e:?}"))?;
    stdout.write_all(&buffer[..len])?;
    let up = Up {
        target,
        aid: i % 2008,
        bssid: mac,
        non_transmitting: flag(4).then_some(NonTransmitting {
            transmitting_bssid: mld,
            profile_index: i % 4,
            profile_count: 4,
        }),
    };
    stdout.write_all(&up.encode().map_err(|e| format!("{e:?}"))?)?;
    let len = Start {
        kind: StartKind::Restart,
        ..start
    }
    .write(&mut buffer)
    .map_err(|e| format!("{e:?}"))?;
    stdout.write_all(&buffer[..len])?;
    for simple in [Simple::Down, Simple::Stop, Simple::Delete] {
        stdout.write_all(&simple.encode(target))?;
    }
    write_parameters(i, target, stdout)
}

fn write_parameters(
    i: u32,
    target: VifTarget,
    stdout: &mut impl Write,
) -> Result<(), Box<dyn std::error::Error>> {
    let formats = [
        DataFormat::Raw,
        DataFormat::NativeWifi,
        DataFormat::Ethernet,
    ];
    let parameters = [
        Parameter::TxEncap(formats[usize::try_from(i % 3)?]),
        Parameter::RxDecap(formats[usize::try_from((i / 3) % 3)?]),
        Parameter::SpatialStreams(NonZeroU8::new(u8::try_from(1 + i % 8)?).ok_or("NSS")?),
        Parameter::RtsThreshold(if i % 2 == 0 { i * 5 } else { u32::MAX }),
    ];
    for parameter in parameters {
        stdout.write_all(&SetParam { target, parameter }.encode())?;
    }
    Ok(())
}

fn write_create(
    i: u32,
    target: VifTarget,
    mbssid: Mbssid,
    stdout: &mut impl Write,
    buffer: &mut [u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let kinds = [Kind::Ap, Kind::Station, Kind::Ibss, Kind::Monitor];
    let subtypes = [
        Subtype::None,
        Subtype::P2pDevice,
        Subtype::P2pClient,
        Subtype::P2pGo,
        Subtype::ProxyStation,
        Subtype::MeshNon11s,
        Subtype::Mesh11s,
    ];
    let mac = [2, 3, 4, 5, 6, 7];
    let mld = [2, 8, 9, 10, 11, 12];
    let flag = |bit| i & bit != 0;
    let small = |modulus| u8::try_from(i % modulus);
    let create = Create {
        target,
        kind: kinds[usize::from(small(4)?)],
        subtype: subtypes[usize::from(small(7)?)],
        address: mac,
        streams_2g: Streams {
            tx: small(4)?,
            rx: small(8)?,
        },
        streams_5g: Streams {
            tx: small(8)?,
            rx: small(4)?,
        },
        mbssid,
        stats_id: flag(1).then_some(small(48)?),
        mld: flag(2).then_some(mld),
    };
    let len = create.write(buffer).map_err(|e| format!("{e:?}"))?;
    stdout.write_all(&buffer[..len])?;
    Ok(())
}
