// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    htc::Endpoint,
    transport::BootIdentity,
    wmi::{Message, MessageId, Services, Tag, Tlv},
    wmi_startup::{
        self, Base, Discovery, DiscoveryEvent, EhtPhy, Error, Extension, Extension2, Mode, Phase,
        Phy, Regulatory, UnifiedReady,
    },
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn record(tag: Tag, words: &[u32]) -> Result<Vec<u8>, String> {
    let value: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    tlv(tag, &value)
}

fn tlv(tag: Tag, value: &[u8]) -> Result<Vec<u8>, String> {
    let length = u16::try_from(value.len()).map_err(|error| error.to_string())?;
    let mut buffer = Vec::new();
    buffer.extend(length.to_le_bytes());
    buffer.extend(tag.0.to_le_bytes());
    buffer.extend(value);
    Ok(buffer)
}

fn message(id: MessageId, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = id.get().to_le_bytes().to_vec();
    for record in records {
        out.extend_from_slice(record);
    }
    out
}

fn base() -> Result<Vec<u8>, String> {
    let fields: Vec<u32> = (100..132).collect();
    let mut bitmap = [0; 32];
    bitmap[5] = 4;
    Ok(message(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fields)?,
            record(Tag::ARRAY_U32, &bitmap)?,
        ],
    ))
}

fn extension(mode_count: u32, phy_tag: Tag) -> Result<Vec<u8>, String> {
    let mut phy = [0; 59];
    phy[1] = 0xabcd_002a;
    phy[4] = 3;
    phy[6] = 80;
    phy[12] = 3;
    phy[13] = 1;
    phy[14] = 320;
    phy[20] = 15;
    phy[21] = 7;
    let mode = record(Tag::HW_MODE_CAPABILITIES, &[0, 1, 7])?;
    let phy = record(phy_tag, &phy)?;
    let regulatory = record(
        Tag::HAL_REG_CAPABILITIES_EXT,
        &[0, 100, 200, 1, 2, 3, 2400, 2500, 5000, 7100],
    )?;
    Ok(message(
        MessageId::SERVICE_READY_EXT,
        &[
            record(Tag::SERVICE_READY_EXT, &[0; 19])?,
            record(Tag::SOC_MAC_PHY_HW_MODE_CAPS, &[mode_count, 2])?,
            tlv(Tag::ARRAY_STRUCT, &mode)?,
            tlv(Tag::ARRAY_STRUCT, &phy)?,
            record(Tag::SOC_HAL_REG_CAPABILITIES, &[1])?,
            tlv(Tag::ARRAY_STRUCT, &regulatory)?,
            tlv(Tag::ARRAY_STRUCT, &[])?,
        ],
    ))
}

fn extension2() -> Result<Vec<u8>, String> {
    let mut fields = [0; 13];
    fields[7] = 0x1234_567a;
    let mut phy = [0; 45];
    phy[1] = 0xabcd_002a;
    phy[43] = 0x1234;
    phy[44] = 0x5678;
    Ok(message(
        MessageId::SERVICE_READY_EXT2,
        &[
            record(Tag::SERVICE_READY_EXT2, &fields)?,
            tlv(Tag::ARRAY_STRUCT, &[])?,
            tlv(Tag::ARRAY_STRUCT, &[])?,
            tlv(
                Tag::ARRAY_STRUCT,
                &record(Tag::MAC_PHY_CAPABILITIES_EXT, &phy)?,
            )?,
        ],
    ))
}

fn advertise_ext2() -> Result<Vec<u8>, String> {
    // Offset 128, bit 92 in that segment is service 220.
    Ok(message(
        MessageId::SERVICE_AVAILABLE,
        &[record(Tag::SERVICE_AVAILABLE, &[128, 0, 0, 1 << 28, 0])?],
    ))
}

#[test]
fn full_discovery_waits_for_advertised_ext2_and_preserves_phy_records() -> Result<(), String> {
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let mut discovery = Discovery::new(BOOT, endpoint);
    let ext = extension(1, Tag::MAC_PHY_CAPABILITIES)?;
    assert_eq!(
        discovery.receive(BOOT, endpoint, check(Message::parse(&ext))?),
        Err(Error::Order)
    );
    let avail = advertise_ext2()?;
    assert_eq!(
        check(discovery.receive(BOOT, endpoint, check(Message::parse(&avail))?))?,
        DiscoveryEvent::Services
    );
    let base = base()?;
    let DiscoveryEvent::Base(base) =
        check(discovery.receive(BOOT, endpoint, check(Message::parse(&base))?))?
    else {
        return Err("wrong base event".into());
    };
    assert_eq!(base.build, 100);
    assert_eq!(base.abi.namespace, [103, 104, 105, 106]);
    assert_eq!(base.num_msdu_desc, 131);
    assert!(discovery.services().contains(22));
    assert!(discovery.services().contains(wmi_startup::EXT2_SERVICE));
    assert_eq!(discovery.phase(), Phase::Extension);
    let DiscoveryEvent::Extension(ext) =
        check(discovery.receive(BOOT, endpoint, check(Message::parse(&ext))?))?
    else {
        return Err("wrong extension".into());
    };
    assert_eq!(ext.chainmask_tables, 2);
    assert_eq!(
        check(Mode::parse(ext.modes.iter().next().ok_or("mode")?))?,
        Mode {
            id: 0,
            phy_map: 1,
            config_type: 7
        }
    );
    let phy = check(Phy::parse(ext.phys.iter().next().ok_or("phy")?))?;
    assert_eq!(
        (phy.pdev, phy.hw_link, phy.max_bw_5g, phy.tx_chain_5g),
        (42, 0xabcd, 320, 15)
    );
    let reg = check(Regulatory::parse(
        ext.regulatory.iter().next().ok_or("reg")?,
    ))?;
    assert_eq!(reg.range_5g, [5000, 7100]);
    assert_eq!(discovery.phase(), Phase::Extension2);
    let ext2 = extension2()?;
    let DiscoveryEvent::Extension2(ext2) =
        check(discovery.receive(BOOT, endpoint, check(Message::parse(&ext2))?))?
    else {
        return Err("wrong extension2".into());
    };
    assert_eq!(ext2.peer_metadata_version(), 2);
    let phy = check(EhtPhy::parse(
        ext2.phys.ok_or("phy table")?.iter().next().ok_or("phy")?,
    ))?;
    assert_eq!(
        (phy.pdev, phy.hw_link, phy.eml, phy.mld),
        (42, 0xabcd, 0x1234, 0x5678)
    );
    assert_eq!(discovery.phase(), Phase::Complete);
    discovery.close();
    assert_eq!(discovery.phase(), Phase::Closed);
    Ok(())
}

#[test]
fn malformed_discovery_is_transactional_and_never_waives_extension() -> Result<(), String> {
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let other = Endpoint::new(2).ok_or("other")?;
    let stale = BootIdentity {
        generation: BOOT.generation.saturating_add(1),
        ..BOOT
    };
    let mut discovery = Discovery::new(BOOT, endpoint);
    let base = base()?;
    let base_message = check(Message::parse(&base))?;
    assert_eq!(
        discovery.receive(stale, endpoint, base_message),
        Err(Error::WrongBoot)
    );
    assert_eq!(
        discovery.receive(BOOT, other, base_message),
        Err(Error::WrongEndpoint)
    );
    let short = message(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &[0; 31])?,
            record(Tag::ARRAY_U32, &[15; 32])?,
        ],
    );
    assert_eq!(
        discovery.receive(BOOT, endpoint, check(Message::parse(&short))?),
        Err(Error::Short(Tag::SERVICE_READY))
    );
    assert_eq!(discovery.services(), &Services::default());
    check(discovery.receive(BOOT, endpoint, base_message))?;
    let incorrect_count = extension(2, Tag::MAC_PHY_CAPABILITIES)?;
    assert_eq!(
        discovery.receive(BOOT, endpoint, check(Message::parse(&incorrect_count))?),
        Err(Error::Count(Tag::HW_MODE_CAPABILITIES))
    );
    let wrong_tag = extension(1, Tag::HW_MODE_CAPABILITIES)?;
    assert!(matches!(
        discovery.receive(BOOT, endpoint, check(Message::parse(&wrong_tag))?),
        Err(Error::ArrayTag { .. })
    ));
    assert_eq!(discovery.phase(), Phase::Extension);
    let ext = extension(1, Tag::MAC_PHY_CAPABILITIES)?;
    check(discovery.receive(BOOT, endpoint, check(Message::parse(&ext))?))?;
    assert_eq!(discovery.phase(), Phase::Complete);
    let avail = advertise_ext2()?;
    assert_eq!(
        discovery.receive(BOOT, endpoint, check(Message::parse(&avail))?),
        Err(Error::Order)
    );
    assert!(!discovery.services().contains(wmi_startup::EXT2_SERVICE));
    Ok(())
}

#[test]
fn unified_ready_reports_status_and_checked_mac_records() -> Result<(), String> {
    let mut fields = [0; 15];
    fields[6] = 0x3322_1102;
    fields[7] = 0x5544;
    fields[9] = 8;
    fields[10] = 2;
    fields[11] = 512;
    fields[12] = 16;
    fields[13] = 2048;
    fields[14] = 0xfedc_ba98;
    let addresses = record(
        Tag::ARRAY_FIXED_STRUCT,
        &[0x3322_1102, 0x5544, 0x3322_1102, 0x6644],
    )?;
    let bytes = message(
        MessageId::READY,
        &[record(Tag::READY, &fields)?, addresses.clone()],
    );
    let ready = check(check(UnifiedReady::parse(check(Message::parse(&bytes))?))?.accepted())?;
    assert_eq!(ready.mac, [2, 0x11, 0x22, 0x33, 0x44, 0x55]);
    assert_eq!(
        ready.extra_macs().collect::<Vec<_>>(),
        [
            [2, 0x11, 0x22, 0x33, 0x44, 0x55],
            [2, 0x11, 0x22, 0x33, 0x44, 0x66]
        ]
    );
    assert_eq!(
        (ready.max_ast_index, ready.pktlog_checksum),
        (Some(2048), Some(0xfedc_ba98))
    );
    fields[8] = 23;
    let failed = message(
        MessageId::READY,
        &[record(Tag::READY, &fields[..13])?, addresses],
    );
    let ready = check(UnifiedReady::parse(check(Message::parse(&failed))?))?;
    assert_eq!(ready.accepted(), Err(Error::Rejected(23)));
    assert_eq!(ready.max_ast_index, None);
    let missing = message(MessageId::READY, &[record(Tag::READY, &fields)?]);
    assert_eq!(
        UnifiedReady::parse(check(Message::parse(&missing))?),
        Err(Error::Missing(Tag::ARRAY_FIXED_STRUCT))
    );
    Ok(())
}

#[test]
fn mandatory_startup_records_reject_short_prefixes_and_allow_extensions() -> Result<(), String> {
    // These are reference firmware record lengths in bytes, not sizes
    // derived from the Rust decoder. Keep the remaining TLVs valid to
    // isolate the mandatory prefix rather than framing errors.
    for (wire, tag, minimum) in [
        (base()?, Tag::SERVICE_READY, 128),
        (
            extension(1, Tag::MAC_PHY_CAPABILITIES)?,
            Tag::SERVICE_READY_EXT,
            76,
        ),
        (extension2()?, Tag::SERVICE_READY_EXT2, 52),
    ] {
        for length in [0, minimum - 4, minimum - 1, minimum, minimum + 4] {
            let mut value = wire[8..8 + minimum].to_vec();
            value.resize(length, 0x5a);
            let mut input = wire[..4].to_vec();
            input.extend(tlv(tag, &value)?);
            input.extend(&wire[8 + minimum..]);
            let message = check(Message::parse(&input))?;
            let result = match tag {
                Tag::SERVICE_READY => Base::parse(message, &mut Services::default()).map(|_| ()),
                Tag::SERVICE_READY_EXT => Extension::parse(message).map(|_| ()),
                Tag::SERVICE_READY_EXT2 => Extension2::parse(message).map(|_| ()),
                _ => return Err("unexpected startup record".into()),
            };
            assert_eq!(
                result,
                if length < minimum {
                    Err(Error::Short(tag))
                } else {
                    Ok(())
                },
                "{tag:?}, {length} bytes"
            );
        }
    }
    Ok(())
}

#[test]
fn init_resources_and_band_mapping_match_the_wave7_profiles() -> Result<(), String> {
    use wireless_ath12k::{
        rx_wire::MetadataVersion,
        wmi_init::{Decap, Init, MemoryProfile, Radio, Resources},
    };

    let ext = extension(1, Tag::MAC_PHY_CAPABILITIES)?;
    let ext = check(Extension::parse(check(Message::parse(&ext))?))?;
    let radio = check(Radio::select(&ext))?;
    assert_eq!(
        (radio.mode(), radio.phy(), radio.pdev(), radio.hw_link()),
        (0, 0, 42, 0xabcd)
    );
    assert_eq!(radio.frequency(), [2400, 7100]);

    let base = base()?;
    let mut services = Services::default();
    let mut base = check(Base::parse(check(Message::parse(&base))?, &mut services))?;
    base.num_rf_chains = 4;
    base.num_mem_reqs = 0;
    let avail = message(
        MessageId::SERVICE_AVAILABLE,
        &[record(
            Tag::ARRAY_U32,
            &[1 << 25, 0, 0, 1 << 13, 0, 1 << 5],
        )?],
    );
    check(services.service_available(check(Message::parse(&avail))?))?;
    let resources = check(Resources::new(
        MemoryProfile::Low256,
        Decap::NativeWifi,
        &base,
        &services,
    ))?;
    assert_eq!(
        (resources.vdevs(), resources.peers(), resources.metadata()),
        (9, 137, MetadataVersion::V1B)
    );
    let bytes = Init::new(resources, radio).encode();
    let init = check(Message::parse(&bytes))?;
    assert_eq!(init.header.id, MessageId::INIT);
    let mut tlvs = init.tlvs.iter();
    let fixed = tlvs.next().ok_or("INIT")?;
    assert_eq!(fixed.tag, Tag::INIT);
    assert_eq!(fixed.value, &[0; 28]);
    let cfg = tlvs.next().ok_or("resource config")?;
    assert_eq!(cfg.tag, Tag::RESOURCE_CONFIG);
    let words: Vec<_> = check(cfg.words())?.collect();
    assert_eq!(words.len(), 72);
    assert_eq!(&words[..9], &[9, 137, 4, 4, 2, 0, 16, 15, 15]);
    assert_eq!(words[67], 0x0044_0230);
    assert_eq!(words[68], 0x1010);
    assert_eq!(
        tlvs.next(),
        Some(Tlv {
            tag: Tag::ARRAY_STRUCT,
            value: &[]
        })
    );
    let mode = tlvs.next().ok_or("hardware mode")?;
    assert_eq!(mode.tag, Tag::PDEV_SET_HW_MODE);
    assert!(check(mode.words())?.eq([0, 0, 1]));
    let bands = check(tlvs.next().ok_or("bands")?.nested())?;
    let band = bands.iter().next().ok_or("band")?;
    assert_eq!(band.tag, Tag::PDEV_BAND_TO_MAC);
    assert!(check(band.words())?.eq([42, 2400, 7100]));
    assert_eq!(tlvs.next(), None);
    Ok(())
}

#[test]
fn init_does_not_invent_memory_or_chain_configuration() -> Result<(), String> {
    use wireless_ath12k::wmi_init::{Decap, Error, MemoryProfile, Resources};

    let base = base()?;
    let mut services = Services::default();
    let mut base = check(Base::parse(check(Message::parse(&base))?, &mut services))?;
    assert_eq!(
        Resources::new(MemoryProfile::Default, Decap::Raw, &base, &services),
        Err(Error::HostMemoryRequired(118))
    );
    base.num_mem_reqs = 0;
    for chains in [0, 9, u32::MAX] {
        base.num_rf_chains = chains;
        assert_eq!(
            Resources::new(MemoryProfile::Default, Decap::Raw, &base, &services),
            Err(Error::InvalidChains)
        );
    }
    assert_eq!(
        MemoryProfile::from_mode(3),
        Err(Error::UnsupportedMemoryMode(3))
    );
    base.num_rf_chains = 2;
    let resources = check(Resources::new(
        MemoryProfile::Default,
        Decap::Raw,
        &base,
        &services,
    ))?;
    assert_eq!((resources.vdevs(), resources.peers()), (17, 273));
    Ok(())
}

#[test]
fn initialization_plan_requires_every_advertised_discovery_event() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        wmi_init::{Decap, Error as InitError, MemoryProfile, Startup},
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let mut startup = Startup::new(BOOT, endpoint);
    let initial =
        |startup: &Startup| startup.plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi);
    assert_eq!(initial(&startup), Err(InitError::DiscoveryIncomplete));
    let mut fields = [0; 32];
    fields[9] = 4;
    let bytes = message(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fields)?,
            record(Tag::ARRAY_U32, &[0; 32])?,
        ],
    );
    for event in [
        bytes,
        advertise_ext2()?,
        extension(1, Tag::MAC_PHY_CAPABILITIES)?,
    ] {
        check(startup.receive(BOOT, endpoint, check(Message::parse(&event))?))?;
        assert_eq!(initial(&startup), Err(InitError::DiscoveryIncomplete));
    }
    let ext2 = extension2()?;
    check(startup.receive(BOOT, endpoint, check(Message::parse(&ext2))?))?;
    let plan = check(initial(&startup))?;
    assert_eq!(plan.resources().peers(), 137);
    assert_eq!(plan.radio().pdev(), 42);
    assert_eq!(plan.endpoint(), endpoint);
    Ok(())
}

fn monitor_radio() -> Result<wireless_ath12k::wmi_init::Radio, String> {
    let ext = extension(1, Tag::MAC_PHY_CAPABILITIES)?;
    let ext = check(Extension::parse(check(Message::parse(&ext))?))?;
    check(wireless_ath12k::wmi_init::Radio::select(&ext))
}

#[test]
fn selected_radio_preserves_band_limits() -> Result<(), String> {
    use wireless_ath12k::wmi_vdev::Streams;
    use wireless_ieee80211::channel::Band;
    let radio = monitor_radio()?;
    let low = radio.band(Band::Ghz2).ok_or("2.4 GHz")?;
    let mid = radio.band(Band::Ghz5).ok_or("5 GHz")?;
    let high = radio.band(Band::Ghz6).ok_or("6 GHz")?;
    assert_eq!(low.range, [2400, 2500]);
    assert_eq!(mid.range, [5000, 5924]);
    assert_eq!(high.range, [5925, 7100]);
    assert_eq!(radio.domain(), 100);
    assert_eq!(low.max_bw, 80);
    assert_eq!(mid.max_bw, 320);
    assert_eq!(low.streams(), Some(Streams { tx: 2, rx: 1 }));
    assert_eq!(high.streams(), Some(Streams { tx: 4, rx: 3 }));
    assert!(!mid.contains(3000));
    assert_eq!(radio.band(Band::Ghz60), None);
    Ok(())
}

const fn monitor_request() -> wireless_ath12k::monitor_channel::Request {
    use wireless_ath12k::monitor_channel::Request;
    use wireless_ieee80211::channel::{Band, Channel};
    Request {
        primary: Channel {
            band: Band::Ghz2,
            number: 1,
        },
        center_mhz: 2412,
        width_mhz: 20,
        max_power: 24,
        max_reg_power: 18,
        max_antenna_gain: 6,
        passive: true,
        radar: true,
    }
}

#[test]
fn monitor_channel_modes_and_stream_counts() -> Result<(), String> {
    use wireless_ath12k::{monitor_channel::Request, wmi_vdev::Streams};
    use wireless_ieee80211::channel::{Band, Channel};
    let radio = monitor_radio()?;
    let request = monitor_request();
    for (band, number, width, center, mode, streams) in [
        (Band::Ghz2, 1, 20, 2412, 31, Streams { tx: 2, rx: 1 }),
        (Band::Ghz2, 1, 40, 2422, 32, Streams { tx: 2, rx: 1 }),
        (Band::Ghz5, 36, 20, 5180, 24, Streams { tx: 4, rx: 3 }),
        (Band::Ghz5, 36, 40, 5190, 25, Streams { tx: 4, rx: 3 }),
        (Band::Ghz5, 36, 80, 5210, 26, Streams { tx: 4, rx: 3 }),
        (Band::Ghz5, 36, 160, 5250, 28, Streams { tx: 4, rx: 3 }),
        (Band::Ghz6, 1, 20, 5955, 24, Streams { tx: 4, rx: 3 }),
        (Band::Ghz6, 1, 40, 5965, 25, Streams { tx: 4, rx: 3 }),
        (Band::Ghz6, 1, 80, 5985, 26, Streams { tx: 4, rx: 3 }),
        (Band::Ghz6, 1, 160, 6025, 28, Streams { tx: 4, rx: 3 }),
        (Band::Ghz6, 1, 320, 6105, 30, Streams { tx: 4, rx: 3 }),
    ] {
        let request = Request {
            primary: Channel { band, number },
            center_mhz: center,
            width_mhz: width,
            ..request
        };
        let tuning = check(request.tuning(radio))?;
        let channel = tuning.profile.channel;
        assert_eq!(channel.mode, mode);
        assert_eq!(channel.center_mhz, center);
        assert_eq!(
            channel.primary_mhz,
            request.primary.frequency_khz().ok_or("frequency")? / 1000
        );
        assert_eq!(channel.flags, (1 << 7) | (1 << 10));
        assert_eq!(channel.max_power, 18);
        assert_eq!(channel.max_reg_power, 18);
        assert_eq!(channel.max_antenna_gain, 6);
        assert_eq!(tuning.profile.streams, streams);
        assert_eq!(tuning.nss.get(), streams.tx);
        assert_eq!(tuning.profile.punct_bitmap, u32::MAX);
    }
    Ok(())
}

#[test]
fn monitor_channel_rejects_invalid_geometry_and_power() -> Result<(), String> {
    use wireless_ath12k::monitor_channel::{Error as ChannelError, Request};
    use wireless_ieee80211::channel::{Band, Channel};
    let radio = monitor_radio()?;
    let request = monitor_request();
    for bad in [
        Request {
            width_mhz: 80,
            ..request
        },
        Request {
            center_mhz: 2417,
            ..request
        },
        Request {
            primary: Channel {
                band: Band::Ghz5,
                number: 36,
            },
            center_mhz: 5330,
            width_mhz: 320,
            ..request
        },
        Request {
            primary: Channel {
                band: Band::Ghz60,
                number: 1,
            },
            ..request
        },
    ] {
        assert!(bad.tuning(radio).is_err());
    }
    let too_wide = Request {
        primary: Channel {
            band: Band::Ghz6,
            number: 209,
        },
        center_mhz: 7065,
        width_mhz: 160,
        ..request
    };
    assert_eq!(too_wide.tuning(radio), Err(ChannelError::HardwareRange));
    assert_eq!(
        Request {
            max_power: -5,
            ..request
        }
        .tuning(radio)
        .map(|tuning| tuning.profile.channel.max_power),
        Ok(251)
    );
    assert_eq!(
        Request {
            max_reg_power: 128,
            ..request
        }
        .tuning(radio),
        Err(ChannelError::Power)
    );
    assert_eq!(
        Request {
            max_antenna_gain: -1,
            ..request
        }
        .tuning(radio),
        Err(ChannelError::Power)
    );
    Ok(())
}
