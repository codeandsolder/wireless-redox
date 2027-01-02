// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ap_control::native::companion_vht20,
    radio_profile::BandProfile,
    transport::{BootIdentity, Radio, VifTarget},
    wmi_assoc::{
        Error, Flags, Mcs,
        ap::{Context, negotiate},
    },
    wmi_peer::Target,
    wmi_vdev::{Channel, StartProfile, Streams},
};
use wireless_cfg80211::{
    dispatch::operations::{Peer, StationWme},
    nl80211::uapi as u,
};
use wireless_ieee80211::channel::Band;
use wireless_mac80211::ap::{AccessCategories, power_save::MaxService};

#[path = "support/radio_profile.rs"]
mod fixture;
use fixture::{check, inventory};

const TARGET: Target = Target {
    vif: VifTarget {
        radio: Radio {
            boot: BootIdentity {
                device: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            firmware_pdev: 42,
        },
        vdev: 7,
        incarnation: NonZeroU64::MIN,
    },
    address: [2, 1, 2, 3, 4, 5],
};

const fn context(radio: &BandProfile, mode: u8, streams: Streams) -> Context<'_> {
    let freq = match radio.band() {
        Band::Ghz2 => 2412,
        Band::Ghz5 => 5180,
        Band::Ghz6 => 5955,
        _ => 0,
    };
    Context {
        radio,
        start: StartProfile {
            channel: Channel {
                primary_mhz: freq,
                center_mhz: freq,
                mode,
                flags: 0,
                max_power: 20,
                max_reg_power: 20,
                max_antenna_gain: 0,
            },
            streams,
            he_ops: 0x0012_3456,
            cac_duration_ms: 0,
            regdomain: 0,
            punct_bitmap: u32::MAX,
        },
        pairwise_handshake: true,
        group_handshake: false,
    }
}

fn station(rates: &[u8]) -> Peer<'_> {
    let mask = (1 << u::NL80211_STA_FLAG_WME) | (1 << u::NL80211_STA_FLAG_MFP);
    Peer {
        address: Some(TARGET.address),
        aid: Some(23),
        listen_interval: Some(7),
        capability: Some(0x431),
        rates: Some(rates),
        flags: Some((mask, mask)),
        ..Peer::default()
    }
}

fn ht() -> [u8; 26] {
    let mut bytes = [0; 26];
    bytes[..2].copy_from_slice(&0x0163u16.to_le_bytes());
    bytes[2] = 3 | (5 << 2);
    bytes[3..5].fill(0xff);
    bytes[15] = 1;
    bytes
}

fn vht() -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[..4].copy_from_slice(&0x0380_0064u32.to_le_bytes());
    bytes[4..6].copy_from_slice(&0xfffau16.to_le_bytes());
    bytes[6..8].copy_from_slice(&866u16.to_le_bytes());
    bytes[8..10].copy_from_slice(&0xfffau16.to_le_bytes());
    bytes[10..12].copy_from_slice(&866u16.to_le_bytes());
    bytes
}

fn he() -> [u8; 25] {
    let mut bytes = [0; 25];
    bytes[3] = 0x08; // Max A-MPDU exponent extension 1.
    bytes[6] = 0x0c; // 80 and 160.
    for field in bytes[17..].as_chunks_mut::<2>().0 {
        field.copy_from_slice(&0xfffau16.to_le_bytes());
    }
    bytes
}

#[test]
fn legacy_and_ht_peer_projection_matches_reference_rate_order_and_fields() -> Result<(), String> {
    let caps = inventory(0, true)?;
    let radio = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("low band")?;
    let streams = Streams { tx: 2, rx: 1 };
    let rates = [108, 0x82, 0x84, 11, 22, 12, 108, 127];
    let input = station(&rates);
    let params = check(negotiate(TARGET, context(&radio, 5, streams), input))?;
    let a = params.parameters();
    // Reference DIV_ROUND_UP(bitrate,5) | CCK bit, ordered by band table.
    assert_eq!(a.legacy_rates, &[0x82, 0x84, 0x8b, 0x96, 12, 108]);
    assert_eq!(a.phy_mode, 2);
    assert_eq!((a.aid, a.listen_interval, a.caps), (23, 7, 0x431));
    let bytes = ht();
    let input = Peer {
        ht: Some(&bytes),
        ..input
    };
    let params = check(negotiate(TARGET, context(&radio, 7, streams), input))?;
    let a = params.parameters();
    assert_eq!(a.ht_rates, (0..16).collect::<Vec<_>>());
    assert_eq!(a.nss, 2);
    assert_eq!(a.max_mpdu, 65_535);
    assert_eq!(a.mpdu_density, 4);
    assert_ne!(a.flags.basic & Flags::HT, 0);
    assert_eq!(
        a.flags.basic & (Flags::PTK | Flags::PMF),
        Flags::PTK | Flags::PMF
    );
    Ok(())
}

#[test]
fn vht_and_he_use_directional_common_maps_and_width_limits() -> Result<(), String> {
    let caps = inventory(0, true)?;
    let radio = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("mid band")?;
    let streams = Streams { tx: 4, rx: 3 };
    let rates = [12, 24, 48, 108];
    let ht = ht();
    let vht = vht();
    let he = he();
    let input = Peer {
        ht: Some(&ht),
        vht: Some(&vht),
        he: Some(&he),
        wme: Some(StationWme {
            delivery: check(AccessCategories::new(5))?,
            max_service: MaxService::Two,
        }),
        ..station(&rates)
    };
    let params = check(negotiate(TARGET, context(&radio, 20, streams), input))?;
    let a = params.parameters();
    assert_eq!((a.phy_mode, a.nss), (20, 2));
    assert_eq!(
        a.he.mcs,
        &[Mcs {
            rx: 0xfffa,
            tx: 0xfffa
        }; 2]
    );
    assert_eq!(a.he.operations, 0x0012_3456);
    assert_eq!(a.bw_rxnss_override, 0x8000_0001);
    assert_eq!(a.max_mpdu, (1 << 21) - 1);
    assert_ne!(a.flags.basic & Flags::APSD, 0);
    assert_eq!(a.vht.ok_or("VHT")?.mcs.tx, 0x0100_fffa);
    let params = check(negotiate(
        TARGET,
        context(&radio, 18, streams),
        Peer {
            operating_mode: Some(0x12),
            ..input
        },
    ))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 18);
    assert_eq!(a.he.mcs.len(), 1);
    assert_eq!(a.bw_rxnss_override, 0);
    let params = check(negotiate(TARGET, context(&radio, 10, streams), input))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 10);
    assert_eq!(a.he.mcs, []);
    assert_eq!(a.flags.basic & Flags::HE, 0);
    Ok(())
}

#[test]
fn companion_he20_peer_uses_advertised_vht_and_never_negotiates_a_wider_bss() -> Result<(), String>
{
    let caps = inventory(0, true)?;
    let mut radio = check(BandProfile::new(&caps, Band::Ghz5, false))?.ok_or("5 GHz")?;
    let mut advertised = companion_vht20(&radio).ok_or("AP VHT")?;
    advertised.cap = 0x31e0_0082; // The unchanged wpad fixture's beacon.
    radio.vht = Some(advertised);
    let streams = Streams { tx: 4, rx: 3 };
    let rates = [12, 24, 48, 108];
    let ht = ht();
    let vht = vht();
    let he = he();
    let input = Peer {
        ht: Some(&ht),
        vht: Some(&vht),
        he: Some(&he),
        operating_mode: Some(0x13), // Two RX streams and a wider STA limit.
        ..station(&rates)
    };
    let wide = Flags::BW40 | Flags::BW80 | Flags::BW160;
    let params = check(negotiate(TARGET, context(&radio, 18, streams), input))?;
    let wide_peer = params.parameters();
    assert_eq!(wide_peer.phy_mode, 18);
    assert_ne!(wide_peer.flags.basic & Flags::BW80, 0);
    assert_eq!(wide_peer.flags.basic & Flags::BW160, 0);
    let params = check(negotiate(TARGET, context(&radio, 16, streams), input))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 16);
    assert_eq!(
        a.flags.basic & (Flags::VHT | Flags::HE),
        Flags::VHT | Flags::HE
    );
    assert_eq!(a.flags.basic & wide, 0);
    assert_eq!(a.bw_rxnss_override, 0);
    assert_eq!(
        a.vht.ok_or("VHT")?.mcs,
        Mcs {
            rx: 0xfffe,
            tx: 0x0100_fffe,
        }
    );

    let params = check(negotiate(
        TARGET,
        context(&radio, 16, streams),
        Peer { he: None, ..input },
    ))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 8);
    assert_eq!(a.flags.basic & wide, 0);

    radio.vht = None;
    let params = check(negotiate(TARGET, context(&radio, 16, streams), input))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 16);
    assert!(a.vht.is_none());
    assert_eq!(a.flags.basic & Flags::VHT, 0);
    Ok(())
}

#[test]
fn six_ghz_eht_320_requires_actual_common_width_and_complete_capabilities() -> Result<(), String> {
    let caps = inventory(0, true)?;
    let radio = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("high band")?;
    let streams = Streams { tx: 4, rx: 3 };
    let he = he();
    let mut eht = [0; 20];
    eht[2] = 2;
    eht[11..].fill(0x22);
    let input = Peer {
        he: Some(&he),
        he_6ghz: Some(0x061d),
        eht: Some(&eht),
        ..station(&[])
    };
    let params = check(negotiate(TARGET, context(&radio, 30, streams), input))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 30);
    assert_eq!(
        a.eht.mcs,
        &[Mcs {
            rx: 0x2222,
            tx: 0x2222
        }; 3]
    );
    assert_ne!(a.flags.extended & Flags::BW320, 0);
    assert_eq!(a.he.band_6ghz, 0x061d);
    assert_eq!(a.mpdu_density, 4);
    let params = check(negotiate(TARGET, context(&radio, 28, streams), input))?;
    let a = params.parameters();
    assert_eq!(a.phy_mode, 28);
    assert_eq!(a.eht.mcs.len(), 2);
    assert_eq!(a.flags.extended & Flags::BW320, 0);
    for length in 0..eht.len() {
        assert_eq!(
            negotiate(
                TARGET,
                context(&radio, 30, streams),
                Peer {
                    eht: Some(&eht[..length]),
                    ..input
                }
            )
            .err(),
            Some(Error::Capability)
        );
    }
    for length in 0..he.len() {
        assert_eq!(
            negotiate(
                TARGET,
                context(&radio, 30, streams),
                Peer {
                    he: Some(&he[..length]),
                    ..input
                }
            )
            .err(),
            Some(Error::Capability)
        );
    }
    assert!(
        negotiate(
            TARGET,
            context(&radio, 30, streams),
            Peer {
                he_6ghz: None,
                ..input
            }
        )
        .is_err()
    );
    assert!(
        negotiate(
            TARGET,
            context(&radio, 30, streams),
            Peer {
                address: Some([2; 6]),
                ..input
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn station_capability_dependencies_reject_invalid_associations() -> Result<(), String> {
    let caps = inventory(0, true)?;
    let radio = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("mid band")?;
    let streams = Streams { tx: 4, rx: 3 };
    let he = he();
    let ht = ht();
    let eht = [0; 20];
    let input = station(&[12, 24, 48, 108]);
    for peer in [
        Peer {
            he: Some(&he),
            flags: None,
            ..input
        },
        Peer {
            eht: Some(&eht),
            ..input
        },
        Peer {
            he: Some(&he),
            he_6ghz: Some(0x061d),
            ht: Some(&ht),
            ..input
        },
    ] {
        assert_eq!(
            negotiate(TARGET, context(&radio, 28, streams), peer).err(),
            Some(Error::Capability)
        );
    }
    let params = check(negotiate(
        TARGET,
        context(&radio, 10, streams),
        Peer {
            ht: Some(&ht),
            flags: None,
            ..input
        },
    ))?;
    assert_eq!(params.parameters().ht_rates, []);
    Ok(())
}

#[test]
fn split_native_amsdu_requires_wme_he_and_excludes_eht() {
    use wireless_ath12k::wmi_assoc::Flags;

    let he = Flags {
        wme: true,
        basic: Flags::HE,
        ..Flags::default()
    };
    assert!(he.receive_native_amsdu());
    assert!(!Flags { wme: false, ..he }.receive_native_amsdu());
    assert!(!Flags { basic: 0, ..he }.receive_native_amsdu());
    assert!(
        !Flags {
            extended: Flags::EHT,
            ..he
        }
        .receive_native_amsdu()
    );
}
