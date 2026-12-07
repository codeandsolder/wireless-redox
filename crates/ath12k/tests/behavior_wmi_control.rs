// SPDX-License-Identifier: GPL-2.0-only
//! Fixed firmware ABI cases independent of the legacy command transcript.
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi_key::{self, Action, Cipher, Command, Kind, Target},
    wmi_vdev::{self, DataFormat, NonTransmitting, Parameter, SetParam, Simple, Up},
};
use wireless_mac80211::{
    rx_fragments::PacketNumber,
    rx_security::{Algorithm, BipAlgorithm},
};

const VIF: VifTarget = VifTarget {
    radio: Radio {
        boot: BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        firmware_pdev: 2,
    },
    vdev: 37,
    incarnation: NonZeroU64::MIN,
};

#[test]
fn vdev_parameter_commands_distinguish_tx_rx_and_rts_disabled() -> Result<(), String> {
    let nss = NonZeroU8::new(8).ok_or("NSS")?;
    for (parameter, id, value) in [
        (Parameter::TxEncap(DataFormat::Raw), 48, [0, 0, 0, 0]),
        (Parameter::TxEncap(DataFormat::NativeWifi), 48, [1, 0, 0, 0]),
        (Parameter::TxEncap(DataFormat::Ethernet), 48, [2, 0, 0, 0]),
        (Parameter::RxDecap(DataFormat::Raw), 91, [0, 0, 0, 0]),
        (Parameter::RxDecap(DataFormat::NativeWifi), 91, [1, 0, 0, 0]),
        (Parameter::RxDecap(DataFormat::Ethernet), 91, [2, 0, 0, 0]),
        (Parameter::SpatialStreams(nss), 34, [8, 0, 0, 0]),
        (Parameter::RtsThreshold(2347), 1, [0x2b, 9, 0, 0]),
        (Parameter::RtsThreshold(u32::MAX), 1, [255; 4]),
    ] {
        let wire = SetParam {
            target: VIF,
            parameter,
        }
        .encode();
        assert_eq!(
            &wire[..16],
            &[8, 0x50, 0, 0, 12, 0, 95, 0, 37, 0, 0, 0, id, 0, 0, 0]
        );
        assert_eq!(&wire[16..], &value);
    }
    for (command, message, tag) in [
        (Simple::Down, 7, 94),
        (Simple::Stop, 6, 93),
        (Simple::Delete, 2, 87),
    ] {
        assert_eq!(
            command.encode(VIF),
            [message, 0x50, 0, 0, 4, 0, tag, 0, 37, 0, 0, 0]
        );
    }
    Ok(())
}

#[test]
fn nontransmitting_bssid_up_has_distinct_transmitter_and_profile() -> Result<(), wmi_vdev::Error> {
    let up = Up {
        target: VIF,
        aid: 2007,
        bssid: [2, 1, 2, 3, 4, 5],
        non_transmitting: Some(NonTransmitting {
            transmitting_bssid: [2, 9, 8, 7, 6, 5],
            profile_index: 7,
            profile_count: 8,
        }),
    };
    assert_eq!(
        up.encode()?,
        [
            5, 0x50, 0, 0, 32, 0, 92, 0, 37, 0, 0, 0, 0xd7, 7, 0, 0, 2, 1, 2, 3, 4, 5, 0, 0, 2, 9,
            8, 7, 6, 5, 0, 0, 7, 0, 0, 0, 8, 0, 0, 0,
        ]
    );
    let normal = Up {
        non_transmitting: None,
        ..up
    }
    .encode()?;
    assert_eq!(&normal[24..], &[0; 16]);
    for bad in [[0; 6], [255; 6]] {
        assert_eq!(
            Up { bssid: bad, ..up }.encode(),
            Err(wmi_vdev::Error::InvalidAddress)
        );
        assert_eq!(
            Up {
                non_transmitting: Some(NonTransmitting {
                    transmitting_bssid: bad,
                    profile_index: 7,
                    profile_count: 8
                }),
                ..up
            }
            .encode(),
            Err(wmi_vdev::Error::InvalidAddress)
        );
    }
    Ok(())
}

#[test]
fn key_cipher_selectors_index_domains_and_exact_material_extents() -> Result<(), wmi_key::Error> {
    let material: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap_or_default());
    // The WMI cipher enum intentionally shares selectors between 128/256-bit
    // variants. Key length differentiates these variants; TKIP alone has MICs.
    for (cipher, selector, length, mic, management) in [
        (Cipher::Data(Algorithm::Tkip), 2, 32, 8, false),
        (Cipher::Data(Algorithm::Ccmp128), 4, 16, 0, false),
        (Cipher::Data(Algorithm::Ccmp256), 4, 32, 0, false),
        (Cipher::Data(Algorithm::Gcmp128), 9, 16, 0, false),
        (Cipher::Data(Algorithm::Gcmp256), 9, 32, 0, false),
        (Cipher::Bip(BipAlgorithm::Cmac128), 7, 16, 0, true),
        (Cipher::Bip(BipAlgorithm::Cmac256), 7, 32, 0, true),
        (Cipher::Bip(BipAlgorithm::Gmac128), 10, 16, 0, true),
        (Cipher::Bip(BipAlgorithm::Gmac256), 10, 32, 0, true),
    ] {
        for (kind, flag, limit) in [(Kind::Pairwise, 0, 2), (Kind::Group, 1, 8)] {
            for index in 0..=8 {
                let target = Target {
                    vdev: 37,
                    peer: [2, 3, 4, 5, 6, 7],
                    index,
                    kind,
                };
                let cmd = Command {
                    target,
                    action: Action::Install {
                        cipher,
                        material: &material[..length],
                        receive_counter: PacketNumber::new(0xffff_ffff_ffff),
                    },
                };
                let mut out = [0xa5; 145];
                if index >= limit || (index >= 4) != management {
                    assert_eq!(cmd.write(&mut out), Err(wmi_key::Error::InvalidTarget));
                    assert_eq!(out, [0xa5; 145]);
                    continue;
                }
                assert_eq!(
                    cmd.write(&mut out[..111 + length]),
                    Err(wmi_key::Error::ShortBuffer)
                );
                assert_eq!(out, [0xa5; 145]);
                let bad = Command {
                    target,
                    action: Action::Install {
                        cipher,
                        material: &material[..length - 1],
                        receive_counter: None,
                    },
                };
                assert_eq!(bad.write(&mut out), Err(wmi_key::Error::InvalidMaterial));
                assert_eq!(out, [0xa5; 145]);
                let n = cmd.write(&mut out)?;
                assert_eq!(n, 112 + length);
                assert_eq!(
                    &out[..32],
                    &[
                        9, 0x50, 0, 0, 100, 0, 96, 0, 37, 0, 0, 0, 2, 3, 4, 5, 6, 7, 0, 0, index,
                        0, 0, 0, flag, 0, 0, 0, selector, 0, 0, 0,
                    ]
                );
                assert_eq!(&out[32..40], &[255, 255, 255, 255, 255, 255, 0, 0]);
                assert_eq!(&out[40..88], &[0; 48]);
                let len = if length == 16 { 16 } else { 32 };
                assert_eq!(
                    &out[88..112],
                    &[
                        len, 0, 0, 0, mic, 0, 0, 0, mic, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, len, 0,
                        17, 0,
                    ]
                );
                assert_eq!(&out[112..n], &material[..length]);
                assert!(out[n..].iter().all(|&b| b == 0xa5));
                // Remove after install in the same reused buffer: no stale
                // cipher, counter, or MIC fields in the transmitted extent.
                assert_eq!(
                    Command {
                        target,
                        action: Action::Remove
                    }
                    .write(&mut out)?,
                    112
                );
                assert_eq!(&out[28..108], &[0; 80]);
                assert_eq!(&out[108..112], &[0, 0, 17, 0]);
            }
        }
    }
    Ok(())
}
