// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi_assoc::{
        Association, Crypto, Eht, Error, Flags, He, LinkFlags, MAX_BYTES, Mcs, Mlo, Partner, Vht,
    },
    wmi_peer::Target,
};
const TARGET: Target = Target {
    vif: VifTarget {
        radio: Radio {
            boot: BootIdentity {
                device: NonZeroU64::MIN,
                generation: NonZeroU64::MIN,
            },
            firmware_pdev: 0,
        },
        vdev: 42,
        incarnation: NonZeroU64::MIN,
    },
    address: [2, 1, 2, 3, 4, 5],
};
fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .and_then(|b| b.first_chunk::<4>())
            .copied()
            .ok_or(Error::Buffer)?,
    ))
}
#[test]
fn maximum_command_and_all_array_boundaries() -> Result<(), Error> {
    let rates = [0xa5; 128];
    let mcs = [Mcs {
        rx: 0x1234,
        tx: 0x5678,
    }; 3];
    let partners = core::array::from_fn::<_, 4, _>(|i| Partner {
        vdev: 42,
        hardware_link: u32::try_from(i).unwrap_or_default() + 1,
        flags: LinkFlags::default(),
    });
    let p = Association {
        nss: 8,
        legacy_rates: &rates,
        ht_rates: &rates,
        he: He {
            mcs: &mcs,
            ..He::default()
        },
        eht: Eht {
            mcs: &mcs,
            ..Eht::default()
        },
        vht: Some(Vht {
            rx_max: 10,
            tx_max: 20,
            mcs: Mcs { rx: 30, tx: 40 },
        }),
        mlo: Some(Mlo {
            address: [2, 9, 8, 7, 6, 5],
            flags: LinkFlags::default(),
            peer_id: None,
            ieee_link: 0,
            eml_cap: 0x5049,
            partners: &partners,
        }),
        ..Association::default()
    };
    let mut dst = [0xcc; MAX_BYTES + 1];
    let len = p.write(TARGET, &mut dst)?;
    assert_eq!(len, MAX_BYTES);
    assert_eq!(dst[MAX_BYTES], 0xcc);
    assert_eq!(word(&dst, 0)?, 0x6005);
    assert_eq!(word(&dst, 4)?, 101 << 16 | 0xf4);
    assert_eq!(word(&dst, 252)?, 17 << 16 | 0x80);
    assert_eq!(word(&dst, 384)?, 17 << 16 | 0x80);
    assert_eq!(word(&dst, 516)?, 102 << 16 | 0x14);
    assert_eq!(word(&dst, 520)?, 20);
    assert_eq!(word(&dst, 524)?, 40);
    assert_eq!(word(&dst, 528)?, 10);
    assert_eq!(word(&dst, 532)?, 30);
    assert_eq!(word(&dst, 540)?, 18 << 16 | 0x24);
    assert_eq!(word(&dst, 544)?, 645 << 16 | 0x8);
    assert_eq!(word(&dst, 580)?, 18 << 16 | 0x28);
    assert_eq!(word(&dst, 584)?, 976 << 16 | 0x24);
    assert_eq!(word(&dst, 624)?, 18 << 16 | 0x24);
    assert_eq!(word(&dst, 628)?, 964 << 16 | 0x8);
    assert_eq!(word(&dst, 664)?, 18 << 16 | 0x50);
    assert_eq!(word(&dst, 668)?, 968 << 16 | 0x10);
    Ok(())
}
#[test]
fn authorization_policy_and_zero_padded_rate_arrays() -> Result<(), Error> {
    let mut out = [0xff; MAX_BYTES];
    let base = Flags {
        basic: Flags::AUTH | Flags::PTK | Flags::GTK | Flags::PMF | Flags::HT | Flags::QOS,
        extended: Flags::EHT | Flags::BW320,
        wme: true,
        association: true,
        ..Flags::default()
    };
    let p = Association {
        nss: 1,
        legacy_rates: &[1, 2, 3],
        flags: base,
        ..Association::default()
    };
    let n = p.write(TARGET, &mut out)?;
    assert_eq!(
        word(&out, 28)?,
        Flags::PTK | Flags::GTK | Flags::PMF | Flags::QOS
    );
    assert_eq!(word(&out, 180)?, 3);
    assert_eq!(word(&out, 76)?, 3);
    assert_eq!(&out[256..260], &[1, 2, 3, 0]);
    assert_eq!(out[n], 0xff);
    let p = Association {
        flags: Flags {
            crypto: Crypto::Host,
            safe_mode: true,
            wme: false,
            ..base
        },
        ht_rates: &[0],
        ..p
    };
    p.write(TARGET, &mut out)?;
    assert_eq!(word(&out, 28)?, Flags::AUTH | Flags::PMF);
    assert_eq!(word(&out, 180)?, 0);
    Ok(())
}
#[test]
fn invalid_input_leaves_output_untouched() {
    let mut dst = [0xa5; MAX_BYTES];
    let p = Association {
        nss: 1,
        ..Association::default()
    };
    assert_eq!(p.write(TARGET, &mut dst[..12]), Err(Error::Buffer));
    assert_eq!(
        p.write(
            Target {
                address: [1; 6],
                ..TARGET
            },
            &mut dst
        ),
        Err(Error::Target)
    );
    assert_eq!(
        Association {
            legacy_rates: &[0; 129],
            ..p
        }
        .write(TARGET, &mut dst),
        Err(Error::Capability)
    );
    assert_eq!(
        Association { nss: 0, ..p }.write(TARGET, &mut dst),
        Err(Error::Capability)
    );
    assert_eq!(
        Association {
            flags: Flags {
                basic: 1 << 31,
                ..Flags::default()
            },
            ..p
        }
        .write(TARGET, &mut dst),
        Err(Error::Capability)
    );
    assert_eq!(dst, [0xa5; MAX_BYTES]);
}
