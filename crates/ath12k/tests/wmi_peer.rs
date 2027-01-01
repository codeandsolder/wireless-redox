// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Message,
    wmi_peer::{Address, Command, Error, Event, Kind, Target},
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

#[test]
fn host_receive_hashing_uses_local_mac_zero() -> Result<(), Error> {
    let command = Command::default_routing(TARGET)?;
    assert_eq!(
        command.bytes(),
        &[
            4, 0x60, 0, 0, 20, 0, 100, 0, 42, 0, 0, 0, 2, 1, 2, 3, 4, 5, 0, 0, 19, 0, 0, 0, 3, 0,
            0, 0,
        ]
    );
    Ok(())
}

#[test]
fn create_delete_padding_and_mlo_array() -> Result<(), Error> {
    for enabled in [false, true] {
        let create = Command::create(TARGET, Kind::Tdls, enabled)?;
        assert_eq!(
            create.bytes(),
            &[
                1,
                0x60,
                0,
                0,
                16,
                0,
                97,
                0,
                42,
                0,
                0,
                0,
                2,
                1,
                2,
                3,
                4,
                5,
                0,
                0,
                2,
                0,
                0,
                0,
                8,
                0,
                18,
                0,
                4,
                0,
                0xd5,
                3,
                u8::from(enabled),
                0,
                0,
                0
            ]
        );
    }
    assert_eq!(
        Command::delete(TARGET)?.bytes(),
        &[
            2, 0x60, 0, 0, 12, 0, 98, 0, 42, 0, 0, 0, 2, 1, 2, 3, 4, 5, 0, 0
        ]
    );
    for bad in [
        Target {
            address: [0; 6],
            ..TARGET
        },
        Target {
            address: [1; 6],
            ..TARGET
        },
        Target {
            vif: VifTarget {
                vdev: 256,
                ..TARGET.vif
            },
            ..TARGET
        },
    ] {
        assert_eq!(
            Command::create(bad, Kind::Bss, true),
            Err(Error::InvalidTarget)
        );
        assert_eq!(Command::delete(bad), Err(Error::InvalidTarget));
        assert_eq!(Command::default_routing(bad), Err(Error::InvalidTarget));
    }
    Ok(())
}

fn decode(wire: &[u8]) -> Result<Event, Error> {
    Event::parse(Message::parse(wire).map_err(|_| Error::InvalidEvent)?)
}

#[test]
fn completions_require_one_valid_fixed_record() {
    let mut assoc = [
        6, 0x60, 0, 0, 12, 0, 0xb2, 1, 42, 0, 0, 0, 2, 1, 2, 3, 4, 5, 0, 0,
    ];
    let address = Address {
        vdev: 42,
        peer: TARGET.address,
    };
    assert_eq!(decode(&assoc), Ok(Event::Associated(address)));
    let mut delete = assoc;
    delete[0] = 7;
    delete[6] = 0xc3;
    assert_eq!(decode(&delete), Ok(Event::Deleted(address)));
    assert_eq!(decode(&delete[..4]), Err(Error::MissingEvent));
    let mut duplicate = delete.to_vec();
    duplicate.extend_from_slice(&delete[4..]);
    assert_eq!(decode(&duplicate), Err(Error::DuplicateEvent));
    let mut extension = delete.to_vec();
    extension.extend_from_slice(&[4, 0, 0xff, 0xff, 0, 0, 0, 0]);
    assert_eq!(decode(&extension), Ok(Event::Deleted(address)));
    assoc[12] = 1;
    assert_eq!(decode(&assoc), Err(Error::InvalidEvent));
    assoc[12] = 2;
    assoc[9] = 1;
    assert_eq!(decode(&assoc), Err(Error::InvalidEvent));
    assert_eq!(decode(&delete[..19]), Err(Error::InvalidEvent));
}
