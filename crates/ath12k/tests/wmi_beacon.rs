// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU64};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi::{Message, MessageId, Tag},
    wmi_beacon::{Error, Template},
};
use wireless_mac80211::ap::{Aid, BeaconTemplate, Tim};

const TARGET: VifTarget = VifTarget {
    radio: Radio {
        boot: BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        },
        firmware_pdev: 7,
    },
    vdev: 3,
    incarnation: NonZeroU64::MIN,
};

const HEAD: [u8; 39] = [
    0x80, 0, 0, 0, 255, 255, 255, 255, 255, 255, 2, 1, 2, 3, 4, 5, 2, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 1, 97,
];

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

#[test]
fn shared_tim_snapshot_and_offsets_survive_encoding() -> Result<(), String> {
    let tail = [127, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16, 71, 3, 2, 0, 0];
    let frame = check(BeaconTemplate::new(&HEAD, &tail))?;
    let mut tim = Tim::new();
    tim.set(check(Aid::new(47))?, true);
    let mut tim_bytes = [0; 256];
    let tim = check(tim.write(NonZeroU8::new(3).ok_or("period")?, 0, true, &mut tim_bytes))?;
    let template = check(Template::new(TARGET, frame, tim))?;
    let mut output = [0xaa; 256];
    let bytes = check(template.bytes())?;
    assert_eq!(
        template.write(&mut output[..bytes - 1]),
        Err(Error::ShortOutput)
    );
    assert_eq!(output, [0xaa; 256]);
    assert_eq!(check(template.write(&mut output))?, bytes);
    let message = check(Message::parse(&output[..bytes]))?;
    assert_eq!(message.header.id, MessageId::BEACON_TEMPLATE);
    let records: Vec<_> = message.tlvs.iter().collect();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].tag, Tag::BEACON_TEMPLATE);
    let length = check(u32::try_from(HEAD.len() + tim.len() + tail.len()))?;
    assert_eq!(
        check(records[0].words())?.collect::<Vec<_>>(),
        vec![
            3,
            39,
            length,
            0,
            0,
            0,
            check(u32::try_from(39 + tim.len() + 13))?,
            0,
            0,
            0,
            0,
            1,
            0
        ]
    );
    assert_eq!(records[1].tag, Tag::BEACON_PROBE_INFO);
    assert_eq!(records[1].value, [0; 8]);
    assert_eq!(records[2].tag, Tag::ARRAY_BYTE);
    let extent = check(usize::try_from(length))?;
    let data = records[2].value;
    assert_eq!(&data[..39], &HEAD);
    assert_eq!(&data[39..39 + tim.len()], tim);
    assert_eq!(&data[39 + tim.len()..extent], &tail);
    assert!(data[extent..].iter().all(|&byte| byte == 0));
    assert!(output[bytes..].iter().all(|&byte| byte == 0xaa));
    Ok(())
}

#[test]
fn invalid_tim_address_and_csa_are_not_ordinary_updates() -> Result<(), String> {
    let frame = check(BeaconTemplate::new(&HEAD, &[]))?;
    for tim in [
        &[5, 4, 0, 0, 0, 0][..],
        &[5, 4, 3, 3, 0, 0],
        &[5, 5, 0, 3, 0, 0],
        &[5, 4, 0, 3, 252, 0],
        &[5, 3, 0, 3, 0],
    ] {
        assert_eq!(Template::new(TARGET, frame, tim), Err(Error::Template));
    }
    let mut head = HEAD;
    head[10] ^= 2;
    let frame = check(BeaconTemplate::new(&head, &[]))?;
    assert_eq!(
        Template::new(TARGET, frame, &[5, 4, 0, 3, 0, 0]),
        Err(Error::Template)
    );
    for tail in [&[37, 3, 0, 36, 1][..], &[60, 4, 0, 115, 36, 1]] {
        let frame = check(BeaconTemplate::new(&HEAD, tail))?;
        assert_eq!(
            Template::new(TARGET, frame, &[5, 4, 0, 3, 0, 0]),
            Err(Error::Template)
        );
    }
    Ok(())
}

#[test]
fn status_is_unsequenced_and_rejects_malformed_records() -> Result<(), String> {
    use wireless_ath12k::wmi_beacon::Status;
    let message: Vec<u8> = [
        MessageId::BEACON_TX_STATUS.get(),
        (u32::from(Tag::BEACON_TX_STATUS.0) << 16) | 0x08,
        3,
        0x1234,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    assert_eq!(
        check(Status::parse(&message))?,
        Status {
            vdev: 3,
            raw: 0x1234
        }
    );
    assert!(Status::parse(&message[..12]).is_err());
    assert_eq!(Status::parse(&message[..4]), Err(Error::InvalidEvent));
    let mut repeated = message.clone();
    repeated.extend_from_slice(&message[4..]);
    assert_eq!(Status::parse(&repeated), Err(Error::InvalidEvent));
    Ok(())
}
