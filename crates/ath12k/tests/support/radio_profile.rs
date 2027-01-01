// SPDX-License-Identifier: GPL-2.0-only
//! Common firmware discovery fixtures for profile tests and C differential.
use core::num::NonZeroU64;
use wireless_ath12k::{
    htc::Endpoint,
    transport::BootIdentity,
    wmi::{Header, Message, MessageId, Tag, Tlv},
    wmi_init::{Capabilities, Startup},
};

pub fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn tlv(tag: Tag, bytes: &[u8]) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0; 4 + bytes.len()];
    check(Tlv { tag, value: bytes }.write(&mut buffer))?;
    Ok(buffer)
}

fn record(tag: Tag, words: &[u32]) -> Result<Vec<u8>, String> {
    tlv(
        tag,
        &words
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

fn message(id: MessageId, records: &[Vec<u8>]) -> Vec<u8> {
    let mut result = Header { id, upper: 0 }.to_wire().to_vec();
    for record in records {
        result.extend_from_slice(record);
    }
    result
}

fn base() -> Result<Vec<u8>, String> {
    let mut fixed = [0; 32];
    fixed[9] = 8;
    let mut services = [0; 32];
    services[2] = 1; // VHT 8
    services[24] = 4; // HE 98
    Ok(message(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fixed)?,
            record(Tag::ARRAY_U32, &services)?,
        ],
    ))
}

fn extension(masks: [u32; 2]) -> Result<Vec<u8>, String> {
    let mut phy = [0; 59];
    phy[0] = 4;
    phy[1] = 0x0080_002a;
    phy[2] = 2;
    phy[4] = 3;
    phy[6] = 40;
    phy[7] = 0x18bf;
    phy[8] = 2;
    phy[10] = 0x1234_abcd;
    phy[12] = 0x50;
    phy[13] = 0x80;
    phy[14] = 320;
    phy[15] = 0x18bf;
    phy[16] = 0x31ff_f88a;
    phy[18] = 0x1122_3344;
    phy[20..22].copy_from_slice(&masks);
    phy[22] = 0x7654_32fe;
    phy[25] = 0x1234_56fe;
    phy[50] = 0x0000_cafe;
    phy[51] = 0x0000_beef;
    phy[58] = 5; // enabled, 1:1 NSS ratio
    let mut unrelated = phy;
    unrelated[0] = 0;
    unrelated[1] = 17;
    unrelated[2] = 0;
    let modes = [
        record(Tag::HW_MODE_CAPABILITIES, &[0, 1, 0])?,
        record(Tag::HW_MODE_CAPABILITIES, &[4, 4, 0])?,
    ]
    .concat();
    let phys = [
        record(Tag::MAC_PHY_CAPABILITIES, &unrelated)?,
        record(Tag::MAC_PHY_CAPABILITIES, &phy)?,
    ]
    .concat();
    let reg = record(
        Tag::HAL_REG_CAPABILITIES_EXT,
        &[2, 100, 200, 1, 2, 3, 2400, 2500, 5000, 7125],
    )?;
    Ok(message(
        MessageId::SERVICE_READY_EXT,
        &[
            record(Tag::SERVICE_READY_EXT, &[0; 19])?,
            record(Tag::SOC_MAC_PHY_HW_MODE_CAPS, &[2, 0])?,
            tlv(Tag::ARRAY_STRUCT, &modes)?,
            tlv(Tag::ARRAY_STRUCT, &phys)?,
            record(Tag::SOC_HAL_REG_CAPABILITIES, &[1])?,
            tlv(Tag::ARRAY_STRUCT, &reg)?,
        ],
    ))
}

fn extension2(kind: u8) -> Result<Vec<u8>, String> {
    let mut phy = [0; 45];
    phy[0] = 4;
    phy[1] = 0x0080_002a;
    phy[2] = 2;
    phy[4] = 0x1234_5678;
    phy[6] = 0xabcd_ef01;
    phy[10] = 0x1234_5602;
    phy[13] = 0x8765_4302;
    phy[37] = 0x1122_3344;
    phy[38] = 0x0022_3344;
    phy[39] = 0x2233_4455;
    phy[40] = 0x0033_4455;
    phy[41] = 0x0044_5566;
    phy[42] = 0x0055_6677;
    let mut unrelated = phy;
    unrelated[0] = 0;
    unrelated[1] = 17;
    unrelated[2] = 0;
    let mut records = record(Tag::MAC_PHY_CAPABILITIES_EXT, &unrelated)?;
    match kind {
        1 => {
            phy[1] ^= 1;
            records.extend(record(Tag::MAC_PHY_CAPABILITIES_EXT, &phy)?);
        }
        2 => {
            records.extend(record(Tag::MAC_PHY_CAPABILITIES_EXT, &phy)?);
            records.extend(record(Tag::MAC_PHY_CAPABILITIES_EXT, &phy)?);
        }
        3 => {}
        _ => records.extend(record(Tag::MAC_PHY_CAPABILITIES_EXT, &phy)?),
    }
    Ok(message(
        MessageId::SERVICE_READY_EXT2,
        &[
            record(Tag::SERVICE_READY_EXT2, &[0; 13])?,
            tlv(Tag::ARRAY_STRUCT, &[])?,
            tlv(Tag::ARRAY_STRUCT, &[])?,
            tlv(Tag::ARRAY_STRUCT, &records)?,
        ],
    ))
}

pub fn inventory(kind: u8, upper_5g: bool) -> Result<Capabilities, String> {
    inventory_with_masks(kind, upper_5g, [0x55, 0xa2])
}

pub fn inventory_with_masks(
    kind: u8,
    upper_5g: bool,
    masks: [u32; 2],
) -> Result<Capabilities, String> {
    let boot = BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let mut startup = Startup::new(boot, endpoint);
    let services = message(
        MessageId::SERVICE_AVAILABLE,
        &[
            record(
                Tag::SERVICE_AVAILABLE,
                &[128, 0, 0, 1 << 28, u32::from(upper_5g) << 23],
            )?,
            record(Tag::ARRAY_U32, &[0, 2])?,
        ],
    );
    for event in [base()?, services, extension(masks)?] {
        check(startup.receive(boot, endpoint, check(Message::parse(&event))?))?;
        assert!(startup.capabilities().is_none());
    }
    let event = extension2(kind)?;
    let result = startup.receive(boot, endpoint, check(Message::parse(&event))?);
    if result.is_err() {
        assert!(startup.capabilities().is_none());
    }
    check(result)?;
    startup
        .capabilities()
        .ok_or_else(|| "missing capability inventory".into())
}
