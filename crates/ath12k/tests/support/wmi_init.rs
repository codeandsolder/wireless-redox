// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::{
    ce_hw::Chip,
    htc::Endpoint,
    transport::BootIdentity,
    wmi::{self, Message, MessageId, Tag, Tlv},
    wmi_init::{Decap, MemoryProfile, Plan, Startup},
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

fn tlv(tag: Tag, value: &[u8]) -> Result<Vec<u8>, String> {
    let mut buffer = vec![0; 4 + value.len()];
    check(Tlv { tag, value }.write(&mut buffer))?;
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

fn event(id: MessageId, records: &[Vec<u8>]) -> Vec<u8> {
    let mut out = wmi::Header { id, upper: 0 }.to_wire().to_vec();
    for record in records {
        out.extend_from_slice(record);
    }
    out
}

pub fn plan(boot: BootIdentity, endpoint: Endpoint) -> Result<Plan, String> {
    let mut startup = Startup::new(boot, endpoint);
    let mut fields = [0; 32];
    fields[9] = 4;
    let base = event(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fields)?,
            record(Tag::ARRAY_U32, &[0; 32])?,
        ],
    );
    check(startup.receive(boot, endpoint, check(Message::parse(&base))?))?;
    let mut phy = [0; 59];
    phy[1] = 0x0001_002a;
    phy[4] = 3;
    let ext = event(
        MessageId::SERVICE_READY_EXT,
        &[
            record(Tag::SERVICE_READY_EXT, &[0; 19])?,
            record(Tag::SOC_MAC_PHY_HW_MODE_CAPS, &[1, 0])?,
            tlv(
                Tag::ARRAY_STRUCT,
                &record(Tag::HW_MODE_CAPABILITIES, &[0, 1, 7])?,
            )?,
            tlv(Tag::ARRAY_STRUCT, &record(Tag::MAC_PHY_CAPABILITIES, &phy)?)?,
            record(Tag::SOC_HAL_REG_CAPABILITIES, &[1])?,
            tlv(
                Tag::ARRAY_STRUCT,
                &record(
                    Tag::HAL_REG_CAPABILITIES_EXT,
                    &[0, 0, 0, 0, 0, 0, 2400, 2500, 5000, 7100],
                )?,
            )?,
        ],
    );
    check(startup.receive(boot, endpoint, check(Message::parse(&ext))?))?;
    check(startup.plan(Chip::Qcn6432, MemoryProfile::Low256, Decap::NativeWifi))
}

pub fn ready(endpoint: Endpoint, status: u32) -> Result<Vec<u8>, String> {
    let mut fields = [0; 13];
    fields[6] = 0x4433_2202;
    fields[7] = 0x6655;
    fields[8] = status;
    fields[9] = 4;
    fields[11] = 137;
    let payload = event(MessageId::READY, &[record(Tag::READY, &fields)?]);
    let mut header = check(wireless_ath12k::htc::Header::tx(
        endpoint,
        payload.len() + 8,
        0,
        false,
    ))?;
    header.flags = 2;
    header.control[0] = 8;
    let mut bytes = header.to_wire().to_vec();
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&[1, 4, 0, 0, endpoint.get(), 2, 0, 0]);
    Ok(bytes)
}
