// SPDX-License-Identifier: GPL-2.0-only
//! Compare the complete host INIT command against the original C policy.
use std::io::{self, Write};
use wireless_ath12k::{
    ce_hw::Chip,
    wmi::{Header, Message, MessageId, Services, Tag, Tlv},
    wmi_init::{Decap, Init, MemoryProfile, Radio, Resources},
    wmi_startup::{Base, Extension},
};

type Result<T> = core::result::Result<T, Box<dyn std::error::Error>>;

fn check<T, E: core::fmt::Debug>(r: core::result::Result<T, E>) -> Result<T> {
    r.map_err(|error| format!("{error:?}").into())
}

fn tlv(tag: Tag, value: &[u8]) -> Result<Vec<u8>> {
    let mut buffer = vec![0; 4 + value.len()];
    check(Tlv { tag, value }.write(&mut buffer))?;
    Ok(buffer)
}

fn record(tag: Tag, words: &[u32]) -> Result<Vec<u8>> {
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

fn base(chains: u32) -> Result<Base> {
    let mut fixed = [0; 32];
    fixed[9] = chains;
    let bytes = message(
        MessageId::SERVICE_READY,
        &[
            record(Tag::SERVICE_READY, &fixed)?,
            record(Tag::ARRAY_U32, &[0; 32])?,
        ],
    );
    check(Base::parse(
        check(Message::parse(&bytes))?,
        &mut Services::default(),
    ))
}

fn capabilities(flags: u32) -> Result<Services> {
    let mut services = Services::default();
    let mut words = [0; 6];
    words[0] = (flags & 1) << 25;
    words[3] = ((flags >> 1) & 1) << 13;
    words[5] = ((flags >> 2) & 1) << 5;
    let bytes = message(
        MessageId::SERVICE_AVAILABLE,
        &[record(Tag::ARRAY_U32, &words)?],
    );
    check(services.service_available(check(Message::parse(&bytes))?))?;
    Ok(services)
}

fn radio(bands: u32) -> Result<Radio> {
    let mut phy = [0; 59];
    phy[1] = 42;
    phy[4] = bands;
    let bytes = message(
        MessageId::SERVICE_READY_EXT,
        &[
            record(Tag::SERVICE_READY_EXT, &[0; 19])?,
            record(Tag::SOC_MAC_PHY_HW_MODE_CAPS, &[1, 0])?,
            tlv(
                Tag::ARRAY_STRUCT,
                &record(Tag::HW_MODE_CAPABILITIES, &[0, 1, 0])?,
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
    check(Radio::select(&check(Extension::parse(check(
        Message::parse(&bytes),
    )?))?))
}

fn main() -> Result<()> {
    let mut output = io::stdout().lock();
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        for profile in [
            MemoryProfile::Default,
            MemoryProfile::Low512,
            MemoryProfile::Low256,
        ] {
            for decap in [Decap::Raw, Decap::NativeWifi] {
                for chains in 1..=8 {
                    let base = base(chains)?;
                    for flags in 0..8 {
                        let services = capabilities(flags)?;
                        let resources =
                            check(Resources::new(chip, profile, decap, &base, &services))?;
                        for bands in 1..=3 {
                            output.write_all(&Init::new(resources, radio(bands)?).encode())?;
                        }
                    }
                }
            }
        }
    }
    output.flush()?;
    Ok(())
}
