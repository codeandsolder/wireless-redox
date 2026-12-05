// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::io::{self, Write};
use wireless_ath12k::{
    transport::{BootIdentity, Radio},
    wmi::{Header, Message, MessageId, Tag, Tlv},
    wmi_regulatory::{
        self, ChannelList, Country, Event, Modulation, RuleSet, ScanChannel, Selection,
    },
};
use wireless_ieee80211::channel::{Band, Channel};

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    firmware_pdev: 42,
};
fn error(e: impl core::fmt::Debug) -> String {
    format!("{e:?}")
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for i in 0u16..64 {
        sample(i, &mut output)?;
    }
    for i in 0u32..256 {
        rule(i, &mut output)?;
    }
    Ok(())
}
fn sample(i: u16, output: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let country = Country::new([b'A' + u8::try_from(i % 26)?, b'A' + u8::try_from(i / 26)?])
        .map_err(error)?;
    output.write_all(&wmi_regulatory::current_country(RADIO, country))?;
    for selection in [
        Selection::Alpha2(country),
        Selection::CountryCode(i * 17),
        Selection::Domain(i * 31),
    ] {
        output.write_all(&wmi_regulatory::initial_country(RADIO, selection))?;
    }
    let channels = (1..=14)
        .map(|number| Channel {
            band: Band::Ghz2,
            number,
        })
        .chain(
            (36..=64)
                .step_by(4)
                .chain((100..=144).step_by(4))
                .chain((149..=177).step_by(4))
                .map(|number| Channel {
                    band: Band::Ghz5,
                    number,
                }),
        )
        .chain(
            core::iter::once(2)
                .chain((1..=233).step_by(4))
                .map(|number| Channel {
                    band: Band::Ghz6,
                    number,
                }),
        );
    let mut inventory = Vec::new();
    for (j, channel) in (0u16..).zip(channels) {
        let modulation = [
            Modulation::Legacy,
            Modulation::Ht,
            Modulation::Vht,
            Modulation::He,
        ][usize::from((i + j) % 4)];
        let max_power = i8::try_from(j % 64)? - 16;
        inventory.push(ScanChannel {
            channel,
            modulation,
            passive: (i + j) & 2 != 0,
            radar: (i + j) & 1 != 0,
            max_power,
            reg_power: max_power + 8,
            antenna_gain: u8::try_from(j % 16)?,
        });
    }
    let list = ChannelList::new(RADIO, &inventory).map_err(error)?;
    let mut buffer = vec![0; 1648];
    let mut offset = 0;
    while offset < list.len() {
        let batch = list
            .encode(offset, 24 + 28 * usize::from(1 + i % 64), &mut buffer)
            .map_err(error)?;
        output.write_all(&buffer[..batch.bytes])?;
        offset = batch.next;
    }
    Ok(())
}
fn rule(i: u32, output: &mut impl Write) -> Result<(), Box<dyn std::error::Error>> {
    let mut message = vec![0; 4 + 4 + 312 + 4 + 20];
    message[..4].copy_from_slice(
        &Header {
            id: MessageId::REG_CHAN_LIST_EXT,
            upper: 0,
        }
        .to_wire(),
    );
    let mut fixed = [0; 312];
    fixed[12 * 4] = 1;
    let mut record = [0; 20];
    let value: Vec<u8> = [
        (2400 + i) | ((2440 + i) << 16),
        (20 + i % 16 * 20) | (i << 16) | ((255 - i) << 24),
        0xface_0000 | (i * 37),
        (if i & 1 != 0 { 4 } else { 0 }) | ((65535 - i) << 16),
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    Tlv {
        tag: Tag(937),
        value: &value,
    }
    .write(&mut record)
    .map_err(error)?;
    Tlv {
        tag: Tag(938),
        value: &fixed,
    }
    .write(&mut message[4..])
    .map_err(error)?;
    Tlv {
        tag: Tag::ARRAY_STRUCT,
        value: &record,
    }
    .write(&mut message[320..])
    .map_err(error)?;
    let event = Event::parse(Message::parse(&message).map_err(error)?).map_err(error)?;
    let decoded = event.rules(RuleSet::Ghz2).next().ok_or("missing rule")?;
    for value in [
        u32::from(decoded.start_mhz),
        u32::from(decoded.end_mhz),
        u32::from(decoded.max_bw_mhz),
        u32::from(decoded.power),
        u32::from(decoded.antenna_gain),
        u32::from(decoded.flags),
        decoded.psd_eirp.map_or(u32::MAX, u32::from),
    ] {
        output.write_all(&value.to_le_bytes())?;
    }
    Ok(())
}
