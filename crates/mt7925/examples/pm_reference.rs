// SPDX-License-Identifier: GPL-2.0-only
//! Emit complete HIF and PM command records for the extracted C oracle.

use core::num::{NonZeroU8, NonZeroU16};
use std::io::{self, Write};
use wireless_mt7925::{
    hif::{self, Interface},
    mcu::Command,
    pm::{self, BssCommand, Mode, Policy, Timing},
};

fn emit(out: &mut impl Write, command: Command, wait: bool, bytes: &[u8]) -> io::Result<()> {
    let Command::Unified { id, .. } = command else {
        return Err(io::Error::other("expected unified command"));
    };
    let len = u16::try_from(bytes.len())
        .map_err(io::Error::other)?
        .to_le_bytes();
    out.write_all(&[id, u8::from(wait), len[0], len[1]])?;
    out.write_all(bytes)
}

fn bss(out: &mut impl Write, bss: u8, request: BssCommand<'_>) -> io::Result<()> {
    let mut bytes = [0; 44];
    let len = request
        .encode(bss, &mut bytes)
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    emit(out, request.command(), true, &bytes[..len])
}

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for interface in [Interface::Sdio, Interface::Usb, Interface::Pcie] {
        for suspend in [false, true] {
            emit(
                &mut out,
                hif::COMMAND,
                false,
                &hif::request(interface, suspend),
            )?;
        }
    }
    for policy in [Policy::FullPower, Policy::AllowDeepSleep] {
        emit(&mut out, pm::CHIP_CONFIG, false, &pm::deep_sleep(policy))?;
    }
    let addresses = [
        [192, 168, 1, 1],
        [10, 0, 0, 42],
        [172, 16, 2, 3],
        [192, 0, 2, 1],
    ];
    for index in 0..4 {
        for mode in [Mode::Awake, Mode::Dynamic] {
            bss(&mut out, index, BssCommand::PowerSave(mode))?;
        }
        for (interval, dtim) in [(1, 1), (100, 2), (65535, 255)] {
            let timing = Timing {
                beacon_interval: NonZeroU16::new(interval)
                    .ok_or_else(|| io::Error::other("interval"))?,
                dtim_period: NonZeroU8::new(dtim).ok_or_else(|| io::Error::other("DTIM"))?,
            };
            bss(&mut out, index, BssCommand::BeaconTiming(timing))?;
            bss(&mut out, index, BssCommand::Disable)?;
            bss(&mut out, index, BssCommand::BeaconTiming(timing))?;
        }
        bss(&mut out, index, BssCommand::Disable)?;
        for count in 0..=addresses.len() {
            bss(&mut out, index, BssCommand::Arp(&addresses[..count]))?;
        }
    }
    out.flush()
}
