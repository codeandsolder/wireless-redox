// SPDX-License-Identifier: GPL-2.0-only
//! Emit complete HIF, power, EDCA and RX filter records for the extracted C oracle.

use core::num::{NonZeroU8, NonZeroU16};
use std::io::{self, Write};
use wireless_mt7925::{
    edca::{self, Params, Queues},
    filter::{self, Receive, Request},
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
    for index in 0..4 {
        for value in 0..=u16::MAX {
            let queues = Queues {
                best_effort: Params {
                    aifs: value.to_le_bytes()[0],
                    cw_min: value,
                    cw_max: u16::MAX,
                    txop: value,
                },
                background: Params {
                    aifs: 7,
                    cw_min: 1,
                    cw_max: value,
                    txop: u16::MAX - value,
                },
                video: Params {
                    aifs: 3,
                    cw_min: 7,
                    cw_max: 15,
                    txop: 94,
                },
                voice: Params {
                    aifs: 2,
                    cw_min: 3,
                    cw_max: 7,
                    txop: 47,
                },
            };
            let bytes = queues
                .encode(index)
                .map_err(|error| io::Error::other(format!("{error:?}")))?;
            emit(&mut out, edca::COMMAND, true, &bytes)?;
        }
    }
    for flags in 0..8 {
        let receive = Receive {
            failed_fcs: flags & 1 != 0,
            control: flags & 2 != 0,
            other_bss: flags & 4 != 0,
        };
        emit(
            &mut out,
            filter::COMMAND,
            true,
            &Request::Classes(receive).encode(),
        )?;
    }
    for drop in [false, true] {
        emit(
            &mut out,
            filter::COMMAND,
            true,
            &Request::DropOtherBeacons(drop).encode(),
        )?;
    }
    out.flush()
}
