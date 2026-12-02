// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use std::io::{self, Read};
use wireless_ath12k::{
    transport::{BootIdentity, Radio, VifTarget},
    wmi::Message,
    wmi_peer::{Address, Command, Event, Kind, Target},
};

fn sample(
    input: &mut impl Read,
    vdev: u8,
    kind: Kind,
    mlo: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let target = Target {
        vif: VifTarget {
            radio: Radio {
                boot: BootIdentity {
                    device: NonZeroU64::MIN,
                    generation: NonZeroU64::MIN,
                },
                firmware_pdev: 0,
            },
            vdev: u32::from(vdev),
            incarnation: NonZeroU64::MIN,
        },
        address: [
            2,
            vdev,
            u8::try_from(kind as u32)?,
            u8::from(mlo),
            0xa5,
            0x5a,
        ],
    };
    for command in [Command::create(target, kind, mlo), Command::delete(target)] {
        let command = command.map_err(|err| format!("{err:?}"))?;
        let mut wire = [0; 36];
        let wire = &mut wire[..command.bytes().len()];
        input.read_exact(wire)?;
        if wire != command.bytes() {
            return Err(format!(
                "command mismatch: {vdev} {kind:?} {mlo}: {wire:?} != {:?}",
                command.bytes()
            )
            .into());
        }
    }
    let address = Address {
        vdev: target.vif.vdev,
        peer: target.address,
    };
    for expected in [Event::Associated(address), Event::Deleted(address)] {
        let mut wire = [0; 20];
        input.read_exact(&mut wire)?;
        let event = Event::parse(Message::parse(&wire).map_err(|err| format!("{err:?}"))?)
            .map_err(|err| format!("{err:?}"))?;
        if event != expected {
            return Err(format!("event mismatch: {event:?} != {expected:?}").into());
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = io::stdin().lock();
    for vdev in 0..=u8::MAX {
        for kind in [Kind::Default, Kind::Bss, Kind::Tdls] {
            for mlo in [false, true] {
                sample(&mut input, vdev, kind, mlo)?;
            }
        }
    }
    if input.read(&mut [0])? != 0 {
        return Err("unexpected trailing records".into());
    }
    drop(input);
    Ok(())
}
