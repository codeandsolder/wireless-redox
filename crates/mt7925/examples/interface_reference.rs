// SPDX-License-Identifier: GPL-2.0-only
//! Emit complete native lifecycle records for the extracted mt76 oracle.
use core::num::NonZeroU64;
use std::io::{self, Write};
use wireless_mt7925::{
    control::{self, Connection, Plan, Request, Selectors},
    interface::Config,
    mcu::Command,
    session::Epoch,
    station::{Operation, Outcome, Registry},
};

fn lifecycle_requests<'a>(
    config: Config,
    registry: &Registry,
    target: wireless_mt7925::station::Target,
    first: &'a mut [u8; 36],
    second: &'a mut [u8; 36],
) -> Result<[wireless_mt7925::control::Request<'a>; 2], wireless_mt7925::control::Error> {
    let records = config.records(registry, target)?;
    Ok([
        records.request(registry, 0, first)?,
        records.request(registry, 1, second)?,
    ])
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(format!("{error:?}")))
}

fn emit(out: &mut impl Write, request: &Request<'_>) -> io::Result<()> {
    let Command::Unified { id, .. } = request.command() else {
        return Err(io::Error::other("expected unified command"));
    };
    let bytes = request.bytes();
    let len = check(u16::try_from(bytes.len()))?.to_le_bytes();
    out.write_all(&[id, 1, len[0], len[1]])?;
    out.write_all(bytes)
}

fn cases(
    out: &mut impl Write,
    bss: u8,
    distinct: u8,
    role: u8,
    connection: Connection,
) -> io::Result<()> {
    let mut registry = Registry::new(Epoch {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    });
    for _ in 0..bss {
        check(registry.reserve_interface())?;
    }
    let station = check(registry.reserve_interface())?;
    let alias = if distinct == 1 {
        Some(check(registry.reserve_broadcast(station))?)
    } else {
        None
    };
    let config = check(Config::new(
        &registry,
        station,
        [2, 0, 0, 0, 0, 1],
        connection,
    ))?;
    for operation in [Operation::Install, Operation::Remove] {
        let enable = operation == Operation::Install;
        let ticket = check(registry.begin_interface(station, operation, alias))?;
        let target = check(registry.target(ticket))?;
        for own_mac in 0..64 {
            for radio in 0..4 {
                let selectors = Selectors {
                    own_mac,
                    radio: (radio != 3).then_some(radio),
                    wmm: (own_mac + radio) % 4,
                    firmware_link: (own_mac / 4 + radio) % 4,
                };
                let mut dev = [0; 36];
                let mut basic = [0; 36];
                let device = check(control::device(
                    target,
                    selectors,
                    [2, bss, own_mac, radio, role, distinct],
                    enable,
                    &mut dev,
                ))?;
                let basic = check(control::interface_basic(
                    &registry,
                    target,
                    selectors,
                    connection,
                    alias.unwrap_or(station),
                    &mut basic,
                ))?;
                for request in if enable {
                    [device, basic]
                } else {
                    [basic, device]
                } {
                    emit(out, &request)?;
                }
            }
        }
        let mut dev = [0; 36];
        let mut basic = [0; 36];
        let requests = check(lifecycle_requests(
            config, &registry, target, &mut dev, &mut basic,
        ))?;
        check(
            check(Plan::new(&registry, ticket, &requests))?
                .complete(&mut registry, Outcome::Accepted),
        )?;
        if enable {
            check(registry.activate(station))?;
            if let Some(alias) = alias {
                check(registry.activate(alias))?;
                check(registry.close(alias))?;
            }
            check(registry.close(station))?;
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    for bss in 0..4 {
        for distinct in 0..2 {
            for (role, connection) in (0..5).zip([
                Connection::InfrastructureStation,
                Connection::InfrastructureAp,
                Connection::P2pGo,
                Connection::AdHoc,
                Connection::Nan,
            ]) {
                cases(&mut out, bss, distinct, role, connection)?;
            }
        }
    }
    out.flush()
}
