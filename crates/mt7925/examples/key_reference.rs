// SPDX-License-Identifier: GPL-2.0-only
//! Emit the native `KEY_V3` records through the actual programming batch.
use core::num::NonZeroU64;
use std::io::{self, Write};
use wireless_mac80211::rx_security::{Algorithm, Install, Keys, Scope};
use wireless_mt7925::{
    key::{Batch, Binding, Inventory, PAYLOAD_LEN},
    pci::RingKind,
    session::{Epoch, Event, Session},
    station::{Operation, Outcome, Registry},
    status::Station,
    transport::{Link, Publication, Received, SessionTransport},
};
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const PEER: NonZeroU64 = NonZeroU64::MIN;
const ADDRESS: [u8; 6] = [2, 1, 2, 3, 4, 5];

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}
fn activate(registry: &mut Registry, station: Station) -> Result<(), String> {
    let ticket = check(registry.begin(station, Operation::Install))?;
    check(registry.complete(ticket, Outcome::Accepted))?;
    check(registry.activate(station))
}
struct Oracle<'a, W> {
    output: &'a mut W,
    reply: [u8; 52],
}
impl<W: Write> Link for Oracle<'_, W> {
    type Error = io::Error;
    fn publish(
        &mut self,
        ring: RingKind,
        header: &[u8],
        payload: &[u8],
    ) -> Result<(), Publication<io::Error>> {
        if ring != RingKind::TxMcu || payload.len() != PAYLOAD_LEN {
            return Err(Publication::Unpublished(io::Error::other(
                "unexpected command geometry",
            )));
        }
        self.output
            .write_all(&payload[8..])
            .map_err(Publication::Ambiguous)?;
        self.reply[36] = 1;
        self.reply[37] = header[39];
        self.reply[38] = 2;
        self.reply[44] = header[34];
        Ok(())
    }
    fn now_ms(&self) -> u64 {
        0
    }
    fn receive(&mut self, scratch: &mut [u8], _: u64) -> Result<Option<Received>, io::Error> {
        scratch[..52].copy_from_slice(&self.reply);
        Ok(Some(Received {
            epoch: EPOCH,
            len: 52,
        }))
    }
    fn event(&mut self, _: Event<'_>) -> Result<(), io::Error> {
        Ok(())
    }
    fn flush_firmware(&mut self, _: u64) -> Result<(), io::Error> {
        Ok(())
    }
}

fn emit<W: Write>(
    output: &mut W,
    bss: u8,
    algorithm: Algorithm,
    pairwise: bool,
    index: u8,
) -> Result<(), String> {
    let mut registry = Registry::new(EPOCH);
    let mut interface = check(registry.reserve_interface())?;
    for _ in 0..bss {
        interface = check(registry.reserve_interface())?;
    }
    activate(&mut registry, interface)?;
    let station = check(registry.reserve_peer(interface, PEER, 0))?;
    activate(&mut registry, station)?;
    check(registry.close(station))?;
    let scope = if pairwise {
        Scope::Pairwise { peer: PEER }
    } else {
        check(registry.close(interface))?;
        Scope::Group {
            peer: PEER,
            link: station.incarnation,
        }
    };
    let mut keys = Keys::new(scope, !pairwise);
    let binding = Binding {
        station,
        address: ADDRESS,
        bssid: ADDRESS,
        own_mac: bss,
    };
    let mut material = Some(
        (0..algorithm.key_bytes())
            .map(u8::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?,
    );
    let Install::Program(operation) =
        check(keys.stage(index, algorithm, None, &mut material, &mut None))?
    else {
        return Err("unexpected existing key".to_owned());
    };
    let mut oracle = Oracle {
        output,
        reply: [0; 52],
    };
    let mut session = Session::new(EPOCH);
    let mut rx = [0; 64];
    let mut tx = [0; PAYLOAD_LEN];
    let mut transport = SessionTransport::new(&mut session, &mut oracle, &mut rx);
    let mut inventory = Inventory::new();
    let batch = check(Batch::new(
        &registry,
        &keys,
        operation,
        &[binding],
        &mut inventory,
    ))?;
    let receipt = check(batch.execute(&mut keys, &mut transport, &mut tx))?;
    check(receipt.commit(&mut registry))?;
    let remove = check(keys.begin_remove(operation.identity()))?;
    let batch = check(Batch::new(
        &registry,
        &keys,
        remove,
        &[binding],
        &mut inventory,
    ))?;
    let receipt = check(batch.execute(&mut keys, &mut transport, &mut tx))?;
    check(receipt.commit(&mut registry))?;
    Ok(())
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut output = io::BufWriter::new(io::stdout().lock());
    for bss in 0..4 {
        for algorithm in [
            Algorithm::Tkip,
            Algorithm::Ccmp128,
            Algorithm::Ccmp256,
            Algorithm::Gcmp128,
            Algorithm::Gcmp256,
        ] {
            for pairwise in [false, true] {
                for index in 0..if pairwise { 2 } else { 4 } {
                    emit(&mut output, bss, algorithm, pairwise, index)?;
                }
            }
        }
    }
    output.flush()?;
    Ok(())
}
