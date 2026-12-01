// SPDX-License-Identifier: GPL-2.0-only
//! Replay original SRNG cursor and REO command constructor inputs.

use core::num::NonZeroU16;
use std::cell::Cell;
use std::io::{self, Write};
use std::rc::Rc;
use wireless_ath12k::{
    reo::{CommandHeader, Operation, Replay},
    reo_wire::Command,
    srng::{Destination, DestinationIo, Geometry, RemoteIo, Source, SourceIo},
};

fn error(value: impl core::fmt::Debug) -> io::Error {
    io::Error::other(format!("{value:?}"))
}

#[derive(Clone, Debug, Default)]
struct Backend {
    remote: Rc<Cell<u32>>,
    host: Rc<Cell<u32>>,
}
impl RemoteIo for Backend {
    fn read_remote(&mut self) -> u32 {
        self.remote.get()
    }
    fn acquire_remote(&mut self) {}
}
impl SourceIo for Backend {
    fn publish_head(&mut self, words: u32) {
        self.host.set(words);
    }
}
impl DestinationIo for Backend {
    fn publish_tail(&mut self, words: u32) {
        self.host.set(words);
    }
}
const fn random_word(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}
const fn distance(from: u32, to: u32, size: u32) -> u32 {
    (to + size - from) % size
}

fn ring_trace(out: &mut impl Write, entries: u32, stride: u32) -> io::Result<()> {
    let source = Backend::default();
    let destination = Backend::default();
    let geometry = Geometry::new(entries, stride * 4).map_err(error)?;
    let mut producer = Source::new(geometry, source.clone());
    let mut consumer = Destination::new(geometry, destination.clone());
    let mut random = 0xa41f_6c2b ^ entries ^ (stride << 16);
    for _ in 0..128 {
        let occupied = distance(
            source.remote.get() / stride,
            source.host.get() / stride,
            entries,
        );
        let device_advance = random_word(&mut random) % (occupied + 1);
        source
            .remote
            .set((source.remote.get() + device_advance * stride) % geometry.words());
        producer.refresh().map_err(error)?;
        producer.reclaim_consumed();
        let free = producer.free();
        let peek = if free == 0 {
            u32::MAX
        } else {
            source.host.get() / stride
        };
        let requested = random_word(&mut random) % 8;
        let mut staged = 0;
        for _ in 0..requested {
            if !producer.stage(|_, _| Ok::<_, io::Error>(()))? {
                break;
            }
            staged += 1;
        }
        producer.publish();

        let available = distance(
            destination.host.get() / stride,
            destination.remote.get() / stride,
            entries,
        );
        let device_arrivals = random_word(&mut random) % (entries - available);
        destination
            .remote
            .set((destination.remote.get() + device_arrivals * stride) % geometry.words());
        consumer.refresh().map_err(error)?;
        let ready = consumer.available();
        let next = if ready == 0 {
            u32::MAX
        } else {
            destination.host.get() / stride
        };
        let requested = random_word(&mut random) % 8;
        let mut read = 0;
        for _ in 0..requested {
            if !consumer.consume(|_, _| Ok::<_, io::Error>(()))? {
                break;
            }
            read += 1;
        }
        consumer.release();
        writeln!(
            out,
            "{free} {peek} {staged} {} {ready} {next} {read} {}",
            source.host.get(),
            destination.host.get()
        )?;
    }
    Ok(())
}

fn command_trace(out: &mut impl Write) -> io::Result<()> {
    for number in 1..=256_u16 {
        let number = NonZeroU16::new(number).ok_or_else(|| error("command number"))?;
        for high in 0..=255_u64 {
            let address = (high << 32) | u64::from(0x1234_0000 | (u32::from(number.get()) << 7));
            for test in 0..10 {
                let (command, status_required) = match test {
                    0..=3 => (
                        Command::QueueStats {
                            address,
                            clear: test & 2 != 0,
                        },
                        test & 1 != 0,
                    ),
                    4 => (Command::Queue(Operation::Delete { address }), true),
                    5..=7 => (
                        Command::Queue(Operation::Flush {
                            address,
                            offset: if test == 5 { 128 } else { 0 },
                            forward_all: test >= 6,
                            bitmap_1k: test == 7,
                        }),
                        true,
                    ),
                    _ => (
                        Command::Queue(Operation::ConfigureReplay {
                            address,
                            replay: if test == 8 {
                                Replay::Enable48
                            } else {
                                Replay::Disable
                            },
                        }),
                        true,
                    ),
                };
                out.write_all(
                    &command
                        .encode(CommandHeader {
                            number,
                            status_required,
                        })
                        .map_err(error)?,
                )?;
            }
        }
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    match std::env::args().nth(1).as_deref() {
        Some("rings") => {
            for entries in (2..=64).chain([127, 128, 255, 256]) {
                for stride in 1..=16 {
                    ring_trace(&mut out, entries, stride)?;
                }
            }
        }
        Some("commands") => command_trace(&mut out)?,
        _ => return Err(error("rings or commands required")),
    }
    out.flush()
}
