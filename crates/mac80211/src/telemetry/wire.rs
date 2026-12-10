// SPDX-License-Identifier: GPL-2.0-only
//! Explicit fixed-word format, independent of Rust enum layout or padding.

use super::{
    Activity, Clock, DiagnosticGap, ENCODED_LEN, Error, Event, Export, FirmwareDiagnostic, Outcome,
    Owner, Queue, Record, Sample, Scope, Stage, Stamp, Stats, Unit, WORDS,
};
use crate::tx_scheduler::Ac;
use core::num::{NonZeroU16, NonZeroU64};

const VERSION: u64 = 1 << 32;

const fn opt_id(id: Option<NonZeroU64>) -> u64 {
    match id {
        Some(id) => id.get(),
        None => 0,
    }
}

const fn opt32(value: Option<u32>) -> u64 {
    match value {
        Some(value) => value as u64 + 1,
        None => 0,
    }
}

fn read_opt32(value: u64) -> Result<Option<u32>, Error> {
    if value == 0 {
        Ok(None)
    } else {
        Ok(Some(read32(value - 1)?))
    }
}

fn read32(value: u64) -> Result<u32, Error> {
    u32::try_from(value).map_err(|_| Error::Encoding)
}

fn nz(value: u64) -> Result<NonZeroU64, Error> {
    NonZeroU64::new(value).ok_or(Error::Encoding)
}

const fn unit(value: Unit) -> u64 {
    match value {
        Unit::Packet => 0,
        Unit::Aggregate => 1,
    }
}

const fn outcome(value: Outcome) -> u64 {
    match value {
        Outcome::Acked => 0,
        Outcome::Failed => 1,
        Outcome::Unknown => 2,
        Outcome::Fenced => 3,
    }
}

const fn queue(value: Queue) -> u64 {
    match value {
        Queue::Txq => 0,
        Queue::Dma => 1,
        Queue::Token => 2,
        Queue::RxPosted => 3,
        Queue::RxPending => 4,
    }
}

const fn activity(value: Activity) -> u64 {
    match value {
        Activity::Scan => 0,
        Activity::RuntimePm => 1,
        Activity::FirmwarePm => 2,
        Activity::Residency => 3,
        Activity::Pcie => 4,
        Activity::PeerPs => 5,
        Activity::Measurement => 6,
    }
}

fn owner(id: u64, kind: u64) -> Result<Owner, Error> {
    Ok(Owner {
        id: nz(id)?,
        unit: match kind {
            0 => Unit::Packet,
            1 => Unit::Aggregate,
            _ => return Err(Error::Encoding),
        },
    })
}

const fn decode_outcome(value: u64) -> Result<Outcome, Error> {
    match value {
        0 => Ok(Outcome::Acked),
        1 => Ok(Outcome::Failed),
        2 => Ok(Outcome::Unknown),
        3 => Ok(Outcome::Fenced),
        _ => Err(Error::Encoding),
    }
}

const fn decode_queue(value: u64) -> Result<Queue, Error> {
    match value {
        0 => Ok(Queue::Txq),
        1 => Ok(Queue::Dma),
        2 => Ok(Queue::Token),
        3 => Ok(Queue::RxPosted),
        4 => Ok(Queue::RxPending),
        _ => Err(Error::Encoding),
    }
}

const fn decode_activity(value: u64) -> Result<Activity, Error> {
    match value {
        0 => Ok(Activity::Scan),
        1 => Ok(Activity::RuntimePm),
        2 => Ok(Activity::FirmwarePm),
        3 => Ok(Activity::Residency),
        4 => Ok(Activity::Pcie),
        5 => Ok(Activity::PeerPs),
        6 => Ok(Activity::Measurement),
        _ => Err(Error::Encoding),
    }
}

const fn stage(value: Stage) -> u64 {
    match value {
        Stage::Dma => 0,
        Stage::Token => 1,
        Stage::Terminal => 2,
    }
}

const fn decode_stage(value: u64) -> Result<Stage, Error> {
    match value {
        0 => Ok(Stage::Dma),
        1 => Ok(Stage::Token),
        2 => Ok(Stage::Terminal),
        _ => Err(Error::Encoding),
    }
}

const fn owner_words(tag: u64, owner: Owner, [arg1, arg2, arg3]: [u64; 3]) -> [u64; 6] {
    [
        VERSION + tag,
        owner.id.get(),
        unit(owner.unit),
        arg1,
        arg2,
        arg3,
    ]
}

const fn pair(low: u32, high: u32) -> u64 {
    low as u64 | ((high as u64) << 32)
}

fn catalog(value: u16) -> Result<NonZeroU16, Error> {
    NonZeroU16::new(value).ok_or(Error::Encoding)
}

fn diagnostic(
    header: u64,
    timestamp: u64,
    arguments: [u64; 3],
) -> Result<FirmwareDiagnostic, Error> {
    let [c0, c1, i0, i1, m0, m1, bits, count] = header.to_le_bytes();
    let [a, b, c] = arguments;
    let words = [
        read32(a & 0xffff_ffff)?,
        read32(a >> 32)?,
        read32(b & 0xffff_ffff)?,
        read32(b >> 32)?,
        read32(c & 0xffff_ffff)?,
        read32(c >> 32)?,
    ];
    FirmwareDiagnostic::new(
        catalog(u16::from_le_bytes([c0, c1]))?,
        u16::from_le_bytes([i0, i1]),
        u16::from_le_bytes([m0, m1]),
        bits,
        timestamp,
        words.get(..usize::from(count)).ok_or(Error::Encoding)?,
    )
}

const fn gap_code(reason: DiagnosticGap) -> u64 {
    match reason {
        DiagnosticGap::Framing => 0,
        DiagnosticGap::Version => 1,
        DiagnosticGap::Observation => 2,
    }
}

const fn decode_gap(value: u64) -> Result<DiagnosticGap, Error> {
    match value {
        0 => Ok(DiagnosticGap::Framing),
        1 => Ok(DiagnosticGap::Version),
        2 => Ok(DiagnosticGap::Observation),
        _ => Err(Error::Encoding),
    }
}

const fn diagnostic_batch_words(catalog: NonZeroU16, dropped: u32) -> [u64; 6] {
    [VERSION + 14, catalog.get() as u64, dropped as u64, 0, 0, 0]
}

const fn diagnostic_gap_words(catalog: NonZeroU16, reason: DiagnosticGap) -> [u64; 6] {
    [
        VERSION + 15,
        catalog.get() as u64,
        gap_code(reason),
        0,
        0,
        0,
    ]
}

const fn diagnostic_words(diagnostic: FirmwareDiagnostic) -> [u64; 6] {
    let [catalog_lo, catalog_hi] = diagnostic.catalog.get().to_le_bytes();
    let [id_lo, id_hi] = diagnostic.identifier.to_le_bytes();
    let [metadata_lo, metadata_hi] = diagnostic.metadata.to_le_bytes();
    let [first, second, third, fourth, fifth, sixth] = diagnostic.arguments;
    [
        VERSION + 13,
        u64::from_le_bytes([
            catalog_lo,
            catalog_hi,
            id_lo,
            id_hi,
            metadata_lo,
            metadata_hi,
            diagnostic.timestamp_bits,
            diagnostic.count,
        ]),
        diagnostic.raw_timestamp,
        pair(first, second),
        pair(third, fourth),
        pair(fifth, sixth),
    ]
}

impl Event {
    const fn words(self) -> [u64; 6] {
        match self {
            Self::FirmwareDiagnostic(diagnostic) => diagnostic_words(diagnostic),
            Self::FirmwareDiagnosticBatch { catalog, dropped } => {
                diagnostic_batch_words(catalog, dropped)
            }
            Self::FirmwareDiagnosticGap { catalog, reason } => {
                diagnostic_gap_words(catalog, reason)
            }
            Self::Submit {
                owner,
                bytes,
                descriptors,
            } => owner_words(1, owner, [bytes as u64, opt32(descriptors), 0]),
            Self::DmaComplete { owner, count } => owner_words(2, owner, [count as u64, 0, 0]),
            Self::TokenFree { owner, count } => owner_words(3, owner, [count as u64, 0, 0]),
            Self::Terminal {
                owner,
                outcome: result,
                acked_bytes,
                airtime_us,
            } => owner_words(
                4,
                owner,
                [outcome(result), opt32(acked_bytes), opt32(airtime_us)],
            ),
            Self::CompletionBatch {
                stage: kind,
                id,
                count,
                detail,
            } => [
                VERSION + 12,
                stage(kind),
                id,
                count as u64,
                detail as u64,
                0,
            ],
            Self::RxDelivered { bytes } => [VERSION + 5, bytes as u64, 0, 0, 0, 0],
            Self::Irq { vector, cause } => [VERSION + 6, vector as u64, cause, 0, 0, 0],
            Self::Poll {
                queue,
                work,
                budget,
                duration_ns,
            } => [
                VERSION + 7,
                queue as u64,
                work as u64,
                budget as u64,
                duration_ns.is_some() as u64,
                match duration_ns {
                    Some(ns) => ns,
                    None => 0,
                },
            ],
            Self::Occupancy {
                queue: q,
                id,
                used,
                capacity,
            } => [
                VERSION + 8,
                queue(q),
                id as u64,
                used as u64,
                opt32(capacity),
                0,
            ],
            Self::Airtime {
                ac,
                pending_us,
                tx_us,
                rx_us,
            } => [VERSION + 9, ac as u64, pending_us, tx_us, rx_us, 0],
            Self::State {
                activity: a,
                id,
                state,
                detail,
            } => [
                VERSION + 10,
                activity(a),
                id,
                state as u64,
                detail as u64,
                0,
            ],
            Self::Correlation {
                other,
                uncertainty_ns,
            } => [
                VERSION + 11,
                other.clock.domain.get(),
                other.clock.hz.get(),
                other.ticks,
                uncertainty_ns,
                0,
            ],
        }
    }

    fn diagnostic_from_words(
        tag: u64,
        [arg1, arg2, arg3, arg4, arg5]: [u64; 5],
    ) -> Result<Self, Error> {
        match tag {
            13 => Ok(Self::FirmwareDiagnostic(diagnostic(
                arg1,
                arg2,
                [arg3, arg4, arg5],
            )?)),
            14 => Ok(Self::FirmwareDiagnosticBatch {
                catalog: catalog(u16::try_from(arg1).map_err(|_| Error::Encoding)?)?,
                dropped: read32(arg2)?,
            }),
            15 => Ok(Self::FirmwareDiagnosticGap {
                catalog: catalog(u16::try_from(arg1).map_err(|_| Error::Encoding)?)?,
                reason: decode_gap(arg2)?,
            }),
            _ => Err(Error::Encoding),
        }
    }

    fn from_words([tag, arg1, arg2, arg3, arg4, arg5]: [u64; 6]) -> Result<Self, Error> {
        if tag >> 32 != 1 {
            return Err(Error::Encoding);
        }
        match tag ^ VERSION {
            kind @ 13..=15 => Self::diagnostic_from_words(kind, [arg1, arg2, arg3, arg4, arg5]),
            1 => Ok(Self::Submit {
                owner: owner(arg1, arg2)?,
                bytes: read32(arg3)?,
                descriptors: read_opt32(arg4)?,
            }),
            2 => Ok(Self::DmaComplete {
                owner: owner(arg1, arg2)?,
                count: read32(arg3)?,
            }),
            3 => Ok(Self::TokenFree {
                owner: owner(arg1, arg2)?,
                count: read32(arg3)?,
            }),
            4 => Ok(Self::Terminal {
                owner: owner(arg1, arg2)?,
                outcome: decode_outcome(arg3)?,
                acked_bytes: read_opt32(arg4)?,
                airtime_us: read_opt32(arg5)?,
            }),
            5 => Ok(Self::RxDelivered {
                bytes: read32(arg1)?,
            }),
            6 => Ok(Self::Irq {
                vector: read32(arg1)?,
                cause: arg2,
            }),
            7 => Ok(Self::Poll {
                queue: read32(arg1)?,
                work: read32(arg2)?,
                budget: read32(arg3)?,
                duration_ns: match arg4 {
                    0 => None,
                    1 => Some(arg5),
                    _ => return Err(Error::Encoding),
                },
            }),
            8 => Ok(Self::Occupancy {
                queue: decode_queue(arg1)?,
                id: read32(arg2)?,
                used: read32(arg3)?,
                capacity: read_opt32(arg4)?,
            }),
            9 => Ok(Self::Airtime {
                ac: *Ac::ALL
                    .get(usize::try_from(arg1).map_err(|_| Error::Encoding)?)
                    .ok_or(Error::Encoding)?,
                pending_us: arg2,
                tx_us: arg3,
                rx_us: arg4,
            }),
            10 => Ok(Self::State {
                activity: decode_activity(arg1)?,
                id: arg2,
                state: read32(arg3)?,
                detail: read32(arg4)?,
            }),
            12 => Ok(Self::CompletionBatch {
                stage: decode_stage(arg1)?,
                id: arg2,
                count: read32(arg3)?,
                detail: read32(arg4)?,
            }),
            11 => Ok(Self::Correlation {
                other: Stamp {
                    clock: Clock {
                        domain: nz(arg1)?,
                        hz: nz(arg2)?,
                    },
                    ticks: arg3,
                },
                uncertainty_ns: arg4,
            }),
            _ => Err(Error::Encoding),
        }
    }
}

impl Record {
    /// Canonical numeric export words, suitable for text or LE binary replay.
    /// No Rust ABI or host byte order is part of the interchange format.
    #[must_use = "export canonical words, not the Rust memory layout"]
    pub const fn words(&self) -> [u64; WORDS] {
        let Sample { at, scope, event } = self.sample;
        let [tag, arg1, arg2, arg3, arg4, arg5] = event.words();
        [
            self.stream.get(),
            self.sequence.get(),
            at.clock.domain.get(),
            at.clock.hz.get(),
            at.ticks,
            scope.device.get(),
            scope.radio.get(),
            opt_id(scope.interface),
            opt_id(scope.link),
            opt_id(scope.peer),
            tag,
            arg1,
            arg2,
            arg3,
            arg4,
            arg5,
        ]
    }

    /// Parse one canonical export record. Unknown versions, invalid widths,
    /// reserved nonzero words and invalid enum discriminants are rejected.
    ///
    /// # Errors
    /// Malformed or unknown format.
    pub fn from_words(words: [u64; WORDS]) -> Result<Self, Error> {
        let [
            stream,
            sequence,
            clock,
            hz,
            ticks,
            device,
            radio,
            interface,
            link,
            peer,
            tag,
            arg1,
            arg2,
            arg3,
            arg4,
            arg5,
        ] = words;
        let record = Self {
            stream: nz(stream)?,
            sequence: nz(sequence)?,
            sample: Sample {
                at: Stamp {
                    clock: Clock {
                        domain: nz(clock)?,
                        hz: nz(hz)?,
                    },
                    ticks,
                },
                scope: Scope {
                    device: nz(device)?,
                    radio: nz(radio)?,
                    interface: NonZeroU64::new(interface),
                    link: NonZeroU64::new(link),
                    peer: NonZeroU64::new(peer),
                },
                event: Event::from_words([tag, arg1, arg2, arg3, arg4, arg5])?,
            },
        };
        if record.words() != words {
            return Err(Error::Encoding);
        }
        Ok(record)
    }
}

impl Export {
    /// Canonical export words including a reserved zero-sequence snapshot.
    ///
    /// # Errors
    /// Impossible loss accounting or an unrepresentable retained count.
    pub fn words(&self) -> Result<[u64; WORDS], Error> {
        match self {
            Self::Record(record) => Ok(record.words()),
            Self::Snapshot { stream, stats } => {
                if !stats.consistent() {
                    return Err(Error::Encoding);
                }
                let mut words = [0; WORDS];
                words[0] = stream.get();
                words[10] = VERSION;
                words[11] = stats.recorded;
                words[12] = stats.overwritten;
                words[13] = stats.drained;
                words[14] = u64::try_from(stats.retained).map_err(|_| Error::Encoding)?;
                Ok(words)
            }
        }
    }

    /// Parse either an observation or a loss snapshot.
    ///
    /// # Errors
    /// Unknown version, noncanonical words or impossible loss accounting.
    pub fn from_words(words: [u64; WORDS]) -> Result<Self, Error> {
        if words[1] != 0 {
            return Record::from_words(words).map(Self::Record);
        }
        let snapshot = Self::Snapshot {
            stream: nz(words[0])?,
            stats: Stats {
                recorded: words[11],
                overwritten: words[12],
                drained: words[13],
                retained: usize::try_from(words[14]).map_err(|_| Error::Encoding)?,
            },
        };
        if snapshot.words()? != words {
            return Err(Error::Encoding);
        }
        Ok(snapshot)
    }

    /// Encode without exposing Rust padding, pointer values or enum layout.
    ///
    /// # Errors
    /// Impossible loss accounting or unrepresentable retained count.
    pub fn encode_le(&self) -> Result<[u8; ENCODED_LEN], Error> {
        let mut bytes = [0; ENCODED_LEN];
        for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.words()?) {
            *chunk = word.to_le_bytes();
        }
        Ok(bytes)
    }

    /// Decode exactly one little-endian export frame.
    ///
    /// # Errors
    /// Invalid or noncanonical export frame.
    pub fn from_le_bytes(bytes: &[u8; ENCODED_LEN]) -> Result<Self, Error> {
        let (chunks, _) = bytes.as_chunks::<8>();
        Self::from_words(core::array::from_fn(|index| {
            u64::from_le_bytes(chunks[index])
        }))
    }
}
