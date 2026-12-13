// SPDX-License-Identifier: GPL-2.0-only
//! Firmware-side WLFW diagnostic register control, independent of host MMIO.
//!
//! The type-zero four-byte request is physically qualified on Wave7 PD1 and
//! PD2. This grants no host mapping permission and a successful response is
//! not evidence of hardware idleness. Use the original QMI session to
//! correlate the service incarnation and transaction before decoding.

use super::{Datagram, Error, FirmwareResult, Header, Kind, MessageId, encode_fields};

/// One aligned register offset in the common Wave7 diagnostic address domain.
///
/// PD1 translates only the low 24 address bits; reject addresses that alias.
/// The running firmware still determines whether a register can be accessed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterWord(u32);

impl RegisterWord {
    /// Construct a firmware diagnostic word address, not a host MMIO route.
    #[must_use = "retain the returned owner or validated protocol value"]
    pub const fn new(offset: u32) -> Option<Self> {
        if offset < 0x0100_0000 && offset.is_multiple_of(4) {
            Some(Self(offset))
        } else {
            None
        }
    }

    /// Register offset in the firmware device address domain.
    #[must_use = "use the validated firmware register address"]
    pub const fn offset(self) -> u32 {
        self.0
    }

    /// Encode the standard WLFW `ATHDIAG_READ` request for one 32-bit word.
    /// The caller reserves the transaction in the original QMI session.
    ///
    /// # Errors
    /// The complete datagram does not fit the output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_read(self.0, 0, transaction, output)
    }
}

fn encode_read(
    offset: u32,
    memory_type: u32,
    transaction: u16,
    output: &mut [u8],
) -> Result<usize, Error> {
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::ATHDIAG_READ,
        },
        &[
            (1, Some(&offset.to_le_bytes())),
            (2, Some(&memory_type.to_le_bytes())),
            (3, Some(&4_u32.to_le_bytes())),
        ],
        output,
    )
}

/// Fixed WBE 1.4-01734 firmware-side instruction/state observations.
/// Unlike register diagnostics, type 0x40 uses the DSP virtual address.
/// This allowlist is not a general-purpose memory reader or DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FirmwareWord {
    chip: crate::ce_hw::Chip,
    address: u32,
}

impl FirmwareWord {
    /// Select a byte-verified firmware word for the specified physical PD.
    #[must_use]
    pub const fn new(chip: crate::ce_hw::Chip, address: u32) -> Option<Self> {
        use crate::ce_hw::Chip;
        let valid = match chip {
            Chip::Ipq5332 => matches!(
                address,
                0xb033_84a0 | 0xb033_84a4 | 0xb051_631c | 0xb054_594c
            ),
            Chip::Qcn6432 => matches!(
                address,
                0xd035_d758
                    | 0xd035_d75c
                    | 0xd057_f5c4
                    | 0xd059_0ae0
                    | 0xd059_0ae8
                    | 0xd059_0aec
                    | 0xd04c_dc4c
                    | 0xd04c_dc50
                    | 0xd04c_dc54
                    | 0xd04c_dc5c
                    | 0xd04c_dc64
                    | 0xd05b_222c
                    | 0xd057_f360
                    | 0xd057_f364
                    | 0xd057_f460
                    | 0xd05b_1270
                    | 0x4ce9_2da8
                    | 0x4ce9_2db0
                    | 0x4ce9_2d94
                    | 0x4ce9_2d48
            ),
            _ => false,
        };
        if valid {
            Some(Self { chip, address })
        } else {
            None
        }
    }

    /// Original physical firmware domain.
    #[must_use]
    pub const fn chip(self) -> crate::ce_hw::Chip {
        self.chip
    }

    /// Encode a read-only DSP-local word (no AP MMIO access).
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_read(self.address, 0x40, transaction, output)
    }
}

/// A correlated diagnostic response, not an idle or isolation token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadResult {
    /// Firmware supplied one accessible register word.
    Word(u32),
    /// Firmware supplied an unavailable MMIO sentinel.
    Unavailable(u32),
    /// Firmware refused the request; no data may be consumed.
    Rejected(FirmwareResult),
}

impl ReadResult {
    /// Parse the standard result and counted byte-array TLVs after the
    /// original QMI session has correlated the response.
    ///
    /// # Errors
    /// Invalid message, malformed TLV, or a successful response without
    /// exactly one word. A firmware refusal is a distinct valid result.
    pub fn response(datagram: Datagram<'_>) -> Result<Self, Error> {
        datagram.expect(Kind::Response, MessageId::ATHDIAG_READ)?;
        let [status, data] = datagram.fields([2, 0x10])?;
        let status = FirmwareResult::decode(status)?;
        // Validate every present data field, even when firmware refused.
        let word = data
            .map(|bytes| {
                let [4, 0, a, b, c, d] = bytes else {
                    return Err(Error::LengthMismatch);
                };
                Ok(u32::from_le_bytes([*a, *b, *c, *d]))
            })
            .transpose()?;
        if status.result != 0 || status.error != 0 {
            return Ok(Self::Rejected(status));
        }
        let word = word.ok_or(Error::MissingField(0x10))?;
        Ok(match word {
            u32::MAX | 0xdead_c0de => Self::Unavailable(word),
            _ => Self::Word(word),
        })
    }
}

/// One vendor-derived register predicate, evaluated on a single read.
/// A match is not a coherent snapshot or a DMA isolation witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterPredicate {
    register: RegisterWord,
    mask: u32,
    expected: u32,
}

impl RegisterPredicate {
    const fn new(offset: u32, mask: u32, expected: u32) -> Self {
        Self {
            register: RegisterWord(offset),
            mask,
            expected,
        }
    }

    /// The original firmware register offset.
    #[must_use]
    pub const fn register(self) -> RegisterWord {
        self.register
    }

    /// Evaluate only accessible words; unavailable/refused is not false.
    #[must_use]
    pub const fn evaluate(self, value: ReadResult) -> Option<bool> {
        match value {
            ReadResult::Word(word) => Some(word & self.mask == self.expected),
            ReadResult::Unavailable(_) | ReadResult::Rejected(_) => None,
        }
    }
}

/// Four PMAC0 words used by the vendor hardware-MLO recovery loop.
pub const PMAC_RECOVERY_PREDICATES: [RegisterPredicate; 4] = [
    RegisterPredicate::new(0x00a8_6960, 0x3fff, 0),
    RegisterPredicate::new(0x00a8_6964, 0x3fff, 0),
    RegisterPredicate::new(0x00a8_6968, 0x3fff, 0),
    RegisterPredicate::new(0x00a8_696c, 0x3fff, 0),
];

/// Stage-ten common DMAC predicates, followed by the PMAC0 alternative.
///
/// The vendor can latch independent successes over repeated polls.
/// This sample evaluates each word once, not the complete recovery stage.
pub const STAGE_TEN_PREDICATES: [RegisterPredicate; 4] = [
    RegisterPredicate::new(0x0090_6020, 0x0180_0000, 0x0180_0000),
    RegisterPredicate::new(0x0090_9020, 0x0180_0000, 0x0180_0000),
    RegisterPredicate::new(0x0090_30a4, u32::MAX, 0x7f),
    RegisterPredicate::new(0x00a8_9288, 0x0180_0000, 0x0180_0000),
];

/// Individual observations from the separate hardware-MLO recovery
/// routine. PMAC+0x24170 also has a conditional early-exit path; these
/// comparisons alone do not describe that routine's entire predicate.
pub const HWMLO_RECOVERY_PREDICATES: [RegisterPredicate; 3] = [
    RegisterPredicate::new(0x00aa_4170, 0xf, 0),
    RegisterPredicate::new(0x00aa_43a0, 0x7, 0),
    RegisterPredicate::new(0x00b3_d01c, 0x3, 0x3),
];

/// Sequential results in the exact order of the supplied predicates.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PredicateSample<const N: usize> {
    /// Original read results, including refusals and unavailable words.
    pub words: [ReadResult; N],
    /// Individual predicate results, not a combined idle witness.
    pub matches: [Option<bool>; N],
}

impl<const N: usize> PredicateSample<N> {
    /// Read each supplied predicate once through the original firmware lane.
    ///
    /// # Errors
    /// Transport, protocol or original owner errors from the reader.
    pub fn read<E>(
        predicates: &[RegisterPredicate; N],
        mut read: impl FnMut(RegisterWord) -> Result<ReadResult, E>,
    ) -> Result<Self, E> {
        let mut words = [ReadResult::Unavailable(u32::MAX); N];
        let mut matches = [None; N];
        for ((word, matched), predicate) in words.iter_mut().zip(&mut matches).zip(predicates) {
            *word = read(predicate.register())?;
            *matched = predicate.evaluate(*word);
        }
        Ok(Self { words, matches })
    }
}

/// The two WSI interrupt banks as observed by the deployed WBE 1.4
/// recovery handler. The register layout differs by four bytes on QCN6432.
///
/// Reading status does not acknowledge the interrupt. A sequential sample
/// cannot exclude a recovery that already completed and cleared its status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WsiInterruptSample {
    /// Original register observations in increasing address order:
    /// first status, first mask, second mask, second status.
    pub words: [ReadResult; 4],
}

impl WsiInterruptSample {
    /// Read the four interrupt registers without modifying firmware state.
    ///
    /// # Errors
    /// Transport, protocol or original owner errors from the reader.
    pub fn read<E>(
        chip: crate::ce_hw::Chip,
        mut read: impl FnMut(RegisterWord) -> Result<ReadResult, E>,
    ) -> Result<Self, E> {
        // PD1 b006a5a4/b006a824; PD2 d0070c68/d0070ef8.
        let base = match chip {
            crate::ce_hw::Chip::Ipq5332 => 0x00b6_8350,
            crate::ce_hw::Chip::Qcn6432 => 0x00b6_8354,
        };
        let mut words = [ReadResult::Unavailable(u32::MAX); 4];
        for (word, offset) in words.iter_mut().zip([0, 4, 8, 12]) {
            *word = read(RegisterWord(base + offset))?;
        }
        Ok(Self { words })
    }

    /// The firmware's raw bit-one predicate precedes interrupt masking.
    /// False means not observed in this read, not that recovery did not run.
    #[must_use]
    pub const fn fast_recovery_pending(self) -> Option<bool> {
        match self.words[0] {
            ReadResult::Word(value) => Some(value & 2 != 0),
            _ => None,
        }
    }

    /// Status AND mask for each bank, as in the firmware handler.
    /// Unavailable or refused operands leave the corresponding result unknown.
    #[must_use]
    pub const fn masked_status(self) -> [Option<u32>; 2] {
        const fn masked(status: ReadResult, mask: ReadResult) -> Option<u32> {
            match (status, mask) {
                (ReadResult::Word(status), ReadResult::Word(mask)) => Some(status & mask),
                _ => None,
            }
        }
        [
            masked(self.words[0], self.words[1]),
            masked(self.words[3], self.words[2]),
        ]
    }
}

/// Vendor MXI idle observations, in the three original device domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MxiInterface {
    /// UMAC interface.
    Umac,
    /// DMAC interface.
    Dmac,
    /// PMAC0 interface.
    Pmac0,
}

impl MxiInterface {
    const fn base(self) -> u32 {
        match self {
            Self::Umac => 0x00a3_0000,
            Self::Dmac => 0x0090_0000,
            Self::Pmac0 => 0x00a8_3000,
        }
    }
}

/// One sequential observation of the vendor MXI register comparisons.
///
/// Unlike the recovery loop, this samples all six words unconditionally;
/// it neither latches success nor assumes a coherent hardware snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MxiSample {
    /// Full state word.
    pub state: ReadResult,
    /// Four independently read FIFO pointer words in vendor order.
    pub fifo: [ReadResult; 4],
    /// Full watchdog word, observed even when state already matches.
    pub watchdog: ReadResult,
}

impl MxiSample {
    /// Sample through the original diagnostic lane.
    ///
    /// # Errors
    /// Transport, protocol, or original owner errors from the reader.
    pub fn read<E>(
        interface: MxiInterface,
        mut read: impl FnMut(RegisterWord) -> Result<ReadResult, E>,
    ) -> Result<Self, E> {
        let base = interface.base();
        let state = read(RegisterWord(base + 0xc4))?;
        let mut fifo = [ReadResult::Unavailable(u32::MAX); 4];
        for word in &mut fifo {
            *word = read(RegisterWord(base + 0x128))?;
        }
        let watchdog = read(RegisterWord(base + 0xf8))?;
        Ok(Self {
            state,
            fifo,
            watchdog,
        })
    }

    /// Compare the two pairs of six-bit FIFO pointers within each
    /// individual register read. Unlike the vendor's four-read
    /// comparison, this does not mistake intervening pointer
    /// advancement for an imbalance. Neither is a fabric fence.
    #[must_use]
    pub fn fifo_balanced_words(self) -> [Option<bool>; 4] {
        self.fifo.map(|value| match value {
            ReadResult::Word(word) => {
                let pointer = |shift: u32| (word >> shift) & 0x3f_u32;
                Some(pointer(24) == pointer(16) && pointer(8) == pointer(0))
            }
            _ => None,
        })
    }

    /// Independent state, FIFO and watchdog comparisons. No DMA witness.
    #[expect(
        clippy::verbose_bit_mask,
        reason = "Preserve the vendor six-bit FIFO pointer comparison."
    )]
    #[must_use]
    pub const fn matches(self) -> [Option<bool>; 3] {
        let fifo = match self.fifo {
            [
                ReadResult::Word(a),
                ReadResult::Word(b),
                ReadResult::Word(c),
                ReadResult::Word(d),
            ] => Some((((b >> 16) ^ (a >> 24)) | ((c >> 8) ^ d)) & 0x3f == 0),
            _ => None,
        };
        [
            RegisterPredicate::new(0, u32::MAX, 0x211).evaluate(self.state),
            fifo,
            RegisterPredicate::new(0, u32::MAX, 0).evaluate(self.watchdog),
        ]
    }
}

/// Physically qualified TQM prefetch control values for the Wave7 pair.
///
/// The caller must observe original control 1 and close host admission
/// before requesting a block; a command acknowledgement alone is not a
/// held gate. Restore only while the original service is still active.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TqmPrefetch {
    /// Block new TQM prefetches while preserving enable.
    Block,
    /// Restore the original enabled control.
    Restore,
}

impl TqmPrefetch {
    /// Exact firmware control value.
    #[must_use = "encode the actual qualified control word"]
    pub const fn word(self) -> u32 {
        match self {
            Self::Block => 9,
            Self::Restore => 1,
        }
    }

    /// Encode the qualified four-byte write to TQM CONTROL only.
    ///
    /// # Errors
    /// The complete datagram does not fit the output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_write(0x00a3_c000, self.word(), transaction, output)
    }
}

/// Firmware-derived pre-reset hardware controls exercised only by a
/// cold-only diagnostic, on the original parked pair before WLAN OFF.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreResetGate {
    /// Stage 0 clears DMAC control bit 0 (physically qualified).
    Dmac,
    /// Stage 1 sets PMAC0 bit 12. This is a hardware-only experiment:
    /// the original stage-1 helper also updates firmware-local state.
    /// The separate hardware-MLO recovery recipe sets this same bit
    /// directly. Neither recipe is reproduced by this write alone.
    PmacBit12,
    /// Stage 2's WSIB pause request, without the following clock/reset
    /// pulse or master-sync write. Isolated hardware-only experiment.
    WsibPause,
}

impl PreResetGate {
    /// Firmware-relative register, not a host MMIO route.
    #[must_use]
    pub const fn register(self) -> RegisterWord {
        match self {
            Self::Dmac => RegisterWord(0x0094_4078),
            Self::PmacBit12 => RegisterWord(0x00aa_12b8),
            Self::WsibPause => RegisterWord(0x00b3_c000),
        }
    }

    /// Expected complete control word, preserving unrelated bits.
    const fn held_word(self, original: u32) -> u32 {
        match self {
            Self::Dmac => original & !1,
            Self::PmacBit12 => original | (1 << 12),
            Self::WsibPause => original | (1 << 7),
        }
    }

    /// Construct a typed operation only from an accessible word that
    /// actually needs changing. Already-held words do not authorize writes.
    #[must_use]
    pub const fn prepare(self, original: u32) -> Option<PreResetWrite> {
        let held = self.held_word(original);
        if matches!(original, u32::MAX | 0xdead_c0de) || held == original {
            None
        } else {
            Some(PreResetWrite {
                gate: self,
                word: held,
            })
        }
    }
}

/// Exact firmware-derived write, not an arbitrary diagnostic address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreResetWrite {
    gate: PreResetGate,
    word: u32,
}

impl PreResetWrite {
    /// Expected complete register readback.
    #[must_use]
    pub const fn word(self) -> u32 {
        self.word
    }

    /// Encode the typed control write through the original firmware lane.
    ///
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_write(
            self.gate.register().offset(),
            self.word(),
            transaction,
            output,
        )
    }
}

/// Phase at which the original paired gate operation stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreResetPhase {
    /// Read both original words before any writes.
    Baseline,
    /// Reobserve the pair before operating on this member.
    BeforeWrite(usize),
    /// Submit the single intended write to this member.
    Write(usize),
    /// Reobserve the pair after acknowledgement of this member's write.
    AfterWrite(usize),
}

/// Failure to establish the original paired control readback.
/// The cold-only diagnostic owner must retain the epoch on failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreResetPairError<E> {
    /// Firmware exchange or original owner failed.
    Access {
        /// Exact phase, including whether a write was attempted.
        phase: PreResetPhase,
        /// Original reader or writer error.
        error: E,
    },
    /// Original register was inaccessible.
    Unavailable([u32; 2]),
    /// Either complete original register word changed unexpectedly.
    Changed {
        /// Phase at which the mismatch was observed.
        phase: PreResetPhase,
        /// Complete expected paired words.
        expected: [u32; 2],
        /// Complete observed paired words.
        observed: [u32; 2],
    },
}

/// Original and held complete words, in physical member order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PreResetPair {
    /// The firmware-derived control observed.
    pub gate: PreResetGate,
    /// Both initial control words.
    pub original: [u32; 2],
    /// Both words after the gate operation.
    pub held: [u32; 2],
}

impl PreResetPair {
    /// Apply a gate at most once to each original member needing a change.
    ///
    /// The caller binds both closures to the same original firmware
    /// incarnations and parked producer inventory. It must not retry
    /// the operation after an uncertain command.
    ///
    /// # Errors
    /// Access failure, unavailable baseline, or unexpected readback
    /// of either member before or after a write.
    pub fn hold<E>(
        gate: PreResetGate,
        mut read: impl FnMut(RegisterWord) -> Result<[u32; 2], E>,
        mut write: impl FnMut(usize, PreResetWrite) -> Result<(), E>,
    ) -> Result<Self, PreResetPairError<E>> {
        let register = gate.register();
        let mut read_at =
            |phase| read(register).map_err(|error| PreResetPairError::Access { phase, error });
        let original = read_at(PreResetPhase::Baseline)?;
        if original
            .iter()
            .any(|&word| matches!(word, u32::MAX | 0xdead_c0de))
        {
            return Err(PreResetPairError::Unavailable(original));
        }
        let mut verify = |phase, expected| {
            let observed = read_at(phase)?;
            if observed != expected {
                return Err(PreResetPairError::Changed {
                    phase,
                    expected,
                    observed,
                });
            }
            Ok(())
        };
        let mut held = original;
        for (member, word) in original.into_iter().enumerate() {
            verify(PreResetPhase::BeforeWrite(member), held)?;
            if let Some(command) = gate.prepare(word) {
                write(member, command).map_err(|error| PreResetPairError::Access {
                    phase: PreResetPhase::Write(member),
                    error,
                })?;
                held[member] = command.word();
                verify(PreResetPhase::AfterWrite(member), held)?;
            }
        }
        Ok(Self {
            gate,
            original,
            held,
        })
    }
}

/// TQM entire-cache diagnostic control qualified through the original WLFW lane.
///
/// Both original prefetch and peer admissions must already be held and
/// original cache configuration zero independently observed. A successful
/// write and self-cleared request do not establish fresh cache completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TqmCache {
    /// Request the firmware's entire-cache operation with invalidation.
    FlushEntire,
    /// Restore the independently observed original zero configuration.
    Restore,
}

impl TqmCache {
    /// Exact firmware command value.
    #[must_use]
    pub const fn word(self) -> u32 {
        match self {
            Self::FlushEntire => 3,
            Self::Restore => 0,
        }
    }

    /// Encode the qualified TQM cache control register write only.
    ///
    /// # Errors
    /// The complete datagram does not fit the output buffer.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_write(0x00a3_e038, self.word(), transaction, output)
    }
}

fn encode_write(
    offset: u32,
    word: u32,
    transaction: u16,
    output: &mut [u8],
) -> Result<usize, Error> {
    let [a, b, c, d] = word.to_le_bytes();
    encode_fields(
        Header {
            kind: Kind::Request,
            transaction,
            message: MessageId::ATHDIAG_WRITE,
        },
        &[
            (1, Some(&offset.to_le_bytes())),
            (2, Some(&0_u32.to_le_bytes())),
            (3, Some(&[4, 0, a, b, c, d])),
        ],
        output,
    )
}

/// Firmware-owned peer MLO endpoints on each Wave7 radio.
/// These are diagnostic addresses, not host MMIO routing permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MloRing {
    /// RXDMA producer OUT1.
    RxDmaOut1,
    /// RXDMA producer OUT2.
    RxDmaOut2,
    /// REO consumer IN1.
    ReoIn1,
    /// REO consumer IN2.
    ReoIn2,
    /// TQM producer OUT1, with its original chip layout.
    TqmOut1(crate::ce_hw::Chip),
    /// TQM producer OUT2, with its original chip layout.
    TqmOut2(crate::ce_hw::Chip),
    /// TQM consumer IN1, with its original chip layout.
    TqmIn1(crate::ce_hw::Chip),
    /// TQM consumer IN2, with its original chip layout.
    TqmIn2(crate::ce_hw::Chip),
}

impl MloRing {
    /// Whether this layout matches the original running chip.
    #[must_use]
    pub const fn valid_on(self, chip: crate::ce_hw::Chip) -> bool {
        match self {
            Self::TqmOut1(layout)
            | Self::TqmOut2(layout)
            | Self::TqmIn1(layout)
            | Self::TqmIn2(layout) => {
                matches!(
                    (layout, chip),
                    (crate::ce_hw::Chip::Ipq5332, crate::ce_hw::Chip::Ipq5332)
                        | (crate::ce_hw::Chip::Qcn6432, crate::ce_hw::Chip::Qcn6432)
                )
            }
            _ => true,
        }
    }

    /// Original register block base.
    #[must_use = "use the original register block base"]
    pub const fn base(self) -> u32 {
        match self {
            Self::RxDmaOut1 => 0x0094_27f8,
            Self::RxDmaOut2 => 0x0094_2888,
            Self::ReoIn1 => 0x00a3_8110,
            Self::ReoIn2 => 0x00a3_81a0,
            Self::TqmOut1(chip) => tqm_base(chip, 0x00a3_c624),
            Self::TqmOut2(chip) => tqm_base(chip, 0x00a3_c6b4),
            Self::TqmIn1(chip) => tqm_base(chip, 0x00a3_c504),
            Self::TqmIn2(chip) => tqm_base(chip, 0x00a3_c594),
        }
    }

    /// Local DMA pointer writeback register.
    #[must_use = "use the original pointer writeback register"]
    pub const fn writeback(self) -> u32 {
        self.base()
            + match self {
                Self::RxDmaOut1 | Self::RxDmaOut2 | Self::TqmOut1(_) | Self::TqmOut2(_) => 0x14,
                Self::ReoIn1 | Self::ReoIn2 | Self::TqmIn1(_) | Self::TqmIn2(_) => 0x1c,
            }
    }

    /// Original producer/consumer MLO engine register.
    #[must_use]
    pub const fn engine(self) -> RegisterWord {
        RegisterWord(self.base() + 0x74)
    }

    /// Consumer prefetch timer and status, in that order.
    /// Producers do not have these consumer registers.
    #[must_use]
    pub const fn consumer_prefetch(self) -> Option<[RegisterWord; 2]> {
        match self {
            Self::ReoIn1 | Self::ReoIn2 | Self::TqmIn1(_) | Self::TqmIn2(_) => Some([
                RegisterWord(self.base() + 0x40),
                RegisterWord(self.base() + 0x44),
            ]),
            _ => None,
        }
    }

    /// Local enable register, accessible via original firmware diagnostics.
    #[must_use = "use the original firmware-local control register"]
    pub const fn control(self) -> RegisterWord {
        RegisterWord(self.base() + 0x10)
    }
}

/// Local MLO pointer-fetch fields from the original engine word.
///
/// These fields describe controls and sampled state, not completion of
/// outstanding DMA. The vendor close path clears interval bits 4..6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloEngineWord(u32);

impl MloEngineWord {
    /// Decode one accessible full engine word.
    #[must_use]
    pub const fn new(word: u32) -> Option<Self> {
        if matches!(word, u32::MAX | 0xdead_c0de) {
            None
        } else {
            Some(Self(word))
        }
    }

    /// Original full word.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Configured pointer-fetch interval field, not a time in seconds.
    #[must_use]
    pub const fn interval(self) -> u32 {
        (self.0 >> 4) & 7
    }

    /// Third SRNG state-machine field.
    #[must_use]
    pub const fn state3(self) -> u32 {
        (self.0 >> 7) & 3
    }

    /// Value produced by the vendor interval-clear operation.
    /// This is a proposed register value, not authority to write it.
    #[must_use]
    pub const fn without_interval(self) -> u32 {
        self.0 & !0x70
    }
}

/// Consumer prefetch configuration and current status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConsumerPrefetch {
    /// Full original timer word.
    pub timer: ReadResult,
    /// Full original prefetch status word.
    pub status: ReadResult,
}

impl ConsumerPrefetch {
    /// Read the consumer-only prefetch registers of the exact ring.
    ///
    /// # Errors
    /// The original firmware diagnostic read failed.
    pub fn read<E>(
        ring: MloRing,
        mut read: impl FnMut(RegisterWord) -> Result<ReadResult, E>,
    ) -> Result<Option<Self>, E> {
        match ring.consumer_prefetch() {
            Some([timer, status]) => Ok(Some(Self {
                timer: read(timer)?,
                status: read(status)?,
            })),
            None => Ok(None),
        }
    }

    /// Configured timer mode (three bits).
    #[must_use]
    pub const fn mode(self) -> Option<u32> {
        match self.timer {
            ReadResult::Word(word) => Some(word & 7),
            _ => None,
        }
    }

    /// Outstanding prefetched entries (eight-bit count).
    #[must_use]
    pub const fn count(self) -> Option<u32> {
        match self.status {
            ReadResult::Word(word) => Some((word >> 16) & 0xff),
            _ => None,
        }
    }

    /// Internal tail pointer, not a host DMA address.
    #[must_use]
    pub const fn tail(self) -> Option<u32> {
        match self.status {
            ReadResult::Word(word) => Some(word & 0xffff),
            _ => None,
        }
    }
}

/// Read-only sample of one original local peer endpoint's fetch controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloFetchSample {
    /// Original engine word, including explicit refusal/unavailability.
    pub engine: ReadResult,
    /// Consumer-only prefetch registers; absent on producers.
    pub prefetch: Option<ConsumerPrefetch>,
}

impl MloFetchSample {
    /// Observe the exact ring's fetch controls through the firmware lane.
    ///
    /// # Errors
    /// Transport or protocol failures from the reader.
    pub fn read<E>(
        ring: MloRing,
        mut read: impl FnMut(RegisterWord) -> Result<ReadResult, E>,
    ) -> Result<Self, E> {
        let engine = read(ring.engine())?;
        let prefetch = ConsumerPrefetch::read(ring, read)?;
        Ok(Self { engine, prefetch })
    }
}

/// One family of firmware-owned MLO peer links.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerMlo {
    /// RXDMA outputs paired with REO inputs.
    RxDmaReo,
    /// TQM outputs paired with TQM inputs.
    Tqm,
}

impl PeerMlo {
    /// Original chip-specific layout, in source-first admission order.
    #[must_use]
    pub const fn rings(self, chip: crate::ce_hw::Chip) -> [MloRing; 4] {
        match self {
            Self::RxDmaReo => [
                MloRing::RxDmaOut1,
                MloRing::RxDmaOut2,
                MloRing::ReoIn1,
                MloRing::ReoIn2,
            ],
            Self::Tqm => [
                MloRing::TqmOut1(chip),
                MloRing::TqmOut2(chip),
                MloRing::TqmIn1(chip),
                MloRing::TqmIn2(chip),
            ],
        }
    }
}

const fn tqm_base(chip: crate::ce_hw::Chip, base: u32) -> u32 {
    base + match chip {
        crate::ce_hw::Chip::Ipq5332 => 0,
        crate::ce_hw::Chip::Qcn6432 => 4,
    }
}

/// A change to one qualified, configured MLO local ring enable.
///
/// The caller must independently verify paired geometry, empty occupancy,
/// state-machine fields and the original service before issuing the write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MloEnable {
    ring: MloRing,
    before: u32,
    word: u32,
}

impl MloEnable {
    /// Construct from the actual current MISC readback. Only the enable
    /// bit changes; inactive rings and unsupported control profiles are
    /// rejected, including inaccessible register sentinels.
    #[must_use = "retain the returned owner or validated protocol value"]
    pub const fn new(ring: MloRing, current: u32, enabled: bool) -> Option<Self> {
        if current & !0xc0 == 3 {
            Some(Self {
                ring,
                before: current,
                word: (current & !0x40) | if enabled { 0x40 } else { 0 },
            })
        } else {
            None
        }
    }

    /// Original firmware-local endpoint.
    #[must_use = "retain the original hardware ring identity"]
    pub const fn ring(self) -> MloRing {
        self.ring
    }

    /// Resulting control word.
    #[must_use = "encode the actual qualified control word"]
    pub const fn word(self) -> u32 {
        self.word
    }

    /// Check the target immediately before a proposed enable-bit change.
    /// The idle indication is independently sampled and may change.
    #[must_use]
    pub const fn matches_before(self, current: u32) -> bool {
        current & !0x80 == self.before & !0x80
    }

    /// Check actual readback. The idle bit may change independently;
    /// its assertion is not implied by clearing enable.
    #[must_use = "verify actual readback against the intended control state"]
    pub const fn matches(self, current: u32) -> bool {
        current & !0x80 == self.word & !0x80
    }

    /// Encode the qualified four-byte local control write.
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        encode_write(self.ring.control().offset(), self.word, transaction, output)
    }
}

/// A diagnostic operation on the original serialized WLFW command lane.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Command {
    /// Observe one aligned firmware register.
    Read(RegisterWord),
    /// Observe a fixed, revision-qualified DSP firmware word.
    FirmwareWord(FirmwareWord),
    /// Change the qualified TQM prefetch admission bit.
    Tqm(TqmPrefetch),
    /// Exercise a typed firmware-derived pre-reset hardware control.
    PreReset(PreResetWrite),
    /// Request the qualified TQM cache diagnostic, not a drain witness.
    TqmCache(TqmCache),
    /// Change one qualified peer MLO local enable.
    Mlo(MloEnable),
    /// Change one fetch control proposed by the retained peer closure.
    MloFetch(crate::dp_hw::peer::admission::fetch::FetchWrite),
}

impl Command {
    /// The standard WLFW wire message for this operation.
    #[must_use = "encode the exact firmware message identifier"]
    pub const fn message(self) -> MessageId {
        match self {
            Self::Read(_) | Self::FirmwareWord(_) => MessageId::ATHDIAG_READ,
            Self::Tqm(_)
            | Self::TqmCache(_)
            | Self::Mlo(_)
            | Self::MloFetch(_)
            | Self::PreReset(_) => MessageId::ATHDIAG_WRITE,
        }
    }

    /// Encode the requested operation.
    /// # Errors
    /// Insufficient output storage.
    pub fn encode(self, transaction: u16, output: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Read(word) => word.encode(transaction, output),
            Self::FirmwareWord(word) => word.encode(transaction, output),
            Self::Tqm(command) => command.encode(transaction, output),
            Self::PreReset(command) => command.encode(transaction, output),
            Self::TqmCache(command) => command.encode(transaction, output),
            Self::Mlo(command) => command.encode(transaction, output),
            Self::MloFetch(command) => encode_write(
                command.register().ok_or(Error::WrongMessage)?.offset(),
                command.word(),
                transaction,
                output,
            ),
        }
    }
}

/// Correlated firmware response, not a local register readback or a fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reply {
    /// Read result including refusal or inaccessible register.
    Read(ReadResult),
    /// Raw result of a control write; independently read back the gate.
    Write(FirmwareResult),
}

impl Reply {
    /// Decode the response after the owning session checks correlation.
    /// # Errors
    /// Wrong message or malformed response schema.
    pub fn response(datagram: Datagram<'_>) -> Result<Self, Error> {
        match datagram.header.message {
            MessageId::ATHDIAG_READ => ReadResult::response(datagram).map(Self::Read),
            MessageId::ATHDIAG_WRITE => {
                FirmwareResult::response(datagram, MessageId::ATHDIAG_WRITE).map(Self::Write)
            }
            _ => Err(Error::WrongMessage),
        }
    }
}
