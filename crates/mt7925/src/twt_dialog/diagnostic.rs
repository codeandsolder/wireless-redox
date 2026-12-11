// SPDX-License-Identifier: GPL-2.0-only
//! Read-only observations of the exact August 2026 Wyse firmware's
//! diagnostic BSS state and firmware scheduler agreement rows.
//!
//! These are non-atomic memory observations, not command completion,
//! RF-service, peer-teardown or producer-fence receipts.

use wireless_mac80211::twt::Ticket;

use crate::{board_policy::Digests, session::Epoch, station::Registry};

use super::{Control, Diagnostic, Record, TABLE_COUNT, Target, TsfBinding};

pub mod scheduler;

const GUARDS: [(u32, u32); 5] = [
    (0x0221_bfc4, 0x14),
    (0x0221_bfc8, 0xe002_e834),
    (0x0222_8858, 0x5f74_7774), // twt_
    (0x0222_885c, 0x0061_7473), // sta
    (0x0222_8878, 0xe009_bebc),
];
const BASE: u32 = 0x0226_4e38;
const STRIDE: u32 = 40;
const TABLE_BASE: u32 = 0x0226_4300;
const TABLE_STRIDE: u32 = 80;

/// Layout selected from actual downloaded image digests, in one boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout(Epoch);

/// Two observations of the original BSS's raw state, bracketed by the
/// live command and diagnostic dispatch identities. These are not an
/// atomic read of autonomous firmware memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    binding: TsfBinding,
    before: Diagnostic,
    after: Diagnostic,
}

impl Sample {
    /// Original acknowledged BSS revision, not a recycled BSS index.
    #[must_use = "correlate both reads to the original BSS incarnation"]
    pub const fn binding(self) -> TsfBinding {
        self.binding
    }

    /// Retain both actual reads, including changing opaque fields.
    #[must_use = "preserve both raw reads rather than infer a stable state"]
    pub const fn entries(self) -> [Diagnostic; 2] {
        [self.before, self.after]
    }

    /// The observed flag, flow selectors and count match in both reads.
    /// This does not prove that the values stayed constant between reads,
    /// that an agreement was installed, or that RF was awake.
    #[must_use = "check repeated configuration without inferring installation"]
    pub fn fields_match(self) -> bool {
        self.before.agreement_flag() == self.after.agreement_flag()
            && self.before.flow_ids() == self.after.flow_ids()
            && self.before.flow_count() == self.after.flow_count()
    }
}

/// Read-only diagnostic outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Observation<T = Sample> {
    /// Raw paired observation with both live guards matched.
    Sample(T),
    /// Original layout and BSS belong to different boots.
    ForeignEpoch,
    /// Actual dispatch identity differs from the qualified image.
    LayoutMismatch,
    /// The device returned an unavailable guard or entire record.
    Unavailable,
    /// A table index lies outside the recovered firmware table.
    InvalidIndex,
}

impl<T> Observation<T> {
    fn map<U>(self, convert: impl FnOnce(T) -> U) -> Observation<U> {
        match self {
            Self::Sample(sample) => Observation::Sample(convert(sample)),
            Self::ForeignEpoch => Observation::ForeignEpoch,
            Self::LayoutMismatch => Observation::LayoutMismatch,
            Self::Unavailable => Observation::Unavailable,
            Self::InvalidIndex => Observation::InvalidIndex,
        }
    }
}

fn guard<T, E>(read: &mut impl FnMut(u32) -> Result<u32, E>) -> Result<Option<Observation<T>>, E> {
    let mut matched = true;
    for (address, expected) in GUARDS {
        let value = read(address)?;
        if value == u32::MAX {
            return Ok(Some(Observation::Unavailable));
        }
        matched &= value == expected;
    }
    Ok((!matched).then_some(Observation::LayoutMismatch))
}

fn entry<E>(read: &mut impl FnMut(u32) -> Result<u32, E>, bss: u8) -> Result<Diagnostic, E> {
    let base = BASE + u32::from(bss) * STRIDE;
    let mut bytes = [0; 40];
    for (index, word) in (0..10_u32).zip(bytes.as_chunks_mut::<4>().0) {
        word.copy_from_slice(&read(base + index * 4)?.to_le_bytes());
    }
    Ok(Diagnostic(bytes))
}

impl Layout {
    /// Qualify only the exact retained firmware images of this boot.
    #[must_use = "use diagnostics only for the exact qualified firmware boot"]
    pub fn qualify(epoch: Epoch, digests: Digests) -> Option<Self> {
        (digests == Digests::WYSE).then_some(Self(epoch))
    }

    /// Original physical boot identity.
    #[must_use = "reject diagnostics from another physical boot"]
    pub const fn epoch(self) -> Epoch {
        self.0
    }

    /// Read the original acknowledged BSS index, not its hardware-BSSID
    /// selector. The platform serializes this observation with the same
    /// station and control owners and revalidates the binding before/after.
    /// No register is written except by the original remap access backend.
    /// # Errors
    /// A physical register read failed.
    pub fn observe<E>(
        self,
        binding: TsfBinding,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation, E> {
        if binding.interface.epoch != self.0 {
            return Ok(Observation::ForeignEpoch);
        }
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        let before = entry(&mut read, binding.query.bss)?;
        let after = entry(&mut read, binding.query.bss)?;
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        if before.bytes() == &[u8::MAX; 40] || after.bytes() == &[u8::MAX; 40] {
            return Ok(Observation::Unavailable);
        }
        Ok(Observation::Sample(Sample {
            binding,
            before,
            after,
        }))
    }
}

/// The firmware's copied configuration, excluding dynamic next-window
/// timestamps and its separately allocated scheduler-context selector.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Configuration {
    /// Original negotiated target, not the next scheduled service period.
    pub target_tsf: u64,
    /// Full mantissa shifted by the original exponent, in microseconds.
    pub interval_us: u64,
    /// Original duration converted to microseconds.
    pub duration_us: u32,
    /// Original peer/group selector.
    pub peer: u16,
    /// Original own-MAC selector.
    pub own_mac: u8,
    /// Original flow selector.
    pub flow: u8,
    /// Original firmware BSS selector.
    pub bss: u8,
    /// Original AP-role byte.
    pub role: u8,
    /// Original parameter bitmap.
    pub flags: u8,
}

/// Exact 80-byte firmware scheduler row. The firmware retains stale
/// configuration bytes after clearing the valid flag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableEntry([u8; 80]);

impl TableEntry {
    /// All original bytes, including moving window fields and opaque state.
    #[must_use = "retain opaque and dynamic bytes as original evidence"]
    pub const fn bytes(&self) -> &[u8; 80] {
        &self.0
    }

    /// Raw validity byte, not an inferred boolean.
    #[must_use = "distinguish vacant from active and unknown validity states"]
    pub const fn valid(self) -> u8 {
        self.0[0x20]
    }

    /// Firmware-initialized row identity.
    #[must_use = "validate the original firmware row identity"]
    pub const fn index(self) -> u8 {
        self.0[0x2b]
    }

    /// Full original configuration. These bytes are not authoritative
    /// configuration when the validity byte is zero.
    #[must_use = "compare configuration only when its original validity is established"]
    pub const fn configuration(self) -> Configuration {
        let b = self.0;
        let (words, _) = b.as_chunks::<8>();
        Configuration {
            target_tsf: u64::from_le_bytes(words[2]),
            interval_us: u64::from_le_bytes(words[3]),
            duration_us: u32::from_le_bytes([b[0x24], b[0x25], b[0x26], b[0x27]]),
            peer: u16::from_le_bytes([b[0x22], b[0x23]]),
            own_mac: b[0x21],
            flow: b[0x28],
            bss: b[0x2a],
            role: b[0x2c],
            flags: b[0x2d],
        }
    }
}

/// Exact original joined publication, issued only by the device agreement
/// owner.
///
/// Retaining a request is harmless after the operation is retired:
/// the returned observation must rejoin this same ticket at the owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Publication {
    pub(super) ticket: Ticket,
    pub(super) binding: TsfBinding,
    pub(super) record: Record,
}

impl Publication {
    /// Original agreement/action identity, not merely a recycled row index.
    #[must_use = "bind reads to the exact original action ticket"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }

    /// Original acknowledged BSS incarnation.
    #[must_use = "validate the original BSS before and after the read"]
    pub const fn binding(&self) -> TsfBinding {
        self.binding
    }

    /// Rejoin the original acknowledged BSS around a physical read.
    ///
    /// An already published operation may need reconciliation after
    /// packet admission closes, including an add that raced peer teardown.
    /// Only the exact retained revision and activation are readable.
    /// A standalone diagnostic or TSF query cannot use this exception.
    /// This does not authorize a new operation or reopening service.
    /// # Errors
    /// Retired, reconfigured, reopened or otherwise foreign BSS.
    pub fn validate(&self, registry: &Registry) -> Result<(), super::Error> {
        self.binding.validate_phase(registry, true)
    }

    /// Exact record that reached the original producer.
    #[must_use = "compare against the record that actually reached the producer"]
    pub const fn record(&self) -> Record {
        self.record
    }
}

/// A guarded observation produced by reading for an original joined
/// publication.
///
/// A raw idle-table sample cannot be relabeled as this receipt.
/// The autonomous firmware can still mutate between reads; neither a match
/// nor a vacant row qualifies an effect/fence by itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PublishedSample {
    publication: Publication,
    sample: TableSample,
}

impl PublishedSample {
    /// Original joined publication used for these physical reads.
    #[must_use = "rejoin the observation to the exact still-retained publication"]
    pub const fn publication(&self) -> &Publication {
        &self.publication
    }

    /// Both original raw rows.
    #[must_use = "inspect both original table reads before interpreting evidence"]
    pub const fn sample(&self) -> &TableSample {
        &self.sample
    }
}

/// A pair of independently read scheduler rows. Neither read is atomic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableSample {
    binding: TsfBinding,
    index: u8,
    before: TableEntry,
    after: TableEntry,
}

/// Comparison of the two raw observations against an exact command.
/// No variant by itself authorizes completion or recycling of an agreement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TableComparison {
    /// Both validity bytes are zero, with the original row identity.
    Vacant,
    /// Both active rows contain the exact copied add configuration.
    MatchesAdd,
    /// Both active rows still contain the original delete target.
    DeleteTargetPresent,
    /// Both active configurations agree but differ from the original command.
    Different,
    /// Validity or copied configuration differs between the two reads.
    Changing,
    /// Unqualified command or unexpected validity/row identity.
    Unsupported,
    /// Command and sample address different table or BSS selectors.
    Foreign,
}

impl TableSample {
    /// Original acknowledged BSS incarnation.
    #[must_use = "retain the acknowledged BSS incarnation across the read"]
    pub const fn binding(&self) -> TsfBinding {
        self.binding
    }

    /// Global firmware table index (not a BSS index).
    #[must_use = "compare the actual global table index independently of the BSS index"]
    pub const fn index(&self) -> u8 {
        self.index
    }

    /// Preserve both complete reads without treating moving windows as changes
    /// to the installed configuration.
    #[must_use = "preserve both raw rows including changing timing fields"]
    pub const fn entries(&self) -> [TableEntry; 2] {
        [self.before, self.after]
    }

    /// Compare the copied fields with an exact original command. A vacant
    /// row does not establish peer cleanup, an ACK does not establish
    /// installation, and identical reads do not exclude an ABA transition.
    #[must_use = "distinguish matched configuration from independent physical completion"]
    pub fn compare(&self, record: Record) -> TableComparison {
        let b = record.bytes();
        if self.index != b[8] || self.binding.query.bss != b[15] {
            return TableComparison::Foreign;
        }
        if Target::new(b[8], b[15], b[10], b[11], record.peer_selector()).is_err()
            || b[1..4] != [0; 3]
            || self.before.index() != self.index
            || self.after.index() != self.index
            || self.before.valid() > 1
            || self.after.valid() > 1
        {
            return TableComparison::Unsupported;
        }
        let expected = match record.control() {
            Control::Add => {
                let mantissa = u64::from(u16::from_le_bytes([b[24], b[25]]));
                let Some(interval) = mantissa.checked_shl(u32::from(b[26])) else {
                    return TableComparison::Unsupported;
                };
                if interval == 0
                    || interval >> b[26] != mantissa
                    || b[14] == 0
                    || b[27] != 0
                    || b[28] & !7 != 0
                    || b[29..].iter().any(|byte| *byte != 0)
                {
                    return TableComparison::Unsupported;
                }
                Some(Configuration {
                    target_tsf: record.target_tsf(),
                    interval_us: interval,
                    duration_us: u32::from(b[14]) * 256,
                    peer: record.peer_selector(),
                    own_mac: b[10],
                    flow: b[11],
                    bss: b[15],
                    role: b[27],
                    flags: b[28],
                })
            }
            Control::Delete if b[14] == 0 && b[16..].iter().all(|byte| *byte == 0) => None,
            _ => return TableComparison::Unsupported,
        };
        if self.before.valid() != self.after.valid() {
            return TableComparison::Changing;
        }
        if self.before.valid() == 0 {
            return TableComparison::Vacant;
        }
        let config = self.before.configuration();
        if config != self.after.configuration() {
            return TableComparison::Changing;
        }
        if config.peer != record.peer_selector()
            || config.own_mac != b[10]
            || config.flow != b[11]
            || config.bss != b[15]
        {
            return TableComparison::Different;
        }
        match expected {
            None => TableComparison::DeleteTargetPresent,
            Some(expected) if config == expected => TableComparison::MatchesAdd,
            Some(_) => TableComparison::Different,
        }
    }
}

fn table_entry<E>(
    read: &mut impl FnMut(u32) -> Result<u32, E>,
    index: u8,
) -> Result<TableEntry, E> {
    let base = TABLE_BASE + u32::from(index) * TABLE_STRIDE;
    let mut bytes = [0; 80];
    for (offset, word) in (0..20_u32).zip(bytes.as_chunks_mut::<4>().0) {
        word.copy_from_slice(&read(base + offset * 4)?.to_le_bytes());
    }
    Ok(TableEntry(bytes))
}

impl Layout {
    /// Sample the exact joined publication, not an arbitrary caller-selected
    /// table slot. The original owner must rejoin the result after the read.
    /// # Errors
    /// A physical register read failed.
    pub fn observe_publication<E>(
        self,
        publication: &Publication,
        read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation<PublishedSample>, E> {
        self.observe_table(publication.binding, publication.record.bytes()[8], read)
            .map(|result| {
                result.map(|sample| PublishedSample {
                    publication: *publication,
                    sample,
                })
            })
    }

    /// Read one global scheduler slot using the exact qualified firmware
    /// layout and the same original station/remap ownership as BSS reads.
    /// The caller revalidates the acknowledged BSS before and after the
    /// physical read; the firmware can still mutate its own memory.
    /// # Errors
    /// A physical register read failed.
    pub fn observe_table<E>(
        self,
        binding: TsfBinding,
        index: u8,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<Observation<TableSample>, E> {
        if binding.interface.epoch != self.0 {
            return Ok(Observation::ForeignEpoch);
        }
        if index >= TABLE_COUNT {
            return Ok(Observation::InvalidIndex);
        }
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        let before = table_entry(&mut read, index)?;
        let after = table_entry(&mut read, index)?;
        if let Some(failure) = guard(&mut read)? {
            return Ok(failure);
        }
        if before.bytes() == &[u8::MAX; 80] || after.bytes() == &[u8::MAX; 80] {
            return Ok(Observation::Unavailable);
        }
        Ok(Observation::Sample(TableSample {
            binding,
            index,
            before,
            after,
        }))
    }
}
