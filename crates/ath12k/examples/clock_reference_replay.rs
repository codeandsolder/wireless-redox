//! Reproduce direct-register and WBM counter correspondence from original
//! bounded observer receipts, using the actual native clock tracker.
//! All supplied files must be independently verified as the same continuous
//! firmware/device epoch and in chronological order. Bounds supplied on the
//! command line are hypotheses to test, not measured hardware guarantees.

use std::{fs::File, io::Read, num::NonZeroU64};

use wireless_ath12k::{
    ce_hw::Chip,
    clock_telemetry::{
        Error, PacketField, PacketSource, TqmBufferBinding, TqmReferenceBinding,
        TqmReferencePolicy, TqmReferenceRead, TqmReferenceTracker,
    },
    ppdu_telemetry::capture::{Capture, Entry, MAX_BYTES, RegisterRecord, WbmRecord},
    transport::BootIdentity,
};
use wireless_mac80211::{
    clock_correlation::{
        Class, CrossTime, Domain, Error as SharedError, Interval, Limits, Mapping, Slot, Workspace,
    },
    telemetry::{Clock, Stamp},
};

type Result<T> = core::result::Result<T, String>;
const MAX_FILES: usize = 16;
const MAX_READS: usize = 256;
const HOST: Domain = Domain {
    clock: Clock {
        domain: NonZeroU64::MIN,
        hz: nz(1_000_000_000),
    },
    class: Class::HostMonotonic(nz(2)),
};

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(v) => v,
        None => unreachable!(),
    }
}

fn checked<T, E: core::fmt::Debug>(r: core::result::Result<T, E>) -> Result<T> {
    r.map_err(|e| format!("{e:?}"))
}

const fn member(chip: Chip) -> u64 {
    match chip {
        Chip::Ipq5332 => 0,
        Chip::Qcn6432 => 1,
    }
}

const fn boot(chip: Chip) -> BootIdentity {
    // Diagnostic receipt-local identity, not an actual firmware epoch ID.
    BootIdentity {
        device: nz(10 + member(chip)),
        generation: NonZeroU64::MIN,
    }
}

fn binding(chip: Chip) -> Result<TqmReferenceBinding> {
    checked(TqmReferenceBinding::new(
        boot(chip),
        boot(chip).device,
        Domain {
            clock: Clock {
                domain: nz(20 + member(chip)),
                hz: nz(1_000_000),
            },
            class: Class::DeviceCounter {
                device: boot(chip).device,
                counter: nz(30 + member(chip)),
            },
        },
        HOST,
        10,
        nz(5_000),
    ))
}

fn read_record(record: RegisterRecord) -> Result<TqmReferenceRead> {
    if !record.valid || record.selector_before != record.selector_after {
        return Err("unqualified aperture observation".into());
    }
    Ok(TqmReferenceRead {
        boot: boot(record.chip),
        raw: record.tqm,
        before: Stamp {
            clock: HOST.clock,
            ticks: record.tqm_bracket.before_ns,
        },
        after: Stamp {
            clock: HOST.clock,
            ticks: record.tqm_bracket.after_ns,
        },
        resolution_raw: record.resolution,
    })
}

fn load(path: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    checked(File::open(path))?
        .take(checked(u64::try_from(MAX_BYTES))? + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BYTES {
        return Err("receipt exceeds bounded storage".into());
    }
    Ok(bytes)
}

fn fit(captures: &[Capture<'_>], chip: Chip, policy: TqmReferencePolicy) -> Result<Mapping> {
    let mut records = Vec::new();
    for capture in captures {
        for entry in capture.entries() {
            if let Entry::Register(record) = entry
                && record.chip == chip
            {
                if records.len() == MAX_READS {
                    return Err("reference window exceeds replay limit".into());
                }
                records.push(read_record(record)?);
            }
        }
    }
    let first = *records.first().ok_or("no original reference reads")?;
    let mut tracker = checked(TqmReferenceTracker::new(
        binding(chip)?,
        first,
        policy,
        Limits {
            drift_ppb: policy.rate_error_ppb,
            wander_ppb: 0,
            outliers: 0,
            min_span_ns: 1_000_000_000,
            extrapolation_ns: 0,
        },
        vec![Slot::EMPTY; records.len()],
    ))?;
    for record in records.iter().skip(1) {
        checked(tracker.push(*record))?;
    }
    let mut scratch = vec![
        Workspace::EMPTY;
        checked(TqmReferenceTracker::<Vec<Slot>>::required_workspace(
            records.len()
        ))?
    ];
    let mapping = checked(tracker.fit(&mut scratch))?;
    println!(
        "{chip:?}: original reads={} independent={} last_extended={} wraps={} drift_ppb={:?} validity_ns={:?}",
        records.len(),
        tracker.len(),
        tracker.last_count(),
        tracker.last_count() >> 32,
        mapping.drift_ppb(),
        mapping.validity_ns()
    );
    Ok(mapping)
}

#[derive(Default, Debug)]
struct Audit {
    records: usize,
    absent: usize,
    outside: usize,
    projected: usize,
    unresolved: usize,
    age_bounds: Option<(i128, i128)>,
}

impl Audit {
    fn observe(&mut self, record: WbmRecord<'_>, mapping: &Mapping, age: Interval) -> Result<()> {
        self.records += 1;
        let Some(evidence) =
            checked(record.timing_evidence(boot(record.chip), PacketField::TqmBufferTimestamp))?
        else {
            self.absent += 1;
            return Ok(());
        };
        let PacketSource::Completion(ring) = evidence.source() else {
            return Err("noncompletion evidence".into());
        };
        let now = CrossTime::point(Stamp {
            clock: HOST.clock,
            ticks: record.boottime_ns,
        });
        // Only consider arrivals inside the fitted reference horizon.
        let source_now = match mapping.project_back(now) {
            Ok(value) => value,
            Err(SharedError::OutsideValidity) => {
                self.outside += 1;
                return Ok(());
            }
            Err(error) => return Err(format!("host reference: {error:?}")),
        };
        let buffer = checked(TqmBufferBinding::new(
            binding(record.chip)?,
            ring,
            nz(1024),
            checked(Interval::new(0, 1_023_999))?,
        ))?;
        let observation = match buffer.observe(evidence, *mapping, now, age) {
            Ok(value) => value,
            Err(Error::Correlation(SharedError::OutsideValidity)) => {
                self.unresolved += 1;
                return Ok(());
            }
            Err(error) => return Err(format!("buffer evidence: {error:?}")),
        };
        match observation.project(*mapping) {
            Ok(_) => {}
            Err(Error::Correlation(SharedError::OutsideValidity)) => {
                self.outside += 1;
                return Ok(());
            }
            Err(error) => return Err(format!("buffer projection: {error:?}")),
        }
        let [lo, hi] = checked(source_now.tick_bounds())?;
        let count = i128::from(observation.coordinate().count);
        let low = i128::from(lo.ticks / 1024) - count;
        let high = i128::from(hi.ticks / 1024) - count;
        self.age_bounds = Some(match self.age_bounds {
            Some((prior_lo, prior_hi)) => (prior_lo.min(low), prior_hi.max(high)),
            None => (low, high),
        });
        self.projected += 1;
        Ok(())
    }
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [gap, rate, residual, age, paths @ ..] = args.as_slice() else {
        return Err(
            "usage: clock_reference_replay MAX_GAP_NS RATE_PPB RESIDUAL_NS MAX_AGE_NS CAPTURE..."
                .into(),
        );
    };
    if paths.is_empty() || paths.len() > MAX_FILES {
        return Err("invalid receipt count".into());
    }
    let residual: i128 = checked(residual.parse())?;
    if residual < 0 {
        return Err("negative residual magnitude".into());
    }
    let policy = TqmReferencePolicy {
        rate_error_ppb: checked(rate.parse())?,
        max_gap_ns: checked(gap.parse())?,
        residual_ns: checked(Interval::new(-residual, residual))?,
    };
    let age = checked(Interval::new(0, checked(age.parse())?))?;
    let raw: Vec<_> = paths.iter().map(|p| load(p)).collect::<Result<_>>()?;
    let captures: Vec<_> = raw
        .iter()
        .map(|b| checked(Capture::parse(b)))
        .collect::<Result<_>>()?;
    if captures.iter().any(|c| !c.stats().lossless()) {
        return Err("observer reported loss".into());
    }
    let mut last = None;
    for capture in &captures {
        for entry in capture.entries() {
            let time = match entry {
                Entry::Ppdu(r) => r.boottime_ns,
                Entry::Wbm(r) => r.boottime_ns,
                Entry::Offset(r) => r.boottime_ns,
                Entry::Register(r) => r.boottime_ns,
            };
            if last.is_some_and(|prior| time < prior) {
                return Err("receipt order or overlap".into());
            }
            last = Some(time);
        }
    }
    println!(
        "explicit replay hypotheses: {policy:?}, maximum buffer age={age:?}, scale=1024, residual=0..1023999 ns"
    );
    let mappings = [
        fit(&captures, Chip::Ipq5332, policy)?,
        fit(&captures, Chip::Qcn6432, policy)?,
    ];
    let mut audit = [Audit::default(), Audit::default()];
    for capture in &captures {
        for entry in capture.entries() {
            if let Entry::Wbm(record) = entry {
                let index = checked(usize::try_from(member(record.chip)))?;
                audit[index].observe(record, &mappings[index], age)?;
            }
        }
    }
    println!("IPQ WBM: {:?}\nQCN WBM: {:?}", audit[0], audit[1]);
    if audit.iter().any(|a| a.unresolved != 0) {
        return Err("buffer observations inconsistent with supplied hypothesis".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exact 146 original register/WBM record headers and payloads from
    // the four hash-verified third-boot receipts, in original order.
    // Only the envelope count is regenerated; PPDU/offset records are
    // intentionally omitted. See the qualification record for hashes.
    const ORIGINAL: &[u8] =
        include_bytes!("../tests/fixtures/wbe-clock-register-wbm-long-baseline.bin");

    fn policy(gap: u64) -> Result<TqmReferencePolicy> {
        Ok(TqmReferencePolicy {
            rate_error_ppb: 1000,
            max_gap_ns: nz(gap),
            residual_ns: checked(Interval::new(-1000, 1000))?,
        })
    }

    #[test]
    fn original_registers_and_status_only_wbm_replay_without_inferred_transmitter() -> Result<()> {
        let capture = checked(Capture::parse(ORIGINAL))?;
        assert_eq!(capture.stats().records, 146);
        assert!(capture.stats().lossless());
        let captures = [capture];
        // An expired continuity horizon rejects the original gap.
        assert!(fit(&captures, Chip::Ipq5332, policy(150_000_000_000)?).is_err());
        let mappings = [
            fit(&captures, Chip::Ipq5332, policy(6_000_000_000_000)?)?,
            fit(&captures, Chip::Qcn6432, policy(6_000_000_000_000)?)?,
        ];
        for (mapping, (original_interior, before, after)) in mappings.iter().zip([
            (6_753_309_805, 11_037_922_920_387, 11_037_922_921_012),
            (6_753_206_571, 11_037_819_687_929, 11_037_819_689_554),
        ]) {
            assert_eq!(mapping.sample_count(), 40);
            let projected = checked(mapping.project(CrossTime::new(
                Stamp {
                    clock: mapping.pair().source().clock,
                    ticks: original_interior,
                },
                checked(Interval::new(-1000, 1000))?,
            )))?;
            assert_eq!(projected.anchor().clock, HOST.clock);
            let [lo, hi] = checked(projected.tick_bounds())?;
            assert!(lo.ticks <= after && hi.ticks >= before);
        }
        let mut audit = [Audit::default(), Audit::default()];
        for entry in capture.entries() {
            if let Entry::Wbm(record) = entry {
                let index = checked(usize::try_from(member(record.chip)))?;
                audit[index].observe(
                    record,
                    &mappings[index],
                    checked(Interval::new(0, 100_000_000))?,
                )?;
            }
        }
        assert_eq!((audit[0].records, audit[0].absent), (7, 7));
        assert_eq!((audit[1].records, audit[1].absent), (59, 9));
        assert_eq!(audit[1].unresolved, 0);
        assert_eq!(audit[1].projected, 50);
        assert_eq!(audit[1].outside, 0);
        assert_eq!(audit[1].age_bounds, Some((2, 19)));
        // A 1-ms bound is inconsistent with every original valid
        // buffer observation; do not silently choose another wrap.
        let mut too_young = Audit::default();
        for entry in capture.entries() {
            if let Entry::Wbm(record) = entry
                && record.chip == Chip::Qcn6432
            {
                too_young.observe(record, &mappings[1], checked(Interval::new(0, 1_000_000))?)?;
            }
        }
        assert_eq!(too_young.unresolved, 50);
        assert_eq!(too_young.projected, 0);
        Ok(())
    }
}
