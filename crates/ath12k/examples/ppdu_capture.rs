//! Inspect original physical PPDU captures without inferring completion or rates.

use std::{collections::BTreeMap, fs::File, io::Read};

use wireless_ath12k::{
    ce_hw::Chip,
    ppdu_telemetry::{
        AckBa, Common, Completion, Framing, Profile, Report, Tlv, UserRate, Value,
        capture::{Capture, Entry, MAX_BYTES, Record, WbmRecord},
    },
    wbm,
};

#[derive(Debug, Default)]
struct RouteSummary {
    reports: u64,
    raw_errors: u64,
    typed_errors: u64,
    trailing_bytes: u64,
    marker_bytes: u64,
    foreign_common: u64,
    foreign_ack: u64,
    inconsistent_completion: u64,
    // Rate projection is separate from original wire decoding and accounting.
    projected_rates: u64,
    unprojectable_rates: u64,
    unknown_rate_width: u64,
    unknown_rate_gi: u64,
    shapes: BTreeMap<(u16, usize), u64>,
    // This is a histogram of original wire IDs, not PPDU occurrences.
    ids: BTreeMap<u32, u64>,
}

#[derive(Debug, Default)]
struct Audit {
    invalid_envelopes: u64,
    routes: BTreeMap<(u8, u8, u8), RouteSummary>,
    replication: ReplicationAudit,
    wbm: WbmAudit,
    offset_records: [u64; 2],
    register_records: [[u64; 2]; 2],
}

const fn member(chip: Chip) -> u8 {
    match chip {
        Chip::Ipq5332 => 0,
        Chip::Qcn6432 => 1,
    }
}

// A capture-wide content inventory, not an online deduplicator. Identical
// bytes may recur in distinct occurrences; the raw counts remain visible.
#[derive(Debug, Default)]
struct ReplicationAudit {
    standalone: BTreeMap<Vec<u8>, AckPattern>,
    common: BTreeMap<u32, Vec<CommonObservation>>,
}

#[derive(Debug)]
struct AckPattern {
    ack: AckBa,
    copies: [u64; 2],
    latest_ns: u64,
}

#[derive(Debug)]
struct CommonObservation {
    member: u8,
    boottime_ns: u64,
    common: Common,
    completions: Vec<Completion>,
    rates: Vec<UserRate>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ReplicationSummary {
    distinct_patterns: usize,
    both_members: usize,
    exactly_one_per_member: usize,
    unmatched: usize,
    ambiguous: usize,
    unique_exact: [usize; 2],
    unique_bit25: [usize; 2],
    unique_after_all_copies: usize,
    unique_matching_success: usize,
}

// Observed ring owner and wire candidates are separate; a WSI
// completion ring need not be the transmitting radio.
#[derive(Debug, Default)]
struct WbmAudit {
    sources: BTreeMap<(u8, u8, String, u8), u64>,
    tqm: Vec<(u8, u64, wbm::TqmStatus)>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct WbmSummary {
    tqm: usize,
    invalid_details: usize,
    no_common_candidate: usize,
    ambiguous_common_candidates: usize,
    unique_same_member: usize,
    unique_other_member: usize,
    unique_peer_tid_equal: usize,
    unique_mld_namespace: usize,
    unique_single_user_peer_pairs: BTreeMap<(u8, u8, u16, u16), u64>,
    unique_single_rate_mcs_equal: usize,
    unique_rate_tsf_delta: BTreeMap<(u8, u8, u32), u64>,
    unique_common_after_wbm: usize,
    unique_common_before_or_equal: usize,
}

impl WbmAudit {
    fn observe(&mut self, record: WbmRecord<'_>, details: bool) {
        let member = member(record.chip);
        if let Some((source, reason)) = record.source() {
            *self
                .sources
                .entry((member, record.ring, format!("{source:?}"), reason))
                .or_default() += 1;
        }
        let status = record.tqm();
        if let Some(status) = status {
            self.tqm.push((member, record.boottime_ns, status));
        }
        if details {
            println!(
                "wbm member={member} ring={} ns={} source={:?} tqm={status:?}",
                record.ring,
                record.boottime_ns,
                record.source()
            );
        }
    }

    fn summarize(&self, common: &BTreeMap<u32, Vec<CommonObservation>>) -> WbmSummary {
        // Diagnostic projection into the WBM's observed 24-bit field.
        // Never reinterpret this as a firmware identity or seal.
        let mut candidates: BTreeMap<u32, Vec<&CommonObservation>> = BTreeMap::new();
        for (id, observations) in common {
            candidates
                .entry(id & 0x00ff_ffff)
                .or_default()
                .extend(observations);
        }
        let mut result = WbmSummary {
            tqm: self.tqm.len(),
            ..WbmSummary::default()
        };
        for &(member, arrival, status) in &self.tqm {
            if !status.details_valid {
                result.invalid_details += 1;
                continue;
            }
            match candidates.get(&status.ppdu).map(Vec::as_slice) {
                Some([common]) => {
                    if common.member == member {
                        result.unique_same_member += 1;
                    } else {
                        result.unique_other_member += 1;
                    }
                    if common
                        .completions
                        .iter()
                        .any(|c| c.user.peer == status.peer && c.user.tid == status.tid)
                    {
                        result.unique_peer_tid_equal += 1;
                    }
                    if status.peer & wireless_ath12k::peer::MLD_BIT != 0 {
                        result.unique_mld_namespace += 1;
                    }
                    if let [completion] = common.completions.as_slice() {
                        *result
                            .unique_single_user_peer_pairs
                            .entry((member, common.member, status.peer, completion.user.peer))
                            .or_default() += 1;
                    }
                    if let Some(rate) = status.rate {
                        *result
                            .unique_rate_tsf_delta
                            .entry((
                                member,
                                common.member,
                                rate.tsf.wrapping_sub(common.common.start_us),
                            ))
                            .or_default() += 1;
                        if let [reported] = common.rates.as_slice()
                            && reported.rate.mcs() == rate.mcs
                        {
                            result.unique_single_rate_mcs_equal += 1;
                        }
                    }
                    if common.boottime_ns > arrival {
                        result.unique_common_after_wbm += 1;
                    } else {
                        result.unique_common_before_or_equal += 1;
                    }
                }
                Some([]) | None => result.no_common_candidate += 1,
                Some(_) => result.ambiguous_common_candidates += 1,
            }
        }
        result
    }
}

impl ReplicationAudit {
    fn observe(&mut self, source: Record<'_>, report: Report<'_>) {
        let header = report.header();
        let mut iter = report.iter();
        if let Some(first) = iter.next()
            && let Value::AckBa(ack) = first.value
            && iter.next().is_none()
            && ack.ppdu == header.ppdu
        {
            let pattern = self
                .standalone
                .entry(first.tlv.value.to_vec())
                .or_insert(AckPattern {
                    ack,
                    copies: [0; 2],
                    latest_ns: 0,
                });
            pattern.copies[usize::from(member(source.chip))] += 1;
            pattern.latest_ns = pattern.latest_ns.max(source.boottime_ns);
        }
        // Keep every common-bearing report separately. Repeated IDs are
        // ambiguity, not permission to choose whichever report fits best.
        if let Some(common) = report.iter().find_map(|r| match r.value {
            Value::Common(common) if common.ppdu == header.ppdu => Some(common),
            _ => None,
        }) {
            let completions = report
                .iter()
                .filter_map(|r| match r.value {
                    Value::Completion(c) => Some(c),
                    _ => None,
                })
                .collect();
            let rates = report
                .iter()
                .filter_map(|r| match r.value {
                    Value::Rate(rate) => Some(rate),
                    _ => None,
                })
                .collect();
            self.common
                .entry(header.ppdu)
                .or_default()
                .push(CommonObservation {
                    member: member(source.chip),
                    boottime_ns: source.boottime_ns,
                    common,
                    completions,
                    rates,
                });
        }
    }

    fn summarize(&self) -> ReplicationSummary {
        let mut result = ReplicationSummary {
            distinct_patterns: self.standalone.len(),
            ..ReplicationSummary::default()
        };
        for pattern in self.standalone.values() {
            if pattern.copies.iter().all(|count| *count > 0) {
                result.both_members += 1;
            }
            if pattern.copies == [1, 1] {
                result.exactly_one_per_member += 1;
            }
            // Bit 25 is a specific observed alternative, not a mask or
            // protocol identity. Include exact and alternative candidates.
            let exact = self.common.get(&pattern.ack.ppdu).into_iter().flatten();
            let alternative = self
                .common
                .get(&(pattern.ack.ppdu ^ (1 << 25)))
                .into_iter()
                .flatten();
            let mut candidates = exact
                .map(|c| (c, false))
                .chain(alternative.map(|c| (c, true)));
            let Some((candidate, bit25)) = candidates.next() else {
                result.unmatched += 1;
                continue;
            };
            if candidates.next().is_some() {
                result.ambiguous += 1;
                continue;
            }
            let index = usize::from(candidate.member);
            if bit25 {
                result.unique_bit25[index] += 1;
            } else {
                result.unique_exact[index] += 1;
            }
            if candidate.boottime_ns > pattern.latest_ns {
                result.unique_after_all_copies += 1;
            }
            let mut matches = candidate
                .completions
                .iter()
                .filter(|c| c.user == pattern.ack.user);
            if matches
                .next()
                .is_some_and(|c| c.succeeded == pattern.ack.mpdus)
                && matches.next().is_none()
            {
                result.unique_matching_success += 1;
            }
        }
        result
    }
}

impl RouteSummary {
    fn observe_raw(&mut self, framing: Framing<'_>, profile: Profile, chip: Chip, details: bool) {
        // Raw inventory must survive any typed decode failure. Never scan
        // past an untrustworthy TLV extent to find a plausible next header.
        let mut tail = framing.payload;
        while !tail.is_empty() {
            match Tlv::parse_prefix(tail) {
                Ok((tlv, remaining)) => {
                    *self.shapes.entry((tlv.tag(), tlv.value.len())).or_default() += 1;
                    if details {
                        println!(
                            "  raw_tag={} bytes={} header={:#010x}",
                            tlv.tag(),
                            tlv.value.len(),
                            tlv.header
                        );
                    }
                    tail = remaining;
                    // Explicit Acer profile has a zero-length stream marker.
                    // It says nothing about PPDU lifetime or completion.
                    if profile == Profile::AcerStock && tlv.value.is_empty() {
                        break;
                    }
                }
                Err(error) => {
                    self.raw_errors += 1;
                    println!(
                        "  raw_error chip={:?} ppdu={:#010x} remaining={} error={error:?}",
                        chip,
                        framing.header.ppdu,
                        tail.len()
                    );
                    break;
                }
            }
        }
    }
}

impl Audit {
    fn observe(&mut self, record: Record<'_>, profile: Profile, details: bool) {
        let framing = match Framing::parse(record.bytes) {
            Ok(framing) => framing,
            Err(error) => {
                self.invalid_envelopes += 1;
                println!(
                    "invalid HTT envelope chip={:?} ns={} error={error:?}",
                    record.chip, record.boottime_ns
                );
                return;
            }
        };
        let header = framing.header;
        let route = self
            .routes
            .entry((member(record.chip), header.pdev(), header.mac()))
            .or_default();
        route.reports += 1;
        *route.ids.entry(header.ppdu).or_default() += 1;
        route.trailing_bytes += framing.trailing.len() as u64;
        if details {
            println!(
                "chip={:?} ns={} bytes={} header={header:?} trailing={}",
                record.chip,
                record.boottime_ns,
                record.bytes.len(),
                framing.trailing.len()
            );
        }

        route.observe_raw(framing, profile, record.chip, details);
        match record.report(profile) {
            Ok(report) => {
                route.marker_bytes += report.marker_tail().len() as u64;
                if profile == Profile::Wave7Wbe {
                    self.replication.observe(record, report);
                }
                let source_chip = record.chip;
                for record in report.iter() {
                    if details {
                        println!(
                            "  typed_tag={} bytes={} value={:?}",
                            record.tlv.tag(),
                            record.tlv.value.len(),
                            record.value
                        );
                    }
                    // Report structural observations only. A foreign ACK is
                    // evidence to investigate delayed association, not a seal.
                    match record.value {
                        Value::Rate(value) if profile == Profile::Wave7Wbe => {
                            match value.quality_rate() {
                                Ok(rate) => {
                                    route.projected_rates += 1;
                                    route.unknown_rate_width += u64::from(rate.width_mhz.is_none());
                                    route.unknown_rate_gi += u64::from(
                                        rate.gi_ns.is_none()
                                            && !matches!(
                                                rate.phy,
                                                wireless_mac80211::rate_quality::Phy::Ofdm
                                                    | wireless_mac80211::rate_quality::Phy::Dsss
                                            ),
                                    );
                                    if details {
                                        println!("  projected_rate={rate:?}");
                                    }
                                }
                                Err(error) => {
                                    route.unprojectable_rates += 1;
                                    println!(
                                        "  rate_projection_error chip={:?} ppdu={:#010x} error={error:?}",
                                        source_chip, header.ppdu
                                    );
                                }
                            }
                        }
                        Value::Common(value) if value.ppdu != header.ppdu => {
                            route.foreign_common += 1;
                        }
                        Value::AckBa(value) if value.ppdu != header.ppdu => route.foreign_ack += 1,
                        Value::Completion(value) if value.succeeded > value.tried => {
                            route.inconsistent_completion += 1;
                        }
                        _ => {}
                    }
                }
            }
            Err(error) => {
                route.typed_errors += 1;
                println!(
                    "  decode_error chip={:?} ppdu={:#010x} error={error:?}",
                    record.chip, header.ppdu
                );
            }
        }
    }

    fn print(&self) {
        println!("invalid_envelopes={}", self.invalid_envelopes);
        println!("MLO offset records by member: {:?}", self.offset_records);
        println!(
            "register records [invalid,valid] by member: {:?}",
            self.register_records
        );
        for ((member, ring, source, reason), count) in &self.wbm.sources {
            println!(
                "WBM member={member} ring={ring} source={source} reason={reason} observations={count}"
            );
        }
        if !self.wbm.sources.is_empty() {
            println!(
                "WBM low-24 diagnostic candidates (not ownership): {:?}",
                self.wbm.summarize(&self.replication.common)
            );
        }
        println!(
            "WBE diagnostic replication (not occurrence counts): {:?}",
            self.replication.summarize()
        );
        for (&(chip, pdev, mac), route) in &self.routes {
            let repeated_ids = route.ids.values().filter(|count| **count > 1).count();
            let repeated_reports: u64 = route.ids.values().map(|count| count - 1).sum();
            println!(
                "member={chip} pdev={pdev} mac={mac} reports={} distinct_wire_ids={} repeated_wire_ids={repeated_ids} reports_after_first_id={repeated_reports} raw_errors={} typed_errors={} trailing_bytes={} marker_bytes={} foreign_common={} foreign_ack={} inconsistent_completion={}",
                route.reports,
                route.ids.len(),
                route.raw_errors,
                route.typed_errors,
                route.trailing_bytes,
                route.marker_bytes,
                route.foreign_common,
                route.foreign_ack,
                route.inconsistent_completion
            );
            println!(
                "  rate_projection={} unprojectable={} unknown_width={} unknown_nonlegacy_gi={}",
                route.projected_rates,
                route.unprojectable_rates,
                route.unknown_rate_width,
                route.unknown_rate_gi
            );
            for (&(tag, len), &count) in &route.shapes {
                println!("  raw_tag={tag} bytes={len} count={count}");
            }
        }
    }

    fn failed(&self) -> bool {
        self.invalid_envelopes != 0
            || self
                .routes
                .values()
                .any(|route| route.raw_errors != 0 || route.typed_errors != 0)
    }
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let [profile, path, tail @ ..] = args.as_slice() else {
        return Err(
            "usage: ppdu_capture backports|acer-stock|wave7-wbe CAPTURE [--details]".into(),
        );
    };
    let details = match tail {
        [] => false,
        [flag] if flag == "--details" => true,
        _ => return Err("expected optional --details".into()),
    };
    let profile = match profile.to_str() {
        Some("backports") => Profile::Backports,
        Some("acer-stock") => Profile::AcerStock,
        Some("wave7-wbe") => Profile::Wave7Wbe,
        _ => return Err("explicit firmware profile required".into()),
    };
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|error| error.to_string())?
        .take(u64::try_from(MAX_BYTES).map_err(|error| error.to_string())? + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    let capture = Capture::parse(&bytes).map_err(|error| format!("{error:?}"))?;
    let stats = capture.stats();
    println!("{stats:?}");
    let mut audit = Audit::default();
    for entry in capture.entries() {
        match entry {
            Entry::Ppdu(record) => audit.observe(record, profile, details),
            Entry::Wbm(record) => audit.wbm.observe(record, details),
            Entry::Offset(record) => {
                audit.offset_records[usize::from(member(record.chip))] += 1;
                if details {
                    println!("original MLO offset: {record:?}");
                }
            }
            Entry::Register(record) => {
                audit.register_records[usize::from(member(record.chip))]
                    [usize::from(record.valid)] += 1;
                if details {
                    println!("original register observation: {record:?}");
                }
            }
        }
    }
    audit.print();
    if !stats.lossless() || stats.records == 0 || audit.failed() {
        return Err(format!("incomplete or undecodable capture: {stats:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wbm_diagnostic_retains_ring_and_transmitter_disagreement_and_ambiguity() -> Result<(), String>
    {
        let mut audit = Audit::default();
        let data = include_bytes!("../tests/fixtures/wbe-ppdu-ipq5332-mlo-data.bin");
        let report = Record {
            chip: Chip::Ipq5332,
            boottime_ns: 200,
            bytes: data,
        };
        audit.observe(report, Profile::Wave7Wbe, false);
        // Original HTT fixture plus a synthetic status-only TQM entry.
        // Raw peer/TID equality and a unique low-24 candidate do not
        // change the original physical ring owner or prove TX identity.
        let mut status = [0; 24];
        status[4..8].copy_from_slice(&0x8100_2790_u32.to_le_bytes());
        status[20..24].copy_from_slice(&5_u32.to_le_bytes());
        audit.wbm.observe(
            WbmRecord {
                chip: Chip::Qcn6432,
                boottime_ns: 100,
                ring: 131,
                status: &status,
            },
            false,
        );
        let summary = audit.wbm.summarize(&audit.replication.common);
        assert_eq!(summary.tqm, 1);
        assert_eq!(summary.unique_other_member, 1);
        assert_eq!(summary.unique_peer_tid_equal, 1);
        assert_eq!(summary.unique_common_after_wbm, 1);
        audit.observe(
            Record {
                boottime_ns: 300,
                ..report
            },
            Profile::Wave7Wbe,
            false,
        );
        let summary = audit.wbm.summarize(&audit.replication.common);
        assert_eq!(summary.ambiguous_common_candidates, 1);
        assert_eq!(summary.unique_other_member, 0);
        Ok(())
    }

    #[test]
    fn wire_inventory_survives_typed_rejection_and_keeps_physical_routes_separate()
    -> Result<(), String> {
        // Original length-framed data, with undersized known rate record and
        // valid unknown tag. The same PPDU ID appears on independent chips.
        let bytes = [
            0x1d, 0x05, 0x0d, 0x00, 0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0x40, 0, 0,
            1, 2, 3, 4, 0x77, 0x10, 0, 0, 0xaa, 0xbb, 0xcc,
        ];
        let record = Record {
            chip: Chip::Ipq5332,
            boottime_ns: 10,
            bytes: &bytes,
        };
        let mut audit = Audit::default();
        audit.observe(record, Profile::Backports, false);
        audit.observe(record, Profile::Backports, false);
        audit.observe(
            Record {
                chip: Chip::Qcn6432,
                ..record
            },
            Profile::Backports,
            false,
        );
        let first = audit.routes.get(&(0, 1, 1)).ok_or("missing first route")?;
        let second = audit.routes.get(&(1, 1, 1)).ok_or("missing second route")?;
        assert_eq!(first.reports, 2);
        assert_eq!(second.reports, 1);
        assert_eq!(first.ids.get(&0x1234_5678), Some(&2));
        assert_eq!(second.ids.get(&0x1234_5678), Some(&1));
        assert_eq!(first.shapes.get(&(0x77, 1)), Some(&2));
        assert_eq!(first.typed_errors, 2);
        assert_eq!(first.raw_errors, 0);
        assert_eq!(first.trailing_bytes, 4);
        assert!(audit.failed());
        Ok(())
    }

    #[test]
    fn replicated_ack_inventory_does_not_choose_between_repeated_common_ids() -> Result<(), String>
    {
        let ipq = include_bytes!("../tests/fixtures/wbe-ppdu-ipq5332-mlo-ack.bin");
        let qcn = include_bytes!("../tests/fixtures/wbe-ppdu-qcn6432-mlo-ack.bin");
        let data = include_bytes!("../tests/fixtures/wbe-ppdu-ipq5332-mlo-data.bin");
        let mut audit = ReplicationAudit::default();
        for (chip, ns, bytes) in [
            (Chip::Ipq5332, 1, ipq.as_slice()),
            (Chip::Qcn6432, 2, qcn.as_slice()),
        ] {
            let source = Record {
                chip,
                boottime_ns: ns,
                bytes,
            };
            audit.observe(
                source,
                source
                    .report(Profile::Wave7Wbe)
                    .map_err(|e| format!("{e:?}"))?,
            );
        }
        assert_eq!(
            audit.summarize(),
            ReplicationSummary {
                distinct_patterns: 1,
                both_members: 1,
                exactly_one_per_member: 1,
                unmatched: 1,
                ..ReplicationSummary::default()
            }
        );
        let source = Record {
            chip: Chip::Ipq5332,
            boottime_ns: 3,
            bytes: data,
        };
        let report = source
            .report(Profile::Wave7Wbe)
            .map_err(|e| format!("{e:?}"))?;
        audit.observe(source, report);
        assert_eq!(
            audit.summarize(),
            ReplicationSummary {
                distinct_patterns: 1,
                both_members: 1,
                exactly_one_per_member: 1,
                unique_exact: [1, 0],
                unique_after_all_copies: 1,
                unique_matching_success: 1,
                ..ReplicationSummary::default()
            }
        );
        audit.observe(
            Record {
                boottime_ns: 4,
                ..source
            },
            report,
        );
        assert_eq!(
            audit.summarize(),
            ReplicationSummary {
                distinct_patterns: 1,
                both_members: 1,
                exactly_one_per_member: 1,
                ambiguous: 1,
                ..ReplicationSummary::default()
            }
        );
        Ok(())
    }

    #[test]
    fn stock_marker_preserves_suffix_and_does_not_invent_next_tlv() -> Result<(), String> {
        let bytes = [
            0x1d, 0x05, 0x07, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77, 0, 0, 0, 1, 2, 3,
        ];
        let mut audit = Audit::default();
        audit.observe(
            Record {
                chip: Chip::Ipq5332,
                boottime_ns: 1,
                bytes: &bytes,
            },
            Profile::AcerStock,
            false,
        );
        let route = audit.routes.get(&(0, 1, 1)).ok_or("missing route")?;
        assert_eq!(route.shapes.get(&(0x77, 0)), Some(&1));
        assert_eq!(route.marker_bytes, 7);
        assert_eq!(route.raw_errors, 0);
        assert!(!audit.failed());
        Ok(())
    }
}
