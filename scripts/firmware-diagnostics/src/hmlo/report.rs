// SPDX-License-Identifier: GPL-2.0-only
//! Versioned, tab-separated evidence output. Predictions refer to the raw
//! candidate rows within this view, never to an admitted host peer.

use super::{Band, Candidate, Observation, Pair, Sample};
use crate::identity::invalid;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write},
};

fn optional<T: std::fmt::Display>(value: Option<T>) -> String {
    value.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

fn candidate_slot(value: Option<Candidate>) -> String {
    optional(value.map(|row| row.slot))
}

fn band(row: &Band, out: &mut impl Write) -> io::Result<()> {
    let i = row.index;
    writeln!(
        out,
        "metadata\t{i}\t{}\t{}\t{}",
        row.metadata.slot, row.metadata.wlan, row.metadata.raw_rf
    )?;
    writeln!(
        out,
        "generation_stamp\t{i}\t{}\t{}",
        row.stamp, row.stamp_equals_collection
    )?;
    for candidate in &row.candidates {
        writeln!(
            out,
            "candidate\t{i}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            candidate.slot,
            candidate.wlan,
            candidate.bss,
            candidate.raw_rf,
            candidate.group_gate,
            candidate.raw_rate_inputs[0],
            candidate.raw_rate_inputs[1],
            candidate.collector_eligible
        )?;
    }
    writeln!(
        out,
        "predicted_formatter_first\t{i}\t{}",
        candidate_slot(row.formatter_first)
    )?;
    writeln!(
        out,
        "predicted_last_metadata\t{i}\t{}",
        candidate_slot(row.last_metadata)
    )?;
    writeln!(
        out,
        "predicted_last_eligible\t{i}\t{}",
        candidate_slot(row.last_eligible)
    )?;
    writeln!(
        out,
        "conditional_last_rate_candidate\t{i}\t{}",
        candidate_slot(row.last_rate)
    )?;
    writeln!(
        out,
        "metadata_matches_predicted_last\t{i}\t{}",
        optional(row.metadata_matches)
    )?;
    writeln!(
        out,
        "predicted_first_last_eligible_disagree\t{i}\t{}",
        optional(row.first_eligible_disagree)
    )?;
    writeln!(
        out,
        "predicted_metadata_eligible_disagree\t{i}\t{}",
        optional(row.metadata_eligible_disagree)
    )?;
    writeln!(out, "raw_config\t{i}\t{}", row.raw_config)?;
    writeln!(out, "raw_long_range\t{i}\t{}", row.raw_long_range)?;
    writeln!(out, "rssi\t{i}\t{:?}", row.rssi)?;
    writeln!(out, "rx_rate_word\t{i}\t{}", row.rx_rate)?;
    writeln!(out, "previous_rx_rate_word\t{i}\t{}", row.previous_rx_rate)?;
    writeln!(out, "tx_rate_word\t{i}\t{}", row.tx_rate)?;
    writeln!(out, "previous_tx_rate_word\t{i}\t{}", row.previous_tx_rate)?;
    writeln!(out, "rate_comparison_words\t{i}\t{:?}", row.rate_comparison)?;
    writeln!(out, "counter_delta_words\t{i}\t{:?}", row.counter_delta)?;
    writeln!(
        out,
        "counter_baseline_words\t{i}\t{:?}",
        row.counter_baseline
    )?;
    writeln!(out, "raw_rate_config\t{i}\t{}", row.raw_rate_config)?;
    writeln!(out, "airtime_words\t{i}\t{:?}", row.airtime)?;
    writeln!(out, "formatter_airtime\t{i}\t{:?}", row.formatter_airtime)?;
    writeln!(out, "ratio_byte\t{i}\t{}", row.ratio)?;
    writeln!(out, "formatter_tput\t{i}\t{}", row.formatter_tput)
}

pub(super) fn view(row: &Observation, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "collection_mode\t{}", row.mode)?;
    writeln!(out, "collection_generation\t{}", row.generation)?;
    writeln!(out, "post_collection_rate_scan_gate\t{}", row.rate_gate)?;
    writeln!(out, "timer_enabled\t{}", row.timer)?;
    writeln!(out, "schedule_gate\t{}", row.schedule_gate)?;
    writeln!(out, "precondition_gate\t{}", row.precondition_gate)?;
    for (slot, pointer) in &row.unresolved {
        writeln!(out, "unresolved_active_bss_pointer\t{slot}\t{pointer:08x}")?;
    }
    for observation in &row.bands {
        band(observation, out)?;
    }
    writeln!(out, "end_view")
}

pub(super) fn pair(row: &Pair, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "pair\t{}\t{}\t{}\t{}\t{}\t{}",
        row.before,
        row.after,
        row.width(),
        row.inventory_equal,
        row.rates_equal,
        row.metrics_equal
    )?;
    for (side, observation) in ["forward", "reverse"].into_iter().zip(&row.views) {
        writeln!(out, "view\t{side}")?;
        view(observation, out)?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
struct State<'a> {
    generation: u32,
    mode: u32,
    timer: u32,
    schedule_gate: u32,
    rate_gate: u32,
    stamps: Vec<u32>,
    candidates: Vec<Vec<[u32; 5]>>,
    unresolved: &'a [(u32, u32)],
}

impl<'a> From<&'a Observation> for State<'a> {
    fn from(row: &'a Observation) -> Self {
        Self {
            generation: row.generation,
            mode: row.mode,
            timer: row.timer,
            schedule_gate: row.schedule_gate,
            rate_gate: row.rate_gate,
            stamps: row.bands.iter().map(|band| band.stamp).collect(),
            candidates: row
                .bands
                .iter()
                .map(|band| band.candidates.iter().map(|c| c.identity()).collect())
                .collect(),
            unresolved: &row.unresolved,
        }
    }
}

fn transitions(samples: &[Sample<'_>], out: &mut impl Write) -> io::Result<()> {
    let first = samples
        .first()
        .ok_or_else(|| invalid("empty trial"))?
        .pair
        .before;
    let mut previous = None;
    for sample in samples {
        for (side, view) in ["forward", "reverse"].into_iter().zip(&sample.pair.views) {
            let state = State::from(view);
            if previous.as_ref() == Some(&state) {
                continue;
            }
            writeln!(
                out,
                "transition\t{}\t{}\t{side}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:?}\t{:?}\t{:?}",
                sample.phase,
                sample.index,
                sample.pair.before - first,
                sample.pair.after - first,
                state.generation,
                state.mode,
                state.timer,
                state.schedule_gate,
                state.rate_gate,
                state.stamps,
                state.candidates,
                state.unresolved
            )?;
            previous = Some(state);
        }
    }
    Ok(())
}

fn phase(name: &str, rows: &[&Pair], out: &mut impl Write) -> io::Result<()> {
    let first = rows.first().ok_or_else(|| invalid("empty phase"))?;
    let last = rows.last().ok_or_else(|| invalid("empty phase"))?;
    let mut widths: Vec<_> = rows.iter().map(|row| row.width()).collect();
    widths.sort_unstable();
    let twice_median =
        u128::from(widths[(widths.len() - 1) / 2]) + u128::from(widths[widths.len() / 2]);
    let generations: BTreeSet<_> = rows
        .iter()
        .flat_map(|row| &row.views)
        .map(|view| view.generation)
        .collect();
    let unresolved = rows
        .iter()
        .flat_map(|row| &row.views)
        .filter(|view| !view.unresolved.is_empty())
        .count();
    writeln!(
        out,
        "phase\t{name}\t{}\t{}\t{}\t{}\t{}.{:01}\t{}\t{}\t{}\t{}\t{}\t{:?}\t{unresolved}",
        rows.len(),
        first.before,
        last.after,
        widths[0],
        twice_median / 2,
        (twice_median % 2) * 5,
        widths[widths.len() - 1],
        rows.iter().filter(|row| row.inventory_equal).count(),
        rows.iter().filter(|row| row.rates_equal).count(),
        rows.iter().filter(|row| row.metrics_equal).count(),
        rows.iter().filter(|row| row.equal()).count(),
        generations
    )
}

pub(super) fn trial(samples: &[Sample<'_>], digest: &str, out: &mut impl Write) -> io::Result<()> {
    writeln!(
        out,
        "hmlo-observation-v1\tsource\toriginal_trial_log\townership_qualified\tfalse"
    )?;
    writeln!(out, "source_sha256\t{digest}")?;
    writeln!(out, "pairs\t{}", samples.len())?;
    writeln!(
        out,
        "phase_columns\tphase\tpairs\tfirst_before_ns\tlast_after_ns\tbracket_min_ns\tbracket_median_ns\tbracket_max_ns\tidentity_equal\trate_inputs_equal\tmetrics_equal\tfully_equal\tgenerations\tunresolved_views"
    )?;
    let mut groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for sample in samples {
        groups.entry(sample.phase).or_default().push(&sample.pair);
    }
    for (name, rows) in groups {
        phase(name, &rows, out)?;
    }
    writeln!(
        out,
        "transition_columns\tphase\tindex\tview\tbefore_ns_relative\tafter_ns_relative\tgeneration\tmode\ttimer\tschedule_gate\trate_gate\tstamps\tcandidates(slot,wlan,bss,rf,group)\tunresolved(slot,pointer)"
    )?;
    transitions(samples, out)
}
