// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use std::fmt::Write as _;

const SINGLE: &str =
    include_str!("../../../reference/mt7925-hmlo-observer/fixtures/single-traffic.txt");
const RATE_CHANGE: &str =
    include_str!("../../../reference/mt7925-hmlo-observer/fixtures/mlo-changing-rate-input.txt");
const SETTLED: &str =
    include_str!("../../../reference/mt7925-hmlo-observer/fixtures/mlo-settled.txt");
const DISCONNECTED: &str =
    include_str!("../../../reference/mt7925-hmlo-observer/fixtures/mlo-disconnected.txt");
const REASSOC: &str =
    include_str!("../../../reference/mt7925-hmlo-observer/fixtures/reassoc-traffic.txt");

fn idle() -> io::Result<View> {
    let mut words: BTreeMap<_, _> = metric_addresses()?
        .into_iter()
        .map(|address| (address, 0))
        .collect();
    words.insert(0x0222_1c54, 100 << 24);
    words.insert(0x0222_1c58, 0x6464);
    Ok(View {
        stations: (0..STA_COUNT).map(|i| (i, [0; 4])).collect(),
        bss: (0..BSS_COUNT)
            .map(|i| (i, [BSS_BASE + 0x10c * i, 0, 0, 0, 0]))
            .collect(),
        words,
    })
}

fn candidate(
    view: &mut View,
    slot: u32,
    bss: u32,
    wlan: u32,
    rf: u32,
    gate: u32,
) -> io::Result<()> {
    let row = view
        .bss
        .get_mut(&bss)
        .ok_or_else(|| invalid("unknown fixture BSS"))?;
    row[2] &= 0xffff;
    row[3] = rf;
    row[4] = (row[4] & 0xff00_ffff) | (gate << 16);
    view.stations.insert(slot, [row[0], (wlan << 16) | 1, 0, 0]);
    Ok(())
}

fn serialize(view: &View) -> String {
    let mut out = String::new();
    for (i, [a, b, c, d]) in &view.stations {
        let _ = writeln!(out, "STA {i} {a:08x} {b:08x} {c:08x} {d:08x}");
    }
    for (i, [a, b, c, d, e]) in &view.bss {
        let _ = writeln!(out, "BSS {i} {a:08x} {b:08x} {c:08x} {d:08x} {e:08x}");
    }
    for (i, word) in &view.words {
        let _ = writeln!(out, "METRIC {i:08x} {word:08x}");
    }
    out
}

#[test]
fn empty_inventory_has_no_candidate_despite_matching_stamps() -> io::Result<()> {
    let result = idle()?.describe()?;
    assert_eq!(result.generation, 0);
    for band in result.bands {
        assert_eq!(band.candidates, []);
        assert_eq!(band.ratio, 100);
        assert!(band.stamp_equals_collection);
        assert_eq!(band.formatter_first, None);
    }
    Ok(())
}

#[test]
fn later_unqualified_peer_overwrites_metadata_without_proving_measurement() -> io::Result<()> {
    let mut view = idle()?;
    candidate(&mut view, 1, 0, 7, 2_407_000, 1)?;
    candidate(&mut view, 3, 1, 13, 2_407_000, 0xff)?;
    view.words.insert(0x0224_9cdc, 9);
    view.words.insert(STORE + 0x30, 9);
    view.words.insert(STORE + 0x20, 3 << 16);
    view.words.insert(STORE + 0x28, 13);
    view.words.insert(STORE + 0x9c, 2_407_000);
    view.words.insert(0x0224_9cd0, 0x100);
    let observation = view.describe()?;
    let band = &observation.bands[0];
    assert_eq!(band.formatter_first.map(|row| row.wlan), Some(7));
    assert_eq!(band.last_metadata.map(|row| row.wlan), Some(13));
    assert_eq!(band.last_eligible.map(|row| row.wlan), Some(7));
    assert_eq!(band.last_rate.map(|row| row.wlan), Some(13));
    assert_eq!(band.metadata_matches, Some(true));
    assert!(band.stamp_equals_collection);
    assert_eq!(band.metadata_eligible_disagree, Some(true));
    Ok(())
}

#[test]
fn distinct_eligible_peers_can_make_formatter_first_different() -> io::Result<()> {
    let mut view = idle()?;
    candidate(&mut view, 1, 0, 7, 5_000_000, 1)?;
    candidate(&mut view, 3, 1, 13, 5_002_500, 1)?;
    view.words.insert(0x0224_9ccc, 0x0600);
    let observation = view.describe()?;
    let band = &observation.bands[1];
    assert_eq!(band.formatter_first.map(|row| row.wlan), Some(7));
    assert_eq!(band.last_eligible.map(|row| row.wlan), Some(13));
    assert_eq!(band.first_eligible_disagree, Some(true));
    Ok(())
}

#[test]
fn unresolved_pointer_blocks_prediction_not_raw_observation() -> io::Result<()> {
    let mut view = idle()?;
    candidate(&mut view, 1, 0, 7, 2_407_000, 1)?;
    view.stations.insert(3, [0x0227_0000, (13 << 16) | 1, 0, 0]);
    let observation = view.describe()?;
    assert_eq!(observation.unresolved, [(3, 0x0227_0000)]);
    let band = &observation.bands[0];
    assert_eq!(band.candidates.len(), 1);
    assert_eq!(band.formatter_first, None);
    assert_eq!(band.last_eligible, None);
    Ok(())
}

#[test]
fn equal_identity_does_not_hide_changed_rate_or_claim_provenance() -> io::Result<()> {
    let view = idle()?;
    let mut reverse = view.clone();
    reverse.words.insert(STORE + 0x54, 412);
    reverse.stations.insert(0, [0, 0, 123, 456]);
    let first = serialize(&view);
    let second = serialize(&reverse);
    let sample = format!("SAMPLE 100 200 changed\n{first}SECOND\n{second}");
    let pair = paired(&sample)?;
    assert!(pair.inventory_equal);
    assert!(!pair.rates_equal);
    assert!(!pair.metrics_equal);
    assert_eq!(pair.views[1].bands[0].formatter_tput, 412);
    assert!(paired(&sample.replace(" changed", " equal")).is_err());
    assert!(
        paired(&format!(
            "{sample}STA 0 00000000 00000000 00000000 00000000\n"
        ))
        .is_err()
    );
    Ok(())
}

#[test]
fn single_link_traffic_remains_excluded_from_hmlo_collection() -> io::Result<()> {
    for view in paired(SINGLE)?.views {
        assert_eq!(view.generation, 0);
        let [candidate] = view.bands[0].candidates.as_slice() else {
            return Err(invalid("expected one candidate"));
        };
        assert_eq!((candidate.slot, candidate.wlan, candidate.bss), (1, 1, 0));
        assert_eq!(candidate.group_gate, 0xff);
        assert!(!candidate.collector_eligible);
        assert!(
            view.bands
                .iter()
                .all(|band| band.counter_baseline == [0; 6])
        );
    }
    Ok(())
}

#[test]
fn mlo_rate_inputs_can_change_inside_a_pair() -> io::Result<()> {
    let pair = paired(RATE_CHANGE)?;
    assert!(pair.inventory_equal);
    assert!(!pair.rates_equal);
    assert!(pair.metrics_equal);
    Ok(())
}

#[test]
fn active_mlo_measurements_survive_disconnect_without_an_owner() -> io::Result<()> {
    for view in paired(SETTLED)?.views {
        assert!(view.generation > 0);
        assert_eq!(view.rate_gate, 1);
        for (i, identity) in [(0, (2, 2, 1)), (2, (1, 1, 0))] {
            let [candidate] = view.bands[i].candidates.as_slice() else {
                return Err(invalid("expected one MLO candidate"));
            };
            assert_eq!((candidate.slot, candidate.wlan, candidate.bss), identity);
            assert_eq!(candidate.group_gate, 0);
            assert_ne!(view.bands[i].counter_baseline, [0; 6]);
        }
        assert!(view.bands[0].stamp < view.generation);
        assert_eq!(view.bands[2].stamp, view.generation);
    }
    for view in paired(DISCONNECTED)?.views {
        assert_eq!(view.timer, 0);
        assert!(view.generation > 0);
        assert!(view.bands.iter().all(|band| band.candidates.is_empty()));
        for i in [0, 2] {
            assert!(view.bands[i].rx_rate > 0);
            assert_ne!(view.bands[i].counter_baseline, [0; 6]);
            assert_eq!(view.bands[i].formatter_first, None);
        }
    }
    Ok(())
}

#[test]
fn reassociated_station_does_not_inherit_mlo_measurement_owner() -> io::Result<()> {
    for view in paired(REASSOC)?.views {
        assert_eq!(view.generation, 14);
        let band = &view.bands[0];
        let [candidate] = band.candidates.as_slice() else {
            return Err(invalid("expected one reassociated candidate"));
        };
        assert_eq!(candidate.wlan, 1);
        assert!(!candidate.collector_eligible);
        assert_eq!(band.metadata_matches, Some(false));
        assert_eq!(band.stamp, 7);
        assert!(band.rx_rate > 0);
        assert_ne!(band.counter_baseline, [0; 6]);
    }
    Ok(())
}

fn block(phase: &str, index: u32, sample: &str) -> String {
    format!("PHASE {phase} {index}\n{}\nEND_SAMPLE\n", sample.trim_end())
}

#[test]
fn trial_retains_original_timing_and_rejects_truncation_or_reordering() -> io::Result<()> {
    let traffic = block("TRAFFIC", 9, RATE_CHANGE);
    let settled = block("SETTLED", 1, SETTLED);
    let disconnected = block("DISCONNECTED", 1, DISCONNECTED);
    let trial = format!(
        "{traffic}actual command completion outside sample boundaries\n{settled}{disconnected}"
    );
    let samples = trial_samples(&trial)?;
    assert_eq!(samples.len(), 3);
    assert_eq!(samples[0].pair.views[0].generation, 0);
    assert!(!samples[0].pair.rates_equal);
    assert_eq!(samples[2].pair.views[1].generation, 14);
    assert!(
        samples[2].pair.views[1]
            .bands
            .iter()
            .all(|band| band.candidates.is_empty())
    );
    let mut output = Vec::new();
    report::trial(&samples, "original-trial-hash", &mut output)?;
    let output = text(&output)?;
    assert!(output.contains("ownership_qualified\tfalse"));
    assert!(output.contains("pairs\t3\n"));
    assert!(
        output
            .lines()
            .any(|line| line.starts_with("transition\tDISCONNECTED\t1\t")
                && line.contains("[[], [], []]"))
    );
    assert!(trial_samples(trial.trim_end_matches("END_SAMPLE\n")).is_err());
    assert!(trial_samples(&format!("{settled}{traffic}")).is_err());
    assert!(trial_samples(&format!("{trial}{disconnected}")).is_err());
    Ok(())
}
