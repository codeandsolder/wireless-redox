// SPDX-License-Identifier: GPL-2.0-only

use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    dp_hw::{
        observation::Error,
        wbm::{Observation, Topology, TopologyError},
    },
    srng_hw::{ReadError, Space},
    transport::BootIdentity,
};

const BOOTS: [BootIdentity; 2] = [
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        generation: NonZeroU64::MIN,
    },
];
const FIXTURE: &str = include_str!("fixtures/wave7-wbm-mlo-capture.txt");

fn capture(member: usize, phase: &str) -> Result<BTreeMap<u32, u32>, String> {
    let name = ["member=c000000.wifi", "member=soc@0:wifi"][member];
    let mut matched = false;
    let mut registers = BTreeMap::new();
    for line in FIXTURE.lines() {
        if line.starts_with("member=") {
            matched = line.starts_with(name) && line.contains(phase);
        } else if matched {
            let mut fields = line.split_whitespace();
            let label = fields.next().ok_or("missing label")?;
            let geometry = match label {
                "wbm_mlo=in1" => Some((0xa3_51c8, 0xa3_7108, 0xa3_51e4)),
                "wbm_mlo=in2" => Some((0xa3_5258, 0xa3_7110, 0xa3_5274)),
                "wbm_mlo=out1" => Some((0xa3_52e8, 0xa3_7118, 0xa3_52fc)),
                "wbm_mlo=out2" => Some((0xa3_5378, 0xa3_7120, 0xa3_538c)),
                _ => None,
            };
            for field in fields {
                let (key, value) = field.split_once('=').ok_or("missing value")?;
                let offset = match (geometry, key) {
                    (Some((base, _, _)), "base_lsb") => base,
                    (Some((base, _, _)), "base_msb") => base + 4,
                    (Some((base, _, _)), "misc") => base + 0x10,
                    (Some((_, head, _)), "head") => head,
                    (Some((_, head, _)), "tail") => head + 4,
                    (Some((_, _, wb)), "wb_lsb") => wb,
                    (Some((_, _, wb)), "wb_msb") => wb + 4,
                    (None, "value") => {
                        0xa3_4000
                            + match label {
                                "wbm=enable" => 0,
                                "wbm=posted_write" => 0xc,
                                "wbm=release_enable" => 0x14,
                                "wbm=release_enable2" => 0x18,
                                "wbm=msdu_enable" => 0x1c,
                                "wbm=link_enable" => 0x20,
                                "wbm=chip_id" => 0x24,
                                "wbm=out1_cfg" => 0x28,
                                "wbm=out2_cfg" => 0x2c,
                                "wbm=misc_enable" => 0x30,
                                "wbm=release" => 0x34,
                                "wbm=release2" => 0x38,
                                "wbm=msdu_ring" => 0x4c,
                                "wbm=link_ring" => 0x50,
                                "wbm=misc_ring" => 0x54,
                                "wbm=release_flush" => 0x58,
                                "wbm=idle" => 0x5c,
                                "wbm=idle_sequence" => 0x70,
                                "wbm=parser" => 0x78,
                                "wbm=sm0" => 0x2010,
                                "wbm=sm1" => 0x2014,
                                "wbm=sm2" => 0x2018,
                                _ => return Err(format!("unknown scalar {label}")),
                            }
                    }
                    _ => return Err(format!("unknown field {field}")),
                };
                let value = u32::from_str_radix(value, 16).map_err(|e| e.to_string())?;
                if registers.insert(offset, value).is_some() {
                    return Err("duplicate register".into());
                }
            }
        }
    }
    if registers.len() != 50 {
        return Err("incomplete stock receipt".into());
    }
    Ok(registers)
}

fn observe(member: usize, registers: &BTreeMap<u32, u32>) -> Result<Observation, Error<String>> {
    Observation::read(BOOTS[member], |register| {
        if register.space != Space::Device {
            return Err("unexpected register space".into());
        }
        registers
            .get(&register.offset)
            .copied()
            .ok_or_else(|| format!("unobserved {register:?}"))
    })
}

fn pair() -> Result<[Observation; 2], String> {
    Ok([
        observe(0, &capture(0, "after-off")?).map_err(|e| format!("{e:?}"))?,
        observe(1, &capture(1, "after-off")?).map_err(|e| format!("{e:?}"))?,
    ])
}

#[test]
fn firmware_off_preserves_both_shared_ring_extents_and_non_idle_state() -> Result<(), String> {
    let after = pair()?;
    for (member, observed) in after.iter().enumerate() {
        let before =
            observe(member, &capture(member, "before-off")?).map_err(|e| format!("{e:?}"))?;
        assert_eq!(&before, observed);
        assert_eq!(observed.idle_status(), 0x17_4fff);
        assert_eq!(observed.idle_sequence(), 0);
        assert!(!observed.idle_indicated());
        assert_eq!(observed.secondary_release_status(), 2 << member);
        assert!(observed.rings.iter().all(|ring| ring.state.cursors_equal()));
    }
    let topology =
        Topology::correlate(BOOTS, &after[0], &after[1]).map_err(|e| format!("{e:?}"))?;
    let outbound = topology.links[0][0].ok_or("missing A to B")?;
    let inbound = topology.links[1][1].ok_or("missing B to A")?;
    assert_eq!(
        (
            outbound.output,
            outbound.input,
            outbound.extent.address(),
            outbound.extent.bytes()
        ),
        (0, 1, 0x4e0b_df40, 131_072)
    );
    assert_eq!(
        (
            inbound.output,
            inbound.input,
            inbound.extent.address(),
            inbound.extent.bytes()
        ),
        (1, 0, 0x4e23_df40, 131_072)
    );
    assert!(topology.links[0][1].is_none());
    assert!(topology.links[1][0].is_none());
    assert_eq!(after[0].rings[2].writeback, 0x4e0d_df80);
    assert_eq!(after[1].rings[1].writeback, 0x4e0d_dfc0);
    Ok(())
}

#[test]
fn disabled_ring_keeps_its_dma_reference() -> Result<(), String> {
    let [mut a, b] = pair()?;
    a.rings[2].state.misc &= !0x40;
    assert!(!a.rings[2].state.enabled());
    assert!(
        Topology::correlate(BOOTS, &a, &b).is_ok_and(|topology| topology.links[0][0].is_some())
    );
    Ok(())
}

#[test]
fn incomplete_or_ambiguous_peer_geometry_is_rejected() -> Result<(), String> {
    let [a, mut b] = pair()?;
    b.rings[1].state.base_msb ^= 0x100;
    assert_eq!(
        Topology::correlate(BOOTS, &a, &b),
        Err(TopologyError::Unpaired)
    );
    let [a, mut b] = pair()?;
    b.rings[0] = b.rings[1];
    assert_eq!(
        Topology::correlate(BOOTS, &a, &b),
        Err(TopologyError::Overlap)
    );
    let [a, mut b] = pair()?;
    b.rings[1].writeback = 0;
    assert_eq!(
        Topology::correlate(BOOTS, &a, &b),
        Err(TopologyError::Geometry)
    );
    let [a, b] = pair()?;
    assert_eq!(
        Topology::correlate([BOOTS[1], BOOTS[0]], &a, &b),
        Err(TopologyError::Foreign)
    );
    Ok(())
}

#[test]
fn missing_or_inaccessible_register_invalidates_sample() -> Result<(), String> {
    let mut words = capture(0, "after-off")?;
    words.remove(&0xa3_51e4);
    assert!(matches!(
        observe(0, &words),
        Err(Error::Read(ReadError::Access(_)))
    ));
    words.insert(0xa3_51e4, u32::MAX);
    assert!(matches!(
        observe(0, &words),
        Err(Error::Read(ReadError::Unavailable(_)))
    ));
    Ok(())
}

fn progress_words(fixture: &str) -> Result<[BTreeMap<u32, u32>; 2], String> {
    let mut maps = [BTreeMap::new(), BTreeMap::new()];
    for line in fixture.lines() {
        let mut fields = line.split_whitespace();
        let member = match fields.next() {
            Some("member=c000000.wifi") => 0,
            Some("member=soc@0:wifi") => 1,
            _ => return Err("unrecognized member".into()),
        };
        let (_, offset) = fields
            .next()
            .and_then(|f| f.split_once('='))
            .ok_or("missing offset")?;
        let (_, value) = fields
            .next()
            .and_then(|f| f.split_once('='))
            .ok_or("missing value")?;
        let offset = u32::from_str_radix(offset, 16).map_err(|e| e.to_string())?;
        let value = u32::from_str_radix(value, 16).map_err(|e| e.to_string())?;
        if maps[member].insert(offset, value).is_some() {
            return Err("duplicate register".into());
        }
    }
    Ok(maps)
}

fn progress_sample(
    member: usize,
    words: &BTreeMap<u32, u32>,
) -> Result<wireless_ath12k::dp_hw::wbm::Progress, String> {
    use wireless_ath12k::dp_hw::wbm::Progress;
    Progress::read(BOOTS[member], |register| {
        if register.space != Space::Device {
            return Err("wrong register space".into());
        }
        words
            .get(&register.offset)
            .copied()
            .ok_or_else(|| format!("unobserved {register:?}"))
    })
    .map_err(|e| format!("{e:?}"))
}

fn progress_pair_from(fixture: &str) -> Result<[wireless_ath12k::dp_hw::wbm::Progress; 2], String> {
    let words = progress_words(fixture)?;
    Ok([
        progress_sample(0, &words[0])?,
        progress_sample(1, &words[1])?,
    ])
}

fn progress_pair() -> Result<[wireless_ath12k::dp_hw::wbm::Progress; 2], String> {
    progress_pair_from(include_str!("fixtures/wave7-wbm-progress.txt"))
}

#[test]
fn closing_both_gate_sets_and_all_local_enables_does_not_establish_idle() -> Result<(), String> {
    use wireless_ath12k::dp_hw::wbm::GroupProgress;
    let group = GroupProgress::correlate(
        BOOTS,
        progress_pair_from(include_str!("fixtures/wave7-wbm-all-local.txt"))?,
    )
    .map_err(|e| format!("{e:?}"))?;
    assert!(group.admission_closed());
    assert!(group.empty_indicated());
    assert!(!group.local_stop_indicated());
    for (index, sample) in group.samples().iter().enumerate() {
        assert_eq!(sample.input_active, 2 << index);
        for (ring_index, ring) in sample.rings.iter().enumerate() {
            if ring.configured() {
                assert!(!ring.state.enabled());
                assert_eq!(sample.local_idle(ring_index), Some(false));
            }
        }
    }
    assert_eq!(group.topology().links.iter().flatten().flatten().count(), 2);
    Ok(())
}

#[test]
fn post_receive_gate_physical_mlo_queues_are_empty_but_not_idle() -> Result<(), String> {
    use wireless_ath12k::dp_hw::wbm::GroupProgress;
    let group = GroupProgress::correlate(BOOTS, progress_pair()?).map_err(|e| format!("{e:?}"))?;
    assert!(group.empty_indicated());
    for (index, sample) in group.samples().iter().enumerate() {
        assert_eq!(sample.input_active, 2 << index);
        assert_eq!(sample.output_enable & 0x600, 0x200 << index);
        assert_eq!(sample.idle_status, 0x17_4fff);
        assert_eq!(sample.idle_sequence, 0);
        for (ring_index, ring) in sample.rings.iter().enumerate() {
            if ring.configured() {
                assert_eq!(sample.endpoints[ring_index].stride(), 8);
                assert_eq!(sample.endpoints[ring_index].available_words(), 32760);
                assert!(ring.state.enabled());
                assert_eq!(sample.local_idle(ring_index), Some(false));
            }
        }
    }
    Ok(())
}

#[test]
fn empty_cursors_do_not_hide_occupied_or_unaccounted_words() -> Result<(), String> {
    use wireless_ath12k::dp_hw::wbm::GroupProgress;
    let original = progress_pair()?;
    for status in [0x7ff0_0008, 0x7ff0_0000] {
        let mut samples = original;
        samples[0].endpoints[2].status = status;
        let group = GroupProgress::correlate(BOOTS, samples).map_err(|e| format!("{e:?}"))?;
        assert!(!group.empty_indicated());
    }
    let mut samples = original;
    samples[1].output_fifo[1] = 1;
    assert!(
        !GroupProgress::correlate(BOOTS, samples)
            .map_err(|e| format!("{e:?}"))?
            .empty_indicated()
    );
    let mut samples = original;
    samples[1].rings[1].state.head = 8;
    samples[1].rings[1].state.tail = 8;
    assert!(
        !GroupProgress::correlate(BOOTS, samples)
            .map_err(|e| format!("{e:?}"))?
            .empty_indicated()
    );
    Ok(())
}

#[test]
fn malformed_or_unpaired_progress_is_rejected() -> Result<(), String> {
    use wireless_ath12k::dp_hw::wbm::GroupProgress;
    let original = progress_pair()?;
    let mut samples = original;
    samples[0].endpoints[2].id = 4;
    assert_eq!(
        GroupProgress::correlate(BOOTS, samples),
        Err(TopologyError::Geometry)
    );
    let mut samples = original;
    samples[0].input_active |= 4;
    assert_eq!(
        GroupProgress::correlate(BOOTS, samples),
        Err(TopologyError::Geometry)
    );
    let mut samples = original;
    samples[0].rings[2].state.head = 32768;
    assert_eq!(
        GroupProgress::correlate(BOOTS, samples),
        Err(TopologyError::Geometry)
    );
    let mut samples = original;
    samples[0].endpoints[2].status = 0x8000_0000;
    assert_eq!(
        GroupProgress::correlate(BOOTS, samples),
        Err(TopologyError::Geometry)
    );
    assert_eq!(
        GroupProgress::correlate([BOOTS[1], BOOTS[0]], original),
        Err(TopologyError::Foreign)
    );
    Ok(())
}

#[test]
fn physical_peer_routes_match_writebacks_and_survive_all_disable_requests() -> Result<(), String> {
    use wireless_ath12k::dp_hw::wbm::GroupProgress;
    let initial =
        GroupProgress::correlate(BOOTS, progress_pair()?).map_err(|e| format!("{e:?}"))?;
    let stopped = GroupProgress::correlate(
        BOOTS,
        progress_pair_from(include_str!("fixtures/wave7-wbm-all-local.txt"))?,
    )
    .map_err(|e| format!("{e:?}"))?;
    for (before, after) in initial.samples().iter().zip(stopped.samples()) {
        for (a, b) in before.endpoints.iter().zip(after.endpoints) {
            assert_eq!(a.route, b.route);
        }
    }
    // A programmed doorbell survives even without local descriptor memory.
    let hybrid = &initial.samples()[1];
    for index in [0, 2] {
        assert!(!hybrid.rings[index].configured());
        assert_eq!(hybrid.endpoints[index].route.doorbell, 0x0010_00a9_9114);
        assert_eq!(hybrid.endpoints[index].route.pointer_read, 0);
    }
    for (direction, links) in initial.topology().links.iter().enumerate() {
        for link in links.iter().flatten() {
            let from = &initial.samples()[direction];
            let to = &initial.samples()[1 - direction];
            assert_eq!(
                from.endpoints[link.output + 2].route.pointer_read,
                to.rings[link.input].writeback
            );
            assert_eq!(
                to.endpoints[link.input].route.pointer_read,
                from.rings[link.output + 2].writeback
            );
        }
    }
    let mut invalid = progress_pair()?;
    invalid[0].endpoints[2].route.pointer_read += 4;
    assert!(GroupProgress::correlate(BOOTS, invalid).is_err());
    let mut invalid = progress_pair()?;
    invalid[1].endpoints[0].route.doorbell |= 1 << 40;
    assert!(GroupProgress::correlate(BOOTS, invalid).is_err());
    let mut invalid = progress_pair()?;
    invalid[1].endpoints[0].route.pointer_read = 0x4e25_df80;
    assert!(GroupProgress::correlate(BOOTS, invalid).is_err());
    let mut words = progress_words(include_str!("fixtures/wave7-wbm-progress.txt"))?;
    words[0].insert(0xa3_52f8, 0xdead_c0de);
    assert!(progress_sample(0, &words[0]).is_err());
    Ok(())
}

mod admission {
    use super::*;
    use wireless_ath12k::{
        dp_hw::wbm::{
            GroupProgress, Progress,
            admission::{Error, Io, Session},
        },
        srng_hw::Register,
    };

    struct Hardware {
        words: [BTreeMap<u32, u32>; 2],
        writes: Vec<(usize, u32)>,
        fail_after: Option<usize>,
        ignore: Option<usize>,
        reenable_peer: bool,
    }

    impl Hardware {
        fn original() -> Result<Self, String> {
            Ok(Self {
                words: progress_words(include_str!("fixtures/wave7-wbm-progress.txt"))?,
                writes: Vec::new(),
                fail_after: None,
                ignore: None,
                reenable_peer: false,
            })
        }
    }

    impl Io for Hardware {
        type Error = String;

        fn sample(&mut self, member: usize) -> Result<Progress, String> {
            progress_sample(member, &self.words[member])
        }

        fn clear(
            &mut self,
            member: usize,
            register: Register,
            mask: u32,
            expected: u32,
        ) -> Result<u32, String> {
            assert_eq!(register.space, Space::Device);
            let reg = register.offset;
            let old = *self.words[member].get(&reg).ok_or("missing register")?;
            if old & mask != expected {
                return Err("stale request".into());
            }
            // Hardware-side dependency assertions, not a copy of the
            // operation: no consumer shutdown while any producer admits.
            if reg == 0xa3_4018 || mask == 0x40 {
                assert!(self.words.iter().all(|w| w[&0xa3_4030] & 0x600 == 0));
            }
            if mask == 0x40 {
                assert!(self.words.iter().all(|w| w[&0xa3_4018] & 6 == 0));
            }
            self.writes.push((member, reg));
            if self.ignore != Some(self.writes.len()) {
                self.words[member].insert(reg, old & !mask);
            }
            if self.reenable_peer && member == 1 && reg == 0xa3_4030 {
                *self.words[0].get_mut(&reg).ok_or("missing peer")? |= 0x200;
            }
            if self.fail_after == Some(self.writes.len()) {
                return Err("uncertain write completion".into());
            }
            Ok(self.words[member][&reg])
        }
    }

    #[test]
    fn retained_close_matches_physical_requests_not_idle_and_never_rewrites_routes()
    -> Result<(), String> {
        let mut hw = Hardware::original()?;
        let before = hw.words.clone();
        let mut owner = Session::new(BOOTS);
        owner.close(&mut hw).map_err(|e| format!("{e:?}"))?;
        let count = hw.writes.len();
        assert_eq!(count, 8);
        let physical = progress_words(include_str!("fixtures/wave7-wbm-all-local.txt"))?;
        for member in 0..2 {
            for (reg, original) in &before[member] {
                let observed = hw.words[member][reg];
                if hw.writes.contains(&(member, *reg)) {
                    assert_eq!(observed, physical[member][reg]);
                } else {
                    assert_eq!(observed, *original);
                }
            }
        }
        let samples = [hw.sample(0)?, hw.sample(1)?];
        let group = GroupProgress::correlate(BOOTS, samples).map_err(|e| format!("{e:?}"))?;
        assert!(group.admission_closed());
        assert!(group.empty_indicated());
        assert!(!group.local_stop_indicated());
        owner.close(&mut hw).map_err(|e| format!("{e:?}"))?;
        assert_eq!(hw.writes.len(), count);
        Ok(())
    }

    #[test]
    fn invalid_peer_or_nonempty_queue_causes_no_writes() -> Result<(), String> {
        let mut hw = Hardware::original()?;
        hw.words[1].insert(0xa3_52dc, 0x4e0d_df84);
        assert!(matches!(
            Session::new(BOOTS).close(&mut hw),
            Err(Error::Topology(_))
        ));
        assert!(hw.writes.is_empty());
        let mut hw = Hardware::original()?;
        hw.words[1].insert(0xa3_4200, 1);
        assert_eq!(Session::new(BOOTS).close(&mut hw), Err(Error::Busy));
        assert!(hw.writes.is_empty());
        Ok(())
    }

    #[test]
    fn uncertain_write_retries_on_same_original_without_reopening_or_rewriting()
    -> Result<(), String> {
        for fail in 1..=8 {
            let mut hw = Hardware::original()?;
            hw.fail_after = Some(fail);
            let mut owner = Session::new(BOOTS);
            assert!(matches!(owner.close(&mut hw), Err(Error::Access(_))));
            hw.fail_after = None;
            owner.close(&mut hw).map_err(|e| format!("{e:?}"))?;
            assert_eq!(hw.writes.len(), 8);
            owner.verify_closed(&mut hw).map_err(|e| format!("{e:?}"))?;
        }
        Ok(())
    }

    #[test]
    fn ignored_clear_does_not_advance_and_lost_peer_gate_is_rejected() -> Result<(), String> {
        let mut hw = Hardware::original()?;
        hw.ignore = Some(2);
        let mut owner = Session::new(BOOTS);
        assert_eq!(owner.close(&mut hw), Err(Error::Readback));
        assert_eq!(hw.writes.len(), 2);
        hw.ignore = None;
        owner.close(&mut hw).map_err(|e| format!("{e:?}"))?;
        assert_eq!(hw.writes.len(), 9);
        let mut hw = Hardware::original()?;
        hw.reenable_peer = true;
        let mut owner = Session::new(BOOTS);
        assert_eq!(owner.close(&mut hw), Err(Error::Reenabled));
        assert_eq!(hw.writes.len(), 2);
        Ok(())
    }

    #[test]
    fn original_routes_and_epoch_are_rechecked_before_retry_and_retirement() -> Result<(), String> {
        let mut hw = Hardware::original()?;
        let mut owner = Session::new(BOOTS);
        hw.fail_after = Some(1);
        assert!(matches!(owner.close(&mut hw), Err(Error::Access(_))));
        hw.fail_after = None;
        // A dormant endpoint's doorbell is still original address state.
        hw.words[1].insert(0xa3_5244, 0x00a9_9118);
        assert_eq!(owner.close(&mut hw), Err(Error::Changed));
        assert_eq!(hw.writes.len(), 1);
        let mut hw = Hardware::original()?;
        let mut owner = Session::new([BOOTS[1], BOOTS[0]]);
        assert_eq!(
            owner.close(&mut hw),
            Err(Error::Topology(TopologyError::Foreign))
        );
        assert!(hw.writes.is_empty());
        let mut owner = Session::new(BOOTS);
        owner.close(&mut hw).map_err(|e| format!("{e:?}"))?;
        hw.words[0].insert(0xa3_51d8, 0x43);
        assert_eq!(owner.verify_closed(&mut hw), Err(Error::Reenabled));
        Ok(())
    }
}
