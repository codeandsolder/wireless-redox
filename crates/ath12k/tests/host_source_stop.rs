// SPDX-License-Identifier: GPL-2.0-only

use core::num::NonZeroU64;
use std::collections::BTreeMap;
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{self, HostSourceStop},
    htc::Endpoint,
    qmi_target::DeviceMemory,
    srng_hw::{self, DmaRegion, Register, Space, stop},
    transport::BootIdentity,
    wmi_init::MemoryProfile,
};

#[allow(dead_code)]
#[path = "support/wmi_init.rs"]
mod wmi_fixture;

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};
const MISC: [u32; 7] = [
    0x00a4_4920,
    0x00a4_4998,
    0x00a4_4a10,
    0x00a4_4a88,
    0x00a3_8330,
    0x00a3_82b8,
    0x00a3_438c,
];

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

struct Model {
    boot: BootIdentity,
    words: BTreeMap<u32, u32>,
    pending: Vec<u32>,
    writes: Vec<u32>,
    waits: usize,
    block: bool,
    ignore: bool,
}

impl srng_hw::Io for Model {
    type Error = String;

    fn write32(&mut self, r: Register, value: u32) -> Result<(), String> {
        self.words.insert(r.offset, value);
        Ok(())
    }

    fn read32(&mut self, r: Register) -> Result<u32, String> {
        Ok(*self.words.get(&r.offset).unwrap_or(&0))
    }

    fn zero_dma(&mut self, _: DmaRegion) -> Result<(), String> {
        Ok(())
    }

    fn publish_dma(&mut self) -> Result<(), String> {
        Ok(())
    }
}

impl stop::Io for Model {
    type Error = String;

    fn boot(&self) -> BootIdentity {
        self.boot
    }

    fn read(&mut self, r: Register) -> Result<u32, String> {
        if r.space != Space::Device {
            return Err("wrong register space".into());
        }
        self.words
            .get(&r.offset)
            .copied()
            .ok_or_else(|| "unmapped".into())
    }

    fn write(&mut self, r: Register, value: u32) -> Result<(), String> {
        self.writes.push(r.offset);
        // Model the local hardware acknowledgement independently of the
        // submitted control bit. Only the asynchronous idle state changes.
        if !self.ignore {
            self.words.insert(r.offset, value & !0x80);
            self.pending.push(r.offset);
        }
        Ok(())
    }

    fn wait(&mut self, micros: u32) {
        assert_eq!(micros, 2);
        self.waits += 1;
        if !self.block {
            for offset in self.pending.drain(..) {
                if let Some(word) = self.words.get_mut(&offset) {
                    *word |= 0x80;
                }
            }
        }
    }
}

fn hardware(chip: Chip) -> Result<(dp_hw::Initialized, Model), String> {
    let mut model = Model {
        boot: BOOT,
        words: BTreeMap::new(),
        pending: Vec::new(),
        writes: Vec::new(),
        waits: 0,
        block: false,
        ignore: false,
    };
    let endpoint = Endpoint::new(1).ok_or("endpoint")?;
    let init = wmi_fixture::profile_plan(BOOT, endpoint, chip, MemoryProfile::Default)?;
    let memory = wmi_fixture::dp_memory(chip)?;
    let cmem = check(dp_hw::Cmem::new(
        BOOT,
        DeviceMemory {
            start: 0x10_0000,
            size: 8192,
        },
    ))?;
    let initialized =
        wmi_fixture::publish(check(dp_hw::Plan::new(init, cmem, &memory))?, &mut model)?;
    Ok((initialized, model))
}

fn initialized(chip: Chip) -> Result<(HostSourceStop, Model), String> {
    let (initialized, mut model) = hardware(chip)?;
    // Hardware reports the idle bit while the seven original host source
    // rings remain enabled, as seen in the physical Wave7 receipt.
    for offset in MISC {
        let word = model.words.get_mut(&offset).ok_or("missing source ring")?;
        *word |= 0x80;
    }
    Ok((check(initialized.host_source_stop())?, model))
}

#[test]
fn stops_every_original_idle_host_source_and_preserves_every_other_word() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let (mut stop, mut model) = initialized(chip)?;
        let before = model.words.clone();
        check(stop.prepare(&mut model))?;
        assert_eq!(model.writes, [] as [u32; 0]);
        check(stop.stop(&mut model))?;
        for (offset, old) in before {
            let actual = model.words.get(&offset).ok_or("lost register")?;
            if MISC.contains(&offset) {
                assert_eq!(*actual, old & !0x40);
            } else {
                assert_eq!(*actual, old);
            }
        }
        assert_eq!(model.writes.len(), MISC.len());
        // Retrying an already held local stop does not re-enable or rewrite.
        check(stop.prepare(&mut model))?;
        check(stop.stop(&mut model))?;
        check(stop.verify_held(&mut model))?;
        assert_eq!(model.writes.len(), MISC.len());
    }
    Ok(())
}

#[test]
fn preflight_rejects_busy_missing_and_foreign_original_rings() -> Result<(), String> {
    let (mut stop, mut model) = initialized(Chip::Ipq5332)?;
    assert_eq!(stop.verify_held(&mut model), Err(stop::Error::NotPrepared));
    model.words.insert(0x00a3_7014, 8);
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Busy));
    assert_eq!(stop.stop(&mut model), Err(stop::Error::NotPrepared));
    assert_eq!(model.writes, [] as [u32; 0]);
    model.words.insert(0x00a3_7014, 0);
    model.words.insert(0x00a3_437c, 0);
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Geometry));
    model.boot.generation = NonZeroU64::MIN.saturating_add(1);
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Foreign));
    assert_eq!(model.writes, [] as [u32; 0]);
    Ok(())
}

#[test]
fn local_timeout_and_lost_enable_write_are_not_success() -> Result<(), String> {
    let (mut stop, mut model) = initialized(Chip::Qcn6432)?;
    check(stop.prepare(&mut model))?;
    model.ignore = true;
    assert_eq!(stop.stop(&mut model), Err(stop::Error::Enable));
    model.ignore = false;
    model.block = true;
    assert_eq!(stop.stop(&mut model), Err(stop::Error::Timeout));
    assert_eq!(model.waits, 199);
    assert_eq!(stop.verify_held(&mut model), Err(stop::Error::Busy));
    // Original disabled ring may finish its local idle transition later.
    model.block = false;
    stop::Io::wait(&mut model, 2);
    check(stop.prepare(&mut model))?;
    check(stop.stop(&mut model))?;
    check(stop.verify_held(&mut model))?;
    Ok(())
}

#[test]
fn peer_recheck_rejects_geometry_cursor_and_enable_changes() -> Result<(), String> {
    let (mut stop, mut model) = initialized(Chip::Qcn6432)?;
    check(stop.prepare(&mut model))?;
    check(stop.stop(&mut model))?;
    model.words.insert(MISC[6], 0xc2);
    assert_eq!(stop.verify_held(&mut model), Err(stop::Error::Enable));
    model.words.insert(MISC[6], 0x82);
    model.words.insert(0x00a3_7010, 8);
    model.words.insert(0x00a3_7014, 8);
    assert_eq!(stop.verify_held(&mut model), Err(stop::Error::Cursor));
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Cursor));
    assert_eq!(stop.stop(&mut model), Err(stop::Error::NotPrepared));
    model.words.insert(0x00a3_7010, 0);
    model.words.insert(0x00a3_7014, 0);
    check(stop.prepare(&mut model))?;
    model.words.insert(0x00a3_4398, 0);
    assert_eq!(stop.verify_held(&mut model), Err(stop::Error::Geometry));
    Ok(())
}

// REO1..4, WBM TX0..3, WBM RX5, REO exception, REO status.
const DEST_MISC: [u32; 11] = [
    0x00a3_8510,
    0x00a3_8588,
    0x00a3_8600,
    0x00a3_8678,
    0x00a3_4e18,
    0x00a3_4e90,
    0x00a3_4f08,
    0x00a3_4f80,
    0x00a3_5070,
    0x00a3_88d0,
    0x00a3_8ab0,
];

fn destinations(chip: Chip) -> Result<(dp_hw::HostDestinationStop, Model), String> {
    let (initialized, mut model) = hardware(chip)?;
    for offset in DEST_MISC {
        *model
            .words
            .get_mut(&offset)
            .ok_or("missing completion ring")? |= 0x80;
    }
    Ok((check(initialized.host_destination_stop())?, model))
}

#[test]
fn stops_only_original_empty_completion_rings() -> Result<(), String> {
    for chip in [Chip::Ipq5332, Chip::Qcn6432] {
        let (mut stop, mut model) = destinations(chip)?;
        let before = model.words.clone();
        check(stop.prepare(&mut model))?;
        assert_eq!(model.writes, [] as [u32; 0]);
        check(stop.stop(&mut model))?;
        assert_eq!(model.writes, DEST_MISC);
        for (offset, value) in before {
            let expected = if DEST_MISC.contains(&offset) {
                value & !0x40
            } else {
                value
            };
            assert_eq!(model.words.get(&offset), Some(&expected));
        }
        check(stop.verify_held(&mut model))?;
        check(stop.stop(&mut model))?;
        assert_eq!(model.writes, DEST_MISC);
    }
    Ok(())
}

#[test]
fn destination_preflight_rejects_pending_completions_and_wrong_geometry() -> Result<(), String> {
    let (mut stop, mut model) = destinations(Chip::Qcn6432)?;
    // REO status is the final ring in the inventory. No earlier ring is
    // disabled if its producer has published an unconsumed completion.
    model.words.insert(0x00a3_b0a8, 8);
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Busy));
    assert_eq!(stop.stop(&mut model), Err(stop::Error::NotPrepared));
    model.words.insert(0x00a3_b0a8, 0);
    let id = *model.words.get(&0x00a3_8508).ok_or("ring id")?;
    model.words.insert(0x00a3_8508, id ^ 0x100);
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Geometry));
    model.words.insert(0x00a3_8508, id);
    let wb = *model.words.get(&0x00a3_8514).ok_or("writeback")?;
    model.words.insert(0x00a3_8514, wb ^ 4);
    assert_eq!(stop.prepare(&mut model), Err(stop::Error::Geometry));
    assert_eq!(model.writes, [] as [u32; 0]);
    model.words.insert(0x00a3_8514, wb);
    check(stop.prepare(&mut model))?;
    check(stop.stop(&mut model))?;
    model.words.insert(0x00a3_8510, 0xc0);
    assert_eq!(stop.verify_held(&mut model), Err(stop::Error::Enable));
    Ok(())
}
