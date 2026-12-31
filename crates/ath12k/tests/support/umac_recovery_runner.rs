// SPDX-License-Identifier: GPL-2.0-only
//! Drive complete paired firmware sessions for owner-level tests.

#[path = "umac_recovery.rs"]
mod firmware;
use firmware::Firmware;
use wireless_ath12k::htt::umac_recovery::{
    Acknowledgement, Completed, Observation, PairOps, Setup, Stage, StagePermit, Start,
};

use core::num::NonZeroU64;
use std::{cell::Cell, rc::Rc};
use wireless_ath12k::{
    ce_hw::Chip,
    htt::umac_recovery::{Pair, PairProgress},
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, String> {
    r.map_err(|error| format!("{error:?}"))
}

pub enum RecoveryEvent<'a> {
    Stage(&'a StagePermit),
    Completed(Completed),
}

struct Ops<F> {
    fw: Firmware,
    clock: Rc<Cell<u64>>,
    operation: F,
}
impl<F> PairOps for Ops<F>
where
    F: FnMut(RecoveryEvent<'_>) -> Result<bool, String>,
{
    type Error = String;

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        Ok(self.clock.get())
    }
    fn observe(&mut self, setup: Setup) -> Result<Option<Observation>, Self::Error> {
        check(self.fw.observe(setup))
    }
    fn consume_initiation(&mut self, observation: Observation) -> Result<(), Self::Error> {
        check(self.fw.consume_initiation(observation))
    }
    fn publish_start(&mut self, start: Start) -> Result<bool, Self::Error> {
        check(self.fw.publish_start(start))
    }
    fn host_stage(&mut self, permit: &StagePermit) -> Result<bool, Self::Error> {
        (self.operation)(RecoveryEvent::Stage(permit))
    }
    fn verify_host_ready(&mut self, permit: &StagePermit) -> Result<(), Self::Error> {
        check(self.fw.verify_host_ready(permit))
    }
    fn acknowledge(&mut self, acknowledgement: Acknowledgement) -> Result<(), Self::Error> {
        check(self.fw.acknowledge(acknowledgement))
    }
}

pub fn run_recoveries(
    boots: [BootIdentity; 2],
    clock: &Rc<Cell<u64>>,
    rounds: usize,
    mut operation: impl FnMut(&StagePermit) -> Result<bool, String>,
) -> Result<(), String> {
    run_recoveries_with_completion(boots, clock, rounds, |event| match event {
        RecoveryEvent::Stage(permit) => operation(permit),
        RecoveryEvent::Completed(completed) => {
            let _ = completed;
            Ok(true)
        }
    })
}

pub fn run_recoveries_with_completion(
    boots: [BootIdentity; 2],
    clock: &Rc<Cell<u64>>,
    rounds: usize,
    operation: impl FnMut(RecoveryEvent<'_>) -> Result<bool, String>,
) -> Result<(), String> {
    let a = check(Setup::new(
        boots[0],
        check(DmaRegion::new(0x1234_8000, 12))?,
        Chip::Ipq5332,
    ))?;
    let b = check(Setup::new(
        boots[1],
        check(DmaRegion::new(0x1234_9000, 12))?,
        Chip::Qcn6432,
    ))?;
    let mut pair = check(Pair::new(
        a,
        b,
        NonZeroU64::new(100_000_000).ok_or("timeout")?,
    ))?;
    let mut ops = Ops {
        fw: Firmware::new([a, b]),
        clock: clock.clone(),
        operation,
    };
    for _ in 0..rounds {
        ops.fw.request(0, 8);
        assert_eq!(check(pair.advance(&mut ops))?, PairProgress::Started);
        for stage in [
            Stage::PreReset,
            Stage::PostResetStart,
            Stage::PostResetComplete,
        ] {
            for index in 0..2 {
                ops.fw.words[index][8..12].fill(0);
                ops.fw.request(index, stage as u32);
            }
            assert_eq!(
                check(pair.advance(&mut ops))?,
                PairProgress::StageReady(stage)
            );
            assert_eq!(
                check(pair.advance(&mut ops))?,
                PairProgress::Acknowledged(stage)
            );
        }
        for words in &mut ops.fw.words {
            words[8..12].fill(0);
        }
        let PairProgress::Recovered(completed) = check(pair.advance(&mut ops))? else {
            return Err("missing paired recovery completion".into());
        };
        assert!((ops.operation)(RecoveryEvent::Completed(completed))?);
    }
    Ok(())
}
