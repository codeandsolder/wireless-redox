// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::htt::umac_recovery::{
    Acknowledgement, Completed, Observation, PairOps, Setup, Stage, StagePermit, Start, State,
    initial_mailbox,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Consume(Setup),
    Start(Start),
    Host(Setup, Stage),
    Ack(Setup, Stage),
}

pub struct Firmware {
    pub members: [Setup; 2],
    pub words: [[u8; 12]; 2],
    pub host_done: [bool; 2],
    pub start_ready: [bool; 2],
    pub start_attempts: Vec<Start>,
    pub unstable: [bool; 2],
    pub unstable_after_host: [bool; 2],
    pub request_after_host: Option<(usize, usize, u32)>,
    pub now_ns: u64,
    pub host_delay_ns: u64,
    pub ack_delay_ns: u64,
    pub permits: Vec<(Setup, Stage, core::num::NonZeroU64, u64)>,
    pub events: Vec<Event>,
    pub fail: Option<Event>,
}

impl Firmware {
    pub const fn new(members: [Setup; 2]) -> Self {
        Self {
            members,
            words: [initial_mailbox(); 2],
            host_done: [true; 2],
            start_ready: [true; 2],
            start_attempts: Vec::new(),
            unstable: [false; 2],
            unstable_after_host: [false; 2],
            request_after_host: None,
            now_ns: 0,
            host_delay_ns: 0,
            ack_delay_ns: 0,
            permits: Vec::new(),
            events: Vec::new(),
            fail: None,
        }
    }

    fn index(&self, setup: Setup) -> Result<usize, &'static str> {
        self.members
            .iter()
            .position(|&s| s == setup)
            .ok_or("foreign setup")
    }

    fn record(&mut self, event: Event) -> Result<(), &'static str> {
        self.events.push(event);
        if self.fail == Some(event) {
            return Err("injected failure");
        }
        Ok(())
    }

    pub fn request(&mut self, index: usize, bits: u32) {
        self.words[index][4..8].copy_from_slice(&bits.to_le_bytes());
    }
}

impl PairOps for Firmware {
    type Error = &'static str;

    fn now_ns(&mut self) -> Result<u64, Self::Error> {
        Ok(self.now_ns)
    }

    fn observe(&mut self, setup: Setup) -> Result<Option<Observation>, Self::Error> {
        if self.unstable[self.index(setup)?] {
            return Ok(None);
        }
        setup
            .observe(
                setup.boot(),
                setup.region(),
                &self.words[self.index(setup)?],
            )
            .map(Some)
            .map_err(|_| "invalid sample")
    }

    fn consume_initiation(&mut self, observation: Observation) -> Result<(), Self::Error> {
        for setup in self.members {
            if self.observe(setup)? == Some(observation) {
                if !matches!(observation.state(), State::Initiate(_)) {
                    return Err("not an initiation");
                }
                self.record(Event::Consume(setup))?;
                let index = self.index(setup)?;
                self.request(index, 0);
                return Ok(());
            }
        }
        Err("changed initiation")
    }

    fn publish_start(&mut self, start: Start) -> Result<bool, Self::Error> {
        let index = self.index(start.setup())?;
        self.start_attempts.push(start);
        if !self.start_ready[index] {
            return Ok(false);
        }
        self.record(Event::Start(start))?;
        Ok(true)
    }

    fn host_stage(&mut self, permit: &StagePermit) -> Result<bool, Self::Error> {
        let (setup, stage) = (permit.setup(), permit.stage());
        let index = self.index(setup)?;
        assert_eq!(permit.peer(), self.members[1 - index]);
        self.permits
            .push((setup, stage, permit.serial(), permit.deadline_ns()));
        self.record(Event::Host(setup, stage))?;
        self.now_ns = self
            .now_ns
            .checked_add(self.host_delay_ns)
            .ok_or("clock overflow")?;
        if self.unstable_after_host[index] {
            self.unstable[index] = true;
        }
        if let Some((after, member, request)) = self.request_after_host {
            if after == index {
                self.request(member, request);
            }
        }
        Ok(self.host_done[index])
    }

    fn acknowledge(&mut self, ack: Acknowledgement) -> Result<(), Self::Error> {
        let setup = ack.setup();
        let Some(sample) = self.observe(setup)? else {
            return Err("unstable stage");
        };
        let State::Pending(stage) = sample.state() else {
            return Err("changed stage");
        };
        if sample.acknowledgement(setup, stage) != Ok(ack) {
            return Err("wrong acknowledgement");
        }
        self.record(Event::Ack(setup, stage))?;
        let index = self.index(setup)?;
        self.words[index][8..12].copy_from_slice(&ack.ack_word());
        self.words[index][4..8]
            .copy_from_slice(&wireless_ath12k::htt::umac_recovery::Acknowledgement::request_word());
        self.now_ns = self
            .now_ns
            .checked_add(self.ack_delay_ns)
            .ok_or("clock overflow")?;
        Ok(())
    }
}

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
    fn acknowledge(&mut self, acknowledgement: Acknowledgement) -> Result<(), Self::Error> {
        check(self.fw.acknowledge(acknowledgement))
    }
}

#[cfg_attr(
    test,
    allow(
        dead_code,
        reason = "fixture compiled independently by tests that drive individual stages"
    )
)]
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
