// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::htt::umac_recovery::{
    Acknowledgement, Observation, PairOps, Setup, Stage, StagePermit, Start, State, initial_mailbox,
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
    pub publish_ready: [bool; 2],
    pub unstable: [bool; 2],
    pub unstable_after_host: bool,
    pub permits: Vec<StagePermit>,
    pub attempts: Vec<Start>,
    pub events: Vec<Event>,
    pub fail: Option<Event>,
}

impl Firmware {
    pub const fn new(members: [Setup; 2]) -> Self {
        Self {
            members,
            words: [initial_mailbox(); 2],
            host_done: [true; 2],
            publish_ready: [true; 2],
            unstable: [false; 2],
            unstable_after_host: false,
            permits: Vec::new(),
            attempts: Vec::new(),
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
        self.attempts.push(start);
        if !self.publish_ready[self.index(start.setup())?] {
            return Ok(false);
        }
        self.record(Event::Start(start))?;
        Ok(true)
    }

    fn host_stage(&mut self, permit: StagePermit) -> Result<bool, Self::Error> {
        let setup = permit.setup();
        let index = self.index(setup)?;
        assert_eq!(permit.peer(), self.members[1 - index]);
        self.permits.push(permit);
        self.record(Event::Host(setup, permit.stage()))?;
        if self.unstable_after_host && index == 1 {
            self.unstable[1] = true;
        }
        Ok(self.host_done[index])
    }

    fn acknowledge(&mut self, ack: Acknowledgement) -> Result<(), Self::Error> {
        let setup = ack.setup();
        let Some(observation) = self.observe(setup)? else {
            return Err("unstable ack");
        };
        let State::Pending(stage) = observation.state() else {
            return Err("changed stage");
        };
        if observation.acknowledgement(setup, stage) != Ok(ack) {
            return Err("wrong acknowledgement");
        }
        self.record(Event::Ack(setup, stage))?;
        let index = self.index(setup)?;
        self.words[index][8..12].copy_from_slice(&ack.ack_word());
        self.words[index][4..8].copy_from_slice(&ack.request_word());
        Ok(())
    }
}
