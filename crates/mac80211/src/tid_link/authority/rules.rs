// SPDX-License-Identifier: GPL-2.0-only
//! Retain protocol provenance, resolve only against the qualified setup.

use super::{Direction, Element, Error, Links, TIDS};
use crate::tid_link::Mapping;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Rule {
    Default,
    Explicit(u16),
}

impl Rule {
    const fn resolve(self, setup: u16) -> u16 {
        match self {
            Self::Default => setup,
            Self::Explicit(mask) => mask & setup,
        }
    }

    const fn retain(&mut self, retained: u16) {
        if let Self::Explicit(mask) = self {
            *mask &= retained;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Rules {
    down: [Rule; TIDS],
    up: [Rule; TIDS],
}

impl Rules {
    pub(super) const DEFAULT: Self = Self {
        down: [Rule::Default; TIDS],
        up: [Rule::Default; TIDS],
    };

    pub(super) fn resolve(self, setup: u16) -> Links {
        Links {
            down: self.down.map(|rule| rule.resolve(setup)),
            up: self.up.map(|rule| rule.resolve(setup)),
        }
    }

    pub(super) fn mask(&self, direction: Direction, tid: u8, setup: u16) -> Option<u16> {
        let tid = usize::from(tid);
        let down = self.down.get(tid)?.resolve(setup);
        let up = self.up.get(tid)?.resolve(setup);
        Some(match direction {
            Direction::Downlink => down,
            Direction::Uplink => up,
            Direction::Both => down & up,
        })
    }

    pub(super) fn retain(&mut self, retained: u16) {
        for rule in self.down.iter_mut().chain(&mut self.up) {
            rule.retain(retained);
        }
    }

    pub(super) fn apply(
        &mut self,
        element: Element,
        setup: u16,
        advertised: bool,
    ) -> Result<(), Error> {
        let direction = element.direction();
        let maps = match element.mapping() {
            Mapping::Default => [Some(Rule::Default); TIDS],
            Mapping::Explicit(maps) => {
                let mut rules = [None; TIDS];
                for (tid, map) in maps.into_iter().enumerate() {
                    if let Some(map) = map {
                        if !advertised && map.get() & !setup != 0 {
                            return Err(Error::Coverage);
                        }
                        rules[tid] = Some(Rule::Explicit(map.get() & setup));
                    }
                }
                rules
            }
        };
        for (tid, rule) in maps.into_iter().enumerate() {
            let Some(rule) = rule else { continue };
            if direction.downlink() {
                self.down[tid] = rule;
            }
            if direction.uplink() {
                self.up[tid] = rule;
            }
        }
        Ok(())
    }
}
