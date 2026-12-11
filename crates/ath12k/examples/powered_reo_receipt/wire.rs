// SPDX-License-Identifier: GPL-2.0-only
//! Pinned diagnostic log grammar, not a general Rust Debug parser.
use std::{
    fmt,
    num::{NonZeroU16, NonZeroU64},
    str::FromStr,
};

pub(super) type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Boot {
    pub device: NonZeroU64,
    pub generation: NonZeroU64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Attempt {
    pub number: NonZeroU16,
    pub submitted: u64,
    pub deadline: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Kind {
    Flush,
    Unblock,
}

impl Kind {
    pub const fn index(self) -> usize {
        match self {
            Self::Flush => 0,
            Self::Unblock => 1,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Flush => "flush",
            Self::Unblock => "unblock",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Status {
    pub number: NonZeroU16,
    pub kind: Kind,
    pub execution_us: u16,
    pub timestamp: u32,
    pub word: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Command {
    pub boot: Boot,
    pub attempt: Attempt,
    pub status: Status,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Observation {
    pub command: Command,
    pub observed: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Restoration {
    pub commands: [Command; 2],
    pub block: u32,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Binding {
    pub boot: Boot,
    pub group: u8,
    pub slot: usize,
    pub complete: bool,
}

struct Cursor<'a>(&'a str);

impl<'a> Cursor<'a> {
    fn literal(&mut self, value: &str) -> Result<()> {
        self.0 = self
            .0
            .strip_prefix(value)
            .ok_or_else(|| format!("expected {value:?}"))?;
        Ok(())
    }

    fn field<T: FromStr>(&mut self, end: &str) -> Result<T> {
        let (value, rest) = self
            .0
            .split_once(end)
            .ok_or_else(|| format!("missing field delimiter {end:?}"))?;
        self.0 = rest;
        value
            .parse()
            .map_err(|_| format!("invalid field {value:?}"))
    }

    fn finish(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("trailing diagnostic data".into())
        }
    }

    fn boot(&mut self) -> Result<Boot> {
        self.literal("BootIdentity { device: ")?;
        let device = self.field(", generation: ")?;
        let generation = self.field(" }")?;
        Ok(Boot { device, generation })
    }

    fn attempt(&mut self) -> Result<Attempt> {
        self.literal("CacheAttempt { number: ")?;
        let number = self.field(", submitted_ns: ")?;
        let submitted = self.field(", deadline_ns: ")?;
        let deadline = self.field(" }")?;
        if submitted >= deadline {
            return Err("invalid original deadline".into());
        }
        Ok(Attempt {
            number,
            submitted,
            deadline,
        })
    }

    fn status(&mut self) -> Result<Status> {
        self.literal("Status { number: ")?;
        let number = self.field(", kind: ")?;
        let kind = match self.field::<String>(", outcome: ")?.as_str() {
            "FlushCache" => Kind::Flush,
            "UnblockEntireCache" => Kind::Unblock,
            _ => return Err("wrong original cache status kind".into()),
        };
        self.literal("Success, execution_us: ")?;
        let execution_us = self.field(", timestamp: ")?;
        let timestamp = self.field(", detail: Cache(CacheStatusDetail { execution: ")?;
        self.literal("Success, word: ")?;
        let word = self.field(" }) }")?;
        let valid = match kind {
            Kind::Flush => word & 0x0003_0001 == 0,
            Kind::Unblock => word & 3 == 2,
        };
        if !valid || execution_us > 1023 {
            return Err("raw hardware status contradicts success".into());
        }
        Ok(Status {
            number,
            kind,
            execution_us,
            timestamp,
            word,
        })
    }

    fn command(&mut self, boot: Boot) -> Result<Command> {
        let attempt = self.attempt()?;
        self.literal(", status: ")?;
        let status = self.status()?;
        if attempt.number != status.number {
            return Err("status did not echo original command number".into());
        }
        Ok(Command {
            boot,
            attempt,
            status,
        })
    }

    fn restoration(&mut self) -> Result<Restoration> {
        self.literal("CacheRestore { flush: CacheFlush { boot: ")?;
        let boot = self.boot()?;
        self.literal(", attempt: ")?;
        let flush = self.command(boot)?;
        self.literal(" }, attempt: ")?;
        let unblock = self.command(boot)?;
        self.literal(", original: ReoCacheBlock { boot: ")?;
        if self.boot()? != boot {
            return Err("foreign cache baseline".into());
        }
        self.literal(", word: ")?;
        let block = self.field(" } }")?;
        if block > 15 || flush.status.kind != Kind::Flush || unblock.status.kind != Kind::Unblock {
            return Err("invalid original cache restoration".into());
        }
        Ok(Restoration {
            commands: [flush, unblock],
            block,
        })
    }
}

pub(super) fn binding(input: &str) -> Result<Binding> {
    let mut c = Cursor(input);
    let boot = c.boot()?;
    c.literal(" group=")?;
    let group = c.field(" slot=")?;
    let slot = c.field(" complete=")?;
    let complete = c.0.parse().map_err(|_| "invalid complete flag")?;
    Ok(Binding {
        boot,
        group,
        slot,
        complete,
    })
}

pub(super) fn observation(input: &str) -> Result<Observation> {
    let mut c = Cursor(input);
    let boot = c.boot()?;
    c.literal(" attempt=Some(")?;
    let attempt = c.attempt()?;
    c.literal(") observed_ns=")?;
    let observed = c.field(" status=")?;
    let status = c.status()?;
    c.finish()?;
    if attempt.number != status.number
        || observed < attempt.submitted
        || observed >= attempt.deadline
    {
        return Err("status outside original command identity or deadline".into());
    }
    Ok(Observation {
        command: Command {
            boot,
            attempt,
            status,
        },
        observed,
    })
}

pub(super) fn member(input: &str) -> Result<(usize, Restoration)> {
    let mut c = Cursor(input);
    let slot = c.field(" receipt=")?;
    let restored = c.restoration()?;
    c.finish()?;
    Ok((slot, restored))
}

impl fmt::Display for Boot {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}:{}", self.device, self.generation)
    }
}
