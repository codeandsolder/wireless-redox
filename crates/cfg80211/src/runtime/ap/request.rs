// SPDX-License-Identifier: GPL-2.0-only
//! Retain the accepted AP command bytes across unlocked physical work.

use crate::{
    dispatch::{self, Error, LinkTarget, Operation, Policy, Result, Target, ap},
    inventory::{ProfileSource, Registry},
    nl80211::{
        decoder::{INDEX_LEN, RequestHeader},
        uapi as u,
    },
    runtime::connection::{Decode, Transport},
};

/// Original immutable AP command, not another lifecycle state machine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Start,
    Update,
    Stop,
}

impl Kind {
    const fn wire(self) -> u8 {
        match self {
            Self::Start => u::NL80211_CMD_START_AP,
            Self::Update => u::NL80211_CMD_SET_BEACON,
            Self::Stop => u::NL80211_CMD_STOP_AP,
        }
    }

    const fn from_checked(command: &dispatch::Command<'_>) -> Result<(Self, Target, LinkTarget)> {
        Ok(match command.operation {
            Operation::StartAp(start) => (Self::Start, start.target, start.link),
            Operation::SetBeacon(target, link, _) => (Self::Update, target, link),
            Operation::StopAp(target, link) => (Self::Stop, target, link),
            _ => return Err(Error::UNSUPPORTED),
        })
    }
}

/// Borrowed command fields from the actual retained transport buffer.
#[derive(Clone, Copy, Debug)]
pub enum Command<'a> {
    /// Start AP using the original beacon/security/channel request.
    Start(&'a ap::Start<'a>),
    /// Update the original AP's template.
    Update(&'a ap::Beacon<'a>),
    /// Stop the original AP.
    Stop,
}

/// Owned transport request with exact target and sender identity.
pub struct Request<B> {
    buffer: B,
    transport: Transport,
    target: Target,
    link: LinkTarget,
    kind: Kind,
}

impl<B> core::fmt::Debug for Request<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Request")
            .field("target", &self.target)
            .field("link", &self.link)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl<B: AsRef<[u8]>> Request<B> {
    /// Accept and retain the original checked netlink command.
    ///
    /// # Errors
    /// Malformed, stale, unauthorized, non-AP or unsupported operation.
    /// On rejection the original buffer remains in its slot.
    pub fn accept<P: ProfileSource>(
        buffer: &mut Option<B>,
        transport: Transport,
        registry: &Registry<'_, P>,
        policy: &impl Policy,
        index: &mut [u32; INDEX_LEN],
    ) -> Result<Self> {
        let fields = {
            let bytes = buffer.as_ref().ok_or(Error::INVALID)?.as_ref();
            let command = dispatch::prepare(
                transport.context,
                transport.features,
                bytes,
                transport.flags,
                index,
                registry,
                policy,
            )?;
            Kind::from_checked(&command)?
        };
        Self::retain(buffer, transport, fields)
    }

    pub(crate) fn from_checked(
        buffer: &mut Option<B>,
        original: &[u8],
        transport: Transport,
        command: &dispatch::Command<'_>,
    ) -> Result<Self> {
        if buffer
            .as_ref()
            .is_none_or(|buffer| buffer.as_ref() != original)
        {
            return Err(Error::INVALID);
        }
        Self::retain(buffer, transport, Kind::from_checked(command)?)
    }

    fn retain(
        buffer: &mut Option<B>,
        transport: Transport,
        (kind, target, link): (Kind, Target, LinkTarget),
    ) -> Result<Self> {
        Ok(Self {
            buffer: buffer.take().ok_or(Error::INVALID)?,
            transport,
            target,
            link,
            kind,
        })
    }

    /// Reborrow the same original command after acceptance, even while the
    /// native AP owner is now busy. Does not repeat phase admission.
    /// Decoded fields remain scoped to the callback, avoiding a large
    /// returned union or a second owned command allocation.
    ///
    /// # Errors
    /// The original immutable storage or current qualified limits disagree.
    pub fn with_command<R>(
        &self,
        decode: &mut Decode<'_>,
        consume: impl FnOnce(Command<'_>) -> Result<R>,
    ) -> Result<R> {
        let header = RequestHeader::parse(
            self.buffer.as_ref(),
            self.transport.flags,
            self.transport.features,
        )?;
        if header.command() != self.kind.wire() {
            return Err(Error::STALE);
        }
        let request = header.validate(decode.index)?;
        match self.kind {
            Kind::Start => consume(Command::Start(&ap::start_fields(
                &request,
                self.target,
                self.link,
                decode.limits,
            )?)),
            Kind::Update => consume(Command::Update(&ap::update_fields(&request)?)),
            Kind::Stop => consume(Command::Stop),
        }
    }

    /// Original registered interface and activation.
    #[must_use = "revalidate the exact original interface and activation"]
    pub const fn target(&self) -> Target {
        self.target
    }

    /// Exact link selection from the accepted command.
    #[must_use = "route to the original link incarnation"]
    pub const fn link(&self) -> LinkTarget {
        self.link
    }

    /// Trusted original netlink sender and namespace.
    #[must_use = "retain the original sender, never a later socket"]
    pub const fn transport(&self) -> Transport {
        self.transport
    }

    /// Return the original allocation for retirement outside serialization.
    #[must_use = "retire the original secure request allocation"]
    pub fn into_buffer(self) -> B {
        self.buffer
    }
}
