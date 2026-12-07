// SPDX-License-Identifier: GPL-2.0-only
//! MT7925 individual TWT agreement update (unified command 0x14).
//!
//! Wire layout recovered from the actual MT7925 Windows driver. The existing
//! shared TWT authority owns negotiation and completion; a prepared command
//! neither reserves a firmware table entry nor establishes an installed agreement.

use core::num::{NonZeroU8, NonZeroU64};
use wireless_mac80211::{
    telemetry::{Clock, Scope},
    twt::{
        self, Action, Agreement, Announcement, Applied, Authority, Flow, Owner, Recurrence, Slot,
        wire,
    },
};

use crate::{
    control::{BssState, Connection},
    mcu::{Command, Operation},
    station::{self, Kind, Phase, Registry},
    status::Station,
};

/// Unified command carrying the agreement update TLV.
pub const COMMAND: Command = Command::Unified {
    id: 0x14,
    operation: Operation::Set,
};
/// Four-byte BSS prefix plus the 32-byte agreement TLV.
pub const BYTES: usize = 36;
/// Agreement indices used by the examined host driver, not a hardware capability.
pub const TABLE_COUNT: u8 = 16;

/// Invalid wire structure, stale identity or unsupported negotiation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Wrong command length, TLV or inconsistent BSS prefix.
    Wire,
    /// Invalid physical selector.
    Target,
    /// Unknown or unrepresentable firmware operation or schedule.
    Unsupported,
    /// The original shared authority rejected the negotiation.
    Negotiation(twt::Error),
    /// Lost peer, association, configuration or agreement incarnation.
    Stale,
    /// Wrong or unresolved shared action or dialog.
    Action,
    /// A different retained agreement already owns the accepted flow.
    Conflict,
}

/// Recovered agreement control codes. Other raw values are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Install or reinstall a table entry.
    Add,
    /// Delete one table entry.
    Delete,
    /// Separate peer teardown operation.
    PeerTeardown,
    /// Reset operation; scope must be established before use.
    Reset,
    /// Not independently qualified on this target.
    Other(u8),
}

/// Original complete payload, including unknown and reserved bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record([u8; BYTES]);

impl Record {
    /// Decode the exact original fixed command record without interpreting
    /// unknown control codes or reserved fields as supported operations.
    /// # Errors
    /// Incorrect length, tag, TLV length or duplicated BSS selector.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; BYTES] = bytes.try_into().map_err(|_| Error::Wire)?;
        if bytes[4..8] != [0, 0, 32, 0] || bytes[0] != bytes[15] {
            return Err(Error::Wire);
        }
        Ok(Self(bytes))
    }

    /// Original bytes, suitable for diagnostics or the existing MCU transport.
    #[must_use = "preserve the actual firmware wire record"]
    pub const fn bytes(&self) -> &[u8; BYTES] {
        &self.0
    }

    /// Original control code, without inferring support from the encoding.
    #[must_use = "interpret only qualified control operations"]
    pub const fn control(self) -> Control {
        match self.0[9] {
            0 => Control::Add,
            2 => Control::Delete,
            3 => Control::PeerTeardown,
            4 => Control::Reset,
            other => Control::Other(other),
        }
    }

    /// Original 64-bit target TSF.
    #[must_use = "retain both halves of the firmware TSF"]
    pub const fn target_tsf(self) -> u64 {
        let b = self.0;
        u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]])
    }

    /// Original peer/group selector; its interpretation depends on the operation.
    #[must_use = "do not infer a live station from a recycled wire index"]
    pub const fn peer_selector(self) -> u16 {
        u16::from_le_bytes([self.0[12], self.0[13]])
    }

    fn base(target: Target, control: u8) -> Self {
        let mut bytes = [0; BYTES];
        bytes[0] = target.bss;
        bytes[6] = 32;
        bytes[8..12].copy_from_slice(&[target.table, control, target.own_mac, target.flow]);
        bytes[12..14].copy_from_slice(&target.wcid.to_le_bytes());
        bytes[15] = target.bss;
        Self(bytes)
    }

    fn add(target: Target, accepted: Accepted) -> Self {
        let mut record = Self::base(target, 0);
        record.0[14] = accepted.duration;
        record.0[16..24].copy_from_slice(&accepted.agreement.schedule.start().ticks.to_le_bytes());
        record.0[24..26].copy_from_slice(&accepted.mantissa.to_le_bytes());
        record.0[26] = accepted.exponent;
        record.0[28] = accepted.bitmap;
        record
    }

    fn delete(target: Target) -> Self {
        Self::base(target, 2)
    }
}

/// Exact firmware selectors of an individual table entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Target {
    table: u8,
    bss: u8,
    own_mac: u8,
    flow: u8,
    wcid: u16,
}

impl Target {
    /// Check the observed host table geometry and native station selector bounds.
    /// # Errors
    /// Out-of-range table, BSS, own-MAC, flow or peer selector.
    pub const fn new(table: u8, bss: u8, own_mac: u8, flow: u8, wcid: u16) -> Result<Self, Error> {
        if table >= TABLE_COUNT
            || bss >= station::BSS_COUNT
            || own_mac >= 64
            || flow >= 8
            || wcid == station::GLOBAL
            || wcid >= station::PEER_END
        {
            return Err(Error::Target);
        }
        Ok(Self {
            table,
            bss,
            own_mac,
            flow,
            wcid,
        })
    }

    /// Encode a checked individual implicit acceptance into the recovered add layout.
    /// This is a codec, not permission to publish a command.
    /// # Errors
    /// Nonacceptance, foreign flow, or unrepresentable duration or schedule.
    pub fn encode_add(self, individual: wire::Individual, clock: Clock) -> Result<Record, Error> {
        let accepted = Accepted::new(individual, clock)?;
        if individual.request.flow() != Flow::Individual(self.flow) {
            return Err(Error::Target);
        }
        Ok(Record::add(self, accepted))
    }

    /// Encode one table-entry deletion, not a complete peer teardown receipt.
    #[must_use = "deletion is only one part of the actual lifecycle"]
    pub fn encode_delete(self) -> Record {
        Record::delete(self)
    }
}

#[derive(Clone, Copy)]
struct Accepted {
    agreement: Agreement,
    duration: u8,
    mantissa: u16,
    exponent: u8,
    bitmap: u8,
}

impl Accepted {
    fn new(individual: wire::Individual, clock: Clock) -> Result<Self, Error> {
        let agreement = individual
            .accepted(clock, Owner::Firmware)
            .map_err(Error::Negotiation)?;
        if agreement.schedule.recurrence() != Recurrence::Implicit {
            return Err(Error::Unsupported);
        }
        // The observed firmware add payload has no duration-unit field.
        // Convert exactly to its 256-us unit, never truncate or saturate.
        let duration = u8::try_from(agreement.schedule.duration_us().get() / 256)
            .map_err(|_| Error::Unsupported)?;
        let bitmap = u8::from(agreement.triggered)
            | (u8::from(agreement.announcement == Announcement::Announced) << 1)
            | (u8::from(agreement.protected) << 2);
        Ok(Self {
            agreement,
            duration,
            mantissa: individual.mantissa,
            exponent: individual.request.exponent(),
            bitmap,
        })
    }
}

/// Original ownership binding, not a second agreement or table allocator.
///
/// The integration owner supplies the exact scope mapping and exclusively
/// reserves the table index until a qualified deletion or recovery fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    id: twt::Id,
    scope: Scope,
    peer: Station,
    interface: Station,
    peer_activation: NonZeroU64,
    interface_activation: NonZeroU64,
    bss_revision: station::Ticket,
    target: Target,
}

impl Binding {
    /// Bind an original shared agreement to an existing station and its
    /// acknowledged connected infrastructure-client BSS. The caller must
    /// already own the table index and the exact device/radio/link mapping.
    /// # Errors
    /// Missing, stale, unsupported or mismatched ownership/configuration.
    pub fn new<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        authority: &Authority<S>,
        id: twt::Id,
        registry: &Registry,
        peer: Station,
        scope: Scope,
        table: u8,
    ) -> Result<Self, Error> {
        let view = authority.view(id).ok_or(Error::Stale)?;
        if view.key.scope() != scope
            || scope.interface.is_none()
            || scope.link.is_none()
            || view.agreement.owner != Owner::Firmware
            || view.closing
            || view.clock_lost
        {
            return Err(Error::Stale);
        }
        let Flow::Individual(flow) = view.key.flow() else {
            return Err(Error::Unsupported);
        };
        let peer_record = registry.record(peer).map_err(|_| Error::Stale)?;
        let Kind::Peer {
            interface,
            peer: peer_id,
            ..
        } = peer_record.kind
        else {
            return Err(Error::Target);
        };
        if scope.peer != Some(peer_id) || peer_record.phase != Phase::Active {
            return Err(Error::Stale);
        }
        let (parent, bss) = registry.interface(peer).map_err(|_| Error::Stale)?;
        let parent_record = registry.record(parent).map_err(|_| Error::Stale)?;
        let profile = parent_record.bss_profile().ok_or(Error::Stale)?;
        let tx = registry
            .tx_bss(parent)
            .map_err(|_| Error::Stale)?
            .ok_or(Error::Stale)?;
        if parent != interface
            || parent_record.phase != Phase::Active
            || profile.connection != Connection::InfrastructureStation
            || profile.state != BssState::Connected
        {
            return Err(Error::Stale);
        }
        Ok(Self {
            id,
            scope,
            peer,
            interface,
            peer_activation: peer_record.activation().ok_or(Error::Stale)?,
            interface_activation: parent_record.activation().ok_or(Error::Stale)?,
            bss_revision: tx.revision(),
            target: Target::new(table, bss, tx.selectors.own_mac, flow, peer.wlan)?,
        })
    }

    fn current<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        allow_closing: bool,
    ) -> Result<twt::View, Error> {
        let view = authority.view(self.id).ok_or(Error::Stale)?;
        let pending = view.pending.ok_or(Error::Action)?;
        if view.key.scope() != self.scope
            || pending.ticket != ticket
            || pending.uncertain
            || (!allow_closing && (view.closing || view.clock_lost))
        {
            return Err(Error::Action);
        }
        let peer = registry.record(self.peer).map_err(|_| Error::Stale)?;
        let parent = registry.record(self.interface).map_err(|_| Error::Stale)?;
        let allowed = |phase| phase == Phase::Active || (allow_closing && phase == Phase::Closing);
        let tx = registry
            .tx_bss(self.interface)
            .map_err(|_| Error::Stale)?
            .ok_or(Error::Stale)?;
        if !allowed(peer.phase)
            || !allowed(parent.phase)
            || peer.activation() != Some(self.peer_activation)
            || parent.activation() != Some(self.interface_activation)
            || tx.revision() != self.bss_revision
        {
            return Err(Error::Stale);
        }
        Ok(view)
    }

    /// Prepare an add from an actual peer acceptance matched to the outstanding
    /// setup dialog. The caller owns RX peer/PMF validation and dialog routing.
    /// No state transition occurs until independently qualified installation.
    /// # Errors
    /// Stale ownership, wrong pending ticket/token, unsupported negotiation,
    /// or a conflicting accepted flow.
    pub fn prepare_setup<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
        expected_token: NonZeroU8,
        response: wire::Setup,
    ) -> Result<Prepared, Error> {
        let view = self.current(authority, registry, ticket, false)?;
        if view.state != twt::State::Negotiating
            || !matches!(view.pending.map(|p| p.action), Some(Action::Setup(_)))
            || response.token != expected_token.get()
        {
            return Err(Error::Action);
        }
        let accepted = Accepted::new(response.individual, view.agreement.schedule.start().clock)?;
        let flow = response.individual.request.flow();
        let Flow::Individual(number) = flow else {
            return Err(Error::Unsupported);
        };
        let candidate = Applied::Setup {
            flow,
            agreement: accepted.agreement,
        };
        authority
            .validate_application(ticket, candidate)
            .map_err(|error| {
                if error == twt::Error::Busy {
                    Error::Conflict
                } else {
                    Error::Negotiation(error)
                }
            })?;
        let target = Target {
            flow: number,
            ..self.target
        };
        Ok(Prepared {
            binding: self,
            ticket,
            record: Record::add(target, accepted),
            candidate: Some(candidate),
        })
    }

    /// Prepare the observed delete-table portion of a suspend or teardown.
    /// Peer teardown is a separate command; its scope and sibling agreement
    /// interactions must be qualified before definitive completion.
    /// # Errors
    /// Wrong or uncertain action or stale ownership.
    pub fn prepare_delete<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
        ticket: twt::Ticket,
    ) -> Result<Prepared, Error> {
        let view = self.current(authority, registry, ticket, true)?;
        if view.state != twt::State::Active
            || !matches!(
                view.pending.map(|p| p.action),
                Some(Action::Pause | Action::Terminate)
            )
        {
            return Err(Error::Action);
        }
        let Flow::Individual(flow) = view.key.flow() else {
            return Err(Error::Unsupported);
        };
        Ok(Prepared {
            binding: self,
            ticket,
            record: Record::delete(Target {
                flow,
                ..self.target
            }),
            candidate: None,
        })
    }
}

/// A command bound to the exact original shared action. The transport must
/// serialize publication with its existing owners and recheck the binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Prepared {
    binding: Binding,
    ticket: twt::Ticket,
    record: Record,
    candidate: Option<Applied>,
}

impl Prepared {
    /// Recheck the exact outstanding action and original station/configuration
    /// before publication, including counteroffer admissibility. The caller
    /// holds the existing serialization across this check and submission.
    /// # Errors
    /// Stale or uncertain action, invalidated target or changed flow ownership.
    pub fn validate<S: AsRef<[Slot]> + AsMut<[Slot]>>(
        self,
        authority: &Authority<S>,
        registry: &Registry,
    ) -> Result<(), Error> {
        self.binding
            .current(authority, registry, self.ticket, self.candidate.is_none())?;
        if let Some(candidate) = self.candidate {
            authority
                .validate_application(self.ticket, candidate)
                .map_err(Error::Negotiation)?;
        }
        Ok(())
    }

    /// Original shared action receipt, not a recyclable MCU sequence.
    #[must_use = "correlate actual completion to the original action"]
    pub const fn ticket(self) -> twt::Ticket {
        self.ticket
    }

    /// Prepared command record.
    #[must_use = "send only under the original ownership reservation"]
    pub const fn record(self) -> Record {
        self.record
    }

    /// Parameters expected if installation is independently confirmed.
    /// A successful command enqueue or generic MCU ACK alone is not that evidence.
    #[must_use = "do not treat a candidate as actual completion"]
    pub const fn candidate(self) -> Option<Applied> {
        self.candidate
    }
}

/// One original 40-byte firmware BSS diagnostic entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Diagnostic([u8; 40]);

impl Diagnostic {
    /// Decode one entry from the recovered four-entry table.
    /// # Errors
    /// Incorrect table geometry or BSS index.
    pub fn decode(table: &[u8], bss: u8) -> Result<Self, Error> {
        if table.len() != 160 || bss >= station::BSS_COUNT {
            return Err(Error::Wire);
        }
        let start = usize::from(bss) * 40;
        Ok(Self(
            table[start..start + 40]
                .try_into()
                .map_err(|_| Error::Wire)?,
        ))
    }

    /// Original diagnostic state, including opaque fields.
    #[must_use = "retain original state rather than synthesizing an agreement"]
    pub const fn bytes(&self) -> &[u8; 40] {
        &self.0
    }

    /// Raw agreement flag used by the examined firmware diagnostic.
    #[must_use = "a diagnostic flag is not an installation receipt"]
    pub const fn agreement_flag(self) -> u8 {
        self.0[1]
    }

    /// Original two flow identifier fields (0xff is the observed idle sentinel).
    #[must_use = "do not infer agreement ownership from raw selectors"]
    pub const fn flow_ids(self) -> [u8; 2] {
        [self.0[36], self.0[37]]
    }

    /// Original flow counter.
    #[must_use = "retain the original diagnostic counter"]
    pub const fn flow_count(self) -> u8 {
        self.0[38]
    }
}
