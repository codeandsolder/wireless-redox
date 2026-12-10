// SPDX-License-Identifier: GPL-2.0-only
//! Qualcomm SMPS wire controls and original shared/RF owner handoff.
//!
//! The recovered firmware controller has no qualified force-mode command. The
//! firmware can send action frames, retune virtual-channel resources and
//! adjust DTIM chains asynchronously. Only one controller may own a link
//! and its shared virtual-channel resources at a time.

use crate::{
    peer::{self, Registry, Resolved},
    transport::{Radio, VifTarget},
    wmi::Services,
};
use core::num::NonZeroU64;
use wireless_mac80211::{
    smps::{
        self, Admission, Authority, Binding, Completion, Context, Demand, Effect, Phase, Role,
        Selection, Smps, Step, Streams, Ticket as SharedTicket, Width,
    },
    telemetry::Stamp,
};

/// Advertised base STA SMPS service.
pub const SERVICE: u16 = 33;
/// Firmware controller parameter command.
pub const PARAM: u32 = 0x22002;
/// Peer TX-side MIMO power-save parameter, distinct from local force mode.
pub const PEER_PARAM: u32 = 0x6004;

/// Rejected wire, identity or ownership operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Firmware capability/schema not qualified.
    Unsupported,
    /// Stale or foreign route, context, ticket or receipt.
    Identity,
    /// Shared RF admission or controller exclusivity is not established.
    Blocked,
    /// Another operation or its original ingress fence is outstanding.
    Busy,
    /// Invalid wire or physical mask geometry.
    Invalid,
    /// Wrong publication/completion phase.
    State,
    /// Operation identifier exhausted.
    Exhausted,
    /// Shared operating-mode owner rejected the operation.
    Shared(smps::Error),
    /// Original peer registry rejected the live lookup.
    Peer(peer::Error),
}

impl From<smps::Error> for Error {
    fn from(error: smps::Error) -> Self {
        Self::Shared(error)
    }
}

impl From<peer::Error> for Error {
    fn from(error: peer::Error) -> Self {
        Self::Peer(error)
    }
}

/// Exact externally resolved join of firmware and shared link identity.
///
/// The original association and RF owners resolve this join; firmware VDEV
/// numbers and shared scope incarnations are not interchangeable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route {
    /// Original firmware VDEV/boot/radio incarnation.
    pub vif: VifTarget,
    /// Original association, link and channel context.
    pub shared: Binding,
}

impl Route {
    fn check(self, ctx: Context) -> Result<(), Error> {
        if ctx.binding != self.shared
            || self.shared.scope.interface.is_none()
            || self.shared.scope.link.is_none()
            || self.shared.scope.peer.is_none()
            || self.vif.vdev > u32::from(u8::MAX)
        {
            return Err(Error::Identity);
        }
        if ctx.admission != Admission::Awake
            || !ctx.capacity.valid()
            || !ctx.siblings.valid()
            || !ctx.capacity.covers(ctx.siblings)
        {
            return Err(Error::Blocked);
        }
        Ok(())
    }
}

/// Implemented Wave 7 firmware policy controls.
///
/// Beacon RSSI fields are raw unsigned wire bytes, not dBm values.
/// The original controller must qualify their calibration, threshold ordering
/// and effect. The other QSDK selectors and force-mode command are stubs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Parameter {
    /// Upper beacon RSSI threshold.
    UpperBeaconRssi(u8),
    /// Lower beacon RSSI threshold.
    LowerBeaconRssi(u8),
    /// Device-wide firmware DTIM single-chain receive policy.
    DtimSingleRx(bool),
}

impl Parameter {
    const fn wire(self) -> (u32, u32) {
        match self {
            Self::UpperBeaconRssi(v) => (3, v as u32),
            Self::LowerBeaconRssi(v) => (4, v as u32),
            Self::DtimSingleRx(v) => (5, v as u32),
        }
    }
}

/// Extent of the original exclusive firmware controller reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Coverage {
    /// All VDEVs and RF resources of the target virtual channel.
    VirtualChannel,
    /// All virtual channels and radios affected by device-global policy.
    Device,
}

/// Qualified firmware protocol support, tied to the original physical radio.
/// Service 33 is necessary but does not prove a specific selector works.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Profile {
    radio: Radio,
    parameters: u8,
}

impl Profile {
    /// Qualify a subset of the three implemented selectors (bits 3–5).
    /// # Errors
    /// Missing service, empty subset or an unimplemented selector.
    pub fn new(radio: Radio, services: &Services, parameters: u8) -> Result<Self, Error> {
        if !services.contains(SERVICE) || parameters == 0 || parameters & !0x38 != 0 {
            return Err(Error::Unsupported);
        }
        Ok(Self { radio, parameters })
    }

    fn check(self, route: Route, param: Parameter) -> Result<(), Error> {
        if route.vif.radio != self.radio {
            return Err(Error::Identity);
        }
        if self.parameters & (1 << param.wire().0) == 0 {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

/// Exact complete WMI parameter command, including the message header.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "publish or explicitly retire the original armed command"]
pub struct Command {
    ticket: Ticket,
    bytes: [u8; 20],
}

fn words<const N: usize>(out: &mut [u8; N], fields: impl IntoIterator<Item = u32>) {
    for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
        *dst = word.to_le_bytes();
    }
}

impl Command {
    fn encode(ticket: Ticket) -> Self {
        let (selector, value) = ticket.param.wire();
        let mut out = [0; 20];
        words(
            &mut out,
            [PARAM, 0x00da_000c, ticket.route.vif.vdev, selector, value],
        );
        Self { ticket, bytes: out }
    }

    /// Borrow the complete command for original transport publication.
    #[must_use = "publish the full command with its original ticket"]
    pub const fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    // Move the original command into its unique transport reservation.
    pub(crate) const fn into_parts(self) -> (Ticket, [u8; 20]) {
        (self.ticket, self.bytes)
    }

    /// The original armed firmware operation.
    #[must_use = "correlate publication with the original controller"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }
}

/// Original command incarnation, local only (not on the wire).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    route: Route,
    owner: NonZeroU64,
    serial: u64,
    param: Parameter,
}

impl Ticket {
    /// Exact VDEV on which the operation was authorized.
    #[must_use = "bind the command to the original firmware VDEV"]
    pub const fn target(self) -> VifTarget {
        self.route.vif
    }
}

/// Fresh evidence from the original RF and controller owner, sampled
/// under its existing publication serialization.
#[derive(Clone, Copy, Debug)]
pub struct PolicyEvidence {
    /// Original live route.
    pub route: Route,
    /// Original controller reservation.
    pub owner: NonZeroU64,
    /// Complete affected physical resource scope.
    pub coverage: Coverage,
    /// Fresh shared RF/coexistence admission.
    pub context: Context,
}

/// Exclusive borrow of the original authorization through CE publication.
#[derive(Debug)]
pub enum Authorization<'a> {
    /// Firmware-owned STA policy, with fresh original scope evidence.
    Policy {
        /// Original controller, retained until the CE outcome.
        controller: &'a mut FirmwareControl,
        /// Fresh controller and RF admission.
        evidence: PolicyEvidence,
    },
    /// Host-owned peer TX restriction, with fresh shared scheduler evidence.
    Peer {
        /// Original shared mode authority.
        authority: &'a Authority,
        /// Fresh RF/coexistence admission.
        context: Context,
        /// Qualified actual local transmit NSS.
        local_tx_nss: Streams,
    },
}

/// Result of actual transport publication, not hardware completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Publication {
    /// Command published to original firmware.
    Sent,
    /// Definite non-publication.
    NotSent,
    /// Publication cannot be determined.
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Reserved(Ticket),
    Armed(Ticket),
    Drain(Ticket),
}

/// Original firmware-control ownership for a complete RF resource scope.
///
/// The caller must fence competing controllers and reserve all affected RF,
/// sibling and beacon/DTIM ownership. A retired shared authority cannot be
/// reopened; absence requires the owner to prove no host controller exists.
/// This slot is neither a physical RF grant nor a second SMPS authority.
#[derive(Debug)]
pub struct FirmwareControl {
    route: Route,
    owner: NonZeroU64,
    profile: Profile,
    coverage: Coverage,
    serial: u64,
    state: State,
}

impl FirmwareControl {
    /// Enter exclusive firmware-controller ownership on a qualified STA.
    /// # Errors
    /// Active shared controller, foreign capability, or unsupported admission.
    pub fn new(
        route: Route,
        owner: NonZeroU64,
        profile: Profile,
        coverage: Coverage,
        role: Role,
        ctx: Context,
        retired_shared: Option<&Authority>,
    ) -> Result<Self, Error> {
        route.check(ctx)?;
        if profile.radio != route.vif.radio {
            return Err(Error::Identity);
        }
        if role != Role::Station || ctx.managed.eml_active || ctx.managed.tdls {
            return Err(Error::Blocked);
        }
        if let Some(authority) = retired_shared {
            if authority.binding() != route.shared || authority.role() != role {
                return Err(Error::Identity);
            }
            if authority.view().phase != Phase::Closed {
                return Err(Error::Blocked);
            }
        }
        Ok(Self {
            route,
            owner,
            profile,
            coverage,
            serial: 0,
            state: State::Idle,
        })
    }

    /// Reserve one implemented parameter under the original controller.
    /// # Errors
    /// Busy, unsupported selector, insufficient scope or exhausted serial.
    pub fn reserve(&mut self, param: Parameter) -> Result<Ticket, Error> {
        if self.state != State::Idle {
            return Err(Error::Busy);
        }
        self.profile.check(self.route, param)?;
        if matches!(param, Parameter::DtimSingleRx(_)) && self.coverage != Coverage::Device {
            return Err(Error::Blocked);
        }
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            route: self.route,
            owner: self.owner,
            serial: self.serial,
            param,
        };
        self.state = State::Reserved(ticket);
        Ok(ticket)
    }

    /// Revalidate live route, original exclusive owner and RF admission
    /// immediately before publication.
    /// # Errors
    /// Foreign or stale operation, changed scope or coexistence admission.
    pub fn arm(
        &mut self,
        ticket: Ticket,
        route: Route,
        owner: NonZeroU64,
        coverage: Coverage,
        ctx: Context,
    ) -> Result<Command, Error> {
        if self.state != State::Reserved(ticket) {
            return Err(Error::State);
        }
        if route != self.route || owner != self.owner || coverage != self.coverage {
            return Err(Error::Identity);
        }
        self.route.check(ctx)?;
        if ctx.managed.eml_active || ctx.managed.tdls {
            return Err(Error::Blocked);
        }
        self.state = State::Armed(ticket);
        Ok(Command::encode(ticket))
    }

    pub(crate) fn validate_armed(
        &self,
        ticket: Ticket,
        evidence: PolicyEvidence,
    ) -> Result<(), Error> {
        if self.state != State::Armed(ticket) {
            return Err(Error::State);
        }
        if evidence.route != self.route
            || evidence.owner != self.owner
            || evidence.coverage != self.coverage
        {
            return Err(Error::Identity);
        }
        self.route.check(evidence.context)?;
        if evidence.context.managed.eml_active || evidence.context.managed.tdls {
            return Err(Error::Blocked);
        }
        Ok(())
    }

    // Only the scoped transport commit calls this, after the exact armed
    // controller was checked and held exclusively through the CE doorbell.
    pub(crate) const fn commit_sent(&mut self, ticket: Ticket) {
        self.state = State::Drain(ticket);
    }

    /// Cancel an unarmed reservation, with no possible firmware publication.
    /// # Errors
    /// Stale or already armed ticket.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.state != State::Reserved(ticket) {
            return Err(Error::State);
        }
        self.state = State::Idle;
        Ok(())
    }

    /// Record actual transport publication while holding serialization.
    /// No qualified firmware ACK exists; even successful publication requires
    /// reconciliation by the original owner before another operation.
    /// # Errors
    /// Wrong original armed ticket.
    pub fn publication(&mut self, ticket: Ticket, publication: Publication) -> Result<(), Error> {
        if self.state != State::Armed(ticket) {
            return Err(Error::State);
        }
        self.state = match publication {
            Publication::NotSent => State::Idle,
            Publication::Unknown | Publication::Sent => State::Drain(ticket),
        };
        Ok(())
    }

    /// Timeout/retune/reset with possible publication: retain the original
    /// ticket until actual ingress and controller reconciliation.
    /// # Errors
    /// Stale or unrelated ticket.
    pub fn abandon(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.state != State::Armed(ticket) {
            return Err(Error::State);
        }
        self.state = State::Drain(ticket);
        Ok(())
    }

    /// Original ingress fenced and affected hardware/policy reconciled by
    /// the original scope owner. This is not a firmware wire receipt.
    /// # Errors
    /// Wrong draining ticket, route, owner or resource scope.
    pub fn reconciled(
        &mut self,
        ticket: Ticket,
        route: Route,
        owner: NonZeroU64,
        coverage: Coverage,
    ) -> Result<(), Error> {
        if route != self.route
            || owner != self.owner
            || coverage != self.coverage
            || self.state != State::Drain(ticket)
        {
            return Err(Error::Identity);
        }
        self.state = State::Idle;
        Ok(())
    }

    /// No outstanding wire transaction. Does not establish controller
    /// retirement or physical applied state.
    #[must_use = "confirm the original controller is separately retired"]
    pub const fn idle(&self) -> bool {
        matches!(self.state, State::Idle)
    }
}

/// Physical chain masks resolved by the original RF owner.
///
/// Static RX must be a subset of dynamic RX. Chain counts are not NSS and
/// a physical mask is not a per-link independent radio allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Masks {
    /// Always awake receive chains.
    pub static_rx: u32,
    /// Available receive chains after qualified dynamic wake.
    pub dynamic_rx: u32,
    /// Transmit chains.
    pub tx: u32,
    /// Actual qualified operating bandwidth.
    pub width: Width,
}

/// Qualified band/channel-specific hardware mask inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Inventory {
    /// Allowed physical receive chain bits.
    pub rx: u32,
    /// Allowed physical transmit chain bits.
    pub tx: u32,
}

impl Masks {
    fn demand(self, inventory: Inventory) -> Result<Demand, Error> {
        use core::num::NonZeroU8;
        if self.static_rx & !self.dynamic_rx != 0
            || self.dynamic_rx & !inventory.rx != 0
            || self.tx & !inventory.tx != 0
        {
            return Err(Error::Invalid);
        }
        let count = |mask: u32| {
            u8::try_from(mask.count_ones())
                .ok()
                .and_then(NonZeroU8::new)
                .ok_or(Error::Invalid)
        };
        Ok(Demand {
            static_rx: count(self.static_rx)?,
            dynamic_rx: count(self.dynamic_rx)?,
            tx: count(self.tx)?,
            width: self.width,
        })
    }
}

/// Actual terminal result from the physical RF/chain owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChainResult {
    /// Exact masks and width independently observed as applied.
    Applied(Masks),
    /// Definite unchanged previous physical state.
    Unchanged,
    /// Timeout or possibly changed physical state.
    Uncertain,
}

/// Host-directed chain stage; the shared authority remains the transaction
/// owner. Never treat firmware policy publication as a chain receipt.
#[derive(Debug)]
pub struct ChainStage {
    route: Route,
    ticket: SharedTicket,
    demand: Demand,
    capacity: Demand,
    expected: Option<Masks>,
}

impl ChainStage {
    /// Arm the shared stage and obtain its joined sibling demand.
    /// The RF owner serializes its current resource inventory until physical
    /// publication. Management action stages use the existing TX owner.
    /// # Errors
    /// Foreign route, wrong stage or rejected shared authorization.
    pub fn authorize(
        authority: &mut Authority,
        route: Route,
        ticket: SharedTicket,
        ctx: Context,
        now: Stamp,
    ) -> Result<Self, Error> {
        route.check(ctx)?;
        if ticket.binding() != route.shared
            || !matches!(
                ticket.step(),
                Step::Prepare | Step::Finalize | Step::Rollback
            )
        {
            return Err(Error::Identity);
        }
        let demand = authority.authorize(ticket, ctx, now)?.ok_or(Error::State)?;
        Ok(Self {
            route,
            ticket,
            demand,
            capacity: ctx.capacity,
            expected: None,
        })
    }

    /// Joined physical resource demand, including every qualified sibling.
    #[must_use = "select physical masks covering the complete joined demand"]
    pub const fn demand(&self) -> Demand {
        self.demand
    }

    /// Bind exactly one qualified physical mask plan before programming.
    /// # Errors
    /// Invalid masks, insufficient demand or excessive capacity, or duplicate plan.
    pub fn plan(&mut self, inventory: Inventory, masks: Masks) -> Result<(), Error> {
        if self.expected.is_some() {
            return Err(Error::Busy);
        }
        let actual = masks.demand(inventory)?;
        if !actual.covers(self.demand) || !self.capacity.covers(actual) {
            return Err(Error::Blocked);
        }
        self.expected = Some(masks);
        Ok(())
    }

    /// Join the original physical completion to the shared stage.
    ///
    /// A mismatch is uncertainty, not successful chain application. A
    /// transport ACK cannot serve as an Applied result. The existing RF
    /// owner supplies actual observation after hardware and sibling checks.
    /// # Errors
    /// Stale route/ticket or rejected shared completion.
    pub fn complete(
        &self,
        authority: &mut Authority,
        ingress: Route,
        ticket: SharedTicket,
        result: ChainResult,
        now: Stamp,
    ) -> Result<Effect, Error> {
        if ingress != self.route || ticket != self.ticket {
            return Err(Error::Identity);
        }
        let completion = match result {
            ChainResult::Applied(masks) if self.expected == Some(masks) => {
                Completion::ChainsApplied
            }
            ChainResult::Unchanged => Completion::ChainsUnchanged,
            _ => Completion::Uncertain,
        };
        Ok(authority.complete(ticket, completion, now)?)
    }
}

/// Exact live peer binding and advisory shared scheduler snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerProjection {
    peer: Resolved,
    peer_revision: u64,
    selection: Selection,
    bytes: [u8; 28],
}

impl PeerProjection {
    /// Original live registry route.
    #[must_use = "retain the original peer incarnation"]
    pub const fn peer(&self) -> Resolved {
        self.peer
    }

    /// Original shared mode revision and TX restriction.
    #[must_use = "retain the mode revision through actual publication"]
    pub const fn selection(&self) -> Selection {
        self.selection
    }

    /// Complete WMI peer MIMO-PS command.
    #[must_use = "publish only after revalidating this original projection"]
    pub const fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) const fn peer_revision(&self) -> u64 {
        self.peer_revision
    }

    /// Revalidate the exact shared and firmware peer revisions immediately
    /// before the original transport publication under their serialization.
    /// # Errors
    /// Replaced peer, reassociation, changed mode or closed admission.
    pub fn validate(
        &self,
        registry: &Registry<'_>,
        authority: &Authority,
        ctx: Context,
        local_tx_nss: Streams,
    ) -> Result<(), Error> {
        if registry.live_link(self.peer.link)? != self.peer
            || registry.tx_revision(self.peer.link)? != self.peer_revision
        {
            return Err(Error::Identity);
        }
        validate_peer_selection(&self.peer, &self.selection, authority, ctx, local_tx_nss)
    }
}

// The encoded command is immutable; its original owner revision contains
// every change to the peer mode. Revalidate that revision directly rather
// than constructing a second complete command on the kernel stack.
pub(crate) fn validate_peer_selection(
    original: &Resolved,
    selection: &Selection,
    authority: &Authority,
    ctx: Context,
    local_tx_nss: Streams,
) -> Result<(), Error> {
    Route {
        vif: original.spec.vif,
        shared: selection.binding,
    }
    .check(ctx)?;
    if authority.binding() != selection.binding
        || authority.addresses().peer != original.spec.address
        || authority.selection(ctx, local_tx_nss)? != *selection
    {
        return Err(Error::Identity);
    }
    Ok(())
}

/// Project the admitted peer mode, never the local station's RX policy.
///
/// Caller resolves the peer-to-shared identity join and retains the registry,
/// shared authority and RF publication serialization. No command ACK grants
/// TX admission or proves any local physical chain change.
/// # Errors
/// Replaced peer, foreign binding or rejected shared scheduler selection.
pub fn peer_projection(
    registry: &Registry<'_>,
    peer: Resolved,
    route: Route,
    authority: &Authority,
    ctx: Context,
    local_tx_nss: Streams,
) -> Result<PeerProjection, Error> {
    route.check(ctx)?;
    if peer.spec.vif != route.vif
        || registry.live_link(peer.link)? != peer
        || authority.binding() != route.shared
        || authority.addresses().peer != peer.spec.address
    {
        return Err(Error::Identity);
    }
    let peer_revision = registry.tx_revision(peer.link)?;
    let selection = authority.selection(ctx, local_tx_nss)?;
    if selection.binding != route.shared {
        return Err(Error::Identity);
    }
    let mode = match authority.view().peer.value.smps {
        Smps::Off => 0,
        Smps::Static => 1,
        Smps::Dynamic => 2,
    };
    let [mac0, mac1, mac2, mac3, mac4, mac5] = peer.spec.address;
    let mut bytes = [0; 28];
    words(
        &mut bytes,
        [
            PEER_PARAM,
            0x0064_0014,
            route.vif.vdev,
            u32::from_le_bytes([mac0, mac1, mac2, mac3]),
            u32::from(u16::from_le_bytes([mac4, mac5])),
            1,
            mode,
        ],
    );
    Ok(PeerProjection {
        peer,
        peer_revision,
        selection,
        bytes,
    })
}
