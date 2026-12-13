// SPDX-License-Identifier: GPL-2.0-only
//! Native cfg80211 inventory and incarnation-safe registration authority.
//!
//! The platform allocates storage in process context and serializes transitions
//! under its inventory lock. No callbacks, allocations or packet copies occur
//! here. Reservation precedes external publication. Close admission before
//! joining producers; retirement requires the platform's explicit drainage
//! acknowledgement. Never hold the inventory lock across a driver callback.
//!
//! UAPI identity and namespace rules derive from backports 7.2
//! net/wireless/core.c, nl80211.c and include/net/cfg80211.h (GPL-2.0-only;
//! original Johannes Berg and Intel notices, see docs/reference.md).

use core::num::{NonZeroU32, NonZeroU64};

pub mod capability;
mod channel;
mod interface;
mod name;
pub use name::{Name, Rename};
mod slots;
use capability::{Combination, Common, Role, Usage};
pub use channel::{ChangeTicket, ChannelConfig};
pub use interface::InterfaceChangeTicket;
use slots::{Children, Slot, number_slot};

/// Maximum IEEE MLD link ID plus one (the value 15 is reserved).
pub const LINK_COUNT: u8 = 15;

/// Platform-owned, non-reused network namespace identity (not a raw pointer).
pub type Namespace = NonZeroU64;

/// Stable platform physical-radio identity, including its incarnation.
pub type Physical = NonZeroU64;

/// Linux wiphy index. Never recycled by this authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WiphyId(u32, Slot);

impl WiphyId {
    /// Exact `NL80211_ATTR_WIPHY` value.
    #[must_use = "use the exact Linux wiphy index"]
    pub const fn index(self) -> u32 {
        self.0
    }

    /// Non-reused identity for boot-local owners such as scan and TX.
    #[must_use = "use the original wiphy incarnation"]
    pub const fn incarnation(self) -> NonZeroU64 {
        // A wiphy index is at most i32::MAX.
        match NonZeroU64::new(self.0 as u64 + 1) {
            Some(id) => id,
            None => NonZeroU64::MIN,
        }
    }
}

/// Exact wireless interface incarnation, also the Linux WDEV ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceId {
    wiphy: WiphyId,
    local: NonZeroU32,
    slot: Slot,
}

impl InterfaceId {
    /// Owning logical wiphy.
    #[must_use = "retain the owning wiphy identity"]
    pub const fn wiphy(self) -> WiphyId {
        self.wiphy
    }

    /// Linux WDEV: wiphy index in high 32 bits, interface ID in low 32 bits.
    /// Also the non-reused identity for the existing endpoint queue.
    #[must_use = "use the exact non-reused WDEV identity"]
    pub const fn wire(self) -> NonZeroU64 {
        let wire = ((self.wiphy.0 as u64) << 32) | self.local.get() as u64;
        match NonZeroU64::new(wire) {
            Some(id) => id,
            None => NonZeroU64::MIN,
        }
    }
}

/// Legacy link zero and explicit MLD link zero are distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkNumber {
    /// Non-MLO interface, no `MLO_LINK_ID` attribute.
    Legacy,
    /// Explicit IEEE MLD link ID.
    Mld(u8),
}

/// Incarnation-qualified link identity. Numeric link IDs may be reused only
/// after the old producer and all dependent owners have drained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkId {
    interface: InterfaceId,
    number: LinkNumber,
    serial: NonZeroU64,
    slot: Slot,
}

impl LinkId {
    /// Owning interface incarnation.
    #[must_use = "retain the owning interface incarnation"]
    pub const fn interface(self) -> InterfaceId {
        self.interface
    }

    /// Non-reusable allocated link lifetime used by the shared MLME,
    /// security, BA and packet owners.
    #[must_use = "qualify shared MAC state by the exact inventory link"]
    pub const fn lifetime(self) -> NonZeroU64 {
        self.serial
    }

    /// IEEE link identifier, or the implicit legacy link.
    #[must_use = "use the qualified link number"]
    pub const fn number(self) -> LinkNumber {
        self.number
    }
}

/// Physical frequency range in kHz, inclusive.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrequencyRange {
    /// Lowest supported frequency.
    pub low: u32,
    /// Highest supported frequency.
    pub high: u32,
}

/// Immutable qualified hardware member of a logical wiphy.
#[derive(Clone, Copy, Debug)]
pub struct Radio<'a> {
    /// Physical radio incarnation.
    pub id: Physical,
    /// Hardware and frontend capability intersection for this member.
    pub common: Common,
    /// Physical frequency ranges, not a regulatory authorization.
    pub frequencies: &'a [FrequencyRange],
    /// Per-radio concurrent interface alternatives.
    pub combinations: &'a [Combination],
}

/// Immutable advertised logical capability snapshot. The platform supplies
/// only capabilities supported by both the firmware and the native frontend.
#[derive(Clone, Copy, Debug)]
pub struct Profile<'a> {
    /// Qualified members, not discovery-order or firmware-local IDs.
    pub radios: &'a [Radio<'a>],
    /// Native software-only interface types.
    pub software_roles: u16,
    /// Qualified logical concurrency alternatives.
    pub combinations: &'a [Combination],
}

/// Immutable capability source owned by the wiphy registration.
///
/// Implementations can own fallibly allocated radio buffers and expose
/// borrowed radio views. Iteration must be repeatable and side-effect free;
/// no self-referential kernel object or dynamic dispatch is needed.
pub trait ProfileSource {
    /// Qualified physical radio views in stable UAPI radio-index order.
    /// Each position is also the corresponding `VIF_RADIO_MASK` bit.
    /// The order must remain immutable for this wiphy incarnation.
    fn radios(&self) -> impl Iterator<Item = Radio<'_>>;
    /// Qualified logical concurrency alternatives.
    fn combinations(&self) -> &[Combination];
    /// Native software-only interface types.
    fn software_roles(&self) -> u16;

    /// Common capability view of all members; per-radio data remains separate.
    #[must_use = "use the intersection of qualified radio capabilities"]
    fn common(&self) -> Option<Common> {
        self.radios().map(|r| r.common).reduce(Common::intersect)
    }

    /// Resolve a physical radio from this immutable snapshot.
    fn radio(&self, id: Physical) -> Option<Radio<'_>> {
        self.radios().find(|r| r.id == id)
    }
}

impl ProfileSource for Profile<'_> {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        self.radios.iter().copied()
    }

    fn combinations(&self) -> &[Combination] {
        self.combinations
    }

    fn software_roles(&self) -> u16 {
        self.software_roles
    }
}

fn valid_profile(profile: &impl ProfileSource) -> bool {
    let Some(common) = profile.common() else {
        return false;
    };
    let software = profile.software_roles();
    common.valid()
        && profile.radios().count() <= u32::BITS as usize
        && software & !common.roles == 0
        && profile
            .combinations()
            .iter()
            .all(|c| c.valid(common.roles, software, profile.radios().count() > 1))
        && profile.radios().enumerate().all(|(i, radio)| {
            radio.common.valid()
                && !radio.frequencies.is_empty()
                && radio
                    .frequencies
                    .iter()
                    .all(|r| r.low != 0 && r.low <= r.high)
                && profile.radios().take(i).all(|r| r.id != radio.id)
                && radio
                    .combinations
                    .iter()
                    .all(|c| c.valid(radio.common.roles, software, false))
        })
}

/// A channel context already resolved by the regulatory authority.
///
/// The authority supplies a unique context ID for the complete channel
/// geometry, including the primary, width and puncturing. The occupied
/// frequency segments are checked against the physical radio.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelUse {
    /// Regulatory channel-context incarnation.
    pub context: NonZeroU64,
    /// First contiguous occupied frequency segment.
    pub first: FrequencyRange,
    /// Optional second segment (80+80 MHz).
    pub second: Option<FrequencyRange>,
    /// Radar detection width bit, zero when not required.
    pub radar_width: u8,
    /// DFS region bit, zero when unknown.
    pub radar_region: u8,
}

/// Parameters known before Linux assigns an interface index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceRegistration {
    /// Interface role.
    pub role: Role,
    /// Permanent logical interface/MLD address.
    pub address: [u8; 6],
    /// Initial physical radio reservation.
    pub radio: Physical,
}

/// Original interface registration and actual platform identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceSpec {
    /// Interface role.
    pub role: Role,
    /// Actual platform-assigned ifindex; absent before binding or for management-only wdevs.
    pub ifindex: Option<NonZeroU32>,
    /// Permanent logical interface/MLD address.
    pub address: [u8; 6],
    /// Initial physical radio reservation.
    pub radio: Physical,
}

impl InterfaceSpec {
    /// Separate pre-registration parameters from the actual Linux index.
    #[must_use = "reserve the original interface before binding its platform identity"]
    pub const fn registration(self) -> InterfaceRegistration {
        InterfaceRegistration {
            role: self.role,
            address: self.address,
            radio: self.radio,
        }
    }
}

/// Original link registration parameters.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkSpec {
    /// IEEE link number.
    pub number: LinkNumber,
    /// Owning physical radio.
    pub radio: Physical,
    /// Link MAC address.
    pub address: [u8; 6],
    /// Qualified operating channel, absent before channel assignment.
    pub channel: Option<ChannelUse>,
    /// Beacon interval in TU, absent for non-beaconing or unassociated links.
    pub beacon_interval: Option<u16>,
}

/// Publication state of one original registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Resources reserved, not visible.
    Reserved,
    /// Externally published.
    Live,
    /// Admission closed; original dependent owners still retained.
    Closing,
}

/// Interface operational state, independent of registration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Activity {
    /// Registered but inactive.
    #[default]
    Down,
    /// Radio capacity reserved; external setup has not committed.
    Starting,
    /// Radio capacity reserved; producer may run.
    Running,
    /// Admission closed; capacity retained until drained.
    Stopping,
}

/// Exact operational activation of an interface, independent of registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activation {
    interface: InterfaceId,
    serial: NonZeroU64,
}

impl Activation {
    /// Owning registration.
    #[must_use = "retain the owning interface incarnation"]
    pub const fn interface(self) -> InterfaceId {
        self.interface
    }
}

/// Checked inventory transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Caller-provided capacity exhausted or storage not empty.
    Storage,
    /// Identity counter exhausted; never wrap.
    Exhausted,
    /// Unknown, stale or foreign identity.
    Stale,
    /// Invalid or conflicting input.
    Invalid,
    /// Namespace/interface selector does not resolve consistently.
    NotFound,
    /// Unsupported capability or role.
    Unsupported,
    /// An owner or transition still holds resources.
    Busy,
    /// Transition not permitted in the current state.
    State,
}

/// Monotonic identity source. Keep across reconstruction of an empty
/// registry; never reset while stale callbacks or UAPI handles can exist.
#[derive(Debug, Default)]
pub struct Generations {
    next_wiphy: u32,
    serial: u64,
    revision: u64,
}

impl Generations {
    const fn wiphy(&mut self, slot: Slot) -> Result<WiphyId, Error> {
        if self.next_wiphy >= i32::MAX as u32 {
            return Err(Error::Exhausted);
        }
        let id = WiphyId(self.next_wiphy, slot);
        self.next_wiphy += 1;
        Ok(id)
    }

    fn serial(&mut self) -> Result<NonZeroU64, Error> {
        let next = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = next.get();
        Ok(next)
    }
}

/// Namespace move transaction, including exact wiphy and non-reused serial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoveTicket {
    wiphy: WiphyId,
    serial: NonZeroU64,
}

#[derive(Clone, Copy, Debug)]
struct Moving {
    ticket: MoveTicket,
    target: Namespace,
}

/// Opaque storage for a wiphy registration.
#[derive(Debug)]
pub struct Wiphy<P> {
    id: WiphyId,
    published: u64,
    name: Name,
    rename: Option<Rename>,
    namespace: Namespace,
    profile: P,
    phase: Phase,
    next_interface: u32,
    moving: Option<Moving>,
    changing: Option<channel::Changing>,
}

/// Opaque storage for a wireless interface registration.
#[derive(Debug)]
pub struct Interface {
    id: InterfaceId,
    published: u64,
    spec: InterfaceSpec,
    phase: Phase,
    activity: Activity,
    activation: Option<Activation>,
    staged_index: Option<NonZeroU32>,
    reconfiguring: Option<interface::Reconfiguring>,
    children: Children,
}

/// Opaque storage for an individual link registration.
#[derive(Debug)]
pub struct Link {
    id: LinkId,
    spec: LinkSpec,
    phase: Phase,
    staged: Option<ChannelConfig>,
    next_context: Option<Slot>,
}

impl Link {
    const fn effective(&self, projected: bool) -> LinkSpec {
        if projected && let Some(config) = self.staged {
            return LinkSpec {
                channel: config.channel,
                beacon_interval: config.beacon_interval,
                ..self.spec
            };
        }
        self.spec
    }
}

/// Immutable interface view; only live, non-moving registrations are visible.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InterfaceView {
    /// Exact interface incarnation.
    pub id: InterfaceId,
    /// Current registration parameters.
    pub spec: InterfaceSpec,
    /// Operational state.
    pub activity: Activity,
    /// Published MLD link mask; zero for legacy interfaces.
    pub valid_links: u16,
}

/// Namespace-qualified wire selector. Every supplied identifier must agree.
#[derive(Clone, Copy, Debug, Default)]
pub struct Selector {
    /// Optional `NL80211_ATTR_WIPHY`.
    pub wiphy: Option<u32>,
    /// Optional `NL80211_ATTR_WDEV`.
    pub wdev: Option<u64>,
    /// Optional `NL80211_ATTR_IFINDEX`.
    pub ifindex: Option<NonZeroU32>,
}

/// Global authority borrowing preallocated, initially empty storage.
///
/// A kernel caller may use fallibly allocated `KVVec` buffers; host tests use
/// Vec. No allocation or mutable capability view escapes the registry.
#[derive(Debug)]
pub struct Registry<'a, P> {
    generations: &'a mut Generations,
    wiphys: &'a mut [Option<Wiphy<P>>],
    interfaces: &'a mut [Option<Interface>],
    links: &'a mut [Option<Link>],
}

/// Storage-owning inventory authority, suitable for a native kernel lock.
///
/// The allocation containers need only expose slices; registration takes
/// the original qualified profile by value and retirement returns it.
#[derive(Debug)]
pub struct Authority<P, W, I, L> {
    generations: Generations,
    wiphys: W,
    interfaces: I,
    links: L,
    profile_type: core::marker::PhantomData<P>,
}

impl<P: ProfileSource, W, I, L> Authority<P, W, I, L>
where
    W: AsMut<[Option<Wiphy<P>>]>,
    I: AsMut<[Option<Interface>]>,
    L: AsMut<[Option<Link>]>,
{
    /// Initialize the sole authority from empty allocation-backed storage.
    /// # Errors
    /// One of the buffers contains a previous registration.
    pub fn new(
        generations: Generations,
        mut wiphys: W,
        mut interfaces: I,
        mut links: L,
    ) -> Result<Self, Error> {
        if wiphys.as_mut().iter().any(Option::is_some)
            || interfaces.as_mut().iter().any(Option::is_some)
            || links.as_mut().iter().any(Option::is_some)
        {
            return Err(Error::Storage);
        }
        Ok(Self {
            generations,
            wiphys,
            interfaces,
            links,
            profile_type: core::marker::PhantomData,
        })
    }

    /// Borrow the current authority under its caller-provided lock.
    #[must_use = "retain the registry borrow while performing inventory transitions"]
    pub fn registry(&mut self) -> Registry<'_, P> {
        Registry {
            generations: &mut self.generations,
            wiphys: self.wiphys.as_mut(),
            interfaces: self.interfaces.as_mut(),
            links: self.links.as_mut(),
        }
    }

    /// Recover allocation containers and monotonic identity counters only
    /// when all original registrations are gone.
    /// # Errors
    /// Returns the original authority if any registration remains.
    pub fn into_empty(mut self) -> Result<(Generations, W, I, L), Self> {
        if self.wiphys.as_mut().iter().any(Option::is_some)
            || self.interfaces.as_mut().iter().any(Option::is_some)
            || self.links.as_mut().iter().any(Option::is_some)
        {
            return Err(self);
        }
        Ok((self.generations, self.wiphys, self.interfaces, self.links))
    }
}

fn unicast(address: [u8; 6]) -> bool {
    address[0] & 1 == 0 && address != [0; 6]
}

fn free<T>(slots: &[Option<T>]) -> Result<Slot, Error> {
    Slot::new(
        slots
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Storage)?,
    )
}

fn checked_slot<T>(
    slots: &[Option<T>],
    hint: Slot,
    matches: impl FnOnce(&T) -> bool,
) -> Result<usize, Error> {
    let index = hint.index();
    if slots
        .get(index)
        .and_then(Option::as_ref)
        .is_some_and(matches)
    {
        Ok(index)
    } else {
        Err(Error::Stale)
    }
}

const fn gcd(mut a: u32, mut b: u32) -> u32 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

impl<'a, P: ProfileSource> Registry<'a, P> {
    /// Bind an empty allocation-backed inventory and its persistent counters.
    /// # Errors
    /// Storage contains a previous registration.
    pub fn new(
        generations: &'a mut Generations,
        wiphys: &'a mut [Option<Wiphy<P>>],
        interfaces: &'a mut [Option<Interface>],
        links: &'a mut [Option<Link>],
    ) -> Result<Self, Error> {
        if wiphys.iter().any(Option::is_some)
            || interfaces.iter().any(Option::is_some)
            || links.iter().any(Option::is_some)
        {
            return Err(Error::Storage);
        }
        Ok(Self {
            generations,
            wiphys,
            interfaces,
            links,
        })
    }

    fn wi(&self, id: WiphyId) -> Result<usize, Error> {
        checked_slot(self.wiphys, id.1, |w| w.id == id)
    }

    fn ii(&self, id: InterfaceId) -> Result<usize, Error> {
        checked_slot(self.interfaces, id.slot, |i| i.id == id)
    }

    fn li(&self, id: LinkId) -> Result<usize, Error> {
        checked_slot(self.links, id.slot, |l| l.id == id)
    }

    fn wiphy(&self, id: WiphyId) -> Result<&Wiphy<P>, Error> {
        self.wiphys[self.wi(id)?].as_ref().ok_or(Error::Stale)
    }

    fn interface(&self, id: InterfaceId) -> Result<&Interface, Error> {
        self.interfaces[self.ii(id)?].as_ref().ok_or(Error::Stale)
    }

    fn open_wiphy(&self, id: WiphyId) -> Result<&Wiphy<P>, Error> {
        let w = self.wiphy(id)?;
        if w.phase != Phase::Live || w.moving.is_some() {
            return Err(Error::State);
        }
        Ok(w)
    }

    fn open_interface(&self, id: InterfaceId) -> Result<&Interface, Error> {
        self.open_wiphy(id.wiphy)?;
        let i = self.interface(id)?;
        if i.phase != Phase::Live {
            return Err(Error::State);
        }
        Ok(i)
    }

    /// Current native discovery generation, including actual visible
    /// inventory transitions. This is independent of packet activity.
    #[must_use = "retain the original inventory generation in a multipart cursor"]
    pub const fn discovery_revision(&self) -> u64 {
        self.generations.revision
    }

    /// Invalidate a discovery snapshot after actual published metadata
    /// changes (e.g. regulatory channel flags, netdev name or channel
    /// configuration). Ordinary packet activity is not a discovery change.
    pub const fn discovery_changed(&mut self) {
        self.generations.revision = self.generations.revision.saturating_add(1);
    }

    /// Whether this exact original registration admits new operations.
    /// A namespace move fences ingress just like device closure.
    #[must_use = "do not admit new work during namespace migration or closure"]
    pub fn wiphy_live(&self, id: WiphyId) -> bool {
        self.open_wiphy(id).is_ok()
    }

    /// Verify that the exact published registration has no unresolved
    /// inventory transition. This is a logical admission check, not
    /// evidence of physical producer drainage.
    ///
    /// # Errors
    /// Stale, hidden, moving or changing registration.
    pub fn check_wiphy_stable(&self, id: WiphyId) -> Result<(), Error> {
        let wiphy = self.open_wiphy(id)?;
        if wiphy.rename.is_some()
            || wiphy.changing.is_some()
            || self.interfaces.iter().flatten().any(|interface| {
                interface.id.wiphy == id
                    && (interface.phase != Phase::Live
                        || interface.reconfiguring.is_some()
                        || matches!(interface.activity, Activity::Starting | Activity::Stopping))
            })
            || self.links.iter().flatten().any(|link| {
                link.id.interface.wiphy == id
                    && (link.phase != Phase::Live || link.staged.is_some())
            })
        {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Is this exact original wiphy still retained in closing state?
    #[must_use = "retain fenced registrations until all producers drain"]
    pub fn wiphy_closing(&self, id: WiphyId) -> bool {
        self.wiphy(id).is_ok_and(|w| w.phase == Phase::Closing)
    }

    /// Reserve a new logical wiphy with exclusive physical member ownership.
    /// # Errors
    /// Invalid capability snapshot, conflicting physical member or exhausted storage/IDs.
    pub fn reserve_wiphy(
        &mut self,
        namespace: Namespace,
        profile: P,
    ) -> Result<WiphyId, (Error, P)> {
        if !valid_profile(&profile) {
            return Err((Error::Invalid, profile));
        }
        if self
            .wiphys
            .iter()
            .flatten()
            .any(|w| profile.radios().any(|r| w.profile.radio(r.id).is_some()))
        {
            return Err((Error::Busy, profile));
        }
        let slot = match free(self.wiphys) {
            Ok(index) => index,
            Err(error) => return Err((error, profile)),
        };
        let id = match self.generations.wiphy(slot) {
            Ok(id) => id,
            Err(error) => return Err((error, profile)),
        };
        self.wiphys[slot.index()] = Some(Wiphy {
            id,
            published: 0,
            name: Name::default_for(id),
            rename: None,
            namespace,
            profile,
            phase: Phase::Reserved,
            next_interface: 0,
            moving: None,
            changing: None,
        });
        Ok(id)
    }

    /// Commit only after successful external registration.
    /// # Errors
    /// Stale or non-reserved wiphy.
    pub fn publish_wiphy(&mut self, id: WiphyId) -> Result<(), Error> {
        let index = self.wi(id)?;
        let w = self.wiphys[index].as_mut().ok_or(Error::Stale)?;
        if w.phase != Phase::Reserved {
            return Err(Error::State);
        }
        w.phase = Phase::Live;
        w.published = self.generations.revision.saturating_add(1);
        self.discovery_changed();
        Ok(())
    }

    /// Cancel an unpublished wiphy after partial registration rollback.
    /// # Errors
    /// Stale or already published wiphy.
    pub fn cancel_wiphy(&mut self, id: WiphyId) -> Result<P, Error> {
        let index = self.wi(id)?;
        if self.wiphy(id)?.phase != Phase::Reserved {
            return Err(Error::State);
        }
        self.wiphys[index]
            .take()
            .map(|w| w.profile)
            .ok_or(Error::Stale)
    }

    /// Borrow an immutable advertised snapshot in its owning namespace.
    /// # Errors
    /// Unknown, moving, closing or foreign wiphy.
    pub fn profile(&self, namespace: Namespace, id: WiphyId) -> Result<&P, Error> {
        let w = self.open_wiphy(id)?;
        if w.namespace != namespace {
            return Err(Error::NotFound);
        }
        Ok(&w.profile)
    }

    /// Resolve a live wiphy by its namespace-qualified UAPI index.
    /// # Errors
    /// Unknown, reserved, moving, closing or foreign wiphy.
    pub fn resolve_wiphy(&self, namespace: Namespace, index: u32) -> Result<WiphyId, Error> {
        self.visible_wiphys(namespace)
            .find(|id| id.0 == index)
            .ok_or(Error::NotFound)
    }

    /// Enumerate live wiphy indices visible in the supplied namespace.
    pub fn visible_wiphys(&self, namespace: Namespace) -> impl Iterator<Item = WiphyId> + '_ {
        self.wiphys
            .iter()
            .flatten()
            .filter(move |w| {
                w.namespace == namespace && w.phase == Phase::Live && w.moving.is_none()
            })
            .map(|w| w.id)
    }

    /// Global regulatory-only list, with the original newest-first
    /// registration order (Linux inserts at the head of the rdev list).
    /// The nonzero increasing traversal key is valid only for this exact
    /// discovery revision. Never use this for namespace-local discovery.
    pub fn regulatory_wiphys(&self) -> impl Iterator<Item = (u64, WiphyId)> + '_ {
        self.wiphys
            .iter()
            .flatten()
            .filter(|w| w.phase == Phase::Live && w.moving.is_none())
            .map(|w| (u64::MAX - w.published + 1, w.id))
    }

    fn index_taken(&self, ns: Namespace, index: NonZeroU32, except: Option<InterfaceId>) -> bool {
        self.interfaces.iter().flatten().any(|i| {
            if Some(i.id) == except {
                return false;
            }
            self.wiphy(i.id.wiphy).is_ok_and(|w| {
                (w.namespace == ns && i.spec.ifindex == Some(index))
                    || (w.moving.is_some_and(|m| m.target == ns) && i.staged_index == Some(index))
            })
        })
    }

    /// Reserve an exact wireless interface before external registration.
    /// A data interface remains hidden until its actual Linux ifindex is bound.
    /// # Errors
    /// Stale parent, unsupported type or invalid/duplicate registration.
    pub fn reserve_interface(
        &mut self,
        wiphy: WiphyId,
        registration: InterfaceRegistration,
    ) -> Result<InterfaceId, Error> {
        let w = self.open_wiphy(wiphy)?;
        let common = w.profile.common().ok_or(Error::Invalid)?;
        if common.roles & registration.role.bit() == 0
            || w.profile.radio(registration.radio).is_none()
        {
            return Err(Error::Unsupported);
        }
        if !unicast(registration.address) {
            return Err(Error::Invalid);
        }
        let spec = InterfaceSpec {
            role: registration.role,
            address: registration.address,
            radio: registration.radio,
            ifindex: None,
        };
        let slot = free(self.interfaces)?;
        let wi = self.wi(wiphy)?;
        let w = self.wiphys[wi].as_mut().ok_or(Error::Stale)?;
        let local = w
            .next_interface
            .checked_add(1)
            .and_then(NonZeroU32::new)
            .ok_or(Error::Exhausted)?;
        let id = InterfaceId { wiphy, local, slot };
        w.next_interface = local.get();
        self.interfaces[slot.index()] = Some(Interface {
            id,
            published: 0,
            spec,
            phase: Phase::Reserved,
            activity: Activity::Down,
            activation: None,
            staged_index: None,
            reconfiguring: None,
            children: [None; LINK_COUNT as usize + 1],
        });
        Ok(id)
    }

    /// Exact pre-registration parameters of a hidden interface.
    /// # Errors
    /// Foreign namespace, stale or already published reservation.
    pub fn reserved_interface(
        &self,
        namespace: Namespace,
        id: InterfaceId,
    ) -> Result<InterfaceRegistration, Error> {
        if self.open_wiphy(id.wiphy)?.namespace != namespace {
            return Err(Error::NotFound);
        }
        let i = self.interface(id)?;
        if i.phase != Phase::Reserved {
            return Err(Error::State);
        }
        Ok(i.spec.registration())
    }

    /// Bind the actual registered Linux netdev to its original hidden interface.
    /// The caller retains the netdev and its namespace through rollback or retirement.
    /// # Errors
    /// Foreign namespace, stale/closed registration, duplicate binding, management-only
    /// role, invalid Linux index or collision with a retained old owner.
    pub fn bind_ifindex(
        &mut self,
        namespace: Namespace,
        id: InterfaceId,
        ifindex: NonZeroU32,
    ) -> Result<(), Error> {
        let wiphy = self.open_wiphy(id.wiphy)?;
        if wiphy.namespace != namespace {
            return Err(Error::NotFound);
        }
        let i = self.interface(id)?;
        if i.phase != Phase::Reserved || i.spec.ifindex.is_some() {
            return Err(Error::State);
        }
        if !i.spec.role.has_netdev() || i32::try_from(ifindex.get()).is_err() {
            return Err(Error::Invalid);
        }
        if self.index_taken(namespace, ifindex, Some(id)) {
            return Err(Error::Busy);
        }
        let index = self.ii(id)?;
        self.interfaces[index]
            .as_mut()
            .ok_or(Error::Stale)?
            .spec
            .ifindex = Some(ifindex);
        Ok(())
    }

    /// Publish after external netdev/wdev registration succeeded.
    /// # Errors
    /// Stale, non-reserved interface or closing parent.
    pub fn publish_interface(&mut self, id: InterfaceId) -> Result<(), Error> {
        self.open_wiphy(id.wiphy)?;
        let index = self.ii(id)?;
        let i = self.interfaces[index].as_mut().ok_or(Error::Stale)?;
        if i.phase != Phase::Reserved {
            return Err(Error::State);
        }
        if i.spec.role.has_netdev() != i.spec.ifindex.is_some() {
            return Err(Error::Invalid);
        }
        i.phase = Phase::Live;
        i.published = self.generations.revision.saturating_add(1);
        self.discovery_changed();
        Ok(())
    }

    /// Roll back an unpublished interface after its external resources unwind.
    /// # Errors
    /// Stale or already published.
    pub fn cancel_interface(&mut self, id: InterfaceId) -> Result<(), Error> {
        let index = self.ii(id)?;
        if self.interface(id)?.phase != Phase::Reserved {
            return Err(Error::State);
        }
        self.interfaces[index] = None;
        Ok(())
    }

    fn view(&self, i: &Interface) -> InterfaceView {
        let valid_links = self
            .children(i)
            .filter(|l| l.phase == Phase::Live)
            .fold(0, |mask, l| match l.id.number {
                LinkNumber::Legacy => mask,
                LinkNumber::Mld(n) => mask | (1 << n),
            });
        InterfaceView {
            id: i.id,
            spec: i.spec,
            activity: i.activity,
            valid_links,
        }
    }

    /// Resolve an exact retained terminal destination, including a closing
    /// interface or PHY. This is not new command or packet admission.
    /// The caller holds the original terminal owner through delivery and
    /// joins it before unregistering the Linux endpoint.
    ///
    /// # Errors
    /// Foreign namespace, hidden unregistered reservation or retired identity.
    pub fn terminal_interface(
        &self,
        namespace: Namespace,
        id: InterfaceId,
    ) -> Result<InterfaceView, Error> {
        let wiphy = self.wiphy(id.wiphy)?;
        let interface = self.interface(id)?;
        if wiphy.namespace != namespace
            || wiphy.phase == Phase::Reserved
            || interface.phase == Phase::Reserved
        {
            return Err(Error::NotFound);
        }
        Ok(self.view(interface))
    }

    /// Resolve a live interface in the supplied namespace. Wiphy alone is not
    /// an interface selector; conflicting attributes never select an owner.
    /// # Errors
    /// Missing interface selector, foreign namespace, stale or mismatched IDs.
    pub fn resolve(&self, ns: Namespace, selector: Selector) -> Result<InterfaceView, Error> {
        if selector.wdev.is_none() && selector.ifindex.is_none() {
            return Err(Error::Invalid);
        }
        self.interfaces
            .iter()
            .flatten()
            .filter(|i| {
                i.phase == Phase::Live
                    && self.open_wiphy(i.id.wiphy).is_ok_and(|w| w.namespace == ns)
            })
            .find(|i| {
                selector.wiphy.is_none_or(|w| w == i.id.wiphy.0)
                    && selector.wdev.is_none_or(|w| w == i.id.wire().get())
                    && selector
                        .ifindex
                        .is_none_or(|idx| i.spec.ifindex == Some(idx))
            })
            .map(|i| self.view(i))
            .ok_or(Error::NotFound)
    }

    /// Legacy station dump uses the original wdev-list selector: an
    /// explicit WDEV restricts the PHY, and either matching ifindex or
    /// WDEV identifies the first entry in newest-first registration order.
    /// WIPHY alone is not an interface selector.
    /// # Errors
    /// Missing selector or no namespace-visible matching wdev.
    pub fn legacy_station_view(
        &self,
        ns: Namespace,
        ifindex: Option<u32>,
        wdev: Option<u64>,
    ) -> Result<InterfaceView, Error> {
        if ifindex.is_none() && wdev.is_none() {
            return Err(Error::Invalid);
        }
        self.interfaces
            .iter()
            .flatten()
            .filter_map(|i| {
                let w = self.open_wiphy(i.id.wiphy).ok()?;
                if i.phase != Phase::Live
                    || w.namespace != ns
                    || wdev.is_some_and(|id| id >> 32 != u64::from(w.id.index()))
                {
                    return None;
                }
                let matches_index = ifindex
                    .is_some_and(|idx| i.spec.ifindex.is_some_and(|actual| actual.get() == idx));
                let matches_wdev = wdev == Some(i.id.wire().get());
                (matches_index || matches_wdev).then_some((w.published, i.published, i))
            })
            .max_by_key(|(phy, interface, _)| (*phy, *interface))
            .map(|(_, _, i)| self.view(i))
            .ok_or(Error::NotFound)
    }

    /// Enumerate immutable live interface views in one namespace.
    pub fn visible_interfaces(&self, ns: Namespace) -> impl Iterator<Item = InterfaceView> + '_ {
        self.interfaces
            .iter()
            .flatten()
            .filter(move |i| {
                i.phase == Phase::Live
                    && self.open_wiphy(i.id.wiphy).is_ok_and(|w| w.namespace == ns)
            })
            .map(|i| self.view(i))
    }

    /// Enumerate published links of a running interface. This is a control
    /// view, not a regulatory transmit grant.
    /// # Errors
    /// Unknown or closed interface, or activation not running.
    pub fn live_links(
        &self,
        id: InterfaceId,
    ) -> Result<impl Iterator<Item = (LinkId, LinkSpec)> + '_, Error> {
        self.running(id)?;
        Ok(self
            .children(self.interface(id)?)
            .filter(|l| l.phase == Phase::Live)
            .map(|l| (l.id, l.spec)))
    }

    /// Resolve a published legacy or explicit MLD link number.
    /// # Errors
    /// Stale interface or link, or activation not running.
    pub fn resolve_link(&self, id: InterfaceId, number: LinkNumber) -> Result<LinkId, Error> {
        self.running(id)?;
        let i = self.interface(id)?;
        let slot = number_slot(number)
            .and_then(|n| i.children[n])
            .ok_or(Error::NotFound)?;
        self.links
            .get(slot.index())
            .and_then(Option::as_ref)
            .filter(|l| l.id.interface == id && l.id.number == number && l.phase == Phase::Live)
            .map(|l| l.id)
            .ok_or(Error::NotFound)
    }

    /// Resolve an exact published link (never a reserved/closing link).
    /// # Errors
    /// Stale identity or closed parent.
    pub fn live_link(&self, id: LinkId) -> Result<LinkSpec, Error> {
        let i = self.open_interface(id.interface)?;
        if i.activity != Activity::Running {
            return Err(Error::State);
        }
        let l = self.links[self.li(id)?].as_ref().ok_or(Error::Stale)?;
        if l.phase != Phase::Live {
            return Err(Error::State);
        }
        Ok(l.spec)
    }

    fn children<'b>(&'b self, i: &'b Interface) -> impl Iterator<Item = &'b Link> + 'b {
        i.children
            .iter()
            .flatten()
            .filter_map(|slot| self.links.get(slot.index()).and_then(Option::as_ref))
            .filter(|l| l.id.interface == i.id)
    }

    fn on_radio(&self, i: &Interface, radio: Option<Physical>) -> bool {
        radio.is_none_or(|r| i.spec.radio == r || self.children(i).any(|l| l.spec.radio == r))
    }

    fn usage(
        &self,
        wiphy: WiphyId,
        radio: Option<Physical>,
        projected: bool,
        mut context_head: Option<Slot>,
    ) -> Result<Usage, Error> {
        let mut usage = Usage::default();
        for i in self.interfaces.iter().flatten().filter(|i| {
            i.id.wiphy == wiphy && i.activity != Activity::Down && self.on_radio(i, radio)
        }) {
            let count = &mut usage.counts[i.spec.role as usize];
            *count = count.checked_add(1).ok_or(Error::Storage)?;
        }
        let mut previous: Option<ChannelUse> = None;
        while let Some(slot) = context_head {
            let l = self.links[slot.index()].as_ref().ok_or(Error::Stale)?;
            context_head = l.next_context;
            if l.id.interface.wiphy != wiphy || radio.is_some_and(|r| l.spec.radio != r) {
                continue;
            }
            if let Some(channel) = l.effective(projected).channel {
                if let Some(prior) = previous.filter(|p| p.context == channel.context) {
                    if prior.first != channel.first || prior.second != channel.second {
                        return Err(Error::Invalid);
                    }
                } else {
                    usage.channels = usage.channels.checked_add(1).ok_or(Error::Storage)?;
                    previous = Some(channel);
                }
                if channel.radar_width != 0 {
                    if usage.radar_widths != 0 && usage.radar_region != channel.radar_region {
                        return Err(Error::Invalid);
                    }
                    usage.radar_region = channel.radar_region;
                }
                usage.radar_widths |= channel.radar_width;
            }
        }
        let mut infra: Option<(u32, u32)> = None;
        let mut ap: Option<(u32, u32)> = None;
        for l in
            self.links.iter().flatten().filter(|l| {
                l.id.interface.wiphy == wiphy && radio.is_none_or(|r| r == l.spec.radio)
            })
        {
            let spec = l.effective(projected);
            // Like cfg80211_calculate_bi_data, do not impose the legacy
            // beacon-interval GCD rule on explicit MLD links.
            if matches!(l.id.number, LinkNumber::Legacy)
                && let Some(bi) = spec.beacon_interval
            {
                let bi = u32::from(bi);
                let role = self.interface(l.id.interface)?.spec.role;
                usage.beacon_different |= usage.beacon_gcd != 0 && usage.beacon_gcd != bi;
                usage.beacon_gcd = gcd(usage.beacon_gcd, bi);
                match role {
                    Role::Station | Role::P2pClient => {
                        infra =
                            Some(infra.map_or((bi, bi), |(low, high)| (low.min(bi), high.max(bi))));
                    }
                    Role::Ap | Role::P2pGo => {
                        ap = Some(ap.map_or((bi, bi), |(low, high)| (low.min(bi), high.max(bi))));
                    }
                    _ => {}
                }
            }
        }
        if let (Some((il, ih)), Some((al, ah))) = (infra, ap) {
            usage.infra_different = il != ih || al != ah || il != al;
        }
        Ok(usage)
    }

    fn check_usage(&mut self, id: WiphyId, projected: bool) -> Result<(), Error> {
        let order = slots::sort_contexts(self.links, id, projected)?;
        let profile = &self.wiphy(id)?.profile;
        let common = profile.common().ok_or(Error::Invalid)?;
        if !capability::allows(
            common.roles,
            profile.software_roles(),
            profile.combinations(),
            &self.usage(id, None, projected, order)?,
        ) {
            return Err(Error::Busy);
        }
        for r in profile.radios() {
            if !capability::allows(
                r.common.roles,
                profile.software_roles(),
                r.combinations,
                &self.usage(id, Some(r.id), projected, order)?,
            ) {
                return Err(Error::Busy);
            }
        }
        Ok(())
    }

    /// Reserve operational capacity before starting external producers.
    /// # Errors
    /// Closed/non-down interface or unsupported concurrent configuration.
    pub fn start(&mut self, id: InterfaceId) -> Result<Activation, Error> {
        if self.open_interface(id)?.activity != Activity::Down {
            return Err(Error::State);
        }
        if self.wiphy(id.wiphy)?.changing.is_some() || self.interface(id)?.reconfiguring.is_some() {
            return Err(Error::Busy);
        }
        let n = self.ii(id)?;
        let activation = Activation {
            interface: id,
            serial: self.generations.serial()?,
        };
        let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
        i.activity = Activity::Starting;
        i.activation = Some(activation);
        if let Err(error) = self.check_usage(id.wiphy, false) {
            let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
            i.activity = Activity::Down;
            i.activation = None;
            return Err(error);
        }
        self.discovery_changed();
        Ok(activation)
    }

    fn activation_index(&self, activation: Activation) -> Result<usize, Error> {
        let n = self.ii(activation.interface)?;
        if self.interfaces[n]
            .as_ref()
            .is_none_or(|i| i.activation != Some(activation))
        {
            return Err(Error::Stale);
        }
        Ok(n)
    }

    /// Commit the original activation after external setup succeeds.
    /// # Errors
    /// Stale, stopped or closing activation.
    pub fn publish_start(&mut self, activation: Activation) -> Result<(), Error> {
        self.open_interface(activation.interface)?;
        let n = self.activation_index(activation)?;
        let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
        if i.activity != Activity::Starting {
            return Err(Error::State);
        }
        i.activity = Activity::Running;
        self.discovery_changed();
        Ok(())
    }

    /// Current exact running activation for endpoint/scan dispatch.
    /// # Errors
    /// Unknown, unpublished or closed activation.
    pub fn running(&self, id: InterfaceId) -> Result<Activation, Error> {
        let i = self.open_interface(id)?;
        if i.activity != Activity::Running {
            return Err(Error::State);
        }
        i.activation.ok_or(Error::State)
    }

    /// Close operational admission, retaining radio capacity and link owners.
    /// # Errors
    /// Stale or non-running interface.
    pub fn stop(&mut self, activation: Activation) -> Result<(), Error> {
        let n = self.activation_index(activation)?;
        let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
        if !matches!(i.activity, Activity::Starting | Activity::Running) {
            return Err(Error::State);
        }
        i.activity = Activity::Stopping;
        self.discovery_changed();
        Ok(())
    }

    /// Acknowledge joined endpoint/scan and all link producers. Only then
    /// release the old operational capacity.
    /// # Errors
    /// Stale, non-stopping or still owns links.
    pub fn stopped_drained(&mut self, activation: Activation) -> Result<(), Error> {
        let n = self.activation_index(activation)?;
        if self.interfaces[n]
            .as_ref()
            .ok_or(Error::Stale)?
            .children
            .iter()
            .any(Option::is_some)
        {
            return Err(Error::Busy);
        }
        let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
        if i.activity != Activity::Stopping {
            return Err(Error::State);
        }
        i.activity = Activity::Down;
        i.activation = None;
        self.discovery_changed();
        Ok(())
    }

    fn check_link_spec(&self, i: &Interface, spec: LinkSpec) -> Result<(), Error> {
        let profile = &self.open_wiphy(i.id.wiphy)?.profile;
        let radio = profile.radio(spec.radio).ok_or(Error::Unsupported)?;
        if !unicast(spec.address)
            || spec
                .beacon_interval
                .is_some_and(|bi| !(10..=10_000).contains(&bi))
        {
            return Err(Error::Invalid);
        }
        if let Some(c) = spec.channel {
            if c.radar_width.count_ones() > 1
                || c.radar_region.count_ones() > 1
                || c.second
                    .is_some_and(|s| s.low <= c.first.high && c.first.low <= s.high)
            {
                return Err(Error::Invalid);
            }
            for segment in [Some(c.first), c.second].into_iter().flatten() {
                if segment.low == 0 || segment.low > segment.high {
                    return Err(Error::Invalid);
                }
                if !radio
                    .frequencies
                    .iter()
                    .any(|r| r.low <= segment.low && segment.high <= r.high)
                {
                    return Err(Error::Unsupported);
                }
            }
        }
        match spec.number {
            LinkNumber::Legacy if spec.radio != i.spec.radio => Err(Error::Invalid),
            LinkNumber::Mld(n) if n >= LINK_COUNT => Err(Error::Invalid),
            LinkNumber::Mld(_)
                if !i.spec.role.mld()
                    || profile
                        .common()
                        .is_none_or(|c| c.mlo_roles & i.spec.role.bit() == 0) =>
            {
                Err(Error::Unsupported)
            }
            _ => Ok(()),
        }
    }

    /// Reserve a link before starting its producer. Pending and closing
    /// links consume capacity exactly as published links do.
    /// # Errors
    /// Invalid link, unsupported capability, duplicate or exhausted capacity.
    pub fn reserve_link(
        &mut self,
        activation: Activation,
        spec: LinkSpec,
    ) -> Result<LinkId, Error> {
        self.activation_index(activation)?;
        let id = activation.interface;
        let i = self.open_interface(id)?;
        if !matches!(i.activity, Activity::Starting | Activity::Running) {
            return Err(Error::State);
        }
        if self.wiphy(id.wiphy)?.changing.is_some() {
            return Err(Error::Busy);
        }
        self.check_link_spec(i, spec)?;
        let mut count = 0;
        for l in self.children(i) {
            if l.id.number == spec.number
                || l.spec.address == spec.address
                || matches!(l.id.number, LinkNumber::Legacy)
                || matches!(spec.number, LinkNumber::Legacy)
            {
                return Err(Error::Busy);
            }
            count += 1;
        }
        if count
            >= usize::from(
                self.wiphy(id.wiphy)?
                    .profile
                    .common()
                    .ok_or(Error::Invalid)?
                    .max_links,
            )
        {
            return Err(Error::Busy);
        }
        let slot = free(self.links)?;
        let n = slot.index();
        let child = number_slot(spec.number).ok_or(Error::Invalid)?;
        let parent = self.ii(id)?;
        let link = LinkId {
            interface: id,
            number: spec.number,
            serial: self.generations.serial()?,
            slot,
        };
        self.links[n] = Some(Link {
            id: link,
            spec,
            phase: Phase::Reserved,
            staged: None,
            next_context: None,
        });
        self.interfaces[parent]
            .as_mut()
            .ok_or(Error::Stale)?
            .children[child] = Some(slot);
        if let Err(error) = self.check_usage(id.wiphy, false) {
            self.remove_link(link)?;
            return Err(error);
        }
        Ok(link)
    }

    /// Publish the original successfully created link.
    /// # Errors
    /// Stale, non-reserved link or closed parent.
    pub fn publish_link(&mut self, id: LinkId) -> Result<(), Error> {
        if !matches!(
            self.open_interface(id.interface)?.activity,
            Activity::Starting | Activity::Running
        ) {
            return Err(Error::State);
        }
        let n = self.li(id)?;
        let l = self.links[n].as_mut().ok_or(Error::Stale)?;
        if l.phase != Phase::Reserved {
            return Err(Error::State);
        }
        l.phase = Phase::Live;
        self.discovery_changed();
        Ok(())
    }

    /// Cancel a never-published link after unwinding the partial external setup.
    /// # Errors
    /// Stale or already published.
    pub fn cancel_link(&mut self, id: LinkId) -> Result<(), Error> {
        let n = self.li(id)?;
        if self.links[n].as_ref().ok_or(Error::Stale)?.phase != Phase::Reserved {
            return Err(Error::State);
        }
        self.remove_link(id)
    }

    fn remove_link(&mut self, id: LinkId) -> Result<(), Error> {
        let n = self.li(id)?;
        let parent = self.ii(id.interface)?;
        let child = number_slot(id.number).ok_or(Error::Stale)?;
        let i = self.interfaces[parent].as_mut().ok_or(Error::Stale)?;
        if i.children[child] != Some(id.slot) {
            return Err(Error::Stale);
        }
        i.children[child] = None;
        self.links[n] = None;
        Ok(())
    }

    /// Hide a published link before joining its producers.
    /// # Errors
    /// Stale or non-live link.
    pub fn close_link(&mut self, id: LinkId) -> Result<(), Error> {
        let n = self.li(id)?;
        let l = self.links[n].as_mut().ok_or(Error::Stale)?;
        if l.phase != Phase::Live {
            return Err(Error::State);
        }
        l.phase = Phase::Closing;
        self.discovery_changed();
        Ok(())
    }

    /// Retire the exact closed link after dependent owners and producers drain.
    /// # Errors
    /// Stale or not closing.
    pub fn retire_link_drained(&mut self, id: LinkId) -> Result<(), Error> {
        let n = self.li(id)?;
        if self.links[n].as_ref().ok_or(Error::Stale)?.phase != Phase::Closing {
            return Err(Error::State);
        }
        self.remove_link(id)
    }

    /// Close interface lookup and operational admission. Existing link
    /// registrations remain owned until each is individually unwound.
    /// # Errors
    /// Stale, non-live or namespace move in progress.
    pub fn close_interface(&mut self, id: InterfaceId) -> Result<(), Error> {
        let parent = self.wiphy(id.wiphy)?;
        if parent.moving.is_some() && parent.phase != Phase::Closing {
            return Err(Error::Busy);
        }
        let n = self.ii(id)?;
        let i = self.interfaces[n].as_mut().ok_or(Error::Stale)?;
        if i.phase != Phase::Live {
            return Err(Error::State);
        }
        i.phase = Phase::Closing;
        if matches!(i.activity, Activity::Starting | Activity::Running) {
            i.activity = Activity::Stopping;
        }
        self.discovery_changed();
        Ok(())
    }

    /// Retire the original interface after netdev, scan, endpoint and all
    /// link owners drain. The ifindex can then be reused.
    /// # Errors
    /// Stale, still live, operational, or retains links.
    pub fn retire_interface_drained(&mut self, id: InterfaceId) -> Result<(), Error> {
        let n = self.ii(id)?;
        let i = self.interface(id)?;
        if i.phase != Phase::Closing {
            return Err(Error::State);
        }
        if i.activity != Activity::Down || i.children.iter().any(Option::is_some) {
            return Err(Error::Busy);
        }
        self.interfaces[n] = None;
        Ok(())
    }

    /// Retire the original interface and all its retained link registrations
    /// after the entire original wiphy has physically retired.
    ///
    /// The caller must have joined the actual device, Linux interface and
    /// every external producer, including pending channel transactions.
    /// This is terminal wiphy destruction, not a way to reuse a live link
    /// or acknowledge ordinary administrative stop.
    ///
    /// # Errors
    /// Foreign or not closing wiphy/interface, inconsistent child identity.
    pub fn retire_interface_after_wiphy_fence(&mut self, id: InterfaceId) -> Result<(), Error> {
        if self.wiphy(id.wiphy)?.phase != Phase::Closing {
            return Err(Error::State);
        }
        let n = self.ii(id)?;
        let interface = self.interface(id)?;
        if interface.phase != Phase::Closing {
            return Err(Error::State);
        }
        let children = interface.children;
        // Preflight both sides of the original parent/child relation before
        // releasing any slot. A stale child must not remove a replacement.
        for slot in children.iter().flatten() {
            if self
                .links
                .get(slot.index())
                .and_then(Option::as_ref)
                .is_none_or(|link| link.id.interface != id || link.id.slot != *slot)
            {
                return Err(Error::Stale);
            }
        }
        if self
            .links
            .iter()
            .flatten()
            .any(|link| link.id.interface == id && !children.contains(&Some(link.id.slot)))
        {
            return Err(Error::Stale);
        }
        for slot in children.into_iter().flatten() {
            self.links[slot.index()] = None;
        }
        self.interfaces[n] = None;
        Ok(())
    }

    /// Close the entire logical wiphy immediately; child owners retain their
    /// resources and must be individually canceled or retired.
    /// # Errors
    /// Stale, not live, or namespace move in progress.
    pub fn close_wiphy(&mut self, id: WiphyId) -> Result<(), Error> {
        if self.open_wiphy(id)?.rename.is_some() {
            return Err(Error::Busy);
        }
        let n = self.wi(id)?;
        self.wiphys[n].as_mut().ok_or(Error::Stale)?.phase = Phase::Closing;
        self.discovery_changed();
        Ok(())
    }

    /// Retire after all children and external wiphy producers drain.
    /// # Errors
    /// Stale, not closing, or retains children.
    pub fn retire_wiphy_drained(&mut self, id: WiphyId) -> Result<P, Error> {
        let n = self.wi(id)?;
        if self.wiphy(id)?.phase != Phase::Closing {
            return Err(Error::State);
        }
        if self.interfaces.iter().flatten().any(|i| i.id.wiphy == id) {
            return Err(Error::Busy);
        }
        self.wiphys[n].take().map(|w| w.profile).ok_or(Error::Stale)
    }

    /// Begin whole-wiphy namespace migration after all interfaces stop and
    /// old producers drain. Hide both namespace views until commit/rollback.
    /// # Errors
    /// Unsupported, same namespace, busy or stale parent.
    pub fn begin_move(&mut self, id: WiphyId, target: Namespace) -> Result<MoveTicket, Error> {
        let w = self.open_wiphy(id)?;
        if w.profile.common().is_none_or(|c| !c.netns) {
            return Err(Error::Unsupported);
        }
        if w.namespace == target {
            return Err(Error::Invalid);
        }
        if w.changing.is_some() || w.rename.is_some() {
            return Err(Error::Busy);
        }
        if self.interfaces.iter().flatten().any(|i| {
            i.id.wiphy == id
                && (i.phase != Phase::Live
                    || i.activity != Activity::Down
                    || i.reconfiguring.is_some())
        }) {
            return Err(Error::Busy);
        }
        let n = self.wi(id)?;
        let ticket = MoveTicket {
            wiphy: id,
            serial: self.generations.serial()?,
        };
        self.wiphys[n].as_mut().ok_or(Error::Stale)?.moving = Some(Moving { ticket, target });
        self.discovery_changed();
        Ok(ticket)
    }

    fn open_move_wiphy(&self, id: WiphyId) -> Result<&Wiphy<P>, Error> {
        let w = self.wiphy(id)?;
        if w.phase != Phase::Live {
            return Err(Error::State);
        }
        Ok(w)
    }

    /// Fence a failed namespace move whose external rollback could not
    /// complete. Both old and staged index reservations remain until drain.
    /// # Errors
    /// Stale or already closed move.
    pub fn fence_failed_move(&mut self, ticket: MoveTicket) -> Result<(), Error> {
        self.moving(ticket)?;
        let n = self.wi(ticket.wiphy)?;
        self.wiphys[n].as_mut().ok_or(Error::Stale)?.phase = Phase::Closing;
        self.discovery_changed();
        Ok(())
    }

    fn moving(&self, ticket: MoveTicket) -> Result<Moving, Error> {
        self.open_move_wiphy(ticket.wiphy)?
            .moving
            .filter(|m| m.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// Stage the new netdev ifindex after platform migration. Old indices
    /// remain reserved until atomic commit or acknowledged rollback.
    /// # Errors
    /// Stale move, foreign interface, no netdev or conflicting target index.
    pub fn stage_index(
        &mut self,
        ticket: MoveTicket,
        id: InterfaceId,
        index: NonZeroU32,
    ) -> Result<(), Error> {
        let moving = self.moving(ticket)?;
        if id.wiphy != ticket.wiphy
            || self.interface(id)?.spec.ifindex.is_none()
            || i32::try_from(index.get()).is_err()
        {
            return Err(Error::Invalid);
        }
        if self.index_taken(moving.target, index, Some(id)) {
            return Err(Error::Busy);
        }
        let n = self.ii(id)?;
        self.interfaces[n]
            .as_mut()
            .ok_or(Error::Stale)?
            .staged_index = Some(index);
        Ok(())
    }

    /// Publish all new namespace bindings together after external success.
    /// # Errors
    /// Stale move or missing staged netdev index.
    pub fn commit_move(&mut self, ticket: MoveTicket) -> Result<(), Error> {
        let moving = self.moving(ticket)?;
        if self.interfaces.iter().flatten().any(|i| {
            i.id.wiphy == ticket.wiphy && i.spec.ifindex.is_some() && i.staged_index.is_none()
        }) {
            return Err(Error::Busy);
        }
        let n = self.wi(ticket.wiphy)?;
        for i in self
            .interfaces
            .iter_mut()
            .flatten()
            .filter(|i| i.id.wiphy == ticket.wiphy)
        {
            i.spec.ifindex = i.staged_index.take();
        }
        let w = self.wiphys[n].as_mut().ok_or(Error::Stale)?;
        w.namespace = moving.target;
        w.moving = None;
        self.discovery_changed();
        Ok(())
    }

    /// Restore the original view only after every external netdev migration
    /// has actually been rolled back. If rollback fails keep the move fenced.
    /// # Errors
    /// Stale move ticket.
    pub fn rollback_move_restored(&mut self, ticket: MoveTicket) -> Result<(), Error> {
        self.moving(ticket)?;
        let n = self.wi(ticket.wiphy)?;
        for i in self
            .interfaces
            .iter_mut()
            .flatten()
            .filter(|i| i.id.wiphy == ticket.wiphy)
        {
            i.staged_index = None;
        }
        self.wiphys[n].as_mut().ok_or(Error::Stale)?.moving = None;
        self.discovery_changed();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, Generations, Slot, WiphyId};

    #[test]
    fn identity_sources_stop_instead_of_wrapping() -> Result<(), Error> {
        let mut generations = Generations {
            next_wiphy: i32::MAX as u32 - 1,
            serial: u64::MAX - 1,
            revision: 0,
        };
        assert_eq!(
            generations.wiphy(Slot::new(0)?)?,
            WiphyId(i32::MAX as u32 - 1, Slot::new(0)?)
        );
        assert_eq!(generations.wiphy(Slot::new(0)?), Err(Error::Exhausted));
        assert_eq!(generations.wiphy(Slot::new(0)?), Err(Error::Exhausted));
        assert_eq!(generations.serial()?.get(), u64::MAX);
        assert_eq!(generations.serial(), Err(Error::Exhausted));
        assert_eq!(generations.serial(), Err(Error::Exhausted));
        Ok(())
    }
}

#[cfg(test)]
mod usage_tests;
