// SPDX-License-Identifier: GPL-2.0-only
//! Qualified Wave 7 dynamic link removal and link-info wire records.
//!
//! The original association owner resolves firmware routes and retains
//! resources. Neither a countdown nor a link-info report is a producer fence.
//! Firmware support and timing semantics require separate live qualification.

use crate::{
    peer,
    transport::{Radio, VifTarget},
    vdev,
    wmi::{Message, MessageId, Tag, Tlvs},
    wmi_vdev,
};
use core::{marker::PhantomData, num::NonZeroU64};
use wireless_ieee80211::element::{Element, ElementId, RawTlv};
use wireless_mac80211::{
    link_reconfiguration::{Authority, Id, LinkState, wire},
    mlme::topology::{Address, LINK_COUNT, Link},
};

pub mod ap_removal;
pub mod group_probe;

/// Dynamic AP link-removal command (not the same-numbered report event).
pub const REMOVE_CMD: u32 = 0x48006;
/// Firmware removal countdown event.
pub const COUNTDOWN_EVENT: u32 = 0x48004;
/// Query MLD link state.
pub const QUERY_CMD: u32 = 0x48008;
/// Response to the link-state query.
pub const REPORT_EVENT: u32 = 0x48006;

/// Wire, identity or transaction failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or unqualified wire record.
    Wire,
    /// Original association, link or firmware route is no longer current.
    Identity,
    /// Insufficient output or invalid command geometry.
    Geometry,
    /// Outstanding operation or required ingress fence.
    Busy,
    /// No matching outstanding query or wrong publication phase.
    State,
    /// Original operation serial space is exhausted.
    Exhausted,
    /// Original peer registry rejected the lookup.
    Peer(peer::Error),
}

/// Exact original firmware route resolved by the owning inventory, alongside
/// the shared association/link incarnation. These are separate ID domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Original boot, radio and VIF lifetime (not merely the wire VDEV).
    pub vif: VifTarget,
    /// Original shared association link.
    pub link: Id,
}

impl Binding {
    fn retained(self, authority: &Authority) -> Result<(Link, LinkState), Error> {
        if self.vif.vdev > u32::from(u8::MAX) {
            return Err(Error::Identity);
        }
        let (link, state, _) = authority.view(self.link).ok_or(Error::Identity)?;
        Ok((link, state))
    }

    fn live(self, authority: &Authority) -> Result<Link, Error> {
        let (link, state) = self.retained(authority)?;
        if state != LinkState::Live {
            return Err(Error::Identity);
        }
        Ok(link)
    }
}

/// Original route input resolved under group peer/association serialization.
///
/// The snapshot is checked against the local
/// transport by the publication owner; remote VDEV snapshots remain
/// serialized by their original transport owners.
#[derive(Clone, Copy, Debug)]
pub struct RouteInput<'a> {
    /// Original shared link incarnation.
    pub link: Id,
    /// Original peer registry generation.
    pub peer: peer::LinkId,
    /// Exact committed VDEV snapshot.
    pub vif: &'a vdev::Snapshot,
}

impl RouteInput<'_> {
    /// Resolve the route against the current retained owners.
    ///
    /// # Errors
    /// Stale or contradictory link, peer or VDEV identity.
    pub fn resolve<'a>(
        &'a self,
        authority: &'a Authority,
        peers: &'a peer::Registry<'_>,
    ) -> Result<AssociationLink<'a>, Error> {
        AssociationLink::resolve(authority, self.link, peers, self.peer, self.vif)
    }
}

/// A query cohort whose partner snapshots have been checked by their
/// original physical owners. Local snapshots are checked again by the
/// submitting transport, without holding two device locks at once.
///
/// Construct anew inside the original group serialization for each
/// prepare, publication or result-consumption operation. Keep the group
/// locked until that operation returns.
#[derive(Debug)]
pub struct RouteCohort<'a> {
    radio: Radio,
    routes: &'a [RouteInput<'a>],
}

impl<'a> RouteCohort<'a> {
    /// Verify every partner VDEV against its actual serialized transport.
    /// The callback selects the original controller in the same group,
    /// never a controller with a coincidentally matching numeric VDEV.
    ///
    /// # Errors
    /// Foreign controller, missing or replaced VDEV, or a stale snapshot.
    pub fn verify(
        radio: Radio,
        routes: &'a [RouteInput<'a>],
        mut remote_snapshot: impl FnMut(VifTarget) -> Result<vdev::Snapshot, Error>,
    ) -> Result<Self, Error> {
        for route in routes {
            let target = route.vif.target;
            if target.radio.boot == radio.boot {
                if target.radio != radio {
                    return Err(Error::Identity);
                }
            } else if remote_snapshot(target)? != *route.vif {
                return Err(Error::Identity);
            }
        }
        Ok(Self { radio, routes })
    }

    pub(crate) const fn radio(&self) -> Radio {
        self.radio
    }

    pub(crate) const fn routes(&self) -> &'a [RouteInput<'a>] {
        self.routes
    }
}

/// Checked join of the shared association, committed firmware VDEV and
/// original peer registry.
///
/// Retention and live command admission are distinct. The caller keeps the original VDEV transport serialized while using its
/// snapshot; the borrow also excludes mutation of the peer and shared owners.
#[derive(Clone, Copy, Debug)]
pub struct AssociationLink<'a> {
    binding: Binding,
    station: peer::StationId,
    peer: peer::LinkId,
    hardware_link: u8,
    kind: wmi_vdev::Kind,
    live: bool,
    _owners: PhantomData<&'a ()>,
}

impl<'a> AssociationLink<'a> {
    /// Resolve the original association link, including a closing peer.
    /// No numeric identity is substituted for another namespace.
    ///
    /// # Errors
    /// Stale or contradictory shared, VDEV or peer identity.
    pub fn resolve(
        authority: &'a Authority,
        link: Id,
        registry: &'a peer::Registry<'_>,
        peer: peer::LinkId,
        vif: &'a vdev::Snapshot,
    ) -> Result<Self, Error> {
        let binding = Binding {
            vif: vif.target,
            link,
        };
        let (shared, state) = binding.retained(authority)?;
        let (station, spec, mld) = registry.retained_mld_link(peer).map_err(Error::Peer)?;
        let kind = vif
            .kind
            .filter(|kind| matches!(kind, wmi_vdev::Kind::Ap | wmi_vdev::Kind::Station))
            .ok_or(Error::Identity)?;
        if spec.vif != vif.target
            || spec.ieee_link != link.number
            || spec.address != shared.peer.bytes()
            || mld != link.mld.remote.bytes()
            || vif.address != shared.local.bytes()
            || vif.mld != Some(link.mld.local.bytes())
            || vif.state.phase == vdev::Phase::Vacant
        {
            return Err(Error::Identity);
        }
        let bssid = match kind {
            wmi_vdev::Kind::Ap => shared.local,
            wmi_vdev::Kind::Station => shared.peer,
            _ => return Err(Error::Identity),
        };
        let live = state == LinkState::Live
            && !authority.closed()
            && vif.state.phase == vdev::Phase::Up
            && !vif.state.busy
            && vif.bssid == Some(bssid.bytes())
            && registry.associated(peer).map_err(Error::Peer)?
            && registry
                .live_link(peer)
                .is_ok_and(|route| route.mld.is_some());
        Ok(Self {
            binding,
            station,
            peer,
            hardware_link: spec.hardware_link,
            kind,
            live,
            _owners: PhantomData,
        })
    }

    /// Original cross-domain binding for the wire encoder.
    #[must_use = "use the original association binding when encoding the command"]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Original firmware hardware link, independent of IEEE numbering.
    #[must_use = "correlate hardware link IDs independently of IEEE numbering"]
    pub const fn hardware_link(self) -> u8 {
        self.hardware_link
    }

    /// Whether the original peer and VDEV both have committed live admission.
    /// Feature, clock, regulatory and RF policy still belong to their owners.
    #[must_use = "check that both original owners still admit the operation"]
    pub const fn is_live(self) -> bool {
        self.live
    }
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    let bytes = bytes.get(offset..).ok_or(Error::Wire)?;
    Ok(u32::from_le_bytes(
        *bytes.first_chunk::<4>().ok_or(Error::Wire)?,
    ))
}

fn put(out: &mut [u8], offset: usize, value: u32) {
    out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

/// Wire destination of the AP-wide removal command, independent of peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemovalTarget {
    /// Original firmware VDEV number.
    pub vdev: u32,
    /// IEEE link identifier, not the hardware link number.
    pub number: u8,
    /// Local AP link address.
    pub local: Address,
    /// Local AP MLD address.
    pub mld: Address,
}

/// Maximum command extent including the WMI header and IE alignment.
pub const MAX_REMOVAL_BYTES: usize = 20 + 260;

/// Encode a complete local AP removal IE, including the outer extension
/// element header.
///
/// This is a wire codec; the transport's AP-local owner supplies admission
/// and publication. The command is scoped to an AP VDEV, not one client.
///
/// # Errors
/// Invalid destination, unsupported IE layout, or insufficient output.
/// Output is unchanged on failure.
pub fn encode_removal(target: RemovalTarget, ie: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    if target.vdev > u32::from(u8::MAX) || usize::from(target.number) >= LINK_COUNT {
        return Err(Error::Identity);
    }
    let mut rest = ie;
    let element = Element::read(&mut rest)
        .map_err(|_| Error::Wire)?
        .ok_or(Error::Wire)?;
    if element.id != ElementId::Extension(wire::EXTENSION) || !rest.is_empty() {
        return Err(Error::Wire);
    }
    let data = element.payload;
    let element = wire::Element::parse(data).map_err(|_| Error::Wire)?;
    // The recovered command parser accepts a single unfragmented profile,
    // with an optional MLD address and link address/countdown. No extension
    // subelements may precede or follow that profile.
    if element
        .common
        .mld
        .is_some_and(|address| address != target.mld)
        || !element.common.extra.is_empty()
    {
        return Err(Error::Wire);
    }
    let common_len = usize::from(*data.get(2).ok_or(Error::Wire)?);
    let mut rest = data.get(2 + common_len..).ok_or(Error::Wire)?;
    let profile = RawTlv::read(&mut rest)
        .map_err(|_| Error::Wire)?
        .ok_or(Error::Wire)?;
    if profile.tag != 0 || !rest.is_empty() {
        return Err(Error::Wire);
    }
    let profile = wire::Profile::parse(profile.payload).map_err(|_| Error::Wire)?;
    if profile.link != target.number
        || profile.operation != wire::Operation::ApRemoval
        || profile.control & !0x006f != 0
        || profile
            .address
            .is_some_and(|address| address != target.local)
        || !profile.extra.is_empty()
        || !profile.body.is_empty()
    {
        return Err(Error::Wire);
    }
    let padded = ie.len().next_multiple_of(4);
    let size = 20 + padded;
    let valid = u32::try_from(ie.len()).map_err(|_| Error::Geometry)?;
    let array = u32::try_from(padded).map_err(|_| Error::Geometry)?;
    let out = out.get_mut(..size).ok_or(Error::Geometry)?;
    out.fill(0);
    put(out, 0, REMOVE_CMD);
    put(out, 4, 0x0464_0008);
    put(out, 8, target.vdev);
    put(out, 12, valid);
    put(out, 16, 0x0011_0000 | array);
    out[20..20 + ie.len()].copy_from_slice(ie);
    Ok(size)
}

/// Original removal countdown and clock observations. No clock rate, TBTT
/// reference instant or absolute deadline is inferred from these raw fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Countdown {
    /// Firmware VDEV.
    pub vdev: u32,
    /// Remaining TBTTs.
    pub count: u16,
    /// Original raw `QTimer` sample.
    pub qtimer: u64,
    /// Original raw TSF sample.
    pub tsf: u64,
}

impl Countdown {
    /// Decode the fixed countdown and both 64-bit timestamp pairs.
    ///
    /// # Errors
    /// Wrong ID, malformed records or countdown outside the recovered range.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != COUNTDOWN_EVENT {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let fixed = records.next().ok_or(Error::Wire)?;
        let time = records.next().ok_or(Error::Wire)?;
        if fixed.tag != Tag(0x463)
            || fixed.value.len() != 4
            || time.tag != Tag(0x462)
            || time.value.len() != 20
            || records.next().is_some()
        {
            return Err(Error::Wire);
        }
        let vdev = word(fixed.value, 0)?;
        if vdev > u32::from(u8::MAX) {
            return Err(Error::Wire);
        }
        Ok(Self {
            vdev,
            count: u16::try_from(word(time.value, 0)?).map_err(|_| Error::Wire)?,
            qtimer: u64::from(word(time.value, 4)?) | (u64::from(word(time.value, 8)?) << 32),
            tsf: u64::from(word(time.value, 12)?) | (u64::from(word(time.value, 16)?) << 32),
        })
    }
}

/// Which original MLD address the firmware query addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MldAddress {
    /// The local MLD (AP-side inventory).
    Local,
    /// The associated peer MLD (station-side inventory).
    Peer,
}

/// Original query scope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Query {
    /// Actual live route and association incarnation.
    pub binding: Binding,
    /// Requested MLD identity.
    pub address: MldAddress,
}

impl Query {
    const fn address(self) -> Address {
        match self.address {
            MldAddress::Local => self.binding.link.mld.local,
            MldAddress::Peer => self.binding.link.mld.remote,
        }
    }

    /// Encode the fixed query, including the WMI message header.
    ///
    /// # Errors
    /// Stale link or insufficient output (unchanged on error).
    pub fn encode(self, authority: &Authority, out: &mut [u8]) -> Result<usize, Error> {
        self.binding.live(authority)?;
        let out = out.get_mut(..20).ok_or(Error::Geometry)?;
        out.fill(0);
        put(out, 0, QUERY_CMD);
        put(out, 4, 0x0489_000c);
        put(out, 8, self.binding.vif.vdev);
        out[12..18].copy_from_slice(&self.address().bytes());
        Ok(out.len())
    }
}

/// Per-link firmware activity; reserved encodings are preserved without
/// granting activity or inferring teardown.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    /// Firmware reports inactive.
    Inactive,
    /// Firmware reports active.
    Active,
    /// Unqualified status (2 or 3).
    Unknown(u8),
}

/// Original checked per-link observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkInfo {
    /// Firmware VDEV identifier, scoped to the owning firmware route.
    pub vdev: u8,
    /// IEEE link identifier (not a hardware link number).
    pub number: u8,
    /// Firmware-reported activity.
    pub activity: Activity,
    /// Original channel frequency in MHz.
    pub frequency_mhz: u32,
}

/// Firmware report. Nonzero status is never a successful snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    /// Raw status: 0 success, 1 failure, 2 not up, 3 roaming, 4 non-MLO.
    pub status: u32,
    /// Echoed query VDEV.
    pub vdev: u32,
    /// Echoed MLD address.
    pub mld: Address,
    /// Original hardware mode index, not a radio identifier.
    pub hw_mode: u32,
    links: [Option<LinkInfo>; LINK_COUNT],
}

impl Report {
    /// Parse the fixed header and bounded nested array. Repeated IEEE link
    /// IDs and reserved high bits cannot masquerade as distinct observations.
    ///
    /// # Errors
    /// Wrong event, malformed header, invalid address or nested array.
    pub fn parse(message: Message<'_>) -> Result<Self, Error> {
        if message.header.id.get() != REPORT_EVENT {
            return Err(Error::Wire);
        }
        let mut records = message.tlvs.iter();
        let fixed = records.next().ok_or(Error::Wire)?;
        if fixed.tag != Tag(0x48a) || fixed.value.len() != 20 {
            return Err(Error::Wire);
        }
        let status = word(fixed.value, 0)?;
        let vdev = word(fixed.value, 4)?;
        let mac = fixed.value.get(8..14).ok_or(Error::Wire)?;
        let mld = Address::new(mac.try_into().map_err(|_| Error::Wire)?).ok_or(Error::Wire)?;
        if vdev > u32::from(u8::MAX) {
            return Err(Error::Wire);
        }
        let hw_mode = word(fixed.value, 16)?;
        let mut links = [None; LINK_COUNT];
        if let Some(array) = records.next() {
            // Stock firmware allocates the array header even for zero
            // entries, but branches around its write. The WMI allocator
            // clears the payload (PD2 d03311d0). Accept precisely that
            // empty record, never an unknown nonempty extension.
            let empty = array.tag == Tag(0) && array.value.is_empty();
            if (!empty && array.tag != Tag::ARRAY_STRUCT) || records.next().is_some() {
                return Err(Error::Wire);
            }
            for entry in array.nested().map_err(|_| Error::Wire)?.iter() {
                if entry.tag != Tag(0x48b) || entry.value.len() != 8 {
                    return Err(Error::Wire);
                }
                let bits = word(entry.value, 0)?;
                if bits >> 18 != 0 {
                    return Err(Error::Wire);
                }
                let [vdev, number, activity, _] = bits.to_le_bytes();
                let slot = links.get_mut(usize::from(number)).ok_or(Error::Wire)?;
                if slot.is_some() {
                    return Err(Error::Wire);
                }
                *slot = Some(LinkInfo {
                    vdev,
                    number,
                    activity: match activity {
                        0 => Activity::Inactive,
                        1 => Activity::Active,
                        raw => Activity::Unknown(raw),
                    },
                    frequency_mhz: word(entry.value, 4)?,
                });
            }
        } else if status == 0 {
            return Err(Error::Wire);
        }
        Ok(Self {
            status,
            vdev,
            mld,
            hw_mode,
            links,
        })
    }

    /// Return a reported record only for successful query status.
    /// Missing records and inactive state are not retirement evidence.
    #[must_use = "do not infer link absence from an omitted observation"]
    pub fn link(&self, number: u8) -> Option<LinkInfo> {
        if self.status != 0 {
            return None;
        }
        self.links.get(usize::from(number)).copied().flatten()
    }
}

/// One completed observation with the immutable original route inventory.
///
/// The caller compares each record against the actual current binding,
/// preventing an old response from being attached to a replacement link.
#[derive(Debug)]
pub struct Completed<'a> {
    ticket: Ticket,
    routes: &'a [Option<Route>; LINK_COUNT],
    report: Report,
}

impl Completed<'_> {
    /// Exact completed query; its response route still requires drain.
    #[must_use = "retain the exact query until its response route drains"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }

    /// Original report, including status and uninterpreted hardware mode.
    #[must_use = "inspect the original firmware observation"]
    pub const fn report(&self) -> &Report {
        &self.report
    }

    /// Resolve a reported entry against its original and current identities.
    /// No shared topology or hardware state is modified. Frequency is an
    /// observation, not proof of the configured or legal channel.
    ///
    /// # Errors
    /// Foreign association, replaced link or mismatched firmware VDEV.
    pub fn observe(
        &self,
        current: AssociationLink<'_>,
        authority: &Authority,
    ) -> Result<Option<LinkInfo>, Error> {
        self.ticket.query.binding.retained(authority)?;
        let binding = current.binding;
        binding.retained(authority)?;
        if binding.link.mld != self.ticket.query.binding.link.mld
            || self
                .routes
                .get(usize::from(binding.link.number))
                .copied()
                .flatten()
                != Some(Route::from(current))
        {
            return Err(Error::Identity);
        }
        let Some(info) = self.report.link(binding.link.number) else {
            return Ok(None);
        };
        if u32::from(info.vdev) != binding.vif.vdev {
            return Err(Error::Identity);
        }
        Ok(Some(info))
    }
}

/// A consumed report restricted to the verified current transport cohort.
///
/// The original transport and group authorities remain borrowed until
/// observation finishes; no caller-supplied snapshot may replace a route.
pub struct VerifiedReport<'t, 'a, 'p> {
    completed: Completed<'t>,
    cohort: RouteCohort<'a>,
    peers: &'a peer::Registry<'p>,
    authority: &'a Authority,
}

impl core::fmt::Debug for VerifiedReport<'_, '_, '_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedReport")
            .field("completed", &self.completed)
            .field("cohort", &self.cohort)
            .finish_non_exhaustive()
    }
}

impl<'t, 'a, 'p> VerifiedReport<'t, 'a, 'p> {
    pub(crate) const fn new(
        completed: Completed<'t>,
        cohort: RouteCohort<'a>,
        peers: &'a peer::Registry<'p>,
        authority: &'a Authority,
    ) -> Self {
        Self {
            completed,
            cohort,
            peers,
            authority,
        }
    }

    /// The original query whose report was consumed.
    #[must_use = "correlate the verified report with its original query"]
    pub const fn ticket(&self) -> Ticket {
        self.completed.ticket()
    }

    /// Firmware's raw result status, including failed queries.
    #[must_use = "distinguish firmware failure from a successful link report"]
    pub const fn status(&self) -> u32 {
        self.completed.report().status
    }

    /// Firmware's raw hardware mode index, not a radio identifier.
    #[must_use = "retain the original hardware mode without interpreting it as a radio ID"]
    pub const fn hardware_mode(&self) -> u32 {
        self.completed.report().hw_mode
    }

    /// Resolve a current link only using the verified original cohort.
    /// No report activity or frequency is a physical admission receipt.
    ///
    /// # Errors
    /// Missing, ambiguous or replaced association route, or mismatched
    /// reported firmware VDEV.
    pub fn observe(&self, id: Id) -> Result<Option<LinkInfo>, Error> {
        let mut routes = self.cohort.routes().iter().filter(|route| route.link == id);
        let route = routes.next().ok_or(Error::Identity)?;
        if routes.next().is_some() {
            return Err(Error::Identity);
        }
        self.completed
            .observe(route.resolve(self.authority, self.peers)?, self.authority)
    }
}

// The association identity is already retained in Query. Keep only the
// per-link original incarnation and route, indexed by IEEE link number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Route {
    vif: VifTarget,
    lifetime: NonZeroU64,
    peer: peer::LinkId,
    station: peer::StationId,
    hardware_link: u8,
}

impl From<AssociationLink<'_>> for Route {
    fn from(route: AssociationLink<'_>) -> Self {
        Self {
            vif: route.binding.vif,
            lifetime: route.binding.link.lifetime,
            peer: route.peer,
            station: route.station,
            hardware_link: route.hardware_link,
        }
    }
}

/// Original host reservation, independent of the unnumbered firmware response.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    query: Query,
    serial: NonZeroU64,
}

impl Ticket {
    /// Original query binding and address.
    #[must_use = "validate the original query against the same association"]
    pub const fn query(self) -> Query {
        self.query
    }

    pub(crate) const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Original stamped ingress receipt, issued only for a published query.
/// A queued receipt cannot consume a later operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportStamp {
    ticket: Ticket,
}

impl ReportStamp {
    /// Exact published query whose result was retained at ingress.
    #[must_use = "consume only the exact report retained by ingress"]
    pub const fn ticket(self) -> Ticket {
        self.ticket
    }
}

/// Encoded command extent and exact prepublication reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "publish, cancel or abandon this original reservation"]
pub struct Prepared {
    /// Encoded WMI payload length.
    pub bytes: usize,
    /// Exact original host reservation.
    pub ticket: Ticket,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Idle,
    Prepared(Ticket),
    Published(Ticket),
    Observed(Ticket),
    Draining(Ticket),
}

/// Exclusive preflight of the original query and live route cohort.
///
/// Dropping the witness without committing leaves the reservation prepared.
#[must_use = "commit only after descriptor staging succeeds, before the doorbell"]
#[derive(Debug)]
pub struct Publication<'a> {
    phase: &'a mut Phase,
    ticket: Ticket,
    _owners: PhantomData<&'a ()>,
}

impl Publication<'_> {
    /// Install firmware ownership before exposing the staged descriptor.
    /// Keep ingress and original owner serialization across the doorbell.
    pub const fn commit(self) {
        *self.phase = Phase::Published(self.ticket);
    }
}

/// Single outstanding query on one original radio's serialized WMI ingress.
///
/// Since firmware echoes no request serial, the owner must fence/drain ingress
/// before reuse after either a response or an ambiguous publication/timeout.
/// This owner retains a compact snapshot of the original routes, independently
/// of mutable inventory storage. A completed observation borrows that snapshot
/// until consumed; it cannot outlive or race reuse of the slot.
///
/// Keep exactly one slot for the original radio's entire ingress lifetime.
/// A host serial is not a firmware correlation field or a physical fence.
#[derive(Debug)]
pub struct QuerySlot {
    radio: Option<Radio>,
    phase: Phase,
    serial: u64,
    routes: [Option<Route>; LINK_COUNT],
    report: Option<Report>,
}

impl QuerySlot {
    /// Initialize private query state for the original radio's WMI ingress.
    #[must_use = "retain one response lane for the entire original radio lifetime"]
    pub const fn new(radio: Radio) -> Self {
        Self {
            radio: Some(radio),
            ..Self::EMPTY
        }
    }

    // Virgin in-place transport storage; bind once at WMI READY.
    pub(crate) const EMPTY: Self = Self {
        radio: None,
        phase: Phase::Idle,
        serial: 0,
        routes: [None; LINK_COUNT],
        report: None,
    };

    pub(crate) const fn bind_radio(&mut self, radio: Radio) {
        self.radio = Some(radio);
    }

    pub(crate) fn prepared(&self, ticket: Ticket) -> Result<(), Error> {
        if self.phase != Phase::Prepared(ticket) {
            return Err(Error::State);
        }
        Ok(())
    }

    pub(crate) fn reserved(&self, serial: NonZeroU64) -> Result<Ticket, Error> {
        match self.phase {
            Phase::Prepared(ticket) if ticket.serial == serial => Ok(ticket),
            _ => Err(Error::State),
        }
    }

    // Only the transport's prevalidated CE transaction invokes this.
    pub(crate) const fn commit_prevalidated(&mut self) {
        if let Phase::Prepared(ticket) = self.phase {
            self.phase = Phase::Published(ticket);
        }
    }

    pub(crate) fn cancel_prevalidated(&mut self) {
        self.clear();
    }

    pub(crate) fn awaiting(&self, ticket: Ticket) -> bool {
        self.phase == Phase::Published(ticket)
    }

    pub(crate) fn unresolved(&self, ticket: Ticket) -> bool {
        self.phase == Phase::Published(ticket) || self.phase == Phase::Observed(ticket)
    }

    /// Encode and reserve a new query before publishing it. The owner
    /// supplies the immutable original resolved route inventory for the
    /// links whose observations it intends to consume.
    ///
    /// # Errors
    /// Busy slot, duplicate or invalid binding, output or serial exhaustion.
    pub fn begin<'a>(
        &mut self,
        query: Query,
        routes: impl Iterator<Item = Result<AssociationLink<'a>, Error>>,
        authority: &Authority,
        out: &mut [u8],
    ) -> Result<Prepared, Error> {
        if self.phase != Phase::Idle {
            return Err(Error::Busy);
        }
        if Some(query.binding.vif.radio) != self.radio {
            return Err(Error::Identity);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        // Idle storage is private scratch until the complete cohort and
        // encoded command have been validated. Roll back every partial fill.
        let result = self
            .capture_routes(query, routes, authority)
            .and_then(|()| query.encode(authority, out));
        let bytes = match result {
            Ok(bytes) => bytes,
            Err(error) => {
                self.clear();
                return Err(error);
            }
        };
        let ticket = Ticket { query, serial };
        self.serial = serial.get();
        self.phase = Phase::Prepared(ticket);
        Ok(Prepared { bytes, ticket })
    }

    fn capture_routes<'a>(
        &mut self,
        query: Query,
        routes: impl Iterator<Item = Result<AssociationLink<'a>, Error>>,
        authority: &Authority,
    ) -> Result<(), Error> {
        let mut association = None;
        let mut target_live = false;
        for route in routes {
            let route = route?;
            let binding = route.binding;
            binding.retained(authority)?;
            let index = usize::from(binding.link.number);
            let owner = (route.station, route.kind);
            if binding.link.mld != query.binding.link.mld
                || association.is_some_and(|expected| expected != owner)
                || self.routes[index].is_some()
                || self.routes.iter().flatten().any(|other| {
                    other.vif.radio.boot == binding.vif.radio.boot
                        && other.vif.vdev == binding.vif.vdev
                })
            {
                return Err(Error::Identity);
            }
            association = Some(owner);
            target_live |= binding == query.binding && route.live;
            self.routes[index] = Some(Route::from(route));
        }
        if !target_live {
            return Err(Error::Identity);
        }
        Ok(())
    }

    /// Revalidate the original live route at the actual publication boundary.
    /// The caller serializes this check, CE publication and phase commitment
    /// with all original route and association owners.
    ///
    /// # Errors
    /// Stale ticket, replaced binding or closed link.
    pub fn publication<'a>(
        &'a mut self,
        ticket: Ticket,
        routes: impl Iterator<Item = Result<AssociationLink<'a>, Error>>,
        authority: &'a Authority,
    ) -> Result<Publication<'a>, Error> {
        self.check_publication(ticket, routes, authority)?;
        Ok(Publication {
            phase: &mut self.phase,
            ticket,
            _owners: PhantomData,
        })
    }

    pub(crate) fn check_publication<'a>(
        &self,
        ticket: Ticket,
        routes: impl Iterator<Item = Result<AssociationLink<'a>, Error>>,
        authority: &Authority,
    ) -> Result<(), Error> {
        self.prepared(ticket)?;
        let mut seen = 0u16;
        let mut count = 0;
        let mut target_live = false;
        for route in routes {
            let route = route?;
            let binding = route.binding;
            binding.retained(authority)?;
            let bit = 1u16 << binding.link.number;
            if binding.link.mld != ticket.query.binding.link.mld
                || seen & bit != 0
                || self.routes[usize::from(binding.link.number)] != Some(Route::from(route))
            {
                return Err(Error::Identity);
            }
            seen |= bit;
            count += 1;
            target_live |= binding == ticket.query.binding && route.live;
        }
        if !target_live || count != self.routes.iter().flatten().count() {
            return Err(Error::Identity);
        }
        Ok(())
    }

    /// Cancel only a command proved never published to firmware.
    ///
    /// # Errors
    /// Ticket does not identify the original prepared command.
    pub fn cancel_unpublished(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.phase != Phase::Prepared(ticket) {
            return Err(Error::State);
        }
        self.clear();
        Ok(())
    }

    /// Stamp the report at original serialized WMI ingress, before any
    /// deferred dispatch can race a later query or a new peer incarnation.
    /// Both success and failure consume the single published response lane.
    ///
    /// # Errors
    /// Unpublished, duplicate, foreign-radio or mismatched wire response.
    pub fn receive_report(&mut self, source: Radio, report: Report) -> Result<ReportStamp, Error> {
        let Phase::Published(ticket) = self.phase else {
            return Err(Error::State);
        };
        let query = ticket.query;
        if Some(source) != self.radio
            || report.vdev != query.binding.vif.vdev
            || report.mld != query.address()
        {
            return Err(Error::Identity);
        }
        self.report = Some(report);
        self.phase = Phase::Observed(ticket);
        Ok(ReportStamp { ticket })
    }

    /// Join the original ingress receipt to the retained association owner.
    /// The report bytes remain in this slot, not in deferred packet scratch.
    ///
    /// # Errors
    /// Stale receipt, replaced original peer/VDEV or shared association.
    pub fn complete(
        &mut self,
        stamp: ReportStamp,
        ingress: AssociationLink<'_>,
        authority: &Authority,
    ) -> Result<Completed<'_>, Error> {
        let ticket = stamp.ticket;
        if self.phase != Phase::Observed(ticket) {
            return Err(Error::State);
        }
        let query = ticket.query;
        query.binding.retained(authority)?;
        if ingress.binding != query.binding
            || self.routes[usize::from(query.binding.link.number)] != Some(Route::from(ingress))
        {
            return Err(Error::Identity);
        }
        let report = self.report.take().ok_or(Error::State)?;
        self.phase = Phase::Draining(ticket);
        Ok(Completed {
            ticket,
            routes: &self.routes,
            report,
        })
    }

    /// Abandon a possibly published request, including ambiguous publication.
    /// Do not make its identity reusable until the exact route is fenced.
    ///
    /// # Errors
    /// Ticket does not identify the original outstanding command.
    pub fn abandon(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.phase != Phase::Prepared(ticket) && !self.unresolved(ticket) {
            return Err(Error::State);
        }
        self.report = None;
        self.phase = Phase::Draining(ticket);
        Ok(())
    }

    /// Release only after the owner has actually fenced the response route
    /// for the exact draining query. This method is not itself a fence.
    ///
    /// # Errors
    /// Stale ticket or a request that has not entered the drain phase.
    pub fn ingress_fenced(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.phase != Phase::Draining(ticket) {
            return Err(Error::State);
        }
        self.clear();
        Ok(())
    }

    fn clear(&mut self) {
        self.routes.fill(None);
        self.report = None;
        self.phase = Phase::Idle;
    }
}

/// AP-local removal countdown conveyed alongside a received probe request.
/// This is firmware metadata, not an authenticated peer announcement or a retirement receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MgmtCountdown {
    /// Firmware VDEV number.
    pub vdev: u8,
    /// Hardware link identifier (not an IEEE link number).
    pub hardware_link: u8,
    /// Remaining TBTTs.
    pub count: u16,
}

/// Borrowed, validated removal metadata in a management RX event.
/// Unknown, unrelated typed arrays are not interpreted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MgmtCountdowns<'a>(Option<Tlvs<'a>>);

impl<'a> MgmtCountdowns<'a> {
    /// Locate the optional homogeneous array of removal records by its
    /// nested tag. An empty array has no observable removal records.
    ///
    /// The caller separately admits the original management frame and
    /// resolves the metadata in the source firmware's routing domain.
    ///
    /// # Errors
    /// Wrong event, malformed nested arrays, repeated removal arrays,
    /// or mixed or incorrectly sized removal records.
    pub fn parse(message: Message<'a>) -> Result<Self, Error> {
        if message.header.id != MessageId::MGMT_RX {
            return Err(Error::Wire);
        }
        let mut found = None;
        for array in message
            .tlvs
            .iter()
            .filter(|tlv| tlv.tag == Tag::ARRAY_STRUCT)
        {
            let nested = array.nested().map_err(|_| Error::Wire)?;
            if !nested.iter().any(|entry| entry.tag == Tag(0x461)) {
                continue;
            }
            if found.is_some()
                || nested
                    .iter()
                    .any(|entry| entry.tag != Tag(0x461) || entry.value.len() != 4)
            {
                return Err(Error::Wire);
            }
            found = Some(nested);
        }
        Ok(Self(found))
    }

    /// Iterate the original records without allocating or assuming a
    /// maximum number of VDEVs in the firmware event.
    #[must_use = "inspect the original hardware link identifiers"]
    pub fn entries(self) -> impl Iterator<Item = MgmtCountdown> + 'a {
        self.0.into_iter().flat_map(Tlvs::iter).filter_map(|entry| {
            let [vdev, hardware_link, lo, hi] = *entry.value.first_chunk::<4>()?;
            Some(MgmtCountdown {
                vdev,
                hardware_link,
                count: u16::from_le_bytes([lo, hi]),
            })
        })
    }
}
