// SPDX-License-Identifier: GPL-2.0-only
//! Qualified Wave 7 dynamic link removal and link-info wire records.
//!
//! The original association owner resolves firmware routes and retains
//! resources. Neither a countdown nor a link-info report is a producer fence.
//! Firmware support and timing semantics require separate live qualification.

use crate::{
    peer,
    transport::{BootIdentity, Radio, VifTarget},
    vdev,
    wmi::{Message, MessageId, Tag, Tlvs},
    wmi_vdev,
};
use core::{marker::PhantomData, num::NonZeroU64};
use wireless_mac80211::{
    link_reconfiguration::{Authority, Id, LinkState, Notice, wire},
    mlme::topology::{Address, LINK_COUNT, Link},
};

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
    /// Original query serial space is exhausted.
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
    #[must_use]
    pub const fn binding(self) -> Binding {
        self.binding
    }

    /// Capture the exact retained association, peer and firmware identity
    /// at ingress, before queuing or losing the original routing context.
    #[must_use]
    pub fn ingress(self) -> IngressLink {
        IngressLink {
            binding: self.binding,
            route: Route::from(self),
        }
    }

    /// Whether the original peer and VDEV both have committed live admission.
    /// Feature, clock, regulatory and RF policy still belong to their owners.
    #[must_use]
    pub const fn is_live(self) -> bool {
        self.live
    }

    /// Encode AP removal only through the committed live AP VDEV.
    ///
    /// # Errors
    /// Inactive or non-AP link, invalid IE or insufficient output.
    pub fn encode_ap_removal(
        self,
        authority: &Authority,
        ie: &[u8],
        out: &mut [u8],
    ) -> Result<usize, Error> {
        if !self.live || self.kind != wmi_vdev::Kind::Ap {
            return Err(Error::State);
        }
        encode_removal(authority, self.binding, ie, out)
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

/// Encode a complete local AP removal IE, including the outer extension
/// element header.
///
/// The VDEV is the exact link to be removed (the recovered
/// parser checks the optional profile MAC against that VDEV's address).
///
/// The caller qualifies the AP role, negotiated service, regulatory policy,
/// original inventory bindings and command publication. The shared lifecycle
/// owner remains responsible for the complete announcement and retirement.
///
/// # Errors
/// Wrong link or association, unsupported IE layout, or insufficient output.
/// Output is unchanged on failure.
pub fn encode_removal(
    authority: &Authority,
    binding: Binding,
    ie: &[u8],
    out: &mut [u8],
) -> Result<usize, Error> {
    let link = binding.live(authority)?;
    let target = binding.link;
    let ([255, len, wire::EXTENSION], data) = ie.split_first_chunk::<3>().ok_or(Error::Wire)?
    else {
        return Err(Error::Wire);
    };
    if usize::from(*len) != data.len() + 1 {
        return Err(Error::Wire);
    }
    let element = wire::Element::parse(data).map_err(|_| Error::Wire)?;
    // The recovered command parser accepts a single unfragmented profile,
    // with an optional MLD address and link address/countdown. No extension
    // subelements may precede or follow that profile.
    if element
        .common
        .mld
        .is_some_and(|address| address != target.mld.local)
        || !element.common.extra.is_empty()
    {
        return Err(Error::Wire);
    }
    let common_len = usize::from(*data.get(2).ok_or(Error::Wire)?);
    let profile = data.get(2 + common_len..).ok_or(Error::Wire)?;
    let ([0, len], profile) = profile.split_first_chunk::<2>().ok_or(Error::Wire)? else {
        return Err(Error::Wire);
    };
    if usize::from(*len) != profile.len() {
        return Err(Error::Wire);
    }
    let profile = wire::Profile::parse(profile).map_err(|_| Error::Wire)?;
    if profile.link != target.number
        || profile.operation != wire::Operation::ApRemoval
        || profile.control & !0x006f != 0
        || profile.address.is_some_and(|address| address != link.local)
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
    put(out, 8, binding.vif.vdev);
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

    /// Bind the event to the original retained link and source firmware boot.
    /// The ingress owner must preserve the identity captured on receipt, not
    /// stamp a queued event with the newest incarnation. The notice is only one entry, not a complete
    /// announcement; it cannot cancel other links' pending deadlines.
    ///
    /// # Errors
    /// Wrong or stale firmware route or shared link.
    pub fn notice(
        self,
        source: BootIdentity,
        original: IngressLink,
        current: AssociationLink<'_>,
    ) -> Result<Notice, Error> {
        original.validate(source, current)?;
        if self.vdev != original.binding.vif.vdev {
            return Err(Error::Identity);
        }
        Ok(Notice {
            id: original.binding.link,
            count: self.count,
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
    #[must_use]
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
    #[must_use]
    pub const fn query(self) -> Query {
        self.query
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
    radio: Radio,
    phase: Phase,
    serial: u64,
    routes: [Option<Route>; LINK_COUNT],
}

impl QuerySlot {
    /// Initialize private query state for the original radio's WMI ingress.
    #[must_use]
    pub const fn new(radio: Radio) -> Self {
        Self {
            radio,
            phase: Phase::Idle,
            serial: 0,
            routes: [None; LINK_COUNT],
        }
    }

    /// Encode and reserve a new query before publishing it. The owner
    /// supplies the immutable original resolved route inventory for the
    /// links whose observations it intends to consume.
    ///
    /// # Errors
    /// Busy slot, duplicate or invalid binding, output or serial exhaustion.
    pub fn begin(
        &mut self,
        query: Query,
        routes: &[AssociationLink<'_>],
        authority: &Authority,
        out: &mut [u8],
    ) -> Result<Prepared, Error> {
        if self.phase != Phase::Idle {
            return Err(Error::Busy);
        }
        let target = routes
            .iter()
            .find(|route| route.binding == query.binding)
            .ok_or(Error::Identity)?;
        if query.binding.vif.radio != self.radio || !target.live || routes.len() > LINK_COUNT {
            return Err(Error::Identity);
        }
        let mut seen = 0u16;
        for (index, route) in routes.iter().enumerate() {
            let binding = route.binding;
            binding.retained(authority)?;
            let bit = 1u16 << binding.link.number;
            if binding.link.mld != query.binding.link.mld
                || route.station != target.station
                || route.kind != target.kind
                || seen & bit != 0
                || routes[..index].iter().any(|other| {
                    let other_vif = other.binding.vif;
                    other_vif.radio.boot == binding.vif.radio.boot
                        && other_vif.vdev == binding.vif.vdev
                })
            {
                return Err(Error::Identity);
            }
            seen |= bit;
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let bytes = query.encode(authority, out)?;
        self.routes.fill(None);
        for route in routes {
            self.routes[usize::from(route.binding.link.number)] = Some(Route::from(*route));
        }
        let ticket = Ticket { query, serial };
        self.serial = serial.get();
        self.phase = Phase::Prepared(ticket);
        Ok(Prepared { bytes, ticket })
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
        routes: &[AssociationLink<'a>],
        authority: &'a Authority,
    ) -> Result<Publication<'a>, Error> {
        if self.phase != Phase::Prepared(ticket) {
            return Err(Error::State);
        }
        if routes.len() != self.routes.iter().flatten().count() {
            return Err(Error::Identity);
        }
        let mut seen = 0u16;
        let mut target_live = false;
        for route in routes {
            let binding = route.binding;
            binding.retained(authority)?;
            let bit = 1u16 << binding.link.number;
            if binding.link.mld != ticket.query.binding.link.mld
                || seen & bit != 0
                || self.routes[usize::from(binding.link.number)] != Some(Route::from(*route))
            {
                return Err(Error::Identity);
            }
            seen |= bit;
            target_live |= binding == ticket.query.binding && route.live;
        }
        if !target_live {
            return Err(Error::Identity);
        }
        Ok(Publication {
            phase: &mut self.phase,
            ticket,
            _owners: PhantomData,
        })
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

    /// Accept only a response from the actual original radio's serialized
    /// WMI ingress, correlated to the *published* binding, VDEV and MLD.
    /// The caller obtains the source from ingress, not from the query target.
    /// Both success and failure require drain before reuse.
    ///
    /// # Errors
    /// No published request or stale/mismatched response.
    pub fn complete(
        &mut self,
        source: Radio,
        ingress: AssociationLink<'_>,
        authority: &Authority,
        report: Report,
    ) -> Result<Completed<'_>, Error> {
        let Phase::Published(ticket) = self.phase else {
            return Err(Error::State);
        };
        let query = ticket.query;
        query.binding.retained(authority)?;
        if source != self.radio
            || ingress.binding != query.binding
            || self.routes[usize::from(query.binding.link.number)] != Some(Route::from(ingress))
            || report.vdev != query.binding.vif.vdev
            || report.mld != query.address()
        {
            return Err(Error::Identity);
        }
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
        if self.phase != Phase::Prepared(ticket) && self.phase != Phase::Published(ticket) {
            return Err(Error::State);
        }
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
        self.phase = Phase::Idle;
    }
}

/// Original retained link identity captured by the ingress owner.
/// Numeric VDEV, IEEE link and hardware link IDs alone are not generations.
/// Only a resolved association owner can construct this witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IngressLink {
    binding: Binding,
    route: Route,
}

impl IngressLink {
    /// Original firmware hardware link, independent of the IEEE link number.
    #[must_use]
    pub const fn hardware_link(self) -> u8 {
        self.route.hardware_link
    }

    fn validate(self, source: BootIdentity, current: AssociationLink<'_>) -> Result<(), Error> {
        if self.binding.vif.radio.boot != source || self != current.ingress() {
            return Err(Error::Identity);
        }
        Ok(())
    }
}

/// Removal countdown conveyed alongside management reception.
/// This is metadata, not authenticated frame contents or a retirement receipt.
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
#[derive(Clone, Copy, Debug)]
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

    /// Resolve one unambiguous entry to the original shared link. Neither
    /// missing metadata nor a zero countdown releases any resources.
    ///
    /// The original witness must be captured in the actual source firmware
    /// routing domain. A management frame can carry metadata about another
    /// link on that firmware, but not a same-numbered VDEV on another boot.
    ///
    /// # Errors
    /// Stale or changed binding, or more than one matching record.
    pub fn notice(
        self,
        source: BootIdentity,
        original: IngressLink,
        current: AssociationLink<'_>,
    ) -> Result<Option<Notice>, Error> {
        original.validate(source, current)?;
        let mut matches = self.entries().filter(|entry| {
            u32::from(entry.vdev) == original.binding.vif.vdev
                && entry.hardware_link == original.hardware_link()
        });
        let Some(entry) = matches.next() else {
            return Ok(None);
        };
        if matches.next().is_some() {
            return Err(Error::Wire);
        }
        Ok(Some(Notice {
            id: original.binding.link,
            count: entry.count,
        }))
    }
}
