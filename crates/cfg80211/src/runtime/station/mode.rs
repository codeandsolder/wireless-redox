// SPDX-License-Identifier: GPL-2.0-only
//! Bind operating-mode work to the existing inventory, RF and MAC owners.

use super::LinkBinding;
use crate::{
    dispatch::{Error, Result},
    inventory::{ProfileSource, Registry},
    regulatory::{self as rf, PolicyProvider},
};
use core::num::NonZeroU64;
use wireless_mac80211::{
    link_policy,
    link_reconfiguration::{self as topology, LinkState},
    mlme,
    runtime::tx::Route,
    smps::{
        self, Admission, Authority, Binding, Context, Demand, Managed, Selection, Streams, Width,
    },
    telemetry::Scope,
    tid_link::{Direction, Eligibility},
    twt,
    tx_scheduler::Traffic,
};

/// Awake evidence from the original DTIM/power-save or TWT owner.
/// A mere predicted TWT window does not produce this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wake {
    scope: Option<Scope>,
}

impl Wake {
    /// Actual awake/resident observation outside a host-owned TWT window.
    /// The caller holds the original residency/power-save serialization.
    #[must_use = "use only a freshly observed awake state"]
    pub const fn awake() -> Self {
        Self { scope: None }
    }

    /// Check the existing TWT authority, actual wake/announcement/trigger
    /// evidence and conservative remaining service time. Recompute before
    /// each actual operation; no prediction alone qualifies awake.
    /// # Errors
    /// Stale agreement, insufficient time or no actual host-service evidence.
    pub fn host_twt<S: AsRef<[twt::Slot]> + AsMut<[twt::Slot]>>(
        authority: &twt::Authority<S>,
        id: twt::Id,
        now: twt::TimeRange,
        evidence: twt::Evidence,
        required_us: NonZeroU64,
    ) -> Result<Self> {
        let view = authority.view(id).ok_or(Error::STALE)?;
        let service = authority
            .host_service(id, now, evidence)
            .map_err(|_| Error::STALE)?
            .filter(|service| service.remaining_us >= required_us.get())
            .ok_or(Error::BUSY)?;
        if service.window.agreement() != id {
            return Err(Error::STALE);
        }
        Ok(Self {
            scope: Some(view.key.scope()),
        })
    }
}

/// Fresh multi-link topology and RF residency evidence.
#[derive(Clone, Copy, Debug)]
pub struct MultiLink<'a> {
    /// Actual existing dynamic topology owner (deadlines already advanced).
    pub topology: &'a topology::Authority,
    /// Actual link selection/residency snapshot.
    pub link: &'a link_policy::Link,
    /// Existing reserved/armed TX and RX activity.
    pub activity: link_policy::Activity,
}

/// Live non-inventory evidence provided by the original physical owners.
#[derive(Clone, Copy, Debug)]
pub struct ModeEvidence<'a> {
    /// Original device/reset incarnation.
    pub device: NonZeroU64,
    /// Required for MLD, absent for legacy.
    pub multi_link: Option<MultiLink<'a>>,
    /// None means asleep or unknown.
    pub wake: Option<Wake>,
    /// Actual shared resource demands and qualified capacity.
    pub siblings: Demand,
    /// Available shared physical chain/width capacity.
    pub capacity: Demand,
    /// Original managed power/TDLS/EML state.
    pub managed: Managed,
    /// Existing service/queue owner has qualified this stage without
    /// violating deadlines, rate or already-published work.
    pub service_preserved: bool,
}

/// Ephemeral borrowed-authority result, not a second registry or RF permit.
/// Rebuild at every staging/arm boundary under existing serialization.
#[derive(Clone, Copy, Debug)]
pub struct ModeGate {
    context: Context,
    addresses: smps::Addresses,
    route: Route,
}

/// Exact staged operating-mode and directional mapping generations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ModeSelection {
    /// Actual operating mode constraint revision.
    pub mode: Selection,
    /// Exact current directional mapping revision when applicable.
    pub mapping: Option<wireless_mac80211::tid_link::Revision>,
}

const fn width(value: rf::Width) -> Width {
    match value {
        rf::Width::Legacy20 | rf::Width::Mhz20 => Width::Mhz20,
        rf::Width::Mhz40 => Width::Mhz40,
        rf::Width::Mhz80 => Width::Mhz80,
        rf::Width::Mhz80P80 | rf::Width::Mhz160 => Width::Mhz160,
        rf::Width::Mhz320 => Width::Mhz320,
    }
}

fn residency(
    binding: Binding,
    number: Option<u8>,
    original: mlme::topology::Link,
    multi: Option<MultiLink<'_>>,
) -> Result<bool> {
    let Some(number) = number else {
        return if multi.is_none() {
            Ok(true)
        } else {
            Err(Error::STALE)
        };
    };
    let multi = multi.ok_or(Error::STALE)?;
    let id = multi.topology.id(number).ok_or(Error::STALE)?;
    let (link, state, _) = multi.topology.view(id).ok_or(Error::STALE)?;
    if link != original
        || multi.link.id != id
        || Some(id.lifetime) != binding.scope.link
        || id.mld.device != binding.scope.device
        || Some(id.mld.interface) != binding.scope.interface
        || Some(id.mld.peer) != binding.scope.peer
        || multi.link.radio != binding.scope.radio
    {
        return Err(Error::STALE);
    }
    let bit = 1u16 << number;
    let activity = multi.activity;
    if (activity.tx | activity.rx) & !topology::LINK_MASK != 0
        || multi
            .link
            .tx_conflicts
            .is_some_and(|c| (c.tx | c.rx) & !topology::LINK_MASK != 0)
    {
        return Err(Error::INVALID);
    }
    let compatible = multi
        .link
        .tx_conflicts
        .map_or((activity.tx | activity.rx) & !bit == 0, |conflict| {
            activity.tx & conflict.tx == 0 && activity.rx & conflict.rx == 0
        });
    Ok(state == LinkState::Live
        && multi.link.admission == link_policy::Admission::Resident
        && compatible)
}

impl LinkBinding {
    /// Revalidate the actual native station, allocated inventory, exact RF
    /// grant, existing topology/residency and live wake/service evidence.
    ///
    /// # Errors
    /// Foreign/retired link or RF grant, or non-HT association.
    pub fn mode_gate<P: ProfileSource, R: PolicyProvider>(
        self,
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        station: &mlme::Station,
        route: Route,
        evidence: ModeEvidence<'_>,
        now_ms: u64,
    ) -> Result<ModeGate> {
        let grant = self.validate(registry, rf, station, route, now_ms)?;
        if !evidence.siblings.valid() || !evidence.capacity.valid() {
            return Err(Error::INVALID);
        }
        if grant.request.channel.width() == rf::Width::Legacy20 {
            return Err(Error::UNSUPPORTED);
        }
        let source = route.source();
        let request = station.request(source.connection).ok_or(Error::STALE)?;
        let link = request.target.link(source.id).ok_or(Error::STALE)?;
        let binding = Binding {
            scope: Scope {
                device: evidence.device,
                radio: grant.context.id.radio(),
                interface: Some(source.connection.interface()),
                link: Some(source.lifetime),
                peer: Some(request.peer_lifetime),
            },
            channel: grant.context.id.serial(),
        };
        let resident = residency(binding, route.link(), link, evidence.multi_link)?;
        let awake = evidence
            .wake
            .is_some_and(|wake| wake.scope.is_none_or(|scope| scope == binding.scope));
        let admitted = station.admission(source) != mlme::Admission::Closed
            && resident
            && awake
            && evidence.service_preserved;
        let capacity = Demand {
            width: evidence
                .capacity
                .width
                .min(width(grant.context.channel.width())),
            ..evidence.capacity
        };
        Ok(ModeGate {
            context: Context {
                binding,
                admission: if admitted {
                    Admission::Awake
                } else {
                    Admission::Blocked
                },
                siblings: evidence.siblings,
                capacity,
                link_width: width(grant.request.channel.width()),
                managed: evidence.managed,
            },
            addresses: smps::Addresses {
                local: link.local.bytes(),
                peer: link.peer.bytes(),
                bssid: link.peer.bytes(),
            },
            route,
        })
    }
}

impl ModeGate {
    /// The actual qualified local context; retain the binding on each work ticket.
    #[must_use = "revalidate the context at actual publication"]
    pub const fn context(self) -> Context {
        self.context
    }

    /// Original link addresses from the live MLME association.
    #[must_use = "bind mode notifications to actual management addresses"]
    pub const fn addresses(self) -> smps::Addresses {
        self.addresses
    }

    /// Initialize the operating mode inside the existing peer/link record.
    /// The provided initial modes are the acknowledged values, not maxima.
    /// # Errors
    /// Foreign initial binding/address/role, unavailable resources or invalid
    /// capability geometry.
    pub fn initialize(self, initial: smps::Initial) -> Result<Authority> {
        if initial.binding != self.context.binding
            || initial.addresses != self.addresses
            || initial.role != smps::Role::Station
        {
            return Err(Error::STALE);
        }
        if self.context.admission != Admission::Awake
            || initial.local.width > self.context.link_width
            || !self.context.capacity.covers(
                initial
                    .chains
                    .demand(initial.local)
                    .join(self.context.siblings),
            )
        {
            return Err(Error::BUSY);
        }
        Authority::new(initial).map_err(|_| Error::INVALID)
    }

    fn mapped(
        self,
        eligibility: Option<&Eligibility>,
    ) -> Result<Option<wireless_mac80211::tid_link::Revision>> {
        let tid = match self.route.traffic() {
            Traffic::Data(tid) | Traffic::ControlPort(Some(tid)) => Some(tid.get()),
            _ => None,
        };
        let (Some(link), Some(tid)) = (self.route.link(), tid) else {
            return if eligibility.is_none() {
                Ok(None)
            } else {
                Err(Error::INVALID)
            };
        };
        let mapping = eligibility.ok_or(Error::BUSY)?;
        if Some(mapping.revision().association()) != self.context.binding.scope.peer
            || mapping.incarnation(link) != self.context.binding.scope.link
            || mapping.direction() != Direction::Uplink
            || mapping.tid() != tid
        {
            return Err(Error::STALE);
        }
        if mapping.resident() & (1 << link) == 0 {
            return Err(Error::BUSY);
        }
        Ok(Some(mapping.revision()))
    }

    /// Obtain the actual constraint snapshot for the existing unpublished
    /// scheduler head. Use fresh directional TTLM eligibility for MLO `QoS`.
    /// # Errors
    /// Stale mode/TTLM scope, unavailable link or unsupported state.
    pub fn selection(
        self,
        authority: &Authority,
        tx_nss: Streams,
        eligibility: Option<&Eligibility>,
    ) -> Result<ModeSelection> {
        let mapping = self.mapped(eligibility)?;
        let mode = authority
            .selection(self.context, tx_nss)
            .map_err(mode_error)?;
        Ok(ModeSelection { mode, mapping })
    }

    /// Before physical publication, check the exact staged constraint
    /// against a freshly rebuilt mode gate. Then arm the existing MAC/RF
    /// packet owner under the same platform serialization.
    /// # Errors
    /// Stale mode/TTLM generation or unavailable live admission.
    pub fn validate(
        self,
        authority: &Authority,
        selected: ModeSelection,
        tx_nss: Streams,
        eligibility: Option<&Eligibility>,
    ) -> Result<()> {
        if self.selection(authority, tx_nss, eligibility)? != selected {
            return Err(Error::STALE);
        }
        Ok(())
    }
}

const fn mode_error(error: smps::Error) -> Error {
    match error {
        smps::Error::Stale => Error::STALE,
        smps::Error::Unsupported => Error::UNSUPPORTED,
        smps::Error::Closed => Error::NOT_CONNECTED,
        smps::Error::Busy | smps::Error::Blocked | smps::Error::Timeout => Error::BUSY,
        smps::Error::Invalid | smps::Error::Clock | smps::Error::Exhausted => Error::INVALID,
    }
}
