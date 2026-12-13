// SPDX-License-Identifier: GPL-2.0-only
//! The exact inventory and RF grant behind a native station TX route.
//!
//! The caller holds serialization across the inventory, RF authority,
//! MLME, keys, scheduler and physical producer update. A copied channel
//! grant or a numeric radio/link index is never sufficient authorization.

mod gate;
mod mode;
pub use gate::{Gate, Rejected, TxLink};
pub use mode::{ModeEvidence, ModeGate, ModeSelection, MultiLink, Wake};
use wireless_mac80211::runtime::tx::key::KeyAuthority;

use core::ops::DerefMut;
use wireless_mac80211::{
    mlme,
    runtime::tx::{self as mac, Peer, Radio, Reservation, Route},
    tx_scheduler::{OwnerSlot, PacketSlot, QueueSlot},
};

use crate::{
    dispatch::{Error, Result},
    inventory::{
        Activation, ChannelUse, FrequencyRange, LinkId, LinkNumber, ProfileSource, Registry,
    },
    regulatory::{self as rf, Grant, PolicyProvider, SpectralRange},
};

/// Project actual physical tuning geometry into the inventory capacity
/// accounting domain. Logical producer bandwidth may be narrower.
#[must_use = "retain the qualified physical context in inventory"]
pub fn channel_use(grant: &Grant) -> ChannelUse {
    let (first, second) = grant.context.channel.segments();
    let (radar_width, radar_region) =
        grant.radar_requirement().map_or((0, 0), |(width, region)| {
            (1 << width as u8, 1 << region as u8)
        });
    let range = |r: SpectralRange| FrequencyRange {
        low: r.low,
        high: r.high,
    };
    ChannelUse {
        context: grant.context.id.serial(),
        first: range(first),
        second: second.map(range),
        radar_width,
        radar_region,
    }
}

/// Map native MAC admission and accounting errors to the Linux ABI.
#[must_use = "propagate the original scheduler or MLME failure"]
pub const fn mac_error(error: mac::Error) -> Error {
    match error {
        mac::Error::Stale => Error::STALE,
        mac::Error::PublicationChanged => Error::AGAIN,
        mac::Error::Admission => Error::NOT_CONNECTED,
        mac::Error::Protocol => Error::PROTOCOL,
        mac::Error::Protection => Error::PERMISSION,
        mac::Error::Queue(wireless_mac80211::tx_scheduler::Error::Full) => Error::NO_SPACE,
        mac::Error::Queue(_) | mac::Error::Ba(_) => Error::BUSY,
        mac::Error::Mlme(_) => Error::INVALID,
    }
}

const fn rf_error(error: rf::Error) -> Error {
    match error {
        rf::Error::Stale => Error::STALE,
        rf::Error::Busy | rf::Error::Dfs => Error::BUSY,
        rf::Error::Capacity => Error::NO_SPACE,
        rf::Error::Prohibited | rf::Error::Evidence => Error::PERMISSION,
        rf::Error::Policy | rf::Error::Geometry | rf::Error::Time => Error::INVALID,
    }
}

/// Exact live station RF route. This is a retained binding, not a proof of
/// current transmit permission; revalidate before enqueue and publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkBinding {
    activation: Activation,
    link: LinkId,
    source: mlme::RxLink,
    context: rf::ContextId,
    grant: rf::Ticket,
}

impl LinkBinding {
    /// Bind an exact allocated link to its original client grant and MLME.
    ///
    /// # Errors
    /// Foreign or stale inventory/MLME/RF identity, non-client grant,
    /// mismatched peer/channel/physical radio, or unavailable RF authority.
    pub fn new<P: ProfileSource, R: PolicyProvider>(
        registry: &Registry<'_, P>,
        rf: &mut rf::Owner<'_, R>,
        station: &mlme::Station,
        route: Route,
        inventory: (Activation, LinkId),
        grant: rf::Ticket,
        now_ms: u64,
    ) -> Result<Self> {
        let (activation, link) = inventory;
        let live = rf.validate(grant, true, now_ms).map_err(rf_error)?;
        let binding = Self {
            activation,
            link,
            source: route.source(),
            context: live.context.id,
            grant,
        };
        binding.check(registry, station, route, live)?;
        Ok(binding)
    }

    /// Original inventory link incarnation.
    #[must_use = "use the original inventory link"]
    pub const fn link(self) -> LinkId {
        self.link
    }

    /// Original station activation.
    #[must_use = "use the original interface activation"]
    pub const fn activation(self) -> Activation {
        self.activation
    }

    /// Original physical tuning context, independent of grant renewal.
    #[must_use = "Resolve the original physical tuning context rather than a renewed grant"]
    pub const fn context(self) -> rf::ContextId {
        self.context
    }

    /// Exact RF producer ticket for drainage or revalidation.
    #[must_use = "retain the original RF producer until drained"]
    pub const fn grant(self) -> rf::Ticket {
        self.grant
    }

    fn check<P: ProfileSource>(
        self,
        registry: &Registry<'_, P>,
        station: &mlme::Station,
        route: Route,
        grant: &Grant,
    ) -> Result<()> {
        let source = route.source();
        let interface = self.activation.interface();
        let number = route.link().map_or(LinkNumber::Legacy, LinkNumber::Mld);
        if self.source != source
            || self.link.interface() != interface
            || self.link.number() != number
            || self.link.lifetime() != source.lifetime
            || source.connection.interface() != interface.wire()
            || station.current() != Some(source.connection)
            || registry.running(interface)? != self.activation
            || grant.context.id != self.context
            || grant.ticket != self.grant
        {
            return Err(Error::STALE);
        }
        let spec = registry.live_link(self.link)?;
        let request = station.request(source.connection).ok_or(Error::STALE)?;
        let link = request.target.link(source.id).ok_or(Error::STALE)?;
        if link.lifetime != source.lifetime
            || spec.address != link.local.bytes()
            || spec.radio != grant.context.id.radio()
            || spec.channel != Some(channel_use(grant))
            || grant.request.channel.primary() != link.channel
        {
            return Err(Error::STALE);
        }
        let rf::Operation::Client(network) = grant.request.operation else {
            return Err(Error::PERMISSION);
        };
        if network.evidence().bssid != link.peer.bytes() {
            return Err(Error::PERMISSION);
        }
        Ok(())
    }

    /// Revalidate the exact live grant, not merely its previously copied
    /// geometry or regulatory constraints. Returns current qualified limits.
    ///
    /// # Errors
    /// Stale or incompatible identity, expired/revoked RF authority, or
    /// missing live network permission.
    pub fn validate<'a, P: ProfileSource, R: PolicyProvider>(
        self,
        registry: &Registry<'_, P>,
        rf: &'a mut rf::Owner<'_, R>,
        station: &mlme::Station,
        route: Route,
        now_ms: u64,
    ) -> Result<&'a Grant> {
        let grant = rf.validate(self.grant, true, now_ms).map_err(rf_error)?;
        self.check(registry, station, route, grant)?;
        Ok(grant)
    }

    /// Prepare physical metadata only after both the native MAC gate and
    /// the exact RF/inventory owner validate. Actual power/geometry must be
    /// programmed from the returned grant.
    ///
    /// # Errors
    /// Stale or unauthorized RF, inventory, MLME, key or scheduler receipt.
    pub fn prepare<P, O, Q, S, K: KeyAuthority, I: ProfileSource, R: PolicyProvider>(
        self,
        registry: &Registry<'_, I>,
        rf: &mut rf::Owner<'_, R>,
        radio: &Radio<P, O, Q, S>,
        station: (&Peer<K>, &mlme::Station),
        reservation: Reservation,
        now_ms: u64,
    ) -> Result<Publication>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        S: DerefMut<Target = [PacketSlot<mac::Packet<P>>]>,
    {
        let (peer, station) = station;
        let grant = self.validate(registry, rf, station, reservation.route(), now_ms)?;
        let publication = radio
            .prepare(peer, station, reservation)
            .map_err(mac_error)?;
        let source = reservation.route().source();
        let link = station
            .request(source.connection)
            .and_then(|request| request.target.link(source.id))
            .ok_or(Error::STALE)?;
        Ok(Publication {
            binding: self,
            peer: peer.lifetime(),
            link,
            grant: *grant,
            mac: publication,
        })
    }
}

/// Immutable staged physical owner metadata. A changed grant or key epoch
/// requires definite rollback and a newly prepared publication attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain the original RF and MAC owner through terminal retirement"]
pub struct Publication {
    binding: LinkBinding,
    peer: core::num::NonZeroU64,
    link: mlme::topology::Link,
    grant: Grant,
    mac: mac::Publication,
}

impl Publication {
    /// Actual original shared peer incarnation, also used to reserve native
    /// firmware stations and key scopes.
    #[must_use = "bind the physical station to the original shared peer"]
    pub const fn peer_lifetime(self) -> core::num::NonZeroU64 {
        self.peer
    }

    /// Exact allocated local/peer link, including on-air addresses.
    #[must_use = "match the physical link to the original shared topology"]
    pub const fn link(self) -> mlme::topology::Link {
        self.link
    }

    /// Actual selected RF geometry, power and original grant identity.
    #[must_use = "program the actual qualified RF constraints"]
    pub const fn grant(self) -> Grant {
        self.grant
    }

    /// Required exact key programming and encryption mode.
    #[must_use = "apply the qualified original key policy"]
    pub const fn protection(self) -> mac::Protection {
        self.mac.protection()
    }

    /// Exclusive sequence assignment for the original physical emission set.
    #[must_use = "program the qualified sequence source"]
    pub const fn sequence(self) -> mac::SequenceAssignment {
        self.mac.sequence()
    }

    /// Original station/queue route.
    #[must_use = "route physical ownership to the original connection"]
    pub const fn route(self) -> Route {
        self.mac.route()
    }

    /// Original MAC receipt for definite rollback or terminal retirement.
    #[must_use = "discharge the original physical owner exactly once"]
    pub const fn mac(self) -> mac::Publication {
        self.mac
    }
}

/// Revalidate and arm every original packet in one physical batch.
///
/// No
/// descriptor may become visible until this call succeeds, under the same
/// serialization as the actual producer update. The resolver returns the
/// actual native station and pairwise key owner (not a permission flag).
///
/// # Errors
/// Any stale or invalid RF, inventory, MLME, security or scheduler owner.
/// The entire batch remains unarmed on failure.
pub fn arm_batch<'a, P, O, Q, S, K: KeyAuthority + 'a, I: ProfileSource, R: PolicyProvider, T>(
    registry: &Registry<'_, I>,
    rf: &mut rf::Owner<'_, R>,
    radio: &mut Radio<P, O, Q, S>,
    items: &[T],
    publication_of: impl Fn(&T) -> &Publication,
    now_ms: u64,
    mut resolve: impl FnMut(Route) -> Result<(&'a Peer<K>, &'a mlme::Station)>,
) -> Result<()>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<mac::Packet<P>>]>,
{
    // Preserve the original ABI reason from the RF/inventory resolver.
    // The MAC arm operation validates the returned actual owners itself.
    let mut failure = None;
    radio
        .arm_batch(
            items,
            |item| publication_of(item).mac,
            |item| {
                let p = publication_of(item);
                let checked = (|| {
                    let (peer, station) = resolve(p.route())?;
                    let grant = p
                        .binding
                        .validate(registry, rf, station, p.route(), now_ms)?;
                    let source = p.route().source();
                    let link = station
                        .request(source.connection)
                        .and_then(|request| request.target.link(source.id));
                    if !grant.extends(&p.grant) || peer.lifetime() != p.peer || link != Some(p.link)
                    {
                        return Err(Error::STALE);
                    }
                    Ok((peer, station))
                })();
                checked.map_err(|error| {
                    failure = Some(error);
                    mac::Error::Stale
                })
            },
        )
        .map_err(|error| failure.unwrap_or_else(|| mac_error(error)))
}
