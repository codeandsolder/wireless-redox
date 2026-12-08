// SPDX-License-Identifier: GPL-2.0-only
//! Connection ownership on the original scan BSS database and station MLME.
//! The physical management service qualifies topology and authentication,
//! executes the returned effects outside Core, and joins the exact drain.
//! No second BSS database or MLME station is allocated here.

use super::{DResult, Device};
use crate::{
    genl::RequestBuffer,
    mt7925_device::PeerPreparation,
    mt7925_driver::{Frontend, Port},
    mt7925_mac::PacketStorage,
    mt7925_netdev::scheduled::{self, Account, Pending, Proofs, terminal},
    mt7925_runtime_control::{ba, ingress::Routed},
    production_core::Core,
    production_station::PortRequest,
    streaming::CpuPacket,
};
use core::num::NonZeroU16;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, bss},
    inventory::{InterfaceId, ProfileSource, Registry, WiphyId},
    runtime::connection::{
        AssociationTx, AuthenticationTx, Connection, Decode, DriverCompletion,
        ManagementProtection, Released, Request, Retired, Selection, Superseded,
    },
};
use wireless_mac80211::mlme::{ConnectionId, Effect, Ticket, topology::Target, wire};
use wireless_mt7925::mac_tx;

pub(crate) type Original = Request<RequestBuffer>;
pub(crate) type RetiredConnection = Retired<RequestBuffer>;
pub(crate) type ReleasedConnection = Released<RequestBuffer>;

fn advance_error(error: crate::mt7925_device::Failure) -> dispatch::Error {
    match error {
        crate::mt7925_device::Failure::Kernel(error)
        | crate::mt7925_device::Failure::Station(crate::mt7925_station::Failure::Kernel(error))
        | crate::mt7925_device::Failure::Association(crate::mt7925_association::Failure::Kernel(
            error,
        )) => dispatch::Error::platform(error.to_errno()),
        other => {
            pr_warn!("mt7925 association state programming: {:?}\n", other);
            dispatch::Error::PROTOCOL
        }
    }
}

impl<P, I, F, G, S> Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// Resolve the original BSS's observed timing and the exact shared
    /// topology before handing a private physical preparation to Port.
    #[inline(never)]
    fn peer_preparation(
        &mut self,
        registry: &Registry<'_, I>,
        id: InterfaceId,
        ticket: Ticket,
        grant: wireless_cfg80211::regulatory::Ticket,
        permit: wireless_mt7925::regulatory::Permit,
        now: u64,
    ) -> DResult<PeerPreparation> {
        let route = self
            .data
            .preparation(registry, id, ticket, grant, permit, now)?;
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let view = cache.view(route.bss, now).ok_or(dispatch::Error::STALE)?;
        if !view.held
            || view.preferred.bssid != route.link.peer.bytes()
            || Some(view.metadata.frequency_khz) != route.link.channel.frequency_khz()
        {
            return Err(dispatch::Error::STALE);
        }
        let initial =
            Self::peer_configuration(self.profile.hardware(), &view, permit, view.preferred.ies)?;
        Ok(PeerPreparation {
            interface: route.interface,
            peer: route.peer,
            number: route.number,
            lifetime: route.link.lifetime,
            local: route.link.local.bytes(),
            protocol: route.protocol,
            initial,
        })
    }

    #[inline(never)]
    fn peer_configuration(
        hardware: wireless_mt7925::profile::Profile,
        view: &bss::View<'_>,
        permit: wireless_mt7925::regulatory::Permit,
        ies: &[u8],
    ) -> DResult<wireless_mt7925::control::InitialPeer> {
        use wireless_ieee80211::element::{ElementId, Elements};
        // A probe response need not contain a TIM. Do not invent a
        // DTIM period: zero is the firmware's unknown preassociation value.
        let mut dtim = None;
        if let Some(beacon) = view.beacon {
            for element in Elements::new(beacon.ies) {
                let element = element.map_err(|_| dispatch::Error::PROTOCOL)?;
                if element.id == ElementId::Standard(5) {
                    let bytes = element.payload;
                    if bytes.len() < 4 || bytes[1] == 0 || bytes[0] >= bytes[1] || dtim.is_some() {
                        return Err(dispatch::Error::PROTOCOL);
                    }
                    dtim = Some(bytes[1]);
                }
            }
        }
        let band = hardware
            .bands()
            .find(|band| band.band() == permit.channel().control.band)
            .ok_or(dispatch::Error::UNSUPPORTED)?;
        let phy = wireless_mt7925::control::InitialPhy::from_bss(band, ies)
            .map_err(|_| dispatch::Error::PROTOCOL)?;
        Ok(wireless_mt7925::control::InitialPeer {
            address: view.preferred.bssid,
            interval: view.interval_tu,
            dtim: dtim.unwrap_or(0),
            channel: permit.channel(),
            phy,
        })
    }

    /// Resolve the admitted association response against the still-held
    /// BSS and boot hardware profile. The original MLME binding selects
    /// both the physical link and the association result.
    #[inline(never)]
    fn association_configuration(
        &mut self,
        id: InterfaceId,
        routed: &Routed,
        permit: wireless_mt7925::regulatory::Permit,
        association: wireless_mac80211::mlme::topology::Association,
        now: u64,
    ) -> DResult<wireless_mt7925::control::InitialPeer> {
        let route = routed.route();
        let owner = self.data.station_mut(id)?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let rx = route.binding.rx();
        let original = owner
            .native
            .request(rx.connection)
            .ok_or(dispatch::Error::STALE)?;
        if route.interface != id
            || rx.connection != connection.binding().id()
            || rx.id != original.target.primary()
        {
            return Err(dispatch::Error::STALE);
        }
        let bss_id = connection.binding().bss();
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let view = cache.view(bss_id, now).ok_or(dispatch::Error::STALE)?;
        let link = route.binding.source().link();
        if !view.held
            || view.preferred.bssid != link.addresses.peer
            || Some(view.metadata.frequency_khz) != permit.channel().control.frequency_khz()
        {
            return Err(dispatch::Error::STALE);
        }
        routed
            .with_frame(|_, body| {
                let response =
                    wire::AssocResponse::parse(body).map_err(|_| dispatch::Error::PROTOCOL)?;
                if response.status != 0
                    || response.aid != association.aid
                    || response.capability != association.capability
                {
                    return Err(dispatch::Error::STALE);
                }
                Self::peer_configuration(self.profile.hardware(), &view, permit, response.ies)
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Borrow the original Port/Core/terminal path without retaining a
    /// borrow into the frontend. The management worker calls submit only
    /// outside Core and retains its private CPU frame on admission failure.
    pub(crate) fn management_transport(
        &self,
        id: InterfaceId,
    ) -> DResult<ManagementTransport<P, I, F, G, S>> {
        let binding = self.binding.as_ref().ok_or(dispatch::Error::STALE)?;
        if binding.pump.wiphy() != id.wiphy() || self.retired {
            return Err(dispatch::Error::STALE);
        }
        Ok(ManagementTransport {
            core: binding.core.clone(),
            project: binding.project,
            port: self.port.clone(),
            terminal: binding.pump.terminal(),
            wiphy: id.wiphy(),
            interface: id,
        })
    }

    pub(crate) fn next_management_effect(&self) -> Option<InterfaceId> {
        self.data.next_management_effect()
    }

    pub(crate) fn take_management_effect(&mut self, id: InterfaceId) -> DResult<Option<Effect>> {
        self.data.take_management_effect(id)
    }

    fn with_authentication_tx<R>(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        consume: impl FnOnce(AuthenticationTx<'_>) -> DResult<R>,
    ) -> DResult<R> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        consume(connection.authentication_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?)
    }

    #[inline(never)]
    fn encode_association(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        qualified: wire::AssocRequest<'_>,
        output: &mut [u8],
    ) -> DResult<usize> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        connection.management_peer(&owner.native)?;
        let plan = connection.association_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?;
        Ok(plan.write(qualified, output)?.len())
    }

    /// Borrow the original association request and its held BSS under
    /// Core, so the actual PHY negotiation owner can build the complete IEs.
    #[inline(never)]
    pub(crate) fn with_association_tx<R>(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        now: u64,
        consume: impl FnOnce(AssociationTx<'_>, bss::View<'_>) -> DResult<R>,
    ) -> DResult<R> {
        let owner = self.data.station_mut(id)?;
        let (cache, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let bss = cache
            .view(connection.binding().bss(), now)
            .ok_or(dispatch::Error::STALE)?;
        let plan = connection.association_tx(
            &owner.native,
            ticket,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
        )?;
        consume(plan, bss)
    }

    /// Select only from this device's actual scan cache, using the
    /// retained original request and the physical qualification predicate.
    /// The caller retains the hold until begin succeeds or releases it.
    pub(crate) fn select_bss(
        &mut self,
        request: &Original,
        now: u64,
        eligible: impl Fn(&bss::View<'_>) -> bool,
    ) -> DResult<bss::Hold> {
        let scan = self.scan.as_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (cache, index) = scan.connection_resources();
        request.select_bss(
            cache,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
            now,
            eligible,
        )
    }

    /// Inspect the exact held advertisement for physical qualification.
    /// Borrowed information never leaves the original Core lock.
    pub(crate) fn with_bss<R>(
        &mut self,
        hold: &bss::Hold,
        now: u64,
        consume: impl FnOnce(bss::View<'_>) -> DResult<R>,
    ) -> DResult<R> {
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        consume(cache.view(hold.id(), now).ok_or(dispatch::Error::STALE)?)
    }

    /// Release a rejected private selection, retaining the exact original
    /// hold on failure. No physical work was accepted by this operation.
    pub(crate) fn release_bss(&mut self, hold: &mut Option<bss::Hold>) -> DResult<()> {
        let (cache, _) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let original = hold.take().ok_or(dispatch::Error::STALE)?;
        match cache.release(original) {
            Ok(()) => Ok(()),
            Err((error, original)) => {
                *hold = Some(original);
                Err(error)
            }
        }
    }

    /// Install the original connection request and qualified BSS hold
    /// together in the existing station. Failure leaves both in the
    /// caller's slots, including the original secure request buffer.
    #[inline(never)]
    pub(crate) fn begin_connection(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        selected: &mut Selection,
        now: u64,
    ) -> DResult<Effect> {
        let target = request.as_ref().ok_or(dispatch::Error::INVALID)?.target();
        let owner = self.data.station_mut(target.id())?;
        if owner.connection.is_some() {
            return Err(dispatch::Error::BUSY);
        }
        let (cache, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let (connection, effect) = Connection::begin(
            registry,
            cache,
            &mut owner.native,
            request,
            selected,
            &mut Decode {
                limits: self.configuration.limits,
                index,
            },
            now,
        )?;
        owner.connection = Some(connection);
        self.data.wake_deadline();
        Ok(effect)
    }

    /// Join actual physical completion and arm any returned retry against
    /// the original request owner. No hardware wait under Core.
    #[inline(never)]
    pub(crate) fn complete_connection(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        completion: DriverCompletion,
        now: u64,
    ) -> DResult<Effect> {
        let owner = self.data.station_mut(id)?;
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .complete_driver(&mut owner.native, ticket, completion, now);
        if let Ok(effect) = result {
            owner.observe_effect(effect);
        }
        self.data.wake_deadline();
        result
    }

    /// The exact deadline of the original connection, rather than a second
    /// independent timeout or polling state.
    pub(crate) fn connection_deadline(
        &mut self,
        id: InterfaceId,
    ) -> DResult<Option<(Ticket, u64)>> {
        let owner = self.data.station_mut(id)?;
        let connection = owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        Ok(owner
            .native
            .deadline()
            .filter(|(ticket, _)| ticket.connection() == connection.binding().id()))
    }

    pub(crate) fn expire_connection(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        now: u64,
    ) -> DResult<Effect> {
        let owner = self.data.station_mut(id)?;
        let Some(connection) = &mut owner.connection else {
            return Ok(Effect::NONE);
        };
        let result = connection.expire(&mut owner.native, ticket, now);
        if let Ok(effect) = result {
            owner.observe_effect(effect);
        }
        self.data.wake_deadline();
        result
    }

    /// Initial userspace split authentication is derived from the exact
    /// original accepted buffer after native preparation, not re-dispatch.
    #[inline(never)]
    pub(crate) fn initial_authentication(
        &mut self,
        registry: &Registry<'_, I>,
        id: InterfaceId,
        now: u64,
    ) -> DResult<Effect> {
        let owner = self.data.station_mut(id)?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .initial_authentication(
                registry,
                &mut owner.native,
                &mut Decode {
                    limits: self.configuration.limits,
                    index,
                },
                now,
            );
        self.data.wake_deadline();
        result
    }

    /// Join a split transmission to its original request while holding the
    /// actual producer gate, immediately before native visibility.
    pub(crate) fn arm_authentication(
        &mut self,
        id: InterfaceId,
        exchange: Ticket,
        transmission: Ticket,
    ) -> DResult<()> {
        let owner = self.data.station_mut(id)?;
        owner
            .connection
            .as_ref()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .arm_authentication(&mut owner.native, exchange, transmission)
    }

    /// Continue the exact split authentication, retaining the previous
    /// frame/request receipt for outside-Core join before destruction.
    #[inline(never)]
    pub(crate) fn continue_authentication(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        now: u64,
    ) -> DResult<(Effect, Superseded<RequestBuffer>)> {
        let target = request.as_ref().ok_or(dispatch::Error::INVALID)?.target();
        let owner = self.data.station_mut(target.id())?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .continue_authentication(
                registry,
                &mut owner.native,
                request,
                &mut Decode {
                    limits: self.configuration.limits,
                    index,
                },
                now,
            );
        self.data.wake_deadline();
        result
    }

    /// The association uses the original authenticated BSS and connection.
    /// It must not select a second cache record or allocate a second SME.
    #[inline(never)]
    pub(crate) fn associate(
        &mut self,
        registry: &Registry<'_, I>,
        request: &mut Option<Original>,
        topology: &Target,
        now: u64,
    ) -> DResult<Effect> {
        let target = request.as_ref().ok_or(dispatch::Error::INVALID)?.target();
        let owner = self.data.station_mut(target.id())?;
        let (_, index) = self
            .scan
            .as_mut()
            .ok_or(dispatch::Error::NO_DEVICE)?
            .connection_resources();
        let result = owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .associate(
                registry,
                &mut owner.native,
                request,
                topology,
                &mut Decode {
                    limits: self.configuration.limits,
                    index,
                },
                now,
            );
        self.data.wake_deadline();
        result
    }

    /// # Safety
    /// The caller has joined the exact physical connection's management,
    /// firmware, RF and pending request producers. Shared station state
    /// checks its own packet/key/link and status retirement before joining.
    pub(crate) unsafe fn connection_drained(
        &mut self,
        id: InterfaceId,
        ticket: Ticket,
        now: u64,
    ) -> DResult<RetiredConnection> {
        // SAFETY: the caller supplies the original physical fence.
        unsafe { self.data.connection_drained(id, ticket, now) }
    }

    /// Release the original held BSS after native drain. The returned
    /// effect and secure request allocations are consumed outside Core.
    /// A foreign or unavailable cache leaves the entire receipt owned.
    pub(crate) fn release_connection(
        &mut self,
        retired: &mut Option<RetiredConnection>,
    ) -> DResult<ReleasedConnection> {
        let scan = self.scan.as_mut().ok_or(dispatch::Error::NO_DEVICE)?;
        let (cache, _) = scan.connection_resources();
        Retired::release_bss(retired, cache)
    }
}

/// Original private CPU frame constructed from the retained connection.
/// No caller may substitute an arbitrary byte buffer at physical admission.
#[must_use = "retain the original frame until submitted or canceled"]
pub(crate) struct PreparedManagement {
    ticket: Ticket,
    packet: CpuPacket,
}

enum ManagementRequest<'a> {
    Mlme {
        ticket: Ticket,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
    },
    Ba(&'a ba::ActionTx),
}

/// Sleepable physical management TX entry into the same queue, token and
/// status services as scheduled data. The Port serializes the isolated
/// one-packet batch against the regular data pump.
pub(crate) struct ManagementTransport<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    core: Core<I, F, G>,
    project: fn(&mut F) -> DResult<&mut Device<P, I, F, G, S>>,
    port: Arc<Port<P>>,
    terminal: Arc<terminal::Deferred<S>>,
    wiphy: WiphyId,
    interface: InterfaceId,
}

impl<P, I, F, G, S> ManagementTransport<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
    /// Mint the original native peer owner before accepting a topology.
    /// The caller retains the identity through selection or returns it
    /// with retire_unstarted_peer if selection fails.
    pub(crate) fn reserve_peer_identity(&self) -> DResult<core::num::NonZeroU64> {
        self.port
            .with_live(|live| {
                let origin = self.core.live(self.wiphy, |frontend, registry| {
                    registry.running(self.interface)?;
                    let owner = (self.project)(frontend)?.data.station_mut(self.interface)?;
                    if owner.native.current().is_some() {
                        return Err(dispatch::Error::BUSY);
                    }
                    Ok(owner.physical())
                })??;
                live.association
                    .reserve_peer(origin)
                    .map_err(|error| advance_error(error.into()))
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Retire the unused original identity; the physical owner itself
    /// checks that no WCID, group table or outstanding key lease exists.
    pub(crate) fn retire_unstarted_peer(&self, peer: core::num::NonZeroU64) -> DResult<()> {
        self.port
            .with_live(|live| {
                let origin = self.core.live(self.wiphy, |frontend, _| {
                    let owner = (self.project)(frontend)?.data.station_mut(self.interface)?;
                    if owner
                        .native
                        .current()
                        .and_then(|id| owner.native.request(id))
                        .is_some_and(|request| request.peer_lifetime == peer)
                    {
                        return Err(dispatch::Error::BUSY);
                    }
                    Ok(owner.physical())
                })??;
                live.association
                    .retire_peer(origin, peer)
                    .map_err(|error| advance_error(error.into()))
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Execute the exact original MLME Prepare. The actual held BSS,
    /// shared RF context and native permit are qualified before the
    /// physical station is reserved. Join the original management source
    /// before allowing the first authentication frame to be transmitted.
    #[inline(never)]
    pub(crate) fn prepare_peer(
        &self,
        ticket: Ticket,
        grant: wireless_cfg80211::regulatory::Ticket,
        permit: wireless_mt7925::regulatory::Permit,
    ) -> DResult<Effect> {
        self.port
            .with_live(|mut live| {
                let config = self.core.live(self.wiphy, |frontend, registry| {
                    (self.project)(frontend)?.peer_preparation(
                        registry,
                        self.interface,
                        ticket,
                        grant,
                        permit,
                        crate::mt7925::monotonic_ms(),
                    )
                })??;
                let source = live.prepare_peer(&config, permit).map_err(advance_error)?;
                let joined = self
                    .core
                    .live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend)?;
                        // Check the original ticket and current RF evidence again
                        // after the MCU acknowledgement, before publishing its source.
                        let current = device.data.preparation(
                            registry,
                            self.interface,
                            ticket,
                            grant,
                            permit,
                            crate::mt7925::monotonic_ms(),
                        )?;
                        if current.interface != config.interface
                            || current.peer != config.peer
                            || current.number != config.number
                            || current.link.lifetime != config.lifetime
                            || current.link.local.bytes() != config.local
                            || current.link.peer.bytes() != config.initial.address
                            || current.protocol != config.protocol
                        {
                            return Err(dispatch::Error::STALE);
                        }
                        device
                            .data
                            .bind_management(registry, self.interface, source)?;
                        device.complete_connection(
                            self.interface,
                            ticket,
                            DriverCompletion::Prepared(true),
                            crate::mt7925::monotonic_ms(),
                        )
                    })
                    .and_then(|result| result);
                if joined.is_err() {
                    live.interface_fault(kernel::error::code::EIO);
                }
                joined
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    #[inline(never)]
    fn driver_route(
        &self,
        live: &crate::mt7925_driver::Live<'_, P>,
        ticket: Ticket,
        number: Option<u8>,
    ) -> DResult<(
        wireless_mac80211::mlme::Work,
        wireless_mt7925::management_rx::Source,
        wireless_mt7925::control::PeerProgram,
    )> {
        let (work, binding) = self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?
                .data
                .driver_binding(registry, self.interface, ticket, number)
        })??;
        let source = binding.source();
        let link = source.link();
        if live.association.management_source(link) != Some(source) {
            return Err(dispatch::Error::STALE);
        }
        let program = live.stations.encode(|registry| {
            let record = registry
                .record(link.station)
                .map_err(|_| dispatch::Error::STALE)?;
            let program = record.peer_program().ok_or(dispatch::Error::STALE)?;
            if program.address != link.addresses.peer {
                return Err(dispatch::Error::STALE);
            }
            Ok(program)
        })?;
        Ok((work, source, program))
    }

    /// Execute MarkAuthenticated against the original live management
    /// WCID, then join the real firmware acknowledgement to that exact
    /// shared ticket. A retry of a completed physical step is idempotent.
    #[inline(never)]
    pub(crate) fn mark_authenticated(&self, ticket: Ticket) -> DResult<Effect> {
        use wireless_mac80211::mlme::Work;
        use wireless_mt7925::control::{self, StationState};
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        self.port
            .with_live(|mut live| {
                let (work, source, program) = self.driver_route(&live, ticket, None)?;
                if work != Work::MarkAuthenticated(ticket) {
                    return Err(dispatch::Error::STALE);
                }
                let link = source.link();
                if program.state != StationState::Authenticated {
                    let mut bytes = [0; 64];
                    live.advance_peer(
                        link.station,
                        StationState::Authenticated,
                        None,
                        |registry, target, requests| {
                            let bss = registry
                                .tx_bss_ref(target.interface())?
                                .ok_or(control::Error::Target)?;
                            let mut sta = control::Sta::new(target, bss.selectors, &mut bytes)?;
                            sta.state(StationState::Authenticated, None)?;
                            requests
                                .push(sta.finish()?, GFP_KERNEL)
                                .map_err(|_| control::Error::Storage)
                        },
                    )
                    .map_err(advance_error)?;
                }
                self.core.live(self.wiphy, |frontend, _| {
                    (self.project)(frontend)?.complete_connection(
                        self.interface,
                        ticket,
                        DriverCompletion::Authenticated(true),
                        crate::mt7925::monotonic_ms(),
                    )
                })?
            })
            .map_err(errno)?
    }

    /// Execute the exact admitted association response against its original
    /// authenticated physical peer. Do not accept caller-constructed PHY
    /// or BASIC records. The final Installed acknowledgement remains separate.
    #[inline(never)]
    pub(crate) fn program_association(
        &self,
        routed: &Routed,
        permit: wireless_mt7925::regulatory::Permit,
    ) -> DResult<()> {
        use wireless_mac80211::mlme::Work;
        use wireless_mt7925::control::StationState;
        let Work::InstallAssociation(ticket, accepted) = routed.effect().work else {
            return Err(dispatch::Error::STALE);
        };
        let route = routed.route();
        let number = route.binding.rx().id;
        if route.interface != self.interface
            || accepted.links
                & (1u16
                    .checked_shl(u32::from(number))
                    .ok_or(dispatch::Error::NO_LINK)?)
                == 0
        {
            return Err(dispatch::Error::STALE);
        }
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        self.port
            .with_live(|mut live| {
                let (work, source, program) = self.driver_route(&live, ticket, Some(number))?;
                if work != routed.effect().work || source != route.binding.source() {
                    return Err(dispatch::Error::STALE);
                }
                let aid = accepted.aid.map_or(0, NonZeroU16::get);
                if program.state == StationState::Associated {
                    return if program.aid == aid {
                        Ok(())
                    } else {
                        Err(dispatch::Error::STALE)
                    };
                }
                let config = self.core.live(self.wiphy, |frontend, _| {
                    (self.project)(frontend)?.association_configuration(
                        self.interface,
                        routed,
                        permit,
                        accepted,
                        crate::mt7925::monotonic_ms(),
                    )
                })??;
                let mut buffers = KBox::new([[0u8; 256]; 2], GFP_KERNEL)
                    .map_err(|_| dispatch::Error::NO_MEMORY)?;
                let [bss, sta] = &mut *buffers;
                live.advance_peer(
                    source.link().station,
                    StationState::Associated,
                    Some(permit),
                    |registry, target, requests| {
                        Self::encode_associated_bss(&config, registry, target, bss, requests)?;
                        Self::encode_associated_station(
                            &config, registry, target, aid, sta, requests,
                        )
                    },
                )
                .map_err(advance_error)
            })
            .map_err(errno)?
    }

    #[inline(never)]
    fn encode_associated_bss<'a>(
        config: &wireless_mt7925::control::InitialPeer,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(config.associated_bss(registry, target, bytes)?, GFP_KERNEL)
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    #[inline(never)]
    fn encode_associated_station<'a>(
        config: &wireless_mt7925::control::InitialPeer,
        registry: &wireless_mt7925::station::Registry,
        target: wireless_mt7925::station::Target,
        aid: u16,
        bytes: &'a mut [u8],
        requests: &mut KVVec<wireless_mt7925::control::Request<'a>>,
    ) -> core::result::Result<(), wireless_mt7925::control::Error> {
        requests
            .push(
                config.associated_station(registry, target, aid, bytes)?,
                GFP_KERNEL,
            )
            .map_err(|_| wireless_mt7925::control::Error::Storage)
    }

    /// Apply the host-controlled port to the original associated WCIDs,
    /// then acknowledge the exact MLME work while the producer gate still
    /// excludes concurrent native data capture and doorbell admission.
    #[inline(never)]
    pub(crate) fn join_data_policy(&self, ticket: Ticket) -> DResult<Effect> {
        self.run_data_transition(Ok(ticket))
    }

    #[inline(never)]
    fn run_data_transition(
        &self,
        transition: core::result::Result<Ticket, PortRequest>,
    ) -> DResult<Effect> {
        let mut links =
            KVVec::with_capacity(wireless_mac80211::mlme::topology::LINK_COUNT, GFP_KERNEL)
                .map_err(|_| dispatch::Error::NO_MEMORY)?;
        self.port
            .with_live(|mut live| {
                let mut fault = false;
                let result = live.association.with_producer(|producer| {
                    self.core.live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend)?;
                        let now = crate::mt7925::monotonic_ms();
                        let (ticket, command) = match transition {
                            Ok(ticket) => (ticket, false),
                            Err(request) => {
                                let effect = device.data.request_port(
                                    registry,
                                    self.interface,
                                    request,
                                    now,
                                )?;
                                match effect.work {
                                    wireless_mac80211::mlme::Work::SetPort(ticket, _) => {
                                        (ticket, true)
                                    }
                                    wireless_mac80211::mlme::Work::None
                                        if effect == Effect::NONE =>
                                    {
                                        return Ok(effect);
                                    }
                                    _ => {
                                        fault = true;
                                        return Err(dispatch::Error::PROTOCOL);
                                    }
                                }
                            }
                        };
                        let mut applied = false;
                        let result = (|| {
                            let completion = device.data.data_transition(
                                registry,
                                self.interface,
                                ticket,
                                &mut links,
                                now,
                            )?;
                            let peer = device.data.station_mut(self.interface)?.peer_mut()?;
                            let authorized = links.iter().any(|(_, policy)| {
                                policy.admission == wireless_mac80211::mlme::Admission::Data
                            });
                            if authorized || matches!(completion, DriverCompletion::Installed(true))
                            {
                                producer
                                    .refresh_tx_keys(peer)
                                    .map_err(|error| advance_error(error.into()))?;
                            }
                            if authorized
                                && peer.policy().protected_data
                                && !(0..4).any(|index| {
                                    wireless_mac80211::runtime::tx::key::KeyAuthority::epoch(
                                        peer.keys(),
                                        index,
                                    )
                                    .is_some()
                                })
                            {
                                return Err(dispatch::Error::PERMISSION);
                            }
                            producer
                                .data_policy(&links)
                                .map_err(|error| advance_error(error.into()))?;
                            applied = true;
                            device.complete_connection(self.interface, ticket, completion, now)
                        })();
                        if !command {
                            fault = applied && result.is_err();
                            return result;
                        }
                        // A failed command must not strand an unowned MLME
                        // ticket. Join failure and retain its drain; if the
                        // native gate might still be open, fault the device.
                        let effect = match result {
                            Ok(effect) => effect,
                            Err(error) => {
                                fault = true;
                                let effect = device.complete_connection(
                                    self.interface,
                                    ticket,
                                    DriverCompletion::Port(false),
                                    now,
                                )?;
                                device
                                    .data
                                    .retain_management_effect(self.interface, effect)?;
                                return Err(error);
                            }
                        };
                        if let Err(error) =
                            device.data.retain_management_effect(self.interface, effect)
                        {
                            fault = true;
                            return Err(error);
                        }
                        Ok(Effect::NONE)
                    })?
                });
                if fault {
                    live.interface_fault(kernel::error::code::EIO);
                }
                result
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?
    }

    /// Execute an accepted userspace port command against the same
    /// association, retaining its exact notification or failure effect.
    pub(crate) fn request_port(&self, request: PortRequest) -> DResult<()> {
        self.run_data_transition(Err(request)).map(|_| ())
    }

    /// Encode the actual retained authentication request into its final
    /// CPU skb. The allocation happens outside Core; recheck the original
    /// transmission before writing it.
    #[inline(never)]
    pub(crate) fn prepare_authentication(&self, ticket: Ticket) -> DResult<PreparedManagement> {
        let length = self.core.live(self.wiphy, |frontend, _| {
            (self.project)(frontend)?
                .with_authentication_tx(self.interface, ticket, |plan| plan.length())
        })??;
        self.prepare(ticket, length, |device, output| {
            device.with_authentication_tx(self.interface, ticket, |plan| {
                let written = plan.write(output)?;
                if written.len() != length {
                    return Err(dispatch::Error::STALE);
                }
                Ok(())
            })
        })
    }

    /// Borrow the actual held advertisement and original request for
    /// association capability and IE negotiation. Do not retain borrowed
    /// fields outside the callback or perform hardware access under Core.
    pub(crate) fn association<R>(
        &self,
        ticket: Ticket,
        now: u64,
        consume: impl FnOnce(AssociationTx<'_>, bss::View<'_>) -> DResult<R>,
    ) -> DResult<R> {
        self.core.live(self.wiphy, |frontend, _| {
            (self.project)(frontend)?.with_association_tx(self.interface, ticket, now, consume)
        })?
    }

    /// Join the actual negotiated protection policy to the original
    /// connection after inspecting the BSS and association request.
    pub(crate) fn qualify_management(
        &self,
        id: ConnectionId,
        selected: ManagementProtection,
    ) -> DResult<()> {
        self.core.live(self.wiphy, |frontend, registry| {
            (self.project)(frontend)?.data.qualify_management(
                registry,
                self.interface,
                id,
                selected,
            )
        })?
    }

    /// Encode the complete qualified association IE stream into its final
    /// CPU skb. The qualifier used association() above with the exact BSS
    /// and request; the original transmission is rechecked here.
    #[inline(never)]
    pub(crate) fn prepare_association(
        &self,
        ticket: Ticket,
        qualified: wire::AssocRequest<'_>,
    ) -> DResult<PreparedManagement> {
        let length = (if qualified.previous_ap.is_some() {
            34usize
        } else {
            28usize
        })
        .checked_add(qualified.ies.len())
        .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        self.prepare(ticket, length, |device, output| {
            if device.encode_association(self.interface, ticket, qualified, output)? != length {
                return Err(dispatch::Error::STALE);
            }
            Ok(())
        })
    }

    fn prepare(
        &self,
        ticket: Ticket,
        length: usize,
        encode: impl FnOnce(&mut Device<P, I, F, G, S>, &mut [u8]) -> DResult<()>,
    ) -> DResult<PreparedManagement> {
        let extent = u16::try_from(length)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let packet = CpuPacket::prepare(extent, |output| {
            self.core
                .live(self.wiphy, |frontend, _| {
                    encode((self.project)(frontend)?, output)
                })
                .and_then(core::convert::identity)
                .map_err(|error| Error::from_errno(error.linux()))
        })
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        Ok(PreparedManagement { ticket, packet })
    }

    /// Submit the exact prepared frame. Rejection before reservation
    /// preserves the caller's slot; after transfer, even a failed stage
    /// joins the original packet via the real terminal ingress.
    /// No positive TX result is inferred from this return value.
    #[inline(never)]
    pub(crate) fn submit(
        &self,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
        frame: &mut Option<PreparedManagement>,
    ) -> DResult<()> {
        let PreparedManagement { ticket, packet } = frame.take().ok_or(dispatch::Error::INVALID)?;
        let mut packet = Some(packet);
        let result = self.submit_frame(
            ManagementRequest::Mlme {
                ticket,
                link,
                proofs,
            },
            &mut packet,
        );
        if let Some(packet) = packet {
            *frame = Some(PreparedManagement { ticket, packet });
        }
        result
    }

    /// Send an original recipient BA response through the actual native
    /// queue. Before ownership transfer, failure retains the original
    /// response for retry. A transferred packet is joined only through
    /// the original terminal inbox, including never-visible cancellation.
    #[inline(never)]
    pub(crate) fn submit_ba(&self, reply: &mut Option<ba::ActionTx>) -> DResult<()> {
        let original = reply.as_ref().ok_or(dispatch::Error::INVALID)?;
        if original.route.interface != self.interface {
            return Err(dispatch::Error::STALE);
        }
        let length = NonZeroU16::new(
            u16::try_from(24 + original.bytes().len())
                .map_err(|_| dispatch::Error::MESSAGE_SIZE)?,
        )
        .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let packet = CpuPacket::prepare(length, |output| {
            original
                .write_frame(output)
                .map_err(|error| Error::from_errno(error.linux()))
        })
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let mut frame = Some(packet);
        let result = self.submit_frame(ManagementRequest::Ba(original), &mut frame);
        if frame.is_none() {
            *reply = None;
        }
        result
    }

    #[inline(never)]
    fn submit_frame(
        &self,
        request: ManagementRequest<'_>,
        frame: &mut Option<CpuPacket>,
    ) -> DResult<()> {
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        let mut storage = Some(PacketStorage::allocate().map_err(errno)?);
        self.port
            .with_live(|live| {
                match live.netdev_capacity() {
                    Ok(0) => return Err(dispatch::Error::BUSY),
                    Ok(_) => {}
                    Err(error) => {
                        if error == EIO {
                            live.netdev_fault();
                        }
                        return Err(errno(error));
                    }
                }
                if let ManagementRequest::Ba(reply) = &request {
                    let current = match reply.guard() {
                        ba::Guard::None => true,
                        ba::Guard::Active(ticket) => live
                            .association
                            .active_ba(ticket.peer(), ticket.tid())
                            .is_some_and(|(active, _)| active == ticket),
                        ba::Guard::Retired(ticket) => {
                            live.association.retired_ba(ticket.peer(), ticket.tid()) == Some(ticket)
                        }
                    };
                    if !current {
                        return Err(dispatch::Error::STALE);
                    }
                }
                let packet = self.core.live(self.wiphy, |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    if device.data.epoch() != self.port.epoch() {
                        return Err(dispatch::Error::STALE);
                    }
                    match &request {
                        ManagementRequest::Mlme {
                            ticket,
                            link,
                            proofs,
                        } => device.data.reserve_management(
                            registry,
                            self.interface,
                            *ticket,
                            *link,
                            proofs.clone(),
                            frame,
                            &mut storage,
                        ),
                        ManagementRequest::Ba(reply) => {
                            device.data.reserve_ba(registry, reply, frame, &mut storage)
                        }
                    }
                })??;
                let Some(receipt) = packet.account.management() else {
                    terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                    live.netdev_fault();
                    return Err(dispatch::Error::PROTOCOL);
                };
                if let Err(failure) = scheduled::stage_management(&live, packet) {
                    if let Some(packet) = failure.packet {
                        terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                        return Ok(());
                    }
                    return Err(dispatch::Error::PROTOCOL);
                }
                let published = live.with_tx_publication(|producer| {
                    if let ManagementRequest::Ba(reply) = &request {
                        producer
                            .check_ba(reply)
                            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
                    }
                    self.core.live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend).map_err(|error| {
                            wireless_mt7925::tx::Error::Publication(Error::from_errno(
                                error.linux(),
                            ))
                        })?;
                        device.data.publish_management::<P>(
                            registry,
                            producer,
                            receipt,
                            crate::mt7925::monotonic_ms(),
                        )
                    })
                });
                match published {
                    Ok(Ok(1)) => Ok(()),
                    Ok(Ok(n)) if n != 0 => {
                        live.netdev_fault();
                        Err(dispatch::Error::PROTOCOL)
                    }
                    _ => match live.cancel_tx() {
                        Ok(Some(packet)) if packet.account.management() == Some(receipt) => {
                            terminal::Deferred::enqueue(
                                &self.terminal,
                                Pending::never_visible(packet),
                            );
                            Ok(())
                        }
                        Ok(Some(packet)) => {
                            terminal::Deferred::enqueue(
                                &self.terminal,
                                Pending::never_visible(packet),
                            );
                            live.netdev_fault();
                            Err(dispatch::Error::PROTOCOL)
                        }
                        _ => {
                            // Ambiguous producer write retains the mapped
                            // owner through recovery, not a second retry.
                            live.netdev_fault();
                            Err(dispatch::Error::PROTOCOL)
                        }
                    },
                }
            })
            .map_err(errno)?
    }
}
