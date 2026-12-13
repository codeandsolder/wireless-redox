// SPDX-License-Identifier: GPL-2.0-only
//! Connection ownership on the original scan BSS database and station MLME.
//! The physical management service qualifies topology and authentication,
//! executes the returned effects outside Core, and joins the exact drain.
//! No second BSS database or MLME station is allocated here.

use super::{DResult, Device, ftm};
use crate::{
    genl::RequestBuffer,
    mt7925_driver::{Frontend, Live, Port},
    mt7925_mac::PacketStorage,
    mt7925_netdev::scheduled::{self, Account, Pending, Proofs, terminal},
    production_core::Core,
    production_station::ManagementRequest,
    streaming::CpuPacket,
};
use core::num::NonZeroU16;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, bss},
    inventory::{InterfaceId, ProfileSource, Registry, WiphyId},
    runtime::connection::{
        AssociationTx, AuthenticationTx, Connection, Decode, DriverCompletion, Released, Request,
        Retired, Selection, Superseded,
    },
};
use wireless_mac80211::mlme::{Effect, Ticket, topology::Target, wire};
use wireless_mt7925::{
    mac_tx,
    management_tx::{FtmCompletion, FtmRequest, Operation, Receipt, Terminal},
};

pub(crate) type Original = Request<RequestBuffer>;
pub(crate) type RetiredConnection = Retired<RequestBuffer>;
pub(crate) type ReleasedConnection = Released<RequestBuffer>;

impl<P, I, F, G, S> Device<P, I, F, G, S>
where
    P: Frontend<Account = Account, Status = Arc<terminal::Deferred<S>>>,
    I: ProfileSource + Send + 'static,
    F: Send + 'static,
    G: Send + 'static,
    S: terminal::Sink,
{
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
            pump: binding.pump.clone(),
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
    receipt: Receipt,
    packet: CpuPacket,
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
    pump: Arc<super::Pump<P, I, F, G, S>>,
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
        self.prepare_bound(
            ManagementRequest::Mlme(ticket),
            length,
            |device, _, output| encode(device, output),
        )
    }

    #[inline(never)]
    fn prepare_bound(
        &self,
        request: ManagementRequest,
        length: usize,
        encode: impl FnOnce(&mut Device<P, I, F, G, S>, Receipt, &mut [u8]) -> DResult<()>,
    ) -> DResult<PreparedManagement> {
        let extent = u16::try_from(length)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let mut original = None;
        let packet = CpuPacket::prepare(extent, |output| {
            self.core
                .live(self.wiphy, |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    let receipt =
                        device
                            .data
                            .management_receipt(registry, self.interface, request)?;
                    encode(device, receipt, output)?;
                    receipt
                        .check_frame(output)
                        .map_err(|_| dispatch::Error::PROTOCOL)?;
                    original = Some(receipt);
                    Ok(())
                })
                .and_then(core::convert::identity)
                .map_err(|error: dispatch::Error| Error::from_errno(error.linux()))
        })
        .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        Ok(PreparedManagement {
            receipt: original.ok_or(dispatch::Error::PROTOCOL)?,
            packet,
        })
    }

    /// Encode one exact original FTM action into the same private CPU
    /// packet used by MLME. The upper ranging session retains its receipt
    /// until definitive private cancellation or actual terminal ingress.
    /// No firmware negotiation capability is granted by this method.
    #[inline(never)]
    pub(crate) fn prepare_ftm(
        &self,
        session: &mut ftm::Session,
        operation: FtmRequest,
    ) -> DResult<PreparedManagement> {
        let request = session
            .next_request(operation)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        let prepared = self.prepare_bound(
            ManagementRequest::Ftm(request),
            24 + operation.body_len(),
            |_, receipt, output| {
                let addresses = receipt.binding().source().link().addresses;
                wire::write_header(output, 13, addresses.local, addresses.peer)
                    .map_err(|_| dispatch::Error::PROTOCOL)?;
                output[16..22].copy_from_slice(&addresses.bssid);
                operation
                    .write(&mut output[24..])
                    .map_err(|_| dispatch::Error::PROTOCOL)?;
                Ok(())
            },
        )?;
        session
            .retain_request(prepared.receipt)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        Ok(prepared)
    }

    /// Submit the exact prepared MLME frame. FTM must go through its
    /// retained session authorization, not the ordinary MLME entry.
    #[inline(never)]
    pub(crate) fn submit(
        &self,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
        frame: &mut Option<PreparedManagement>,
    ) -> DResult<()> {
        self.submit_prepared(link, proofs, frame, None, |_, receipt| {
            if matches!(receipt.operation(), Operation::Mlme { .. }) {
                Ok(())
            } else {
                Err(dispatch::Error::INVALID)
            }
        })
    }

    /// Publish through the same Port/Core, DMA, token and PID owner as
    /// ordinary management; revalidate the original ranging reservation.
    #[inline(never)]
    pub(crate) fn submit_ftm(
        &self,
        session: &ftm::Session,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
        frame: &mut Option<PreparedManagement>,
    ) -> DResult<()> {
        self.submit_prepared(
            link,
            proofs,
            frame,
            Some(session.permit()),
            |live, receipt| {
                session
                    .validate_request::<P>(live, receipt)
                    .map_err(|error| dispatch::Error::platform(error.to_errno()))
            },
        )
    }

    /// Consume an unsubmitted original CPU packet without inventing a
    /// physical completion or releasing any DMA-visible owner.
    pub(crate) fn cancel_ftm(
        &self,
        session: &mut ftm::Session,
        frame: &mut Option<PreparedManagement>,
    ) -> DResult<()> {
        let receipt = frame.as_ref().ok_or(dispatch::Error::INVALID)?.receipt;
        session
            .join_request(FtmCompletion {
                receipt,
                terminal: Terminal::NeverVisible,
            })
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        drop(frame.take());
        Ok(())
    }

    /// Join only the exact FTM request from the original shared terminal
    /// path, including during connection/device closure. The terminal
    /// owner has already joined original DMA/token/PID before this call.
    pub(crate) fn join_ftm(&self, session: &mut ftm::Session) -> DResult<Option<Terminal>> {
        let receipt = session.request().ok_or(dispatch::Error::INVALID)?;
        let completion = self.core.terminal(self.wiphy, |frontend, _| {
            (self.project)(frontend)?.data.take_ftm(receipt)
        })??;
        if let Some(completion) = completion {
            session
                .join_request(completion)
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
            Ok(Some(completion.terminal))
        } else {
            Ok(None)
        }
    }

    /// Release the original reservation and wake the same data pump.
    pub(crate) fn release_ftm(&self, session: &mut ftm::Session) -> DResult<()> {
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        self.port
            .with_live(|mut live| session.release::<P>(&mut live))
            .map_err(errno)?
            .map_err(errno)?;
        super::Pump::kick(&self.pump);
        Ok(())
    }

    fn submit_prepared(
        &self,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
        frame: &mut Option<PreparedManagement>,
        ftm_permit: Option<wireless_mt7925::regulatory::Permit>,
        qualify: impl Fn(&Live<'_, P>, Receipt) -> DResult<()>,
    ) -> DResult<()> {
        let PreparedManagement { receipt, packet } =
            frame.take().ok_or(dispatch::Error::INVALID)?;
        let mut packet = Some(packet);
        let result = self.submit_frame(receipt, link, proofs, &mut packet, ftm_permit, qualify);
        if let Some(packet) = packet {
            *frame = Some(PreparedManagement { receipt, packet });
        }
        result
    }

    #[inline(never)]
    fn submit_frame(
        &self,
        receipt: Receipt,
        link: mac_tx::Link,
        proofs: Arc<Proofs>,
        frame: &mut Option<CpuPacket>,
        ftm_permit: Option<wireless_mt7925::regulatory::Permit>,
        qualify: impl Fn(&Live<'_, P>, Receipt) -> DResult<()>,
    ) -> DResult<()> {
        let errno = |error: Error| dispatch::Error::platform(error.to_errno());
        let mut storage = Some(PacketStorage::allocate().map_err(errno)?);
        self.port
            .with_live(|live| {
                qualify(&live, receipt)?;
                match live.netdev_capacity(receipt.ftm_ticket()) {
                    Ok(0) => return Err(dispatch::Error::BUSY),
                    Ok(_) => {}
                    Err(error) => {
                        if error == EIO {
                            live.netdev_fault();
                        }
                        return Err(errno(error));
                    }
                }
                let packet = self.core.live(self.wiphy, |frontend, registry| {
                    let device = (self.project)(frontend)?;
                    if device.data.epoch() != self.port.epoch() {
                        return Err(dispatch::Error::STALE);
                    }
                    device.data.reserve_management(
                        registry,
                        self.interface,
                        receipt,
                        link,
                        proofs,
                        frame,
                        &mut storage,
                    )
                })??;
                if packet.account.management() != Some(receipt) {
                    terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                    live.netdev_fault();
                    return Err(dispatch::Error::PROTOCOL);
                }
                if let Err(failure) = scheduled::stage_management(&live, packet, ftm_permit) {
                    if let Some(packet) = failure.packet {
                        terminal::Deferred::enqueue(&self.terminal, Pending::never_visible(packet));
                        return Ok(());
                    }
                    return Err(dispatch::Error::PROTOCOL);
                }
                let published = if qualify(&live, receipt).is_ok() {
                    self.core.live(self.wiphy, |frontend, registry| {
                        let device = (self.project)(frontend).map_err(|error| {
                            wireless_mt7925::tx::Error::Publication(Error::from_errno(
                                error.linux(),
                            ))
                        })?;
                        device.data.publish_management::<P>(
                            registry,
                            &live,
                            receipt,
                            crate::mt7925::monotonic_ms(),
                        )
                    })
                } else {
                    Err(dispatch::Error::BUSY)
                };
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
