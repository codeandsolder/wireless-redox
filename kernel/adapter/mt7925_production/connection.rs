// SPDX-License-Identifier: GPL-2.0-only
//! Connection ownership on the original scan BSS database and station MLME.
//! The physical management service qualifies topology and authentication,
//! executes the returned effects outside Core, and joins the exact drain.
//! No second BSS database or MLME station is allocated here.

use super::{DResult, Device};
use crate::{
    genl::RequestBuffer,
    mt7925_driver::Frontend,
    mt7925_netdev::scheduled::{Account, terminal},
};
use kernel::sync::Arc;
use wireless_cfg80211::{
    dispatch::{self, bss},
    inventory::{InterfaceId, ProfileSource, Registry},
    runtime::connection::{
        Connection, Decode, DriverCompletion, Released, Request, Retired, Selection, Superseded,
    },
};
use wireless_mac80211::mlme::{Effect, Ticket, topology::Target};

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
        owner
            .connection
            .as_mut()
            .ok_or(dispatch::Error::NOT_CONNECTED)?
            .complete_driver(&mut owner.native, ticket, completion, now)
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
        connection.expire(&mut owner.native, ticket, now)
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
        owner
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
            )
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
        owner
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
            )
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
        owner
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
            )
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
