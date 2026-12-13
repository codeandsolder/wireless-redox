// SPDX-License-Identifier: GPL-2.0-only
//! Bounded control-port status credits spanning software and hardware TX.
//!
//! The original namespace and association survive connection closure. A
//! terminal packet remains owned until its one transport attempt joins.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_ieee80211::scatter::Span;
use wireless_mac80211::runtime::tx::{Route, Terminal};

use super::{Cookies, StatusTarget, Transmit};
use crate::{
    dispatch::{
        Error, Result,
        replies::{Encoding, Event},
    },
    inventory::{Namespace, ProfileSource, Registry},
};

/// Original CPU packet after actual scheduler retirement.
#[derive(Debug)]
pub struct Completed<P> {
    /// Original frame owner, not a reconstruction of the request.
    pub packet: P,
    /// Exact terminal receipt.
    pub terminal: Terminal,
    /// Actual physical acknowledgement (false for canceled packets).
    pub acked: bool,
}

#[derive(Debug)]
enum State<P> {
    Reserved,
    Awaiting,
    Ready(Completed<P>),
    Sending(Completed<P>),
}

#[derive(Debug)]
struct Status<P, N> {
    cookie: NonZeroU64,
    route: Route<wireless_mac80211::runtime::tx::Source>,
    binding: StatusTarget,
    net: N,
    state: State<P>,
}

/// Caller-allocated slot. One slot covers an accepted request until the
/// terminal notification and its transport join, not just hardware TX.
#[derive(Debug)]
pub struct Slot<P, N>(Option<Status<P, N>>);

impl<P, N> Slot<P, N> {
    /// Empty initial storage.
    pub const EMPTY: Self = Self(None);
}

/// Private credit before scheduler admission.
///
/// The original status is
/// constructed in its preallocated slot, not moved through the caller's
/// stack. Dropping the reservation rolls back the slot without reusing
/// the consumed cookie number.
#[must_use = "commit only after original packet acceptance"]
#[derive(Debug)]
pub struct Credit<'a, P, N> {
    status: &'a mut Option<Status<P, N>>,
    cookie: NonZeroU64,
}

impl<P, N> Credit<'_, P, N> {
    /// Original cookie to attach to the scheduler packet.
    #[must_use = "accept the original status cookie with the packet"]
    pub const fn cookie(&self) -> NonZeroU64 {
        self.cookie
    }

    /// Join the original credit after successful packet admission.
    pub fn commit(self) {
        if let Some(status) = self.status.as_mut() {
            status.state = State::Awaiting;
        }
    }
}

impl<P, N> Drop for Credit<'_, P, N> {
    fn drop(&mut self) {
        if self
            .status
            .as_ref()
            .is_some_and(|s| matches!(s.state, State::Reserved))
        {
            *self.status = None;
        }
    }
}

/// One radio's original status cookie namespace and bounded credits.
#[derive(Debug)]
pub struct Queue<P, N, S> {
    cookies: Cookies,
    slots: S,
    types: core::marker::PhantomData<(P, N)>,
}

impl<P, N, S: DerefMut<Target = [Slot<P, N>]>> Queue<P, N, S> {
    /// Construct from empty preallocated storage and the original allocator.
    ///
    /// # Errors
    /// Empty or occupied storage.
    pub fn new(cookies: Cookies, slots: S) -> Result<Self> {
        if slots.is_empty() || slots.iter().any(|slot| slot.0.is_some()) {
            return Err(Error::INVALID);
        }
        Ok(Self {
            cookies,
            slots,
            types: core::marker::PhantomData,
        })
    }

    /// Reserve bounded notification capacity before accepting the skb.
    /// No allocation or fallible credit transition follows admission.
    ///
    /// # Errors
    /// Missing status request, foreign association/namespace or capacity.
    // Keep credit construction out of the packet enqueue stack frame.
    #[inline(never)]
    pub fn reserve<L: Copy + Into<wireless_mac80211::runtime::tx::Source>>(
        &mut self,
        binding: impl Into<StatusTarget>,
        request: &Transmit<'_, L>,
        namespace: Namespace,
        net: N,
    ) -> Result<Credit<'_, P, N>> {
        let binding = binding.into();
        let route = request.route().erase();
        if !request.status_requested()
            || request.destination != binding
            || !binding.matches(route)
            || namespace != binding.namespace
        {
            return Err(Error::STALE);
        }
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.0.is_none())
            .ok_or(Error::NO_SPACE)?;
        let cookie = self.cookies.allocate()?;
        slot.0 = Some(Status {
            cookie,
            route,
            binding,
            net,
            state: State::Reserved,
        });
        Ok(Credit {
            status: &mut slot.0,
            cookie,
        })
    }

    /// Check that the actual physical or private receipt still owns its
    /// original notification credit before consuming scheduler accounting.
    ///
    /// # Errors
    /// Foreign route, stale cookie or already joined terminal.
    pub fn awaiting<L: Copy + Into<wireless_mac80211::runtime::tx::Source>>(
        &self,
        route: Route<L>,
        cookie: Option<NonZeroU64>,
    ) -> Result<()> {
        let Some(cookie) = cookie else { return Ok(()) };
        let status = self.find(cookie)?;
        if status.route != route.erase() || !matches!(status.state, State::Awaiting) {
            return Err(Error::STALE);
        }
        Ok(())
    }

    fn find(&self, cookie: NonZeroU64) -> Result<&Status<P, N>> {
        self.slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .find(|s| s.cookie == cookie)
            .ok_or(Error::STALE)
    }

    fn find_mut(&mut self, cookie: NonZeroU64) -> Result<&mut Status<P, N>> {
        self.slots
            .iter_mut()
            .filter_map(|s| s.0.as_mut())
            .find(|s| s.cookie == cookie)
            .ok_or(Error::STALE)
    }

    /// Join the actual terminal owner, returning original ownership on
    /// rejection or on a packet that requested no status.
    ///
    /// # Errors
    /// Foreign/duplicate terminal or impossible positive ACK.
    pub fn complete(
        &mut self,
        completed: Completed<P>,
    ) -> core::result::Result<Option<Completed<P>>, Completed<P>> {
        let Some((route, cookie, published)) = completed.terminal.status() else {
            return Ok(Some(completed));
        };
        let Ok(status) = self.find_mut(cookie) else {
            return Err(completed);
        };
        if status.route != route
            || !matches!(status.state, State::Awaiting)
            || completed.acked && !published
        {
            return Err(completed);
        }
        status.state = State::Ready(completed);
        Ok(None)
    }

    /// Select the oldest ready cookie and its original namespace reference.
    /// Completion order need not match acceptance order.
    #[must_use = "retain the original namespace through transport delivery"]
    pub fn ready(&self) -> Option<(NonZeroU64, &N)> {
        self.slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .filter(|s| matches!(s.state, State::Ready(_)))
            .min_by_key(|s| s.cookie)
            .map(|s| (s.cookie, &s.net))
    }

    /// Borrow the original ready packet for bounded output allocation.
    /// No packet can be moved or replaced before its exact prepare.
    #[must_use = "size transport storage from the original frame"]
    pub fn ready_packet(&self, cookie: NonZeroU64) -> Option<&P> {
        match &self.find(cookie).ok()?.state {
            State::Ready(completed) => Some(&completed.packet),
            _ => None,
        }
    }

    /// Encode and reserve one exact terminal for transport. Encoder or
    /// inventory rejection leaves the original packet ready, not sending.
    ///
    /// # Errors
    /// Unknown/not-ready cookie, stale destination or insufficient buffer.
    pub fn prepare<I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        cookie: NonZeroU64,
        frame: impl FnOnce(&P) -> Span<'_>,
        output: Encoding<'_>,
    ) -> Result<Event> {
        let status = self.find_mut(cookie)?;
        let State::Ready(completed) = &status.state else {
            return Err(Error::BUSY);
        };
        let event = status
            .binding
            .status(
                registry,
                &completed.terminal,
                frame(&completed.packet),
                completed.acked,
            )?
            .ok_or(Error::STALE)?
            .event(output)?;
        if let State::Ready(completed) = core::mem::replace(&mut status.state, State::Awaiting) {
            status.state = State::Sending(completed);
        }
        Ok(event)
    }

    /// Retire the exact attempted delivery once, including a definitive
    /// transport error. Multicast may have partially delivered, so never
    /// replay an already attempted event. Return the original packet and
    /// namespace for disposal outside the owner lock.
    ///
    /// # Errors
    /// Foreign cookie or no outstanding transport attempt.
    pub fn finish(&mut self, cookie: NonZeroU64) -> Result<(Completed<P>, N)> {
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.0.as_ref().is_some_and(|s| s.cookie == cookie))
            .ok_or(Error::STALE)?;
        if !slot
            .0
            .as_ref()
            .is_some_and(|s| matches!(s.state, State::Sending(_)))
        {
            return Err(Error::BUSY);
        }
        let status = slot.0.take().ok_or(Error::STALE)?;
        let State::Sending(completed) = status.state else {
            return Err(Error::STALE);
        };
        Ok((completed, status.net))
    }

    /// Release a ready notification only if the original retained
    /// destination no longer exists in its original namespace. This
    /// cannot consume an in-flight or not-yet-terminal receipt.
    ///
    /// # Errors
    /// Unknown/non-ready cookie or the destination is still retained.
    pub fn discard_lost<I: ProfileSource>(
        &mut self,
        registry: &Registry<'_, I>,
        cookie: NonZeroU64,
    ) -> Result<(Completed<P>, N)> {
        let status = self.find_mut(cookie)?;
        if registry
            .terminal_interface(
                status.binding.namespace,
                status.binding.activation.interface(),
            )
            .is_ok()
        {
            return Err(Error::BUSY);
        }
        if !matches!(status.state, State::Ready(_)) {
            return Err(Error::BUSY);
        }
        let State::Ready(completed) = core::mem::replace(&mut status.state, State::Awaiting) else {
            return Err(Error::STALE);
        };
        status.state = State::Sending(completed);
        self.finish(cookie)
    }

    /// Whether an original interface still owns a status receipt. Interface
    /// removal must not destroy the destination while a terminal is pending.
    #[must_use = "join original interface statuses before unregister"]
    pub fn owns_interface(&self, id: crate::inventory::InterfaceId) -> bool {
        self.slots
            .iter()
            .filter_map(|s| s.0.as_ref())
            .any(|s| s.binding.activation.interface() == id)
    }

    /// Whether this exact original scheduler peer still owns a status.
    /// Unrelated AP associations must not block a single-peer teardown.
    #[must_use = "retain the original peer until its notifications join"]
    pub fn owns_peer(&self, owner: wireless_mac80211::tx_scheduler::OwnerId) -> bool {
        self.slots
            .iter()
            .filter_map(|slot| slot.0.as_ref())
            .any(|status| status.route.owner() == owner)
    }

    /// No accepted status or delivery still owns storage.
    #[must_use = "join every original notification before retiring the frontend"]
    pub fn empty(&self) -> bool {
        self.slots.iter().all(|slot| slot.0.is_none())
    }
}
