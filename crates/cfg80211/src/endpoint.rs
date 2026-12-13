// SPDX-License-Identifier: GPL-2.0-only
//! Bounded netdev admission and original-packet queue ownership.
//!
//! The platform serializes state transitions with netdev queue stop/wake.
//! Closing admission invalidates the association immediately; an already
//! dispatched packet may finish before the platform joins its producer.
//! A new activation is forbidden until the old queue and dispatch drain.

use core::num::NonZeroU64;

/// Administrative lifecycle of the original netdev.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum State {
    /// Registered but administratively down.
    #[default]
    Down,
    /// Administratively up; association admission is independent.
    Up,
    /// Terminal removal. Cannot reopen.
    Removed,
}

/// Exact association and endpoint activation retained with a packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activation<R> {
    endpoint: NonZeroU64,
    serial: NonZeroU64,
    route: R,
}

impl<R: Copy> Activation<R> {
    /// Original association identity.
    #[must_use = "qualify the original association before packet submission"]
    pub const fn route(self) -> R {
        self.route
    }

    /// Exact host interface lifetime, unique among all live endpoints.
    #[must_use = "match the original endpoint"]
    pub const fn endpoint(self) -> NonZeroU64 {
        self.endpoint
    }

    /// Endpoint-local non-reusable activation number.
    #[must_use = "match the original activation"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }
}

/// Evidence that the original host FIFO and dispatch are closed and empty.
/// The platform must also join its RX publication and worker before it
/// passes this receipt back to the shared association owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClosedActivation<R> {
    endpoint: NonZeroU64,
    activation: Option<Activation<R>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admission<R> {
    Private,
    Active(Activation<R>),
    Closing(Activation<R>),
    Joined(Activation<R>),
}

/// Retain the original host activation across shared association closure.
///
/// Closing rejects new shared submissions immediately, but the original
/// host producer must still join before replacement or peer retirement.
#[derive(Debug)]
pub struct AssociationOwner<R> {
    endpoint: NonZeroU64,
    admission: Admission<R>,
    serial_floor: Option<NonZeroU64>,
}

impl<R: Copy + Eq> AssociationOwner<R> {
    /// A new association with no exposed host activation.
    #[must_use = "retain the original host endpoint identity"]
    pub const fn new(endpoint: NonZeroU64) -> Self {
        Self {
            endpoint,
            admission: Admission::Private,
            serial_floor: None,
        }
    }

    /// The exact active shared data admission, never a retiring owner.
    #[must_use = "qualify only current shared data admission"]
    pub const fn active(&self) -> Option<Activation<R>> {
        match self.admission {
            Admission::Active(activation) => Some(activation),
            _ => None,
        }
    }

    /// Whether a closed shared activation still owes host producer join.
    #[must_use = "block peer retirement until original host producers join"]
    pub const fn pending(&self) -> bool {
        matches!(self.admission, Admission::Closing(_))
    }

    /// Publish the exact private host activation after all shared checks.
    ///
    /// # Errors
    /// Foreign endpoint, stale serial or an active/unjoined previous activation.
    pub fn install(&mut self, activation: Activation<R>) -> Result<(), Error> {
        if activation.endpoint != self.endpoint {
            return Err(Error::Dispatch);
        }
        if self.active().is_some() || self.pending() {
            return Err(Error::Busy);
        }
        if self
            .serial_floor
            .is_some_and(|previous| activation.serial <= previous)
        {
            return Err(Error::Dispatch);
        }
        self.serial_floor = Some(activation.serial);
        self.admission = Admission::Active(activation);
        Ok(())
    }

    /// Close shared admission while retaining the original activation.
    pub const fn close(&mut self) {
        if let Admission::Active(activation) = self.admission {
            self.admission = Admission::Closing(activation);
        }
    }

    /// Return to a private association state without forgetting old serials.
    ///
    /// # Errors
    /// The original shared or host producer still owns the activation.
    pub const fn retire(&mut self) -> Result<(), Error> {
        if self.active().is_some() || self.pending() {
            return Err(Error::Busy);
        }
        self.admission = Admission::Private;
        Ok(())
    }

    /// Match an exact activation even when its host close is already joined.
    #[must_use = "never close a different association incarnation"]
    pub fn matches(&self, activation: Activation<R>) -> bool {
        match self.admission {
            Admission::Active(current)
            | Admission::Closing(current)
            | Admission::Joined(current) => current == activation,
            Admission::Private => false,
        }
    }

    /// Resolve the exact original host close target, retaining it across
    /// duplicate or concurrent administrative close operations.
    ///
    /// # Errors
    /// The shared association is still admitting data.
    pub const fn close_target(&self) -> Result<Option<Activation<R>>, Error> {
        match self.admission {
            Admission::Private => Ok(None),
            Admission::Active(_) => Err(Error::Busy),
            Admission::Closing(activation) | Admission::Joined(activation) => Ok(Some(activation)),
        }
    }

    /// Join only the actual host FIFO closure of this exact activation.
    /// A duplicate receipt is harmless until a new activation is installed.
    ///
    /// # Errors
    /// Shared admission is open or the receipt belongs to a different owner.
    pub fn join(&mut self, receipt: ClosedActivation<R>) -> Result<(), Error> {
        if receipt.endpoint != self.endpoint || self.close_target()? != receipt.activation {
            return Err(Error::Dispatch);
        }
        if let Some(activation) = receipt.activation {
            self.admission = Admission::Joined(activation);
        }
        Ok(())
    }
}

/// Private association activation. The serial is consumed before the
/// shared owner joins, but no packet admission exists until commit.
#[must_use = "publish only after the original shared association joins"]
#[derive(Debug)]
pub struct PreparedActivation<'a, R> {
    slot: &'a mut Option<Activation<R>>,
    last: &'a mut Option<Activation<R>>,
    activation: Activation<R>,
}

impl<R: Copy> PreparedActivation<'_, R> {
    /// Exact identity to join in the original shared owner.
    #[must_use = "join this exact activation before commit"]
    pub const fn activation(&self) -> Activation<R> {
        self.activation
    }

    /// Open the FIFO after the shared owner has joined this identity.
    #[must_use = "retain the original admitted association"]
    pub const fn commit(self) -> Activation<R> {
        *self.slot = Some(self.activation);
        *self.last = Some(self.activation);
        self.activation
    }
}

/// A queued packet or the sole outstanding worker dispatch.
#[derive(Debug)]
pub struct Packet<R, T> {
    activation: Activation<R>,
    owner: T,
}

impl<R: Copy, T> Packet<R, T> {
    /// Original association and packet, transferring ownership.
    #[must_use = "retain or consume the original packet owner"]
    pub fn into_parts(self) -> (Activation<R>, T) {
        (self.activation, self.owner)
    }
}

/// Rejected producer admission retains the exact caller-owned packet.
#[derive(Debug)]
pub enum Rejected<T> {
    /// No current association or terminal removal.
    Closed(T),
    /// Queue is full: stop the netdev queue and leave the skb with Linux.
    Full(T),
    /// Temporarily paused: Linux retains the exact packet for retry.
    Paused(T),
}

/// When an original never-published packet may be dispatched again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetryWhen {
    /// The producer may retry without a capacity notification.
    Ready,
    /// Wait for actual downstream capacity unless it returned during dispatch.
    Credit,
}

/// Failed retry retains the original packet. Closing admission consumes
/// the outstanding dispatch identity but never silently loses its owner.
#[derive(Debug)]
pub struct RetryError<T> {
    /// Reason retry was rejected.
    pub reason: Error,
    /// Original never-published packet.
    pub owner: T,
}

/// Invalid administrative, activation or retirement transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Empty or nonempty initial storage.
    Storage,
    /// Administrative state does not allow this transition.
    State,
    /// An activation, original queued owner or dispatch remains.
    Busy,
    /// Activation or dispatch identity exhausted.
    Exhausted,
    /// The completion does not belong to the outstanding dispatch.
    Dispatch,
}

/// Unique process-context dispatch completion identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dispatch {
    endpoint: NonZeroU64,
    serial: NonZeroU64,
}

/// Exact reversible pause of one host endpoint, not association closure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "resume or retire the exact retained pause"]
pub struct Pause {
    endpoint: NonZeroU64,
    serial: NonZeroU64,
}

/// Original packet and its process-context dispatch completion identity.
pub type Work<R, T> = (Dispatch, Packet<R, T>);

/// Preallocated, bounded FIFO. The caller supplies and retains all storage.
#[derive(Debug)]
pub struct Queue<R, T, S> {
    endpoint: NonZeroU64,
    state: State,
    active: Option<Activation<R>>,
    last: Option<Activation<R>>,
    serial: u64,
    dispatch_serial: u64,
    pause_serial: u64,
    pause: Option<Pause>,
    dispatch: Option<(Dispatch, Activation<R>)>,
    credit_during_dispatch: bool,
    waiting_credit: bool,
    head: usize,
    count: usize,
    slots: S,
    _owner: core::marker::PhantomData<T>,
}

impl<R: Copy + Eq, T, S: AsMut<[Option<Packet<R, T>>]> + AsRef<[Option<Packet<R, T>>]>>
    Queue<R, T, S>
{
    /// Construct a private administratively down endpoint.
    /// # Errors
    /// Storage must be nonempty and contain no packet owners. The platform
    /// supplies a unique, non-reused endpoint lifetime identity.
    pub fn new(endpoint: NonZeroU64, slots: S) -> Result<Self, Error> {
        if slots.as_ref().is_empty() || slots.as_ref().iter().any(Option::is_some) {
            return Err(Error::Storage);
        }
        Ok(Self {
            endpoint,
            state: State::Down,
            active: None,
            last: None,
            serial: 0,
            dispatch_serial: 0,
            pause_serial: 0,
            pause: None,
            dispatch: None,
            credit_during_dispatch: false,
            waiting_credit: false,
            head: 0,
            count: 0,
            slots,
            _owner: core::marker::PhantomData,
        })
    }

    /// Original non-reusable interface identity.
    #[must_use = "qualify the original endpoint before admission"]
    pub const fn endpoint(&self) -> NonZeroU64 {
        self.endpoint
    }

    /// Current administrative state.
    #[must_use = "do not reopen a removed endpoint"]
    pub const fn state(&self) -> State {
        self.state
    }

    /// Current association activation, if data admission is open.
    #[must_use = "use the exact current activation"]
    pub const fn active(&self) -> Option<Activation<R>> {
        if self.pause.is_some() {
            None
        } else {
            self.active
        }
    }

    /// Close new TX/RX admission, retaining the exact activation, queued
    /// packets and any running dispatch. No physical join is implied.
    ///
    /// # Errors
    /// Removed endpoint, existing pause, or exhausted identity.
    pub fn pause(&mut self) -> Result<Pause, Error> {
        if self.state == State::Removed {
            return Err(Error::State);
        }
        if self.pause.is_some() {
            return Err(Error::Busy);
        }
        let serial = self
            .pause_serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let pause = Pause {
            endpoint: self.endpoint,
            serial,
        };
        self.pause_serial = serial.get();
        self.pause = Some(pause);
        Ok(pause)
    }

    /// Whether this endpoint has a temporary admission closure.
    #[must_use = "do not dispatch through paused admission"]
    pub const fn is_paused(&self) -> bool {
        self.pause.is_some()
    }

    /// Verify the original pause after the platform joins TX and RX.
    /// Queued CPU owners intentionally remain retained.
    ///
    /// # Errors
    /// Stale receipt or outstanding synchronous dispatch.
    pub fn paused_joined(&self, pause: Pause) -> Result<(), Error> {
        if self.pause != Some(pause) {
            return Err(Error::Dispatch);
        }
        if self.dispatch.is_some() {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Reopen the exact joined pause without resurrecting a closed
    /// association or changing its activation identity.
    ///
    /// # Errors
    /// Stale receipt or outstanding dispatch.
    pub fn resume(&mut self, pause: Pause) -> Result<(), Error> {
        self.paused_joined(pause)?;
        self.pause = None;
        Ok(())
    }

    /// Match the exact last committed activation even if the host worker
    /// or administrative callback has already closed admission.
    /// A never-exposed association has no original host packet owners.
    #[must_use = "do not close a replacement association"]
    pub fn matches_close(&self, expected: Option<Activation<R>>) -> bool {
        expected.map_or_else(
            || self.active.is_none() && self.drained(),
            |activation| self.last == Some(activation),
        )
    }

    /// Obtain the original closure receipt after no queued or dispatched
    /// owner remains. An unexposed association uses no activation target.
    /// The platform must separately serialize and join non-FIFO producers.
    ///
    /// # Errors
    /// Admission or packets remain, or the target is not the last committed
    /// activation of this original endpoint.
    pub fn closed(&self, expected: Option<Activation<R>>) -> Result<ClosedActivation<R>, Error> {
        if self.active.is_some() || !self.drained() {
            return Err(Error::Busy);
        }
        if !self.matches_close(expected) {
            return Err(Error::Dispatch);
        }
        Ok(ClosedActivation {
            endpoint: self.endpoint,
            activation: expected,
        })
    }

    /// Number of queued packet owners, excluding the outstanding dispatch.
    #[must_use = "account the original queued packets"]
    pub const fn pending(&self) -> usize {
        self.count
    }

    /// A worker can consume the oldest queued packet without a credit wait.
    #[must_use = "schedule only a runnable FIFO"]
    pub const fn ready(&self) -> bool {
        self.active().is_some() && self.count != 0 && !self.waiting_credit
    }

    /// Downstream credit returned. Remember a notification racing an
    /// outstanding submission, so a later rejected owner cannot sleep
    /// through the event. Return true only when waking a parked FIFO.
    #[must_use = "wake a parked original endpoint"]
    pub fn credit(&mut self) -> bool {
        if self.active.is_none() {
            return false;
        }
        self.credit_during_dispatch |= self.dispatch.is_some();
        let waiting = core::mem::take(&mut self.waiting_credit);
        waiting && self.ready()
    }

    /// Whether a new packet fits the original active queue.
    #[must_use = "serialize queue stop/wake with this state"]
    pub fn writable(&self) -> bool {
        self.active().is_some()
            && self.count + usize::from(self.dispatch.is_some()) < self.slots.as_ref().len()
    }

    /// Set administrative up. Does not authorize an association.
    /// # Errors
    /// Terminally removed or still retiring.
    pub fn up(&mut self) -> Result<(), Error> {
        if self.state == State::Removed {
            return Err(Error::State);
        }
        if self.pause.is_some() {
            return Err(Error::Busy);
        }
        if self.state == State::Down && !self.drained() {
            return Err(Error::Busy);
        }
        self.state = State::Up;
        Ok(())
    }

    /// Reserve a new association only after the previous original owners drain.
    /// Dropping the returned guard leaves admission closed and burns its serial.
    /// # Errors
    /// Administratively down, still active/retiring or serial exhausted.
    pub fn prepare_activation(&mut self, route: R) -> Result<PreparedActivation<'_, R>, Error> {
        if self.state != State::Up {
            return Err(Error::State);
        }
        if self.pause.is_some() || self.active.is_some() || !self.drained() {
            return Err(Error::Busy);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let active = Activation {
            endpoint: self.endpoint,
            serial,
            route,
        };
        self.serial = serial.get();
        Ok(PreparedActivation {
            slot: &mut self.active,
            last: &mut self.last,
            activation: active,
        })
    }

    /// Close this association; queued and dispatched owners remain.
    pub const fn deactivate(&mut self) {
        self.active = None;
        self.waiting_credit = false;
        self.credit_during_dispatch = false;
    }

    /// Administrative stop also invalidates the association.
    pub const fn down(&mut self) {
        self.deactivate();
        if !matches!(self.state, State::Removed) {
            self.state = State::Down;
        }
    }

    /// Terminal removal. Never reuse this queue for a later netdev.
    pub const fn remove(&mut self) {
        self.deactivate();
        self.state = State::Removed;
        self.pause = None;
    }

    /// All original host packet owners have been returned or consumed.
    #[must_use = "join the original dispatch before reactivation"]
    pub const fn drained(&self) -> bool {
        self.count == 0 && self.dispatch.is_none()
    }

    /// Enqueue without allocating or modifying the original packet.
    /// # Errors
    /// Closed or full; returns the caller's original packet.
    pub fn push(&mut self, owner: T) -> Result<(), Rejected<T>> {
        let Some(activation) = self.active else {
            return Err(Rejected::Closed(owner));
        };
        if self.pause.is_some() {
            return Err(Rejected::Paused(owner));
        }
        let slots = self.slots.as_mut();
        if self.count + usize::from(self.dispatch.is_some()) == slots.len() {
            return Err(Rejected::Full(owner));
        }
        // Avoid overflow even when storage is theoretically near usize::MAX.
        let tail = if self.count < slots.len() - self.head {
            self.head + self.count
        } else {
            self.count - (slots.len() - self.head)
        };
        slots[tail] = Some(Packet { activation, owner });
        self.count += 1;
        Ok(())
    }

    fn pop(&mut self) -> Option<Packet<R, T>> {
        if self.count == 0 {
            return None;
        }
        let slots = self.slots.as_mut();
        let packet = slots[self.head].take()?;
        self.head = if self.head + 1 == slots.len() {
            0
        } else {
            self.head + 1
        };
        self.count -= 1;
        Some(packet)
    }

    /// Transfer one queued packet to the single process-context worker.
    /// # Errors
    /// Another dispatch is outstanding or its identity is exhausted.
    pub fn dispatch(&mut self) -> Result<Option<Work<R, T>>, Error> {
        if !self.ready() {
            return Ok(None);
        }
        if self.dispatch.is_some() {
            return Err(Error::Busy);
        }
        let serial = self
            .dispatch_serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        let packet = self.pop().ok_or(Error::Storage)?;
        let dispatch = Dispatch {
            endpoint: self.endpoint,
            serial,
        };
        self.dispatch_serial = serial.get();
        self.dispatch = Some((dispatch, packet.activation));
        self.credit_during_dispatch = false;
        Ok(Some((dispatch, packet)))
    }

    /// Mark the original synchronous submission finished, not DMA complete.
    /// # Errors
    /// Stale or foreign dispatch.
    pub fn complete(&mut self, dispatch: Dispatch) -> Result<(), Error> {
        if self.dispatch.is_none_or(|(ticket, _)| ticket != dispatch) {
            return Err(Error::Dispatch);
        }
        self.dispatch = None;
        Ok(())
    }

    /// Requeue the original never-published dispatch at the FIFO head.
    /// Its capacity remains reserved while the worker is outside the lock,
    /// so racing producers cannot steal the retry slot or overtake it.
    /// # Errors
    /// Stale dispatch, or admission closed while the worker was running.
    /// On closure the exact dispatch is completed and its owner returned.
    pub fn retry(
        &mut self,
        dispatch: Dispatch,
        owner: T,
        when: RetryWhen,
    ) -> Result<(), RetryError<T>> {
        let Some((ticket, activation)) = self.dispatch else {
            return Err(RetryError {
                reason: Error::Dispatch,
                owner,
            });
        };
        if ticket != dispatch {
            return Err(RetryError {
                reason: Error::Dispatch,
                owner,
            });
        }
        self.dispatch = None;
        if self.active != Some(activation) {
            return Err(RetryError {
                reason: Error::State,
                owner,
            });
        }
        let slots = self.slots.as_mut();
        let head = if self.head == 0 {
            slots.len() - 1
        } else {
            self.head - 1
        };
        if slots[head].is_some() {
            return Err(RetryError {
                reason: Error::Storage,
                owner,
            });
        }
        slots[head] = Some(Packet { activation, owner });
        self.head = head;
        self.count += 1;
        self.waiting_credit = when == RetryWhen::Credit && !self.credit_during_dispatch;
        Ok(())
    }

    /// Return a queued original owner only after admission closes.
    /// An outstanding dispatch still has to be joined independently.
    #[must_use = "consume the original discarded packet"]
    pub fn discard(&mut self) -> Option<Packet<R, T>> {
        if self.active.is_some() {
            return None;
        }
        self.pop()
    }
}
