// SPDX-License-Identifier: GPL-2.0-only
//! Native, shared cfg80211 data-interface owner.
//!
//! The actual netdev callbacks enter a bounded preallocated Rust FIFO
//! under IRQ-save serialization. Process-context TX consumes the original
//! skb and the exact activation, never a later interface association.
//! RX admission is separately joined before unregister. No callback
//! holds the queue spinlock while allocating, mapping or waiting for MCU.

use core::{
    num::{NonZeroU64, NonZeroUsize},
    ptr::NonNull,
    sync::atomic::{AtomicU64, Ordering},
};
use kernel::{
    bindings::{net_device, sk_buff},
    prelude::*,
    sync::{Arc, ArcBorrow, Mutex, lock::Lock},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_cfg80211::{
    dispatch,
    endpoint::{self, Activation, ClosedActivation, Queue, Rejected, RetryWhen},
};

use super::{
    host_skb::HostSkb,
    irq_lock::{IrqSave, flush, reschedule},
};

#[repr(C)]
pub(super) struct Callbacks {
    open: unsafe extern "C" fn(*const c_void, *mut net_device) -> c_int,
    stop: unsafe extern "C" fn(*const c_void, *mut net_device),
    renamed: unsafe extern "C" fn(*const c_void, *mut net_device, *const [u8; 16]),
    xmit: unsafe extern "C" fn(*const c_void, *mut net_device, *mut sk_buff) -> bool,
    tx_stats: unsafe extern "C" fn(*const c_void, *mut TxSnapshot),
}

unsafe extern "C" {
    fn wireless_redox_netdev_queue(dev: *mut net_device, writable: bool);
    fn wireless_redox_netdev_carrier(dev: *mut net_device, connected: bool);
    fn wireless_redox_netdev_rx_result(dev: *mut net_device, bytes: u32, accepted: bool);
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Device(pub(super) NonNull<net_device>);

// SAFETY: this opaque identity is not a mutable reference. Registered
// retains the original device through callback, worker and receive joins.
unsafe impl Send for Device {}

impl Device {
    fn queue(self, writable: bool) {
        // SAFETY: all calls retain the original registered device and
        // serialize queue stop/wake with the portable queue state.
        unsafe { wireless_redox_netdev_queue(self.0.as_ptr(), writable) };
    }

    fn carrier(self, connected: bool) {
        // SAFETY: the interface remains live through the transition.
        unsafe { wireless_redox_netdev_carrier(self.0.as_ptr(), connected) };
    }
}

/// Original netdev lifetime counters, independent of the Linux device
/// pointer. A shared station can retire its last packet after unregister
/// without dereferencing a freed netdev or pinning its registration.
#[derive(Default)]
pub(crate) struct TxStats {
    packets: AtomicU64,
    bytes: AtomicU64,
    dropped: AtomicU64,
}

#[repr(C)]
struct TxSnapshot {
    packets: u64,
    bytes: u64,
    dropped: u64,
}

impl TxStats {
    pub(crate) fn record(&self, bytes: u32, published: bool) {
        if published {
            self.bytes.fetch_add(u64::from(bytes), Ordering::Relaxed);
            self.packets.fetch_add(1, Ordering::Relaxed);
        } else {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> TxSnapshot {
        TxSnapshot {
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
        }
    }
}

/// Native transmit result. Retry is permitted only for an original
/// never-published packet; the endpoint retains its FIFO position.
pub(crate) enum Submission {
    /// Direct producer completed the device handoff.
    Published,
    /// Shared scheduler owns the original packet and its terminal accounting.
    Deferred,
    Dropped,
    Retry(HostSkb, RetryWhen),
}

/// Process-context native TX submission. Deferred transfers the original
/// packet and accounting to the shared scheduler; Published means a
/// direct producer completed the device handoff, not an ACK.
///
/// # Safety
/// submit must never acquire RTNL, wiphy mutex or the endpoint transition
/// lock, synchronously invoke callbacks requiring them, or recursively
/// close/join this worker. It must qualify the exact route before DMA
/// publication. The frontend keeps the module alive for every endpoint
/// clone, and closes/drains this endpoint before modifying the original
/// association or releasing the native driver entry.
pub(crate) unsafe trait Transmit: Send + Sync + 'static {
    type Route: Copy + Eq + Send + Sync + 'static;

    fn submit(&self, activation: Activation<Self::Route>, packet: HostSkb) -> Submission;
}

/// Process-context interface administrative lifecycle. The implementation
/// retains the exact native registration. Called under RTNL, outside the
/// endpoint spinlock. Must not reenter this endpoint or acquire RTNL.
/// Down closes the physical/control admission and retains original owners
/// until actual drain; it must not wait on a worker that needs RTNL.
pub(crate) trait Lifecycle: Send + Sync {
    fn up(&self, device: NonNull<net_device>) -> Result;
    fn down(&self, device: NonNull<net_device>);
    fn host_drained(&self, _: NonNull<net_device>) {}

    fn renamed(&self, _: NonNull<net_device>, _: [u8; 16]) {}
}

type Queued<C> = endpoint::Packet<<C as Transmit>::Route, HostSkb>;
struct Slots<T>(KVVec<Option<T>>);

impl<T> AsRef<[Option<T>]> for Slots<T> {
    fn as_ref(&self) -> &[Option<T>] {
        self.0.as_slice()
    }
}

impl<T> AsMut<[Option<T>]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [Option<T>] {
        self.0.as_mut_slice()
    }
}

type Fifo<C> = Queue<<C as Transmit>::Route, HostSkb, Slots<Queued<C>>>;

struct State<C: Transmit> {
    device: Option<Device>,
    published: bool,
    closing: bool,
    name: [u8; 16],
    queue: Fifo<C>,
}

#[pin_data]
pub(crate) struct Endpoint<C: Transmit> {
    tx: C,
    lifecycle: Arc<dyn Lifecycle>,
    tx_stats: Arc<TxStats>,
    budget: NonZeroUsize,
    #[pin]
    transition: Mutex<()>,
    #[pin]
    receive: Mutex<()>,
    #[pin]
    state: Lock<State<C>, IrqSave>,
    #[pin]
    work: DelayedWork<Self>,
}

kernel::impl_has_delayed_work! {
    impl{C: Transmit} HasDelayedWork<Endpoint<C>> for Endpoint<C> { self.work }
}

fn network_down() -> Error {
    Error::from_errno(-(kernel::bindings::ENETDOWN as c_int))
}

fn queue_error(error: endpoint::Error) -> Error {
    match error {
        endpoint::Error::Busy => EBUSY,
        endpoint::Error::Exhausted => EOVERFLOW,
        endpoint::Error::State => network_down(),
        endpoint::Error::Storage | endpoint::Error::Dispatch => EIO,
    }
}

#[derive(Clone, Copy)]
enum Close<R> {
    Association(Option<Activation<R>>),
    Down,
    Remove,
}

impl<C: Transmit> Endpoint<C> {
    pub(super) fn allocate(
        id: NonZeroU64,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        tx: C,
        lifecycle: Arc<dyn Lifecycle>,
    ) -> Result<Arc<Self>> {
        let mut slots = KVVec::with_capacity(capacity.get(), GFP_KERNEL)?;
        for _ in 0..capacity.get() {
            slots.push(None, GFP_KERNEL)?;
        }
        let queue = Queue::new(id, Slots(slots)).map_err(queue_error)?;
        let tx_stats = Arc::new(TxStats::default(), GFP_KERNEL)?;
        Arc::pin_init(
            pin_init!(Self {
                tx,
                lifecycle,
                tx_stats,
                budget,
                transition <- kernel::new_mutex!((), "wireless-netdev-transition"),
                receive <- kernel::new_mutex!((), "wireless-netdev-receive"),
                state <- Lock::new(State { device: None, published: false, closing: false, name: [0; 16], queue },
                    kernel::c_str!("wireless-netdev-queue"), kernel::static_lock_class!()),
                work <- DelayedWork::new(kernel::c_str!("wireless-netdev-tx"),
                    kernel::static_lock_class!(), kernel::c_str!("wireless-netdev-tx-delay"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    /// The original shared station joins the same netdev lifetime counters
    /// before the endpoint becomes externally visible.
    pub(crate) fn tx_stats(&self) -> Arc<TxStats> {
        self.tx_stats.clone()
    }

    /// Attach the private allocated device before any Linux registration.
    pub(super) fn attach(&self, device: Device) -> Result {
        let mut state = self.state.lock();
        if state.device.is_some() || state.queue.state() == endpoint::State::Removed {
            return Err(EBUSY);
        }
        state.device = Some(device);
        Ok(())
    }

    /// Commit the one registered device after its native identity is bound.
    /// This does not start administrative or association admission. Called
    /// under the native registry lock, with no sleepable endpoint lock.
    pub(super) fn publish(&self) {
        self.state.lock().published = true;
    }

    /// Actual current Linux-assigned name, copied by the RTNL callback.
    pub(super) fn name(&self) -> [u8; 16] {
        self.state.lock().name
    }

    /// Close all endpoint admission and join work before unregister/free.
    pub(super) fn remove(&self) {
        self.close(Close::Remove, None);
    }

    /// Return the exact current endpoint/association activation for
    /// retaining with a qualified native RX route.
    pub(crate) fn active(&self) -> Option<Activation<C::Route>> {
        self.state.lock().queue.active()
    }

    /// Check a completed join under the original endpoint lock. A later
    /// activation, including one that has itself closed, supersedes it.
    pub(crate) fn joined(
        &self,
        expected: Activation<C::Route>,
        receipt: ClosedActivation<C::Route>,
    ) -> bool {
        self.state.lock().queue.closed(Some(expected)) == Ok(receipt)
    }

    /// Join the exact shared association before publishing carrier or
    /// queue admission. Caller holds Core and the native operation gates.
    /// The callback is a non-sleeping shared state transition, not another
    /// hardware operation. No RTNL/transition/receive lock is taken here.
    pub(crate) fn activate(
        &self,
        route: C::Route,
        join: impl FnOnce(Activation<C::Route>) -> dispatch::Result<()>,
    ) -> dispatch::Result<Activation<C::Route>> {
        let mut state = self.state.lock();
        if state.closing || !state.published {
            return Err(dispatch::Error::BUSY);
        }
        let dev = state.device.ok_or(dispatch::Error::NO_DEVICE)?;
        let prepared = state
            .queue
            .prepare_activation(route)
            .map_err(|error| dispatch::Error::platform(queue_error(error).to_errno()))?;
        join(prepared.activation())?;
        let activation = prepared.commit();
        dev.carrier(true);
        dev.queue(true);
        Ok(activation)
    }

    /// Reversibly stop host TX/RX and join current receive publication.
    /// Return the original pause before any fallible dispatch join.
    /// Caller must not hold Core, Port or the receive producer lock.
    pub(crate) fn pause(&self) -> Result<endpoint::Pause> {
        let _transition = self.transition.lock();
        let _receive = self.receive.lock();
        let mut state = self.state.lock();
        let device = state.device.ok_or(ENODEV)?;
        let pause = state.queue.pause().map_err(queue_error)?;
        device.queue(false);
        Ok(pause)
    }

    /// Join the original callback outside all producer locks. The caller
    /// retains the pause receipt even if the join reports a failure.
    pub(crate) fn join_paused(&self, pause: endpoint::Pause) -> Result {
        let _transition = self.transition.lock();
        self.join_paused_locked(pause)
    }

    // Called with transition held, but not the state or receive lock.
    // Validate the receipt before waiting on any work: an unrelated pause
    // must not join an open or replacement endpoint's producer.
    fn join_paused_locked(&self, pause: endpoint::Pause) -> Result {
        let before = self.state.lock().queue.paused_joined(pause);
        match before {
            Ok(()) | Err(endpoint::Error::Busy) => {}
            Err(error) => return Err(queue_error(error)),
        }
        flush(&self.work);
        self.state
            .lock()
            .queue
            .paused_joined(pause)
            .map_err(queue_error)
    }

    /// Reopen the exact host pause and schedule the retained FIFO. A
    /// partial pause may have failed before the worker join was reached;
    /// join the original producer before restoring admission on rollback.
    pub(crate) fn resume(this: &Arc<Self>, pause: endpoint::Pause) -> Result {
        let _transition = this.transition.lock();
        this.join_paused_locked(pause)?;
        let _receive = this.receive.lock();
        let mut state = this.state.lock();
        let device = state.device.ok_or(ENODEV)?;
        state.queue.resume(pause).map_err(queue_error)?;
        device.queue(state.queue.writable());
        if state.queue.ready() {
            let _ = workqueue::system().enqueue_delayed(this.clone(), 0);
        }
        Ok(())
    }

    /// Join the exact original host RX and TX producers. Always take
    /// the transition lock, including after administrative stop/removal.
    /// Call outside Core, Port and the endpoint producer callbacks.
    pub(crate) fn join_association_close(
        &self,
        expected: Option<Activation<C::Route>>,
    ) -> dispatch::Result<ClosedActivation<C::Route>> {
        let _transition = self.transition.lock();
        if !self.close_locked(Close::Association(expected), None) {
            return Err(dispatch::Error::STALE);
        }
        self.state
            .lock()
            .queue
            .closed(expected)
            .map_err(|error| match error {
                endpoint::Error::Busy => dispatch::Error::BUSY,
                _ => dispatch::Error::STALE,
            })
    }

    fn close(&self, close: Close<C::Route>, notify: Option<Device>) {
        let _transition = self.transition.lock();
        self.close_locked(close, notify);
    }

    fn close_locked(&self, close: Close<C::Route>, notify: Option<Device>) -> bool {
        {
            // Close waits for in-flight RX publication, but does not hold
            // this mutex while joining TX: MCU progress may use RX workers.
            let _receive = self.receive.lock();
            let mut state = self.state.lock();
            if let Close::Association(expected) = close
                && !state.queue.matches_close(expected)
            {
                return false;
            }
            state.closing = true;
            if matches!(close, Close::Remove) {
                state.published = false;
            }
            match close {
                Close::Association(_) => state.queue.deactivate(),
                Close::Down => state.queue.down(),
                Close::Remove => state.queue.remove(),
            }
            if let Some(dev) = state.device {
                dev.queue(false);
                dev.carrier(false);
            }
        }
        if let Some(device) = notify {
            self.lifecycle.down(device.0);
        }
        // No enqueue after closing under the same queue lock. The worker
        // never takes transition/receive, and joins its original dispatch.
        flush(&self.work);
        loop {
            let packet = self.state.lock().queue.discard();
            let Some(packet) = packet else { break };
            let (_, owner) = packet.into_parts();
            self.tx_stats.record(owner.len(), false);
            drop(owner);
        }
        // Detach the pointer under the same transition lock before Linux
        // frees it. Later endpoint clones may close, but cannot access it.
        {
            let mut state = self.state.lock();
            if matches!(close, Close::Remove) {
                state.device = None;
            }
            state.closing = false;
        }
        if let Some(device) = notify {
            self.lifecycle.host_drained(device.0);
        }
        true
    }

    fn open(&self, dev: Device) -> Result {
        let _transition = self.transition.lock();
        {
            let state = self.state.lock();
            if state.device != Some(dev) || !state.published {
                return Err(ENODEV);
            }
            if state.queue.state() != endpoint::State::Down
                || !state.queue.drained()
                || state.queue.is_paused()
            {
                return Err(EBUSY);
            }
        }
        self.lifecycle.up(dev.0)?;
        let mut state = self.state.lock();
        // Transition lock serializes remove/down with this operation.
        state.queue.up().map_err(queue_error)?;
        dev.queue(state.queue.writable());
        Ok(())
    }

    fn enqueue(this: ArcBorrow<'_, Self>, dev: Device, packet: HostSkb) -> bool {
        let mut state = this.state.lock();
        if state.device != Some(dev) {
            drop(state);
            this.tx_stats.record(packet.len(), false);
            drop(packet);
            return true;
        }
        match state.queue.push(packet) {
            Ok(()) => {
                if !state.queue.writable() {
                    dev.queue(false);
                }
                // Queue while the same lock excludes closure. The Arc
                // work trampoline consumes exactly the queued reference.
                if state.queue.ready() {
                    let _ = workqueue::system().enqueue_delayed(Arc::from(this), 0);
                }
                true
            }
            Err(Rejected::Full(packet) | Rejected::Paused(packet)) => {
                dev.queue(false);
                // No metadata/payload modification has occurred. Linux
                // retains the exact skb when ndo returns NETDEV_TX_BUSY.
                let _ = packet.into_raw();
                false
            }
            Err(Rejected::Closed(packet)) => {
                dev.queue(false);
                drop(state);
                this.tx_stats.record(packet.len(), false);
                drop(packet);
                true
            }
        }
    }

    /// A shared scheduler slot has returned. Queue work only if this
    /// original active FIFO was waiting, under the same lock as close.
    pub(crate) fn credit(this: &Arc<Self>) {
        let mut state = this.state.lock();
        if state.queue.credit() {
            let _ = workqueue::system().enqueue_delayed(this.clone(), 0);
        }
    }

    /// Deliver only under the exact original activation. The closure must
    /// publish already admitted CPU-owned packets; it cannot reenter the
    /// native command gate, take RTNL/wiphy or retain the raw netdev.
    pub(crate) fn with_receive<R>(
        &self,
        activation: Activation<C::Route>,
        deliver: impl for<'a> FnOnce(Receive<'a>) -> R,
    ) -> Result<R> {
        let _receive = self.receive.lock();
        let dev = {
            let state = self.state.lock();
            if state.queue.active() != Some(activation) {
                return Err(network_down());
            }
            state.device.ok_or(ENODEV)?
        };
        Ok(deliver(Receive { device: &dev }))
    }

    pub(super) const CALLBACKS: Callbacks = Callbacks {
        open: Self::ndo_open,
        stop: Self::ndo_stop,
        renamed: Self::renamed,
        xmit: Self::ndo_xmit,
        tx_stats: Self::ndo_tx_stats,
    };

    unsafe extern "C" fn ndo_tx_stats(owner: *const c_void, output: *mut TxSnapshot) {
        // SAFETY: the C get_stats64 callback retains the registration Arc
        // and passes exclusive writable stack storage for this snapshot.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        // SAFETY: the caller provided a writable TxSnapshot of this ABI.
        unsafe { output.write(this.tx_stats.snapshot()) };
    }

    unsafe extern "C" fn ndo_open(owner: *const c_void, dev: *mut net_device) -> c_int {
        // SAFETY: Registered retains the exact Arc throughout all
        // callbacks. The original C netdev supplies its private context.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let Some(dev) = NonNull::new(dev) else {
            return EINVAL.to_errno();
        };
        this.open(Device(dev)).err().map_or(0, Error::to_errno)
    }

    unsafe extern "C" fn ndo_stop(owner: *const c_void, dev: *mut net_device) {
        // SAFETY: the callback borrows the original registration Arc.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let Some(dev) = NonNull::new(dev) else {
            return;
        };
        // Fence host and native control admission before joining the
        // original TX worker. Only then report host producer drainage.
        let _ = this.close(Close::Down, Some(Device(dev)));
    }

    unsafe extern "C" fn renamed(
        owner: *const c_void,
        dev: *mut net_device,
        name: *const [u8; 16],
    ) {
        // SAFETY: the generic notifier retains the original device and
        // callback owner under RTNL, and supplies its complete IFNAMSIZ.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let (Some(dev), Some(name)) = (NonNull::new(dev), NonNull::new(name.cast_mut())) else {
            return;
        };
        // SAFETY: the fixed-size Linux name is stable under RTNL.
        let mut name = unsafe { *name.as_ptr() };
        if let Some(end) = name.iter().position(|byte| *byte == 0) {
            name[end..].fill(0);
        }
        {
            let mut state = this.state.lock();
            if state.device != Some(Device(dev)) {
                return;
            }
            state.name = name;
        }
        this.lifecycle.renamed(dev, name);
    }

    unsafe extern "C" fn ndo_xmit(
        owner: *const c_void,
        dev: *mut net_device,
        packet: *mut sk_buff,
    ) -> bool {
        // SAFETY: the C ndo transfers the exact skb and retains the
        // original registration Arc through callback return.
        let this = unsafe { ArcBorrow::<Self>::from_raw(owner.cast()) };
        let Ok(packet) = (unsafe { HostSkb::from_raw(packet) }) else {
            return true;
        };
        let Some(dev) = NonNull::new(dev) else {
            return true;
        };
        Self::enqueue(this, Device(dev), packet)
    }
}

impl<C: Transmit> WorkItem for Endpoint<C> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        for _ in 0..this.budget.get() {
            let work = {
                let mut state = this.state.lock();
                let Some(dev) = state.device else { return };
                match state.queue.dispatch() {
                    Ok(Some((ticket, packet))) => Some((dev, ticket, packet)),
                    Ok(None) => None,
                    Err(error) => {
                        state.queue.deactivate();
                        dev.queue(false);
                        dev.carrier(false);
                        pr_err!("wireless-redox netdev dispatch: {:?}\n", error);
                        None
                    }
                }
            };
            let Some((dev, ticket, packet)) = work else {
                return;
            };
            let (activation, packet) = packet.into_parts();
            let bytes = packet.len();
            match this.tx.submit(activation, packet) {
                Submission::Retry(packet, when) => {
                    let result = {
                        let mut state = this.state.lock();
                        let result = state.queue.retry(ticket, packet, when);
                        if let Err(error) = &result
                            && error.reason != endpoint::Error::State
                        {
                            state.queue.deactivate();
                            dev.carrier(false);
                        }
                        dev.queue(state.queue.writable());
                        if result.is_ok() && state.queue.ready() {
                            // A credit event racing the original dispatch
                            // makes the FIFO runnable now. The isolated
                            // direct-producer diagnostic has no event source.
                            let delay = if when == RetryWhen::Credit { 0 } else { 1 };
                            reschedule(this.clone(), delay);
                        }
                        result
                    };
                    if let Err(error) = result {
                        this.tx_stats.record(bytes, false);
                        if error.reason != endpoint::Error::State {
                            pr_err!("wireless-redox netdev retry: {:?}\n", error.reason);
                        }
                        drop(error.owner);
                    }
                    return;
                }
                result => {
                    if !matches!(result, Submission::Deferred) {
                        this.tx_stats
                            .record(bytes, matches!(result, Submission::Published));
                    }
                    let mut state = this.state.lock();
                    if let Err(error) = state.queue.complete(ticket) {
                        state.queue.deactivate();
                        dev.queue(false);
                        dev.carrier(false);
                        pr_err!("wireless-redox netdev completion: {:?}\n", error);
                        return;
                    }
                    dev.queue(state.queue.writable());
                }
            }
        }
        let state = this.state.lock();
        if state.queue.ready() {
            let _ = workqueue::system().enqueue_delayed(this.clone(), 0);
        }
    }
}

/// Original live netdev scoped to one receive publication operation.
pub(crate) struct Receive<'a> {
    device: &'a Device,
}

impl Receive<'_> {
    pub(super) fn device(&self) -> NonNull<net_device> {
        self.device.0
    }

    pub(super) fn account(&self, bytes: u32, accepted: bool) {
        // SAFETY: the receive gate holds the original registration live.
        // The network core owns the drop statistic after enqueue.
        unsafe { wireless_redox_netdev_rx_result(self.device.0.as_ptr(), bytes, accepted) };
    }
}
