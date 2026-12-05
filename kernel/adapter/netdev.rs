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
};
use kernel::{
    bindings::{net_device, sk_buff},
    prelude::*,
    sync::{Arc, ArcBorrow, Mutex, lock::Lock},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_cfg80211::endpoint::{self, Activation, Queue, Rejected};

use super::{
    host_skb::HostSkb,
    irq_lock::{IrqSave, flush, reschedule},
    wiphy::{Interface, InterfaceStop},
};

#[repr(C)]
struct Callbacks {
    open: unsafe extern "C" fn(*const c_void, *mut net_device) -> c_int,
    stop: unsafe extern "C" fn(*const c_void, *mut net_device),
    xmit: unsafe extern "C" fn(*const c_void, *mut net_device, *mut sk_buff) -> bool,
}

unsafe extern "C" {
    fn wireless_redox_netdev_alloc(
        wiphy: *mut c_void,
        name: *const c_char,
        mac: *const u8,
        role: u8,
        owner: *const c_void,
        ops: *const Callbacks,
        output: *mut *mut net_device,
    ) -> c_int;
    fn wireless_redox_netdev_register(dev: *mut net_device) -> c_int;
    fn wireless_redox_netdev_wdev(dev: *mut net_device) -> *const c_void;
    fn wireless_redox_netdev_free(dev: *mut net_device);
    fn wireless_redox_netdev_unregister(dev: *mut net_device);
    fn wireless_redox_netdev_queue(dev: *mut net_device, writable: bool);
    fn wireless_redox_netdev_carrier(dev: *mut net_device, connected: bool);
    fn wireless_redox_netdev_tx_result(dev: *mut net_device, bytes: u32, accepted: bool);
    fn wireless_redox_netdev_rx_result(dev: *mut net_device, bytes: u32, accepted: bool);
}

/// Data-interface role; actual supported roles are selected by wiphy.
#[repr(u8)]
#[derive(Clone, Copy)]
pub(crate) enum Role {
    Station,
    Ap,
    P2pClient,
    P2pGo,
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Device(NonNull<net_device>);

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

    fn tx_result(self, bytes: u32, accepted: bool) {
        // SAFETY: the original netdev remains live until worker join.
        unsafe { wireless_redox_netdev_tx_result(self.0.as_ptr(), bytes, accepted) };
    }
}

/// Native transmit result. Retry is permitted only for an original
/// never-published packet; the endpoint retains its FIFO position.
pub(crate) enum Submission {
    Accepted,
    Dropped,
    Retry(HostSkb),
}

/// Process-context native TX submission. Accepted means the native owner
/// accepted publication, not an ACK or hardware completion.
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
    queue: Fifo<C>,
}

#[pin_data]
pub(crate) struct Endpoint<C: Transmit> {
    tx: C,
    stop: Arc<dyn InterfaceStop>,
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
enum Close {
    Association,
    Down,
    Remove,
}

impl<C: Transmit> Endpoint<C> {
    fn allocate(
        id: NonZeroU64,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        tx: C,
        stop: Arc<dyn InterfaceStop>,
    ) -> Result<Arc<Self>> {
        let mut slots = KVVec::with_capacity(capacity.get(), GFP_KERNEL)?;
        for _ in 0..capacity.get() {
            slots.push(None, GFP_KERNEL)?;
        }
        let queue = Queue::new(id, Slots(slots)).map_err(queue_error)?;
        Arc::pin_init(
            pin_init!(Self {
                tx,
                stop,
                budget,
                transition <- kernel::new_mutex!((), "wireless-netdev-transition"),
                receive <- kernel::new_mutex!((), "wireless-netdev-receive"),
                state <- Lock::new(State { device: None, queue },
                    kernel::c_str!("wireless-netdev-queue"), kernel::static_lock_class!()),
                work <- DelayedWork::new(kernel::c_str!("wireless-netdev-tx"),
                    kernel::static_lock_class!(), kernel::c_str!("wireless-netdev-tx-delay"),
                    kernel::static_lock_class!()),
            }),
            GFP_KERNEL,
        )
    }

    /// Return the exact current endpoint/association activation for
    /// retaining with a qualified native RX route.
    pub(crate) fn active(&self) -> Option<Activation<C::Route>> {
        self.state.lock().queue.active()
    }

    /// Open data admission only after native association and regulatory
    /// programming has committed. Caller serializes the original MLME.
    pub(crate) fn activate(&self, route: C::Route) -> Result<Activation<C::Route>> {
        let _transition = self.transition.lock();
        let _receive = self.receive.lock();
        let mut state = self.state.lock();
        let dev = state.device.ok_or(ENODEV)?;
        let activation = state.queue.activate(route).map_err(queue_error)?;
        dev.carrier(true);
        dev.queue(true);
        Ok(activation)
    }

    /// Close and join old data submission before firmware link changes.
    /// Must be called outside the native command/Port gate and never
    /// from this endpoint's worker or receive-delivery callback.
    pub(crate) fn deactivate(&self) {
        self.close(Close::Association);
    }

    fn close(&self, close: Close) {
        let _transition = self.transition.lock();
        let dev = {
            // Close waits for in-flight RX publication, but does not hold
            // this mutex while joining TX: MCU progress may use RX workers.
            let _receive = self.receive.lock();
            let mut state = self.state.lock();
            match close {
                Close::Association => state.queue.deactivate(),
                Close::Down => state.queue.down(),
                Close::Remove => state.queue.remove(),
            }
            if let Some(dev) = state.device {
                dev.queue(false);
                dev.carrier(false);
            }
            state.device
        };
        // No enqueue after closing under the same queue lock. The worker
        // never takes transition/receive, and joins its original dispatch.
        flush(&self.work);
        loop {
            let packet = self.state.lock().queue.discard();
            let Some(packet) = packet else { break };
            let (_, owner) = packet.into_parts();
            if let Some(dev) = dev {
                dev.tx_result(owner.len(), false);
            }
            drop(owner);
        }
        // Detach the pointer under the same transition lock before Linux
        // frees it. Later endpoint clones may close, but cannot access it.
        if matches!(close, Close::Remove) {
            self.state.lock().device = None;
        }
    }

    fn open(&self, dev: Device) -> Result {
        let _transition = self.transition.lock();
        let mut state = self.state.lock();
        if state.device != Some(dev) {
            return Err(ENODEV);
        }
        state.queue.up().map_err(queue_error)?;
        // Administrative up is NOT association authority.
        dev.queue(state.queue.writable());
        Ok(())
    }

    fn enqueue(this: ArcBorrow<'_, Self>, dev: Device, packet: HostSkb) -> bool {
        let mut state = this.state.lock();
        if state.device != Some(dev) {
            drop(state);
            dev.tx_result(packet.len(), false);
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
                let _ = workqueue::system().enqueue_delayed(Arc::from(this), 0);
                true
            }
            Err(Rejected::Full(packet)) => {
                dev.queue(false);
                // No metadata/payload modification has occurred. Linux
                // retains the exact skb when ndo returns NETDEV_TX_BUSY.
                let _ = packet.into_raw();
                false
            }
            Err(Rejected::Closed(packet)) => {
                dev.queue(false);
                drop(state);
                dev.tx_result(packet.len(), false);
                drop(packet);
                true
            }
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

    const CALLBACKS: Callbacks = Callbacks {
        open: Self::ndo_open,
        stop: Self::ndo_stop,
        xmit: Self::ndo_xmit,
    };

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
        // SAFETY: this is the original live netdev in ndo_stop, before
        // cfg80211 NETDEV_DOWN may complete and free its scan request.
        if let Ok(interface) = Interface::from_raw(unsafe { wireless_redox_netdev_wdev(dev) }) {
            this.stop.interface_down(interface);
        }
        this.close(Close::Down);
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
                Submission::Retry(packet) => {
                    let result = {
                        let mut state = this.state.lock();
                        let result = state.queue.retry(ticket, packet);
                        if let Err(error) = &result
                            && error.reason != endpoint::Error::State
                        {
                            state.queue.deactivate();
                            dev.carrier(false);
                        }
                        dev.queue(state.queue.writable());
                        if result.is_ok() {
                            // Move any raced pending work to a bounded
                            // retry deadline; no immediate busy loop.
                            reschedule(this.clone(), 1);
                        }
                        result
                    };
                    if let Err(error) = result {
                        dev.tx_result(bytes, false);
                        if error.reason != endpoint::Error::State {
                            pr_err!("wireless-redox netdev retry: {:?}\n", error.reason);
                        }
                        drop(error.owner);
                    }
                    return;
                }
                result => {
                    dev.tx_result(bytes, matches!(result, Submission::Accepted));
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
        if state.queue.active().is_some() && state.queue.pending() != 0 {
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
        unsafe { wireless_redox_netdev_rx_result(self.device.0.as_ptr(), bytes, accepted) };
    }
}

/// Sole registered cfg80211 netdev owner. Destruction is sleepable and
/// must take place outside RTNL, wiphy and native entry locks.
pub(crate) struct Registered<C: Transmit> {
    endpoint: Arc<Endpoint<C>>,
    device: Device,
    interface: Interface,
}

// SAFETY: the opaque registered device and Arc move together. All access
// and destruction follow the original registration/transition protocol.
unsafe impl<C: Transmit> Send for Registered<C> {}

impl<C: Transmit> Registered<C> {
    /// Allocate the original endpoint and register its actual wireless
    /// netdev. The frontend supplies a unique nonreused interface identity.
    ///
    /// # Safety
    /// wiphy is the original registered Linux wiphy and remains live
    /// through destruction. The caller must not hold RTNL/wiphy locks.
    /// Destruction also runs in process context outside these locks.
    /// The caller serializes MLME and fulfills Transmit's contract.
    pub(crate) unsafe fn register(
        wiphy: NonNull<c_void>,
        name: &CStr,
        mac: [u8; 6],
        role: Role,
        id: NonZeroU64,
        capacity: NonZeroUsize,
        budget: NonZeroUsize,
        tx: C,
        stop: Arc<dyn InterfaceStop>,
    ) -> Result<Self> {
        let endpoint = Endpoint::allocate(id, capacity, budget, tx, stop)?;
        let mut raw = core::ptr::null_mut();
        // SAFETY: the live wiphy, copied callback table and address are
        // valid. The Arc outlives every C callback.
        kernel::error::to_result(unsafe {
            wireless_redox_netdev_alloc(
                wiphy.as_ptr(),
                name.as_char_ptr(),
                mac.as_ptr(),
                role as u8,
                Arc::as_ptr(&endpoint).cast(),
                &Endpoint::<C>::CALLBACKS,
                &mut raw,
            )
        })?;
        let device = Device(NonNull::new(raw).ok_or(EIO)?);
        // SAFETY: private original allocation contains its wdev.
        let interface = match Interface::from_raw(unsafe { wireless_redox_netdev_wdev(raw) }) {
            Ok(interface) => interface,
            Err(error) => {
                // SAFETY: never registered, no callbacks can reach it.
                unsafe { wireless_redox_netdev_free(raw) };
                return Err(error);
            }
        };
        endpoint.state.lock().device = Some(device);
        // SAFETY: this is the private original allocation. Register may
        // publish callbacks before returning, with the Arc already live.
        if let Err(error) = kernel::error::to_result(unsafe { wireless_redox_netdev_register(raw) })
        {
            endpoint.close(Close::Remove);
            // SAFETY: failed registration retains the original allocation.
            unsafe { wireless_redox_netdev_free(raw) };
            return Err(error);
        }
        Ok(Self {
            endpoint,
            device,
            interface,
        })
    }

    /// Exact wdev identity of this original registered allocation.
    pub(crate) const fn interface(&self) -> Interface {
        self.interface
    }

    pub(crate) fn endpoint(&self) -> Arc<Endpoint<C>> {
        self.endpoint.clone()
    }
}

impl<C: Transmit> Drop for Registered<C> {
    fn drop(&mut self) {
        self.endpoint.stop.interface_down(self.interface);
        self.endpoint.close(Close::Remove);
        // SAFETY: all queued workers and RX publication are joined. The
        // Arc remains live through Linux deregistration and ndo_stop.
        unsafe { wireless_redox_netdev_unregister(self.device.0.as_ptr()) };
    }
}
