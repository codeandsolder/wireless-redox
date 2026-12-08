// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive privileged journal/clock transport. Never hold an RF owner lock
//! during a transaction. The exact durable acknowledgement is returned to the
//! original RF checkpoint owner; the daemon has no RF admission API.

use core::{ffi::c_char, num::NonZeroU64};
use kernel::{
    bindings,
    prelude::*,
    sync::{Arc, CondVar, CondVarTimeoutResult, Mutex},
    time::msecs_to_jiffies,
    uaccess::{UserPtr, UserSlice},
};
use wireless_cfg80211::regulatory::dfs_io::{
    ClockSample, MAX_FRAME, Operation, RadioKey, Request, Response, Status,
};

struct Pending {
    id: NonZeroU64,
    request: KVVec<u8>,
    delivered: bool,
    response: Option<KVVec<u8>>,
}
struct State {
    connected: bool,
    closed: bool,
    serial: u64,
    pending: Option<Pending>,
}
#[pin_data]
pub(crate) struct Broker {
    #[pin]
    state: Mutex<State>,
    #[pin]
    changed: CondVar,
}
pub(crate) struct Reply {
    pub(crate) status: Status,
    pub(crate) clock: Option<ClockSample>,
    bytes: KVVec<u8>,
}
impl Reply {
    pub(crate) fn journal(&self) -> &[u8] {
        &self.bytes[40..]
    }
}

impl Broker {
    fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                state <- kernel::new_mutex!(State {
                    connected: false, closed: false, serial: 0, pending: None,
                }),
                changed <- kernel::new_condvar!(),
            }),
            GFP_KERNEL,
        )
    }

    /// Serialized process-context transaction. A request not yet delivered
    /// may time out. Once delivered, wait for the writer to finish or close
    /// its exclusive file; otherwise a stale writer could replace a new
    /// committed checkpoint. No hardware/RF lock may be held by the caller.
    pub(crate) fn transact(&self, op: Operation, key: RadioKey, journal: &[u8]) -> Result<Reply> {
        if journal.len() > MAX_FRAME - 40 {
            return Err(EINVAL);
        }
        let mut bytes = KVVec::new();
        bytes.resize(32 + journal.len(), 0, GFP_KERNEL)?;
        let mut state = self.state.lock();
        if state.closed || !state.connected {
            return Err(ENODEV);
        }
        if state.pending.is_some() {
            return Err(EBUSY);
        }
        let id = NonZeroU64::new(state.serial.checked_add(1).ok_or(EOVERFLOW)?).ok_or(EOVERFLOW)?;
        state.serial = id.get();
        Request {
            id,
            op,
            key,
            journal,
        }
        .encode(&mut bytes)
        .map_err(|_| EINVAL)?;
        state.pending = Some(Pending {
            id,
            request: bytes,
            delivered: false,
            response: None,
        });
        self.changed.notify_all();
        let mut remaining = msecs_to_jiffies(5000);
        loop {
            let Some(pending) = state.pending.as_mut().filter(|p| p.id == id) else {
                return Err(ENODEV);
            };
            if let Some(bytes) = pending.response.take() {
                state.pending = None;
                self.changed.notify_all();
                let response = Response::decode(&bytes).map_err(|_| EIO)?;
                if response.id != id || (op != Operation::Load && !response.journal.is_empty()) {
                    return Err(EIO);
                }
                return Ok(Reply {
                    status: response.status,
                    clock: response.clock,
                    bytes,
                });
            }
            if pending.delivered {
                self.changed.wait(&mut state);
            } else {
                match self
                    .changed
                    .wait_interruptible_timeout(&mut state, remaining)
                {
                    CondVarTimeoutResult::Woken { jiffies } => remaining = jiffies,
                    CondVarTimeoutResult::Timeout | CondVarTimeoutResult::Signal { .. } => {
                        // The daemon may have acquired the mutex first.
                        if state
                            .pending
                            .as_ref()
                            .is_some_and(|p| p.id == id && !p.delivered)
                        {
                            state.pending = None;
                            self.changed.notify_all();
                            return Err(ETIMEDOUT);
                        }
                    }
                }
            }
        }
    }
}

kernel::sync::global_lock! {
    // SAFETY: the module's unique registration initializes this before publish.
    unsafe(uninit) static SERVICE: Mutex<Option<Arc<Broker>>> = None;
}

unsafe extern "C" {
    fn wireless_redox_dfs_register() -> i32;
    fn wireless_redox_dfs_unregister();
}

pub(crate) fn current_broker() -> Result<Arc<Broker>> {
    SERVICE.lock().as_ref().cloned().ok_or(ENODEV)
}

fn connect() -> Result {
    // SAFETY: capability check in the initial user namespace has no pointer
    // preconditions and prevents container-root from supplying clock/state.
    if !unsafe { bindings::capable(bindings::CAP_SYS_ADMIN as i32) } {
        return Err(EPERM);
    }
    let broker = current_broker()?;
    let mut state = broker.state.lock();
    if state.closed {
        return Err(ENODEV);
    }
    if state.connected {
        return Err(EBUSY);
    }
    state.connected = true;
    Ok(())
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_dfs_open() -> i32 {
    connect().map_or_else(|e| e.to_errno(), |()| 0)
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_dfs_release() {
    if let Ok(broker) = current_broker() {
        let mut state = broker.state.lock();
        state.connected = false;
        state.pending = None;
        broker.changed.notify_all();
    }
}

fn read_request(buffer: UserPtr, count: usize) -> Result<usize> {
    let broker = current_broker()?;
    let mut state = broker.state.lock();
    loop {
        if state.closed {
            return Ok(0);
        }
        if let Some(pending) = state.pending.as_mut().filter(|p| !p.delivered) {
            let len = pending.request.len();
            if count < len {
                return Err(EINVAL);
            }
            UserSlice::new(buffer, len)
                .writer()
                .write_slice(&pending.request)?;
            pending.delivered = true;
            broker.changed.notify_all();
            return Ok(len);
        }
        if broker.changed.wait_interruptible(&mut state) {
            return Err(EINTR);
        }
    }
}

fn write_response(buffer: UserPtr, len: usize) -> Result<usize> {
    let broker = current_broker()?;
    if !(40..=MAX_FRAME).contains(&len) {
        return Err(EINVAL);
    }
    let mut bytes = KVVec::new();
    UserSlice::new(buffer, len).read_all(&mut bytes, GFP_KERNEL)?;
    let response = Response::decode(&bytes).map_err(|_| EINVAL)?;
    let mut state = broker.state.lock();
    let pending = state
        .pending
        .as_mut()
        .filter(|p| p.id == response.id && p.delivered && p.response.is_none())
        .ok_or(ENOENT)?;
    pending.response = Some(bytes);
    broker.changed.notify_all();
    Ok(len)
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_dfs_read(buffer: *mut c_char, count: usize) -> isize {
    read_request(UserPtr::from_addr(buffer as usize), count)
        .map_or_else(|e| e.to_errno() as isize, |n| n as isize)
}

#[unsafe(no_mangle)]
extern "C" fn wireless_redox_dfs_write(buffer: *const c_char, count: usize) -> isize {
    write_response(UserPtr::from_addr(buffer as usize), count)
        .map_or_else(|e| e.to_errno() as isize, |n| n as isize)
}

/// One broker per complete native module. Register before RF recovery and
/// retain until all journal users and producers are drained. Linux fops
/// owns the module reference through the last daemon release callback.
pub(crate) struct Registration {
    broker: Arc<Broker>,
}
impl Registration {
    pub(crate) fn register() -> Result<Self> {
        // SAFETY: called exactly once by the owning module initialization.
        unsafe { SERVICE.init() };
        let broker = Broker::new()?;
        *SERVICE.lock() = Some(broker.clone());
        // SAFETY: original module registration, no raw state crosses the ABI.
        let result = kernel::error::to_result(unsafe { wireless_redox_dfs_register() });
        match result {
            Ok(()) => Ok(Self { broker }),
            Err(error) => {
                *SERVICE.lock() = None;
                Err(error)
            }
        }
    }
    pub(crate) fn broker(&self) -> Arc<Broker> {
        self.broker.clone()
    }
}
impl Drop for Registration {
    fn drop(&mut self) {
        {
            let mut state = self.broker.state.lock();
            state.closed = true;
            self.broker.changed.notify_all();
        }
        // SAFETY: one successful registration, balanced by this destructor.
        // fops module ownership prevents unload during a file callback.
        unsafe { wireless_redox_dfs_unregister() };
        *SERVICE.lock() = None;
    }
}

use wireless_cfg80211::regulatory::{
    ClockBounds, DfsCheckpoint, DfsSlot, History, InstallationId, Owner, PolicyProvider,
    journal_installation,
};
use wireless_ieee80211::channel::Channel;

pub(crate) fn monotonic_ms() -> u64 {
    use kernel::time::{ClockSource, Monotonic, NSEC_PER_MSEC};
    u64::try_from(Monotonic::ktime_get() / NSEC_PER_MSEC).unwrap_or_default()
}

/// Installation-bound access to one physical radio's authoritative journal.
pub(crate) struct Journal {
    broker: Arc<Broker>,
    key: RadioKey,
    installation: InstallationId,
}

impl Journal {
    /// Restore the journal after the daemon connects. Missing/corrupt state
    /// conservatively retains possible NOP on every supplied physical DFS
    /// primary; it is not equivalent to explicit first installation.
    pub(crate) fn recover<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        broker: Arc<Broker>,
        key: RadioKey,
        radio: NonZeroU64,
        dfs: D,
        possible_dfs: &[Channel],
        nop_ms: u64,
    ) -> Result<(Self, History<D>)> {
        let reply = broker.transact(Operation::Load, key, &[])?;
        let now = monotonic_ms();
        let clock = reply.clock.and_then(|sample| sample.at(now));
        let (installation, history) = match reply.status {
            Status::Ok => {
                let installation = journal_installation(reply.journal()).map_err(|_| EIO)?;
                let history =
                    History::restore(radio, installation, now, clock, dfs, reply.journal())
                        .map_err(|_| EINVAL)?;
                (installation, history)
            }
            Status::Missing | Status::Invalid => {
                let mut id = [0; 16];
                // SAFETY: the C RNG API initializes exactly the provided byte
                // array. An identifier is not a cryptographic credential.
                unsafe { bindings::get_random_bytes(id.as_mut_ptr().cast(), id.len()) };
                let installation = InstallationId::new(id).ok_or(EIO)?;
                let history =
                    History::recover_unknown(radio, installation, now, nop_ms, dfs, possible_dfs)
                        .map_err(|_| EINVAL)?;
                (installation, history)
            }
            Status::Io => return Err(EIO),
        };
        Ok((
            Self {
                broker,
                key,
                installation,
            },
            history,
        ))
    }

    /// Obtain optional clock evidence outside the RF owner lock.
    pub(crate) fn clock(&self) -> Option<ClockSample> {
        let reply = self
            .broker
            .transact(Operation::Clock, RadioKey([0; 16]), &[])
            .ok()?;
        (reply.status == Status::Ok)
            .then_some(reply.clock)
            .flatten()
    }

    /// Allocate snapshot bytes outside the RF lock. The owner capacity
    /// describes its complete physical channel inventory.
    pub(crate) fn buffer(capacity: usize) -> Result<KVVec<u8>> {
        if capacity > MAX_FRAME - 40 {
            return Err(EINVAL);
        }
        let mut bytes = KVVec::new();
        bytes.resize(capacity, 0, GFP_KERNEL)?;
        Ok(bytes)
    }

    /// Produce the immutable snapshot under the RF owner lock, without I/O.
    pub(crate) fn begin<P: PolicyProvider>(
        &self,
        owner: &mut Owner<'_, P>,
        clock: Option<ClockSample>,
        mut bytes: KVVec<u8>,
    ) -> Result<PendingSnapshot> {
        let now = monotonic_ms();
        let bounds: Option<ClockBounds> = clock.and_then(|sample| sample.at(now));
        if let Some(bounds) = bounds {
            owner.reconcile_dfs_clock(now, bounds).map_err(|_| EINVAL)?;
        }
        let checkpoint = owner
            .begin_dfs_checkpoint(self.installation, now, bounds, &mut bytes)
            .map_err(|_| EINVAL)?;
        Ok(PendingSnapshot {
            broker: self.broker.clone(),
            key: self.key,
            checkpoint,
            bytes,
        })
    }
}

/// One original owner snapshot, pending actual durable I/O.
#[must_use = "retire the original snapshot with write and complete"]
pub(crate) struct PendingSnapshot {
    broker: Arc<Broker>,
    key: RadioKey,
    checkpoint: DfsCheckpoint,
    bytes: KVVec<u8>,
}

impl PendingSnapshot {
    /// Perform actual storage I/O outside the RF owner lock.
    pub(crate) fn write(self) -> CompletedSnapshot {
        let result = self
            .broker
            .transact(
                Operation::Save,
                self.key,
                &self.bytes[..self.checkpoint.encoded_len()],
            )
            .and_then(|reply| {
                if reply.status == Status::Ok {
                    Ok(())
                } else {
                    Err(EIO)
                }
            });
        CompletedSnapshot {
            checkpoint: self.checkpoint,
            result,
        }
    }
}

/// The exact completed write, including a failure with no outstanding writer.
#[must_use = "confirm or abort the original RF owner's checkpoint"]
pub(crate) struct CompletedSnapshot {
    checkpoint: DfsCheckpoint,
    result: Result,
}
impl CompletedSnapshot {
    /// Apply only to the original owner under its lock. Failure leaves
    /// pending detector reservations closed and marks the journal dirty.
    pub(crate) fn complete<P: PolicyProvider>(self, owner: &mut Owner<'_, P>) -> Result {
        if self.result.is_ok() {
            owner
                .confirm_dfs_checkpoint(self.checkpoint)
                .map_err(|_| EINVAL)?;
        } else {
            owner
                .abort_dfs_checkpoint(self.checkpoint)
                .map_err(|_| EINVAL)?;
        }
        self.result
    }
}
