// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive privileged journal/clock transport. Never hold an RF owner lock
//! during a transaction. The exact durable acknowledgement is returned to the
//! original RF checkpoint owner; the daemon has no RF admission API.

use core::{ffi::c_char, num::NonZeroU64};
use kernel::{
    bindings,
    prelude::*,
    sync::{Arc, CondVar, CondVarTimeoutResult, Mutex, SpinLock},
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
    transaction: Mutex<()>,
    #[pin]
    keys: SpinLock<KVec<(RadioKey, NonZeroU64)>>,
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
                transaction <- kernel::new_mutex!(()),
                keys <- kernel::new_spinlock!(KVec::new()),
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
    pub(super) fn transact(&self, op: Operation, key: RadioKey, journal: &[u8]) -> Result<Reply> {
        if journal.len() > MAX_FRAME - 40 {
            return Err(EINVAL);
        }
        // Independent radios share one daemon request slot. Do not retain
        // the state lock while waiting for the preceding transaction.
        let _transaction = self.transaction.lock();
        let mut bytes = KVVec::new();
        bytes.resize(32 + journal.len(), 0, GFP_KERNEL)?;
        let mut state = self.state.lock();
        if state.closed || !state.connected {
            return Err(ENODEV);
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
        if state.pending.as_ref().is_some_and(|p| p.response.is_none()) {
            state.pending = None;
        }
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

// The key remains reserved until both its journal and every outstanding
// snapshot have retired. Drop can run under the RF owner lock, so the
// small key registry uses a spinlock, never the sleepable transport mutex.
struct Lease {
    broker: Arc<Broker>,
    key: RadioKey,
    radio: NonZeroU64,
}

impl Lease {
    fn reserve(broker: Arc<Broker>, key: RadioKey, radio: NonZeroU64) -> Result<Arc<Self>> {
        if key.0 == [0; 16] {
            return Err(EINVAL);
        }
        {
            let mut keys = broker.keys.lock();
            if keys.iter().any(|&(k, r)| k == key || r == radio) {
                return Err(EBUSY);
            }
            keys.push((key, radio), GFP_ATOMIC)?;
        }
        // Allocation failure drops the lease and releases its reservation.
        Ok(Arc::new(Self { broker, key, radio }, GFP_KERNEL)?)
    }
}

impl Lease {
    // Replace the runtime incarnation without releasing the physical key.
    // The old lease has no journal/snapshots (it is a DeferredJournal).
    fn reincarnate(&self, radio: NonZeroU64) -> Result<Arc<Self>> {
        if radio == self.radio {
            return Err(EINVAL);
        }
        let replacement = Arc::new(
            Self {
                broker: self.broker.clone(),
                key: self.key,
                radio,
            },
            GFP_KERNEL,
        )?;
        let mut keys = self.broker.keys.lock();
        if keys.iter().any(|&(_, existing)| existing == radio) {
            return Err(EBUSY);
        }
        let original = keys
            .iter_mut()
            .find(|entry| **entry == (self.key, self.radio))
            .ok_or(EINVAL)?;
        *original = (self.key, radio);
        Ok(replacement)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut keys = self.broker.keys.lock();
        if let Some(index) = keys
            .iter()
            .position(|&(key, radio)| key == self.key && radio == self.radio)
        {
            let _ = keys.remove(index);
        }
    }
}

/// Installation-bound access to one physical radio's authoritative journal.
pub(crate) struct Journal {
    lease: Arc<Lease>,
    installation: InstallationId,
}

/// Startup outcome: only a recovered journal can acknowledge detector
/// exposure. A deferred radio holds the same exclusive physical key, but
/// has no snapshot-writing capability and must not manufacture CAC credit.
pub(crate) enum Recovery<D> {
    Ready(Journal, History<D>),
    Deferred(DeferredJournal, History<D>),
}

/// A preboot read reserves the exact physical key and restores known
/// history immediately. Unknown history cannot be initialized until the
/// actual detector exposure inventory is qualified. In particular a
/// discovery-only firmware boot is not evidence of an empty DFS history.
pub(crate) enum Preboot<D> {
    Recovered(Journal, History<D>),
    Unqualified(UnqualifiedJournal),
}

/// Original physical key with unresolved history. No RF authority can be
/// constructed from this owner. The monotonic origin is retained through
/// firmware epochs; qualification must not restart its conservative NOP.
pub(crate) struct UnqualifiedJournal {
    lease: Arc<Lease>,
    physical: KVVec<Channel>,
    observed_ms: u64,
}

impl<D: AsRef<[DfsSlot]>> Preboot<D> {
    pub(crate) fn radio(&self) -> NonZeroU64 {
        match self {
            Self::Recovered(_, history) => history.radio(),
            Self::Unqualified(pending) => pending.lease.radio,
        }
    }
}

/// A current storage observation, not permission to assume that a previous
/// missing/failed load still describes the journal.
enum Observation {
    Known(Reply),
    Unknown { available: bool },
}

impl UnqualifiedJournal {
    fn new(
        broker: Arc<Broker>,
        key: RadioKey,
        radio: NonZeroU64,
        physical: &[Channel],
    ) -> Result<Self> {
        let lease = Lease::reserve(broker, key, radio)?;
        let observed_ms = monotonic_ms();
        let mut inventory = KVVec::with_capacity(physical.len(), GFP_KERNEL)?;
        inventory.extend_from_slice(physical, GFP_KERNEL)?;
        Ok(Self {
            lease,
            physical: inventory,
            observed_ms,
        })
    }

    fn observe(&self) -> Result<Observation> {
        match load(&self.lease) {
            Ok(reply) if reply.status == Status::Ok => Ok(Observation::Known(reply)),
            Ok(reply) if matches!(reply.status, Status::Missing | Status::Invalid) => {
                Ok(Observation::Unknown { available: true })
            }
            Err(ENODEV | ETIMEDOUT | EIO) => Ok(Observation::Unknown { available: false }),
            Ok(_) => Err(EIO),
            Err(error) => Err(error),
        }
    }

    fn restore<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        self,
        reply: Reply,
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> core::result::Result<(Journal, History<D>), (Error, Self)> {
        let (installation, history) =
            match restore_known(reply, self.lease.radio, &self.physical, allocate) {
                Ok(value) => value,
                Err(error) => return Err((error, self)),
            };
        // No RF authority or ticket has ever existed for this preboot
        // identity. Unlike DeferredJournal::retry, no reincarnation is needed.
        Ok((
            Journal {
                lease: self.lease,
                installation,
            },
            history,
        ))
    }

    /// Qualify unresolved preboot history against a *current* journal load.
    /// The daemon may have started, stopped or recovered its storage since
    /// the preboot observation. Restore valid history before constructing
    /// any RF owner. Only a fresh missing/damaged reply permits creating a
    /// writable unknown history; unavailability retains a deferred owner.
    /// All failures preserve the exact physical lease and monotonic origin.
    /// Run outside the RF owner and HIF/WLFW locks.
    pub(crate) fn qualify<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        self,
        possible_dfs: &[Channel],
        nop_ms: u64,
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> core::result::Result<Recovery<D>, (Error, Self)> {
        if let Err(error) = validate_inventory(&self.physical, possible_dfs, nop_ms) {
            return Err((error, self));
        }
        let observation = match self.observe() {
            Ok(value) => value,
            Err(error) => return Err((error, self)),
        };
        self.qualify_observed(observation, possible_dfs, nop_ms, allocate)
    }

    // Only the immediate prepare transaction can reuse its own fresh
    // observation. Never retain this value in a boot-spanning owner.
    fn qualify_observed<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        self,
        observation: Observation,
        possible_dfs: &[Channel],
        nop_ms: u64,
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> core::result::Result<Recovery<D>, (Error, Self)> {
        let available = match observation {
            Observation::Known(reply) => {
                return self
                    .restore(reply, allocate)
                    .map(|(journal, history)| Recovery::Ready(journal, history));
            }
            Observation::Unknown { available } => available,
        };
        let result = (|| {
            let dfs = allocate_history(&self.physical, None, allocate)?;
            unknown_history(
                self.lease.radio,
                self.observed_ms,
                nop_ms,
                dfs,
                possible_dfs,
            )
        })();
        let (installation, history) = match result {
            Ok(value) => value,
            Err(error) => return Err((error, self)),
        };
        Ok(if available {
            Recovery::Ready(
                Journal {
                    lease: self.lease,
                    installation,
                },
                history,
            )
        } else {
            Recovery::Deferred(
                DeferredJournal {
                    lease: self.lease,
                    installation,
                    physical: self.physical,
                },
                history,
            )
        })
    }
}

pub(crate) struct DeferredJournal {
    lease: Arc<Lease>,
    installation: InstallationId,
    physical: KVVec<Channel>,
}

fn validate_inventory(physical: &[Channel], possible_dfs: &[Channel], nop_ms: u64) -> Result {
    History::<[DfsSlot; 0]>::recovery_capacity(physical, None).map_err(|_| EINVAL)?;
    if nop_ms < 1_800_000
        || possible_dfs
            .iter()
            .enumerate()
            .any(|(i, channel)| !physical.contains(channel) || possible_dfs[..i].contains(channel))
    {
        return Err(EINVAL);
    }
    Ok(())
}

fn load(lease: &Lease) -> Result<Reply> {
    let reply = lease.broker.transact(Operation::Load, lease.key, &[])?;
    if reply.status == Status::Io {
        return Err(EIO);
    }
    Ok(reply)
}

fn unknown_history<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
    radio: NonZeroU64,
    now: u64,
    nop_ms: u64,
    dfs: D,
    possible_dfs: &[Channel],
) -> Result<(InstallationId, History<D>)> {
    let mut id = [0; 16];
    // SAFETY: the C RNG API initializes exactly the provided byte array.
    // An installation identifier is not a cryptographic credential.
    unsafe { bindings::get_random_bytes(id.as_mut_ptr().cast(), id.len()) };
    let installation = InstallationId::new(id).ok_or(EIO)?;
    let history = History::recover_unknown(radio, installation, now, nop_ms, dfs, possible_dfs)
        .map_err(|_| EINVAL)?;
    Ok((installation, history))
}

fn allocate_history<D: AsRef<[DfsSlot]>>(
    physical: &[Channel],
    records: Option<&[u8]>,
    allocate: impl FnOnce(usize) -> Result<D>,
) -> Result<D> {
    let capacity = History::<D>::recovery_capacity(physical, records).map_err(|_| EINVAL)?;
    let dfs = allocate(capacity)?;
    if dfs.as_ref().len() < capacity {
        return Err(ENOMEM);
    }
    Ok(dfs)
}

fn restore_known<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
    reply: Reply,
    radio: NonZeroU64,
    physical: &[Channel],
    allocate: impl FnOnce(usize) -> Result<D>,
) -> Result<(InstallationId, History<D>)> {
    let dfs = allocate_history(physical, Some(reply.journal()), allocate)?;
    let now = monotonic_ms();
    let clock = reply.clock.and_then(|sample| sample.at(now));
    let installation = journal_installation(reply.journal()).map_err(|_| EIO)?;
    let history = History::restore(radio, installation, now, clock, dfs, reply.journal())
        .map_err(|_| EINVAL)?;
    Ok((installation, history))
}

fn restore<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
    reply: Reply,
    radio: NonZeroU64,
    physical: &[Channel],
    possible_dfs: &[Channel],
    nop_ms: u64,
    allocate: impl FnOnce(usize) -> Result<D>,
) -> Result<(InstallationId, History<D>)> {
    match reply.status {
        Status::Ok => restore_known(reply, radio, physical, allocate),
        Status::Missing | Status::Invalid => {
            let dfs = allocate_history(physical, None, allocate)?;
            unknown_history(radio, monotonic_ms(), nop_ms, dfs, possible_dfs)
        }
        Status::Io => Err(EIO),
    }
}

impl DeferredJournal {
    /// Retry after the original authority is closed and drained. A retained
    /// valid journal replaces the provisional history, requiring a fresh
    /// never-reused runtime identity. If the store confirms missing/damaged
    /// history, preserve the original conservative monotonic NOP and ticket
    /// serial domain instead of restarting them.
    /// A failed retry returns the original token and history unchanged.
    /// No deferred checkpoint is written over the retained disk history.
    pub(crate) fn retry<D>(
        self,
        drained: History<D>,
        radio: NonZeroU64,
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> core::result::Result<(Journal, History<D>), (Error, Self, History<D>)>
    where
        D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>,
    {
        if drained.radio() != self.lease.radio || radio == drained.radio() {
            return Err((EINVAL, self, drained));
        }
        let reply = match load(&self.lease) {
            Ok(reply) => reply,
            Err(error) => return Err((error, self, drained)),
        };
        if matches!(reply.status, Status::Missing | Status::Invalid) {
            return Ok((
                Journal {
                    lease: self.lease,
                    installation: self.installation,
                },
                drained,
            ));
        }
        let result = (|| {
            let (installation, history) = restore_known(reply, radio, &self.physical, allocate)?;
            let lease = self.lease.reincarnate(radio)?;
            Ok((
                Journal {
                    lease,
                    installation,
                },
                history,
            ))
        })();
        result.map_err(|error| (error, self, drained))
    }
}

impl Journal {
    /// Strict recovery when the durable store is required. Missing/corrupt
    /// state retains possible NOP, not explicit first-installation credit.
    /// Allocate the union of complete physical inventory and saved records
    /// after loading, never from the currently selected band alone.
    pub(crate) fn recover<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        broker: Arc<Broker>,
        key: RadioKey,
        radio: NonZeroU64,
        physical: &[Channel],
        possible_dfs: &[Channel],
        nop_ms: u64,
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> Result<(Self, History<D>)> {
        validate_inventory(physical, possible_dfs, nop_ms)?;
        let lease = Lease::reserve(broker, key, radio)?;
        let reply = load(&lease)?;
        let (installation, history) =
            restore(reply, radio, physical, possible_dfs, nop_ms, allocate)?;
        Ok((
            Self {
                lease,
                installation,
            },
            history,
        ))
    }

    /// Reserve and load the physical journal before firmware exposure.
    /// A valid retained history is usable without knowing today's detector
    /// inventory. Missing/damaged/unavailable storage retains the exact
    /// original key and time without guessing which channels were exposed.
    /// The caller must qualify unknown history before constructing RF.
    pub(crate) fn preboot<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        broker: Arc<Broker>,
        key: RadioKey,
        radio: NonZeroU64,
        physical: &[Channel],
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> Result<Preboot<D>> {
        History::<D>::recovery_capacity(physical, None).map_err(|_| EINVAL)?;
        let pending = UnqualifiedJournal::new(broker, key, radio, physical)?;
        match pending.observe()? {
            Observation::Known(reply) => pending
                .restore(reply, allocate)
                .map(|(journal, history)| Preboot::Recovered(journal, history))
                .map_err(|(error, _)| error),
            Observation::Unknown { .. } => Ok(Preboot::Unqualified(pending)),
        }
    }

    /// Initial RF publication with already-qualified detector candidates.
    /// Missing/damaged history is not explicit first installation. Actual
    /// storage unavailability retains a deferred owner, while malformed
    /// caller input or allocation failure still fails.
    pub(crate) fn prepare<D: AsRef<[DfsSlot]> + AsMut<[DfsSlot]>>(
        broker: Arc<Broker>,
        key: RadioKey,
        radio: NonZeroU64,
        physical: &[Channel],
        possible_dfs: &[Channel],
        nop_ms: u64,
        allocate: impl FnOnce(usize) -> Result<D>,
    ) -> Result<Recovery<D>> {
        validate_inventory(physical, possible_dfs, nop_ms)?;
        let pending = UnqualifiedJournal::new(broker, key, radio, physical)?;
        let observation = pending.observe()?;
        pending
            .qualify_observed(observation, possible_dfs, nop_ms, allocate)
            .map_err(|(error, _)| error)
    }

    /// Obtain optional clock evidence outside the RF owner lock.
    pub(crate) fn clock(&self) -> Option<ClockSample> {
        let reply = self
            .lease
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
        if owner.radio() != self.lease.radio {
            return Err(EINVAL);
        }
        let now = monotonic_ms();
        let bounds: Option<ClockBounds> = clock.and_then(|sample| sample.at(now));
        if let Some(bounds) = bounds {
            owner.reconcile_dfs_clock(now, bounds).map_err(|_| EINVAL)?;
        }
        let checkpoint = owner
            .begin_dfs_checkpoint(self.installation, now, bounds, &mut bytes)
            .map_err(|_| EINVAL)?;
        Ok(PendingSnapshot {
            lease: self.lease.clone(),
            checkpoint,
            bytes,
        })
    }
}

/// One original owner snapshot, pending actual durable I/O.
#[must_use = "retire the original snapshot with write and complete"]
pub(crate) struct PendingSnapshot {
    lease: Arc<Lease>,
    checkpoint: DfsCheckpoint,
    bytes: KVVec<u8>,
}

impl PendingSnapshot {
    /// Perform actual storage I/O outside the RF owner lock.
    pub(crate) fn write(self) -> CompletedSnapshot {
        let result = self
            .lease
            .broker
            .transact(
                Operation::Save,
                self.lease.key,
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
            lease: self.lease,
            checkpoint: self.checkpoint,
            result,
        }
    }
}

/// The exact completed write, including a failure with no outstanding writer.
#[must_use = "confirm or abort the original RF owner's checkpoint"]
pub(crate) struct CompletedSnapshot {
    lease: Arc<Lease>,
    checkpoint: DfsCheckpoint,
    result: Result,
}
impl CompletedSnapshot {
    /// Apply only to the original owner under its lock. Failure leaves
    /// pending detector reservations closed and marks the journal dirty.
    pub(crate) fn complete<P: PolicyProvider>(self, owner: &mut Owner<'_, P>) -> Result {
        if owner.radio() != self.lease.radio {
            return Err(EINVAL);
        }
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
