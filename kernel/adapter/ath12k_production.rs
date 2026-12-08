// SPDX-License-Identifier: GPL-2.0-only
//! Native Linux platform entry for the complete WSI physical group.
//! A single member's removal closes the entire shared DMA/firmware epoch.
//! The process worker and original callback leases own distinct lifetimes.

use core::{marker::PhantomData, num::NonZeroU64, pin::Pin};
use kernel::{
    device::{Bound, Core, Device},
    device_id::IdArray,
    driver, of, platform,
    prelude::*,
    sync::{Arc, Mutex, lock::Lock},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    platform_group::{Binding, BindingPhase, Bindings, Topology},
    platform_lifecycle::{Admission, Inventory, Phase},
    transport::BootIdentity,
};

use super::{
    ath12k_platform::{Graph, PendingGroup, PreparedMember, ReadyGroup},
    irq_lock::{IrqSave, flush},
    recovery, wlfw,
};

unsafe extern "C" {
    fn wireless_redox_platform_module_hold() -> bool;
    fn wireless_redox_platform_module_release();
}

pub(super) const OF_IDS: IdArray<of::DeviceId, (), 2> = IdArray::new([
    (of::DeviceId::new(kernel::c_str!("qcom,ipq5332-wifi")), ()),
    (of::DeviceId::new(kernel::c_str!("qcom,qcn6432-wifi")), ()),
]);

struct ModulePin;

impl ModulePin {
    fn acquire() -> Result<Self> {
        // SAFETY: the C helper pins its own current module, never a caller
        // supplied pointer.
        if unsafe { wireless_redox_platform_module_hold() } {
            Ok(Self)
        } else {
            Err(ENODEV)
        }
    }
}

impl Drop for ModulePin {
    fn drop(&mut self) {
        // SAFETY: acquire obtained exactly one reference.
        unsafe { wireless_redox_platform_module_release() };
    }
}

type Group<F> = recovery::Group<
    <F as Frontend>::Platform,
    <<F as Frontend>::Control as wlfw::Control>::Protocol,
    <F as Frontend>::Upper,
>;

/// IRQ-safe original boot notification. The coordinator queues retirement,
/// never joins the notifying WLFW, HIF or MAC worker inline.
pub(crate) trait FaultSignal: Send + Sync {
    fn failed(&self, boot: BootIdentity);
}

/// Supplies the concrete upper composition and physical fence backend.
///
/// # Safety
/// Private preparation must never publish a socket, IRQ, DMA descriptor,
/// hardware callback or userspace interface. The returned group owns all
/// such publication and retirement. Every asynchronous fault source must
/// notify the supplied signal using its original boot. Its concrete
/// platform fence must establish real DMA quiescence, not firmware OFF.
pub(crate) unsafe trait Frontend: Send + 'static {
    type Control: wlfw::Control;
    type Platform: recovery::Platform + Send + 'static;
    type Upper: recovery::GroupUpper + Send + 'static;

    fn prepare(group: ReadyGroup, fault: Arc<dyn FaultSignal>) -> Result<Group<Self>>
    where
        Self: Sized;
}

struct Gate {
    queue_open: bool,
    invalidated: bool,
    inventory: Option<Inventory>,
}

struct State<F: Frontend> {
    bindings: Bindings,
    pending: Option<PendingGroup>,
    group: Option<KBox<Group<F>>>,
    retirement_attempted: bool,
}

impl<F: Frontend> State<F> {
    #[inline(never)]
    fn prepare(&mut self, id: u8, fault: Arc<dyn FaultSignal>) -> Result {
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let ready = PendingGroup::seal(&mut self.pending, id)?;
        self.group = Some(storage.write(F::prepare(ready, fault)?));
        Ok(())
    }

    fn retire(&mut self) -> Result {
        self.retirement_attempted = true;
        self.bindings.close();
        if self.bindings.phase() != BindingPhase::Closing {
            return Ok(());
        }
        // Private assembly has never published anything.
        self.pending = None;
        // Before firmware ingress opens, join only the original preboot
        // registrations. No powered register access or physical proof is
        // necessary. After activation use the complete physical barriers.
        if let Some(group) = self.group.as_mut() {
            match group.cancel_unbooted() {
                Ok(true) => self.group = None,
                Ok(false) => (),
                Err(failure) => {
                    pr_err!("ath12k preboot rollback failed: {:?}\n", failure);
                    return Err(EIO);
                }
            }
        }
        if let Some(group) = self.group.as_mut() {
            loop {
                match group.advance() {
                    Ok(Some(_)) => (),
                    Ok(None) if group.phase() == Phase::Retired => break,
                    Ok(None) => return Err(EIO),
                    Err(failure) => {
                        pr_err!("ath12k group recovery failed: {:?}\n", failure);
                        return Err(EIO);
                    }
                }
            }
        }
        self.group = None;
        self.bindings.finish(false).map_err(|_| EIO)
    }
}

#[pin_data]
struct Worker<F: Frontend> {
    id: u8,
    admission: Admission,
    #[pin]
    gate: Lock<Gate, IrqSave>,
    #[pin]
    state: Mutex<State<F>>,
    #[pin]
    work: DelayedWork<Self>,
    // Retains executable text even on a failed non-fallible unbind.
    _module: ModulePin,
}

kernel::impl_has_delayed_work! {
    impl{F: Frontend} HasDelayedWork<Worker<F>> for Worker<F> { self.work }
}

struct Signal<F: Frontend>(Arc<Worker<F>>);

impl<F: Frontend> FaultSignal for Signal<F> {
    fn failed(&self, boot: BootIdentity) {
        let mut gate = self.0.gate.lock();
        if !gate.queue_open
            || gate.invalidated
            || !gate
                .inventory
                .as_ref()
                .is_some_and(|inventory| inventory.contains(boot))
        {
            return;
        }
        self.0.admission.close();
        gate.invalidated = true;
        let _ = workqueue::system().enqueue_delayed::<Arc<Worker<F>>, 0>(self.0.clone(), 0);
    }
}

impl<F: Frontend> Worker<F> {
    fn new(id: u8, topology: Topology) -> Result<Arc<Self>> {
        let module = ModulePin::acquire()?;
        Arc::pin_init(
            pin_init!(Self {
                id,
                admission: Admission::new(),
                gate <- Lock::new(Gate {
                    queue_open: true,
                    invalidated: false,
                    inventory: None,
                }, kernel::c_str!("ath12k-platform-gate"), kernel::static_lock_class!()),
                state <- kernel::new_mutex!(State {
                    bindings: Bindings::new(topology),
                    pending: None,
                    group: None,
                retirement_attempted: false,
                }, "ath12k-platform-group"),
                work <- kernel::new_delayed_work!("ath12k-platform-group-work"),
                _module: module,
            }),
            GFP_KERNEL,
        )
        .map_err(Into::into)
    }

    fn admit(
        this: &Arc<Self>,
        acquire: &mut dyn FnMut() -> Result<KBox<PreparedMember>>,
    ) -> Result<Binding> {
        let mut state = this.state.lock();
        let _activity = this.admission.enter().map_err(|_| EBUSY)?;
        if state.bindings.phase() != BindingPhase::Collecting {
            return Err(EBUSY);
        }
        let mut input = Some(acquire()?);
        let binding = input.as_ref().ok_or(EINVAL)?.binding();
        // Stage callback admission without modifying the live callback
        // inventory. Commit only after the actual physical owner transfers.
        let mut callbacks = state.bindings.clone();
        let inventory = callbacks.admit(binding).map_err(|_| EBUSY)?;
        if let Some(group) = state.pending.as_mut() {
            group.admit(&mut input)?;
        } else {
            state.pending = Some(PendingGroup::new(&mut input)?);
        }
        state.bindings = callbacks;
        if let Some(inventory) = inventory {
            let mut gate = this.gate.lock();
            gate.inventory = Some(inventory);
            if gate.queue_open && !gate.invalidated {
                let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.clone(), 0);
            }
        }
        Ok(binding)
    }

    fn close_queue(&self) {
        {
            let mut gate = self.gate.lock();
            self.admission.close();
            gate.invalidated = true;
            gate.queue_open = false;
        }
        // No new work can queue. Never hold a state or registry mutex
        // across the synchronous join.
        flush(&self.work);
    }

    fn detach(&self, binding: Binding, abandon: bool) -> bool {
        self.close_queue();
        let mut state = self.state.lock();
        if !state.bindings.contains(binding) {
            pr_err!("ath12k foreign platform detach\n");
            return false;
        }
        state.bindings.close();
        if state.bindings.phase() == BindingPhase::Closing {
            // An unexpected drvdata drop has no bound-device guarantee.
            // A failed remove cannot be retried after Linux tears down
            // this member's DMA configuration.
            if abandon || state.retire().is_err() {
                let _ = state.bindings.finish(true);
                pr_err!("ath12k group permanently quarantined\n");
            }
        }
        if state.bindings.detach(binding).is_err() {
            pr_err!("ath12k invalid platform detach transition\n");
            return false;
        }
        state.bindings.reapable()
    }
}

impl<F: Frontend> WorkItem for Worker<F> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        let mut state = this.state.lock();
        if state.bindings.phase() == BindingPhase::Starting && !this.gate.lock().invalidated {
            let startup = (|| {
                let fault: Arc<dyn FaultSignal> = Arc::new(Signal(this.clone()), GFP_KERNEL)?;
                state.prepare(this.id, fault)?;
                if this.gate.lock().invalidated {
                    state.group = None;
                    return Err(EBUSY);
                }
                state
                    .group
                    .as_mut()
                    .ok_or(EIO)?
                    .start_once(&this.admission)
                    .map_err(|failure| {
                        pr_err!("ath12k group startup failed: {:?}\n", failure);
                        EIO
                    })?;
                let gate = this.gate.lock();
                if gate.invalidated {
                    return Err(EBUSY);
                }
                state.bindings.running().map_err(|_| EIO)
            })();
            if startup.is_err() {
                let mut gate = this.gate.lock();
                this.admission.close();
                gate.invalidated = true;
            }
        }
        let retire = {
            let gate = this.gate.lock();
            gate.queue_open && gate.invalidated && !state.retirement_attempted
        };
        if retire {
            // On a fault while still bound, retain a failed retirement
            // for a final remove-time attempt. No asynchronous retry.
            // Once unbind closes the queue, only that original callback
            // may advance retirement while its DMA configuration is live.
            let _ = state.retire();
        }
    }
}

trait Entry: Send + Sync {
    fn id(&self) -> u8;
    fn topology(&self) -> &Topology;
    fn admit(&self, acquire: &mut dyn FnMut() -> Result<KBox<PreparedMember>>) -> Result<Binding>;
    fn detach(&self, binding: Binding, abandon: bool) -> bool;
}

struct EntryOwner<F: Frontend> {
    worker: Arc<Worker<F>>,
    // The registry compares OF pointer identities even after hardware
    // resources have been retired. Keep every original node reference.
    graph: Graph,
}

impl<F: Frontend> Entry for EntryOwner<F> {
    fn id(&self) -> u8 {
        self.worker.id
    }
    fn topology(&self) -> &Topology {
        self.graph.topology()
    }
    fn admit(&self, acquire: &mut dyn FnMut() -> Result<KBox<PreparedMember>>) -> Result<Binding> {
        Worker::admit(&self.worker, acquire)
    }
    fn detach(&self, binding: Binding, abandon: bool) -> bool {
        self.worker.detach(binding, abandon)
    }
}

struct Registry {
    serial: u64,
    entries: KVVec<Arc<dyn Entry>>,
}

kernel::sync::global_lock! {
    // SAFETY: register initializes the registry before the first probe.
    unsafe(uninit) static GROUPS: Mutex<Registry> = Registry {
        serial: 0,
        entries: KVVec::new(),
    };
}

struct Lease {
    entry: Arc<dyn Entry>,
    binding: Binding,
}

impl Lease {
    fn detach(self, abandon: bool) {
        if self.entry.detach(self.binding, abandon) {
            let mut registry = GROUPS.lock();
            if let Some(index) = registry
                .entries
                .iter()
                .position(|entry| Arc::ptr_eq(entry, &self.entry))
            {
                let _ = registry.entries.remove(index);
            }
            if registry.entries.is_empty() {
                registry.entries = KVVec::new();
            }
        }
    }
}

fn next_boot() -> Result<BootIdentity> {
    let mut registry = GROUPS.lock();
    let serial = registry
        .serial
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(EOVERFLOW)?;
    registry.serial = serial.get();
    Ok(BootIdentity {
        device: serial,
        generation: NonZeroU64::MIN,
    })
}

fn admit<F: Frontend>(graph: Graph, device: &Device<Bound>, boot: BootIdentity) -> Result<Lease> {
    let topology = *graph.topology();
    let mut acquire = || {
        // SAFETY: original exclusive platform probe and still-open
        // group admission; the group retains each successful lease.
        let member = unsafe { PreparedMember::acquire(device, boot) }?;
        if *member.topology() != topology {
            return Err(EINVAL);
        }
        Ok(member)
    };
    let mut registry = GROUPS.lock();
    for entry in &registry.entries {
        if entry.topology() == graph.topology() {
            let binding = entry.admit(&mut acquire)?;
            return Ok(Lease {
                entry: entry.clone(),
                binding,
            });
        }
        if graph
            .topology()
            .nodes()
            .any(|node| entry.topology().slot(node.id).is_some())
        {
            return Err(EBUSY);
        }
    }
    let id = (0..u8::MAX)
        .find(|id| registry.entries.iter().all(|entry| entry.id() != *id))
        .ok_or(ENOSPC)?;
    let worker = Worker::<F>::new(id, *graph.topology())?;
    let entry: Arc<dyn Entry> = Arc::new(EntryOwner { worker, graph }, GFP_KERNEL)?;
    // Reserve registry space before an admission can queue real startup.
    registry.entries.reserve(1, GFP_KERNEL)?;
    registry.entries.push(entry.clone(), GFP_KERNEL)?;
    let binding = match entry.admit(&mut acquire) {
        Ok(binding) => binding,
        Err(error) => {
            let index = registry.entries.len() - 1;
            let _ = registry.entries.remove(index);
            return Err(error);
        }
    };
    Ok(Lease { entry, binding })
}

/// Platform bus callback, independently bound once per physical DT node.
#[pin_data(PinnedDrop)]
pub(crate) struct Driver<F: Frontend> {
    #[pin]
    lease: Mutex<Option<Lease>>,
    frontend: PhantomData<F>,
}

impl<F: Frontend> platform::Driver for Driver<F> {
    type IdInfo = ();
    const OF_ID_TABLE: Option<of::IdTable<Self::IdInfo>> = Some(&OF_IDS);

    fn probe(pdev: &platform::Device<Core>, id: Option<&()>) -> Result<Pin<KBox<Self>>> {
        id.ok_or(ENODEV)?;
        // Allocate drvdata before the irreversible callback admission.
        let driver = KBox::pin_init(
            pin_init!(Self {
                lease <- kernel::new_mutex!(None, "ath12k-platform-lease"),
                frontend: PhantomData,
            }),
            GFP_KERNEL,
        )?;
        let device: &Device<Core> = pdev.as_ref();
        let bound: &Device<Bound> = device;
        let graph = Graph::discover(bound)?;
        let lease = admit::<F>(graph, bound, next_boot()?)?;
        *driver.lease.lock() = Some(lease);
        Ok(driver)
    }

    fn unbind(_pdev: &platform::Device<Core>, this: Pin<&Self>) {
        let lease = this.lease.lock().take();
        if let Some(lease) = lease {
            lease.detach(false);
        }
    }
}

#[pinned_drop]
impl<F: Frontend> PinnedDrop for Driver<F> {
    fn drop(self: Pin<&mut Self>) {
        let lease = self.lease.lock().take();
        if let Some(lease) = lease {
            pr_err!("ath12k platform drvdata dropped without unbind\n");
            lease.detach(true);
        }
    }
}

/// Register the real Linux platform entry. The concrete production module
/// must supply a qualified upper and physical fence, never a diagnostic.
///
/// # Safety
/// Called once per module lifetime before any platform callback.
pub(crate) unsafe fn register<F: Frontend>(
    name: &'static CStr,
    module: &'static ThisModule,
) -> Result<Pin<KBox<driver::Registration<platform::Adapter<Driver<F>>>>>> {
    // SAFETY: caller ensures unique initialization.
    unsafe { GROUPS.init() };
    Ok(KBox::pin_init(
        driver::Registration::new(name, module),
        GFP_KERNEL,
    )?)
}
