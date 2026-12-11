// SPDX-License-Identifier: GPL-2.0-only
//! Actual process-context QRTR/WLFW service, with bounded receive passes.
//!
//! The socket callback only queues the original work item. The native lane,
//! immutable file owner, deferred indications and socket all share one mutex.
//! A separate delayed work item wakes the worker for command deadlines;
//! it cannot dispatch or publish independently.

use core::num::NonZeroU64;
use kernel::{
    prelude::*,
    sync::{Arc, ArcBorrow, Mutex, lock::Lock},
    time::{Instant, Monotonic, msecs_to_jiffies},
    workqueue::{self, DelayedWork, WorkItem},
};
use wireless_ath12k::{
    firmware_boot::{Boot, HostSettings, M3Loader, MemoryMode, Phase},
    qmi::{Datagram, Kind, MessageId},
    qmi_download::MAX_DATAGRAM_BYTES,
    qmi_session::{Identity, Ticket},
    qmi_target::{Image, TargetResponse},
    qrtr::Event as QrtrEvent,
    transport::BootIdentity,
    wlfw::{self, Backlog, Deferred, Event, Lane},
};

use super::{
    firmware_memory, hif_start, htc,
    irq_lock::{IrqSave, flush},
    platform_resources,
    qrtr::{self, Socket, Wake},
    remoteproc,
    wlfw_files::{File, Files},
    wlfw_group,
};

const PASS_BUDGET: usize = 64;

// The target exports the synchronous SHA-256 library function. Hash only
// the exact selected extent retained by the original download owner.
unsafe extern "C" {
    fn sha256(data: *const u8, len: usize, out: *mut u8);
}

#[inline(never)]
fn artifact_digest(bytes: &[u8]) -> [u8; 32] {
    let mut digest = [0; 32];
    // SAFETY: the source remains readable for its full extent, and digest
    // is an exclusive writable 32-byte buffer. The call retains no pointer.
    unsafe { sha256(bytes.as_ptr(), bytes.len(), digest.as_mut_ptr()) };
    digest
}

fn elapsed_ms(epoch: Instant<Monotonic>) -> u64 {
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(0)
}

#[derive(Debug)]
pub(crate) enum Failure {
    Kernel(Error),
    Receive(qrtr::ReceiveError),
    Protocol(wlfw::Error),
    Group(wireless_ath12k::qmi_group::Error),
    Boot(wireless_ath12k::firmware_boot::Error),
    Files(wireless_ath12k::firmware_files::LoadError<Error>),
    Hif(hif_start::Failure),
    Publish(wlfw::PublishError<Error>),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}
impl From<wlfw::Error> for Failure {
    fn from(error: wlfw::Error) -> Self {
        Self::Protocol(error)
    }
}
impl From<wireless_ath12k::firmware_boot::Error> for Failure {
    fn from(error: wireless_ath12k::firmware_boot::Error) -> Self {
        Self::Boot(error)
    }
}

type Outcome<T> = core::result::Result<T, Failure>;

/// Upper-layer runtime integration of one service. Native WLFW and
/// HIF startup do not delegate phase transitions or wire commands here.
/// All methods run in its serialized process worker. Group negotiation,
/// memory grants and BAR mapping are owned by the native worker itself.
/// Never synchronously join this worker in a callback.
pub(crate) trait Control: Send + 'static {
    fn host_settings(&self) -> HostSettings<'_>;
    fn target(&mut self, target: TargetResponse<'_>) -> Result;
    type Protocol: htc::Protocol;
    /// Progress upper-layer operations only after all native WMI/HTT,
    /// packet, LMAC and NAPI startup steps have completed across the group.
    /// Runs under the group publication gate: do not reenter it or join
    /// callbacks. The original boot is borrowed read-only so consumers
    /// can inspect retained board/calibration provenance without reopening
    /// files or retaining a pointer beyond this serialized pass.
    /// Return true only if another pass can progress.
    fn runtime(
        &mut self,
        hif: &hif_start::Owner<Self::Protocol>,
        boot: &Boot<File>,
    ) -> Result<bool>;
    /// Explicit RX decapsulation policy; independent of factory-test metadata.
    fn decap(&self) -> wireless_ath12k::wmi_init::Decap;
    fn logging(&self) -> bool;
    /// Notify the original group coordinator exactly once. It must
    /// enqueue recovery for the already-invalidated group, not join inline.
    fn failed(&mut self, boot: BootIdentity, origin: Option<Identity>, reason: Failure);
}

struct Retained(KVVec<u8>);

impl AsRef<[u8]> for Retained {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

struct Engine<C: Control> {
    control: C,
    hif: hif_start::Owner<C::Protocol>,
    resources: platform_resources::Owner,
    memory: firmware_memory::Group,
    group: wlfw_group::Group,
    files: Files,
    epoch: Instant<Monotonic>,
    lane: Option<Lane<File>>,
    backlog: Backlog<Retained>,
    output: KVVec<u8>,
}

impl<C: Control> Engine<C> {
    fn connect(&mut self, identity: Identity) -> Outcome<()> {
        if identity.boot != self.resources.boot() || self.lane.is_some() {
            return Err(EINVAL.into());
        }
        self.group.connect(identity).map_err(Failure::Group)?;
        self.lane = Some(Lane::new(identity, self.files.policy()));
        Ok(())
    }

    fn retain(&mut self, origin: Identity, datagram: Datagram<'_>) -> Outcome<()> {
        let mut bytes =
            KVVec::with_capacity(datagram.payload.len(), GFP_KERNEL).map_err(Error::from)?;
        bytes
            .extend_from_slice(datagram.payload, GFP_KERNEL)
            .map_err(Error::from)?;
        self.backlog
            .push(Deferred::new(origin, datagram, Retained(bytes))?)?;
        Ok(())
    }

    fn send(
        group: &wlfw_group::Group,
        lane: &mut Lane<File>,
        socket: &mut Socket<Worker<C>>,
        ticket: Ticket,
        output: &[u8],
        length: usize,
        epoch: Instant<Monotonic>,
    ) -> Outcome<()> {
        let bytes = output.get(..length).ok_or(EINVAL)?;
        let boot = lane.boot().identity().boot;
        group
            .publish(boot, || {
                lane.publish(ticket, bytes, elapsed_ms(epoch), |origin, bytes| {
                    socket.send_command(origin, bytes)
                })
            })?
            .map_err(Failure::Publish)
    }

    fn dispatch(
        control: &mut C,
        resources: &platform_resources::Owner,
        memory: &firmware_memory::Group,
        group: &wlfw_group::Group,
        lane: &mut Lane<File>,
        socket: &mut Socket<Worker<C>>,
        output: &mut [u8],
        event: Event<'_>,
        epoch: Instant<Monotonic>,
    ) -> Outcome<bool> {
        match event {
            Event::Ignore | Event::Ready => Ok(true),
            Event::Deferred => Ok(false),
            Event::Response(target) => {
                if let Some(target) = target {
                    control.target(target)?;
                }
                Ok(true)
            }
            Event::Memory(token) => {
                let (ticket, length) = resources
                    .with(|armed| armed.prepare_memory(lane.boot_mut(), &token, memory, output))?;
                Self::send(group, lane, socket, ticket, output, length, epoch)?;
                Ok(true)
            }
        }
    }

    fn receive(
        &mut self,
        socket: &mut Socket<Worker<C>>,
        origin: Identity,
        datagram: Datagram<'_>,
        now: u64,
    ) -> Outcome<()> {
        let lane = self.lane.as_mut().ok_or(EINVAL)?;
        // Once a valid early indication was retained, keep subsequent
        // boot indications in order; responses always bypass the queue.
        if self.backlog.front().is_some()
            && datagram.header.kind == Kind::Indication
            && matches!(
                datagram.header.message,
                MessageId::REQUEST_MEMORY | MessageId::MEMORY_READY | MessageId::FIRMWARE_READY
            )
        {
            if origin != lane.boot().identity() {
                return Err(Failure::Protocol(wlfw::Error::Identity));
            }
            return self.retain(origin, datagram);
        }
        let event = lane.receive(origin, datagram, now)?;
        if !Self::dispatch(
            &mut self.control,
            &self.resources,
            &self.memory,
            &self.group,
            lane,
            socket,
            &mut self.output,
            event,
            self.epoch,
        )? {
            self.retain(origin, datagram)?;
        }
        Ok(())
    }

    // One bounded provenance observation before the original M3 request.
    // Avoid formatting complete firmware allocations or growing the main
    // startup state-machine frame with the diagnostic.
    #[inline(never)]
    fn log_file_receipts(boot: &Boot<File>) -> Outcome<()> {
        let provenance = boot.board_provenance()?.ok_or(EINVAL)?;
        kernel::pr_info!(
            "Wave7 board download: receipt={:?} source={:?} image={:?} sha256={:02x?}\n",
            provenance.board_receipt,
            provenance.board_source.source(),
            provenance.profile.board(),
            artifact_digest(provenance.profile.board().bytes()),
        );
        kernel::pr_info!(
            "Wave7 calibration download: boot={:?} state={:?} source={:?} image={:?} sha256={:02x?}\n",
            provenance.origin,
            provenance.calibration,
            provenance.calibration_source.map(|source| source.source()),
            provenance.profile.calibration(),
            provenance
                .profile
                .calibration()
                .map(|image| artifact_digest(image.bytes())),
        );
        Ok(())
    }

    fn advance(&mut self, socket: &mut Socket<Worker<C>>, now: u64) -> Outcome<bool> {
        let Some(lane) = &mut self.lane else {
            return Ok(false);
        };
        lane.check_deadline(now)?;
        if let Some(front) = self.backlog.front() {
            let (origin, datagram) = front.datagram();
            let event = lane.receive(origin, datagram, now)?;
            if Self::dispatch(
                &mut self.control,
                &self.resources,
                &self.memory,
                &self.group,
                lane,
                socket,
                &mut self.output,
                event,
                self.epoch,
            )? {
                drop(self.backlog.pop());
                return Ok(true);
            }
        }
        if lane.deadline().is_some() {
            return Ok(false);
        }
        let boot = lane.boot_mut();
        let phase = boot.phase();
        let file_active = boot.file_active();
        let command = match phase {
            Phase::Phy => boot.prepare_phy(&mut self.output)?,
            Phase::Registration => boot.prepare_registration(&mut self.output)?,
            Phase::Group => {
                let mut settings = self.control.host_settings();
                settings.memory_mode = self.resources.with(|armed| Ok(armed.fixed().mode))?;
                let Some(command) = self.group.prepare_host(boot, settings, &mut self.output)?
                else {
                    return Ok(false);
                };
                command
            }
            Phase::Target => boot.prepare_target(&mut self.output)?,
            Phase::DeviceInfo => boot.prepare_device(&mut self.output)?,
            Phase::MapBar => {
                self.resources.with(|armed| armed.map_bar(boot))?;
                return Ok(true);
            }
            Phase::Ini | Phase::Regdb | Phase::Board | Phase::Calibration if file_active => {
                boot.prepare_file(&mut self.output)?
            }
            Phase::Ini | Phase::Regdb | Phase::Board | Phase::Calibration => {
                self.files.prepare(boot).map_err(Failure::Files)?;
                return Ok(true);
            }
            Phase::M3 if boot.policy().m3 == M3Loader::Remoteproc => {
                Self::log_file_receipts(boot)?;
                boot.prepare_image(Image::RemoteprocM3, &mut self.output)?
            }
            Phase::Ready => boot.prepare_logging(self.control.logging(), &mut self.output)?,
            Phase::Configuration => boot.prepare_configuration(&mut self.output)?,
            Phase::AwaitMemory
            | Phase::MemoryRequested
            | Phase::AwaitMemoryReady
            | Phase::AwaitFirmwareReady
            | Phase::Stopped => return Ok(false),
            Phase::Faulted | Phase::Lost => return Err(ENODEV.into()),
            Phase::AwaitMsi => {
                self.group
                    .publish(boot.identity().boot, || self.hif.confirm_msi(boot))?
                    .map_err(Failure::Hif)?;
                return Ok(true);
            }
            Phase::Mode => boot.prepare_start(self.group.mode(), &mut self.output)?,
            Phase::AwaitHif => {
                self.group
                    .publish(boot.identity().boot, || {
                        self.hif.start(boot, || elapsed_ms(self.epoch))
                    })?
                    .map_err(Failure::Hif)?;
                return Ok(true);
            }
            Phase::Running => {
                return match self
                    .group
                    .startup(boot.identity().boot, |group, test_mode| {
                        self.hif
                            .progress(boot, group, test_mode, self.control.decap(), || {
                                elapsed_ms(self.epoch)
                            })
                    })?
                    .map_err(Failure::Hif)?
                {
                    hif_start::Progress::Wait => Ok(false),
                    hif_start::Progress::Advanced => Ok(true),
                    hif_start::Progress::Runtime => self
                        .group
                        .startup(boot.identity().boot, |_, _| {
                            self.control.runtime(&self.hif, boot)
                        })?
                        .map_err(Failure::Kernel),
                };
            }
            // Wave 7 uses remoteproc-owned M3 and no auxiliary image.
            Phase::M3 | Phase::Auxiliary => return Err(EINVAL.into()),
        };
        Self::send(
            &self.group,
            lane,
            socket,
            command.0,
            &self.output,
            command.1,
            self.epoch,
        )?;
        Ok(true)
    }

    fn close(&mut self) {
        if let Some(lane) = &mut self.lane {
            let _ = lane.close();
        }
        self.hif.detach_wake();
        self.backlog = Backlog::new();
    }

    fn origin(&self) -> Option<Identity> {
        self.lane.as_ref().map(|lane| lane.boot().identity())
    }
}

struct State<C: Control> {
    engine: Engine<C>,
    socket: Option<Socket<Worker<C>>>,
    receive: KVVec<u8>,
}

impl<C: Control> State<C> {
    fn close(&mut self) {
        drop(self.socket.take());
        self.engine.close();
    }

    fn pass(&mut self, worker: &Worker<C>) -> Outcome<bool> {
        let Some(socket) = &mut self.socket else {
            return Ok(false);
        };
        for _ in 0..PASS_BUDGET {
            if *worker.closed.lock() {
                return Ok(false);
            }
            if !self.engine.group.active() {
                return Err(ENODEV.into());
            }
            let now = worker.now();
            if let Some(lane) = &mut self.engine.lane {
                lane.check_deadline(now)?;
            }
            match socket
                .receive(&mut self.receive)
                .map_err(Failure::Receive)?
            {
                Some(QrtrEvent::Ignore) => (),
                Some(QrtrEvent::Connected(identity)) => self.engine.connect(identity)?,
                Some(QrtrEvent::Lost(_)) => return Err(ENODEV.into()),
                Some(QrtrEvent::Data { origin, datagram }) => {
                    self.engine.receive(socket, origin, datagram, now)?;
                    // Progress the boot between incoming datagrams; unrelated
                    // traffic must not starve retained indications or sends.
                    if !*worker.closed.lock() && self.engine.group.active() {
                        self.engine.advance(socket, worker.now())?;
                    }
                }
                None => {
                    if !self.engine.advance(socket, now)? {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    fn deadline(&self) -> Option<u64> {
        [
            self.engine.lane.as_ref().and_then(Lane::deadline),
            self.engine.hif.deadline(),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}

#[pin_data]
struct Worker<C: Control> {
    boot: BootIdentity,
    epoch: Instant<Monotonic>,
    #[pin]
    closed: Lock<bool, IrqSave>,
    #[pin]
    state: Mutex<State<C>>,
    #[pin]
    receive: DelayedWork<Self>,
    #[pin]
    timer: DelayedWork<Self, 1>,
}

kernel::impl_has_delayed_work! {
    impl{C: Control} HasDelayedWork<Worker<C>> for Worker<C> { self.receive }
    impl{C: Control} HasDelayedWork<Worker<C>, 1> for Worker<C> { self.timer }
}

impl<C: Control> Worker<C> {
    fn now(&self) -> u64 {
        elapsed_ms(self.epoch)
    }

    fn queue(this: ArcBorrow<'_, Self>) {
        // Queue while the IRQ-safe close gate is held. A socket callback
        // never takes the state mutex or waits for work completion.
        let closed = this.closed.lock();
        if !*closed {
            let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 0>(this.into(), 0);
        }
    }

    fn schedule_timer(this: &Arc<Self>, deadline: u64) {
        let delay = deadline.saturating_sub(this.now()).max(1);
        let delay = msecs_to_jiffies(u32::try_from(delay).unwrap_or(u32::MAX));
        let closed = this.closed.lock();
        if !*closed {
            // Previous deadlines are monotonically earlier. If that
            // timer is pending it will wake us to recompute the new one.
            let _ = workqueue::system().enqueue_delayed::<Arc<Self>, 1>(this.clone(), delay);
        }
    }

    #[inline(never)]
    fn log_failed_file(state: &State<C>) {
        if let Some((receipt, source)) = state
            .engine
            .lane
            .as_ref()
            .and_then(|lane| lane.boot().failed_file())
        {
            kernel::pr_info!(
                "Wave7 failed firmware download: receipt={:?} source={:?} sha256={:02x?}\n",
                receipt,
                source.map(File::source),
                source.map(|file| artifact_digest(file.as_ref())),
            );
        }
    }

    fn fail(&self, state: &mut State<C>, reason: Failure) {
        *self.closed.lock() = true;
        let origin = state.engine.origin();
        let first = state.engine.group.fail(self.boot);
        Self::log_failed_file(state);
        state.close();
        if first {
            state.engine.control.failed(self.boot, origin, reason);
        }
    }
}

impl<C: Control> Wake for Worker<C> {
    fn wake(this: ArcBorrow<'_, Self>) {
        Self::queue(this);
    }
}

impl<C: Control> WorkItem for Worker<C> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        if *this.closed.lock() {
            return;
        }
        let mut state = this.state.lock();
        if *this.closed.lock() {
            return;
        }
        match state.pass(&this) {
            Ok(again) => {
                if let Some(deadline) = state.deadline() {
                    Self::schedule_timer(&this, deadline);
                }
                if again {
                    Self::queue(this.as_arc_borrow());
                }
            }
            Err(reason) => this.fail(&mut state, reason),
        }
    }
}

impl<C: Control> WorkItem<1> for Worker<C> {
    type Pointer = Arc<Self>;

    fn run(this: Arc<Self>) {
        // The serialized receive work checks the actual current deadline.
        Self::queue(this.as_arc_borrow());
    }
}

/// The recovery owner closes and joins this concrete callback registration
/// before stopping firmware or releasing the original platform mappings.
pub(crate) trait Callbacks<P: htc::Protocol>: Send + Sync {
    fn start(&self, firmware: &remoteproc::UserPd, incarnation: NonZeroU64) -> Result;
    fn boot(&self) -> BootIdentity;
    fn uses(
        &self,
        resources: &platform_resources::Owner,
        memory: &firmware_memory::Group,
        group: &wlfw_group::Group,
        hif: &hif_start::Owner<P>,
    ) -> bool;
    fn close(&self);
    fn join(&self) -> Result;
}

/// Single owned service registration. Retained by recovery even if startup
/// fails. The socket callback holds a worker Arc; close breaks that cycle.
pub(crate) struct Registration<C: Control> {
    worker: Arc<Worker<C>>,
    hif: hif_start::Owner<C::Protocol>,
    resources: platform_resources::Owner,
    memory: firmware_memory::Group,
    group: wlfw_group::Group,
    #[cfg(CONFIG_DEBUG_FS)]
    tx_monitor: Option<hif_start::tx_monitor::debugfs::Files<C::Protocol>>,
}

struct GroupWake<C: Control>(Arc<Worker<C>>);

impl<C: Control> wlfw_group::Kick for GroupWake<C> {
    fn kick(&self) {
        Worker::queue(self.0.as_arc_borrow());
    }
}

impl<C: Control> Registration<C> {
    pub(crate) fn new(
        resources: platform_resources::Owner,
        memory: firmware_memory::Group,
        group: wlfw_group::Group,
        files: Files,
        hif: hif_start::Owner<C::Protocol>,
        control: C,
    ) -> Result<Self> {
        let boot = resources.boot();
        let policy = files.policy();
        if !hif.uses_resources(&resources)
            || !hif.uses_group(&group)
            || files.boot() != boot
            || !resources.with(|armed| Ok(armed.device().raw() == files.device().raw()))?
            || !memory.inventory().contains(boot)
            || group.inventory() != memory.inventory()
            || policy.chip != resources.chip()
            || policy.memory != MemoryMode::Fixed
        {
            return Err(EINVAL);
        }
        group.check_image(boot, files.mlo())?;
        let mut output = KVVec::with_capacity(MAX_DATAGRAM_BYTES, GFP_KERNEL)?;
        output.resize(MAX_DATAGRAM_BYTES, 0, GFP_KERNEL)?;
        let mut receive = KVVec::with_capacity(qrtr::RECEIVE_BYTES, GFP_KERNEL)?;
        receive.resize(qrtr::RECEIVE_BYTES, 0, GFP_KERNEL)?;
        let epoch = Instant::now();
        let state = State {
            engine: Engine {
                control,
                hif: hif.clone(),
                resources: resources.clone(),
                memory: memory.clone(),
                group: group.clone(),
                files,
                epoch,
                lane: None,
                backlog: Backlog::new(),
                output,
            },
            socket: None,
            receive,
        };
        let worker = Arc::pin_init(
            pin_init!(Worker {
                boot,
                epoch,
                closed <- Lock::new(false, kernel::c_str!("ath12k-wlfw-gate"), kernel::static_lock_class!()),
                state <- kernel::new_mutex!(state, "ath12k-wlfw-state"),
                receive <- DelayedWork::new(
                    kernel::c_str!("ath12k-wlfw-receive"), kernel::static_lock_class!(),
                    kernel::c_str!("ath12k-wlfw-receive-delay"), kernel::static_lock_class!(),
                ),
                timer <- DelayedWork::new(
                    kernel::c_str!("ath12k-wlfw-deadline"), kernel::static_lock_class!(),
                    kernel::c_str!("ath12k-wlfw-deadline-delay"), kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )?;
        #[cfg(CONFIG_DEBUG_FS)]
        let tx_monitor = match hif_start::tx_monitor::debugfs::Files::new(&hif) {
            Ok(files) => Some(files),
            Err(error) => {
                kernel::pr_warn!("TX monitor debugfs unavailable for {:?}: {error:?}\n", boot);
                None
            }
        };
        let wake: Arc<dyn wlfw_group::Kick> = Arc::new(GroupWake(worker.clone()), GFP_KERNEL)?;
        group.attach(boot, wake.clone())?;
        if let Err(error) = hif.attach_wake(wake) {
            group.detach(boot);
            return Err(error);
        }
        Ok(Self {
            worker,
            hif,
            resources,
            memory,
            group,
            #[cfg(CONFIG_DEBUG_FS)]
            tx_monitor,
        })
    }

    /// Install the original socket after the complete worker is allocated.
    /// No replacement socket is admitted for this registration.
    pub(crate) fn start(&self, firmware: &remoteproc::UserPd, incarnation: NonZeroU64) -> Result {
        self.resources.exposed()?;
        if firmware.boot() != self.worker.boot
            || !self
                .resources
                .with(|armed| Ok(armed.device().raw() == firmware.device().raw()))?
        {
            return Err(EINVAL);
        }
        let instance = firmware.instance();
        let mut state = self.worker.state.lock();
        if *self.worker.closed.lock() || state.socket.is_some() || !self.group.active() {
            return Err(EBUSY);
        }
        let mut socket = Socket::new(self.worker.boot, incarnation, instance, self.worker.clone())?;
        if let Err(error) = self.group.publish(self.worker.boot, || socket.start())? {
            self.worker.fail(&mut state, Failure::Kernel(error));
            return Err(error);
        }
        state.socket = Some(socket);
        Ok(())
    }

    /// Reevaluate a platform-dependent wait after group or HIF progress.
    pub(crate) fn kick(&self) {
        Worker::queue(self.worker.as_arc_borrow());
    }
}

impl<C: Control> Callbacks<C::Protocol> for Registration<C> {
    fn start(&self, firmware: &remoteproc::UserPd, incarnation: NonZeroU64) -> Result {
        Registration::start(self, firmware, incarnation)
    }
    fn boot(&self) -> BootIdentity {
        self.worker.boot
    }

    fn uses(
        &self,
        resources: &platform_resources::Owner,
        memory: &firmware_memory::Group,
        group: &wlfw_group::Group,
        hif: &hif_start::Owner<C::Protocol>,
    ) -> bool {
        self.hif.same_owner(hif)
            && self.resources.same_owner(resources)
            && self.memory.same_group(memory)
            && self.group.same_group(group)
    }

    fn close(&self) {
        #[cfg(CONFIG_DEBUG_FS)]
        if let Some(files) = &self.tx_monitor {
            files.close();
        }
        // Do not hold the spin gate while waiting for the worker mutex or
        // detaching the socket callback. No new work can queue after close.
        *self.worker.closed.lock() = true;
        self.worker.state.lock().close();
        self.group.detach(self.worker.boot);
    }

    fn join(&self) -> Result {
        if !*self.worker.closed.lock() {
            return Err(EBUSY);
        }
        // Flushing, not canceling, reclaims the queued Rust Arc owners.
        flush(&self.worker.timer);
        flush(&self.worker.receive);
        Ok(())
    }
}

impl<C: Control> Drop for Registration<C> {
    fn drop(&mut self) {
        self.close();
        let _ = self.join();
    }
}
