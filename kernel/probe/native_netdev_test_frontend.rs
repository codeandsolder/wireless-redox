// SPDX-License-Identifier: GPL-2.0-only
//! Real native Linux Ethernet registration fixture. Physical work is absent;
//! the actual netdev callbacks and inventory transitions are not simulated.

use super::{genl, host_skb::HostSkb, native_netdev, netdev, production_core};
use core::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{
        self, ApState, DiscoveryNetdev, Error, InterfaceState, Limits, LinkTarget, Operation,
        Policy, ScanChannel, Socket, Target, replies,
    },
    inventory::{
        Activation, FrequencyRange, InterfaceId, InterfaceRegistration, InterfaceView, Namespace,
        ProfileSource, Radio, Registry, Selector, WiphyId,
        capability::{Combination, Common, Role},
    },
    nl80211::uapi as u,
    runtime::production::{
        Accepted, Control, EventPhase, Frontend, Reservation, Response, WiphyReport,
    },
};

const FREQ: [FrequencyRange; 1] = [FrequencyRange {
    low: 2_400_000,
    high: 2_500_000,
}];
const CHANNELS: [replies::Frequency; 1] = [replies::Frequency {
    khz: 2_412_000,
    power: 0,
    flags: replies::FrequencyFlags::DISABLED,
    psd_dbm_mhz: None,
    dfs_state: None,
    cac_ms: None,
}];
const BANDS: [replies::Band<'static>; 1] = [replies::Band {
    index: 0,
    frequencies: &CHANNELS,
    rates: &[],
    capabilities: &[],
    roles: &[],
}];

pub(super) struct Profile(pub(super) NonZeroU64);
impl ProfileSource for Profile {
    fn radios(&self) -> impl Iterator<Item = Radio<'_>> {
        core::iter::once(Radio {
            id: self.0,
            common: Common {
                roles: Role::Station.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: false,
            },
            frequencies: &FREQ,
            combinations: &[],
        })
    }
    fn combinations(&self) -> &[Combination] {
        &[]
    }
    fn software_roles(&self) -> u16 {
        0
    }
}

type Core =
    production_core::Core<Profile, Device, wireless_cfg80211::runtime::production::NoGlobal>;

pub(super) struct Tx;
// SAFETY: fixture cannot activate or publish a packet. No worker calls
// other owners, takes RTNL or retains any original skb.
unsafe impl netdev::Transmit for Tx {
    type Route = ();
    fn submit(
        &self,
        _: wireless_cfg80211::endpoint::Activation<()>,
        _: HostSkb,
    ) -> netdev::Submission {
        pr_err!("wireless-redox fixture unexpected packet admission\n");
        netdev::Submission::Dropped
    }
}
type Registered = native_netdev::Registered<Tx>;

struct Admin(Core);
impl native_netdev::Control for Admin {
    fn up(&self, id: InterfaceId) -> kernel::error::Result {
        self.0
            .live(id.wiphy(), |frontend, registry| {
                let record = frontend.record_mut(id)?;
                if record.active.is_some() || !matches!(record.state, State::Live(_)) {
                    return Err(Error::BUSY);
                }
                let activation = registry.start(id)?;
                registry.publish_start(activation)?;
                record.active = Some(activation);
                pr_info!("wireless-redox native netdev admin up\n");
                Ok(())
            })
            .and_then(core::convert::identity)
            .map_err(|e| kernel::error::Error::from_errno(e.linux()))
    }

    fn down(&self, id: InterfaceId) {
        let result = self
            .0
            .terminal(id.wiphy(), |frontend, registry| {
                let record = frontend.record_mut(id)?;
                if let Some(active) = record.active
                    && !matches!(record.state, State::Deleting { .. })
                {
                    registry.stop(active)?;
                }
                Ok::<(), Error>(())
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            pr_err!("wireless-redox native netdev admin fence failed\n");
        }
    }

    fn host_drained(&self, id: InterfaceId) {
        let result = self
            .0
            .terminal(id.wiphy(), |frontend, registry| {
                let record = frontend.record_mut(id)?;
                if let Some(active) = record.active {
                    // Fixture has no firmware producers or links. Host drain
                    // is sufficient only in this isolated no-RF frontend.
                    registry.stopped_drained(active)?;
                    record.active = None;
                    pr_info!("wireless-redox native netdev admin down\n");
                }
                Ok::<(), Error>(())
            })
            .and_then(core::convert::identity);
        if result.is_err() {
            pr_err!("wireless-redox native netdev admin down failed\n");
        }
    }

    fn renamed(&self, id: InterfaceId, name: [u8; 16]) {
        let _ = self.0.terminal(id.wiphy(), |frontend, registry| {
            let record = frontend.record_mut(id)?;
            if record.name != name {
                record.name = name;
                if matches!(record.state, State::Live(_) | State::ReplyPending(_)) {
                    registry.discovery_changed();
                }
            }
            Ok::<(), Error>(())
        });
    }
}

enum State {
    Creating,
    ReplyPending(Registered),
    Live(Registered),
    Deleting {
        view: InterfaceView,
        generation: u32,
    },
}
struct Record {
    namespace: Namespace,
    id: InterfaceId,
    name: [u8; 16],
    active: Option<Activation>,
    state: State,
}

pub(super) struct Device {
    radio: NonZeroU64,
    notifier: Arc<native_netdev::Notifier>,
    core: Option<Core>,
    records: KVec<Option<Record>>,
    closing: bool,
}

pub(super) enum Work {
    Create {
        core: Core,
        notifier: Arc<native_netdev::Notifier>,
        id: InterfaceId,
        registration: InterfaceRegistration,
        name: [u8; 16],
    },
    Delete {
        core: Core,
        registered: Registered,
    },
}
pub(super) enum Completion {
    Created(InterfaceId, dispatch::Result<()>),
    Deleted(InterfaceId),
}

fn platform(error: kernel::error::Error) -> Error {
    Error::platform(error.to_errno())
}

unsafe extern "C" {
    fn wireless_redox_test_early_open(ifindex: c_int) -> c_int;
}

fn create(
    core: &Core,
    publisher: genl::Publisher,
    notifier: Arc<native_netdev::Notifier>,
    id: InterfaceId,
    registration: InterfaceRegistration,
    name: &[u8; 16],
) -> dispatch::Result<()> {
    let net = genl::Net::initial().map_err(platform)?;
    let control: Arc<dyn native_netdev::Control> =
        Arc::new(Admin(core.clone()), GFP_KERNEL).map_err(|_| Error::NO_MEMORY)?;
    let end = name.iter().position(|b| *b == 0).ok_or(Error::INVALID)?;
    let name = CStr::from_bytes_with_nul(&name[..=end]).map_err(|_| Error::INVALID)?;
    // SAFETY: the retained original PHY owns the physical parent; callbacks join by
    // explicit deletion and module drainage. Execution is outside Core.
    let registered = unsafe {
        Registered::register(
            notifier,
            &net,
            core.wiphy(id.wiphy())?,
            native_netdev::Config {
                id,
                name,
                registration,
                capacity: NonZeroUsize::MIN,
                budget: NonZeroUsize::MIN,
            },
            Tx,
            control,
        )
    }
    .map_err(platform)?;
    let ifindex = i32::try_from(registered.ifindex().get()).map_err(|_| Error::INVALID)?;
    // SAFETY: this test-only helper looks up the actual retained device in
    // init_net under RTNL. The native registration is still hidden.
    kernel::error::to_result(unsafe { wireless_redox_test_early_open(ifindex) })
        .map_err(platform)?;
    let mut pending = Some(registered);
    let joined = core
        .live(id.wiphy(), |frontend, registry| {
            let record = frontend.record_mut(id)?;
            if !matches!(record.state, State::Creating) {
                return Err(Error::STALE);
            }
            let registered = pending.as_ref().ok_or(Error::STALE)?;
            registered.publish(registry)?;
            record.name = registered.name();
            record.state = State::ReplyPending(pending.take().ok_or(Error::STALE)?);
            Ok(())
        })
        .and_then(core::convert::identity);
    // On failure unregister outside the Core lock, before complete
    // cancels the exact hidden native reservation.
    drop(pending);
    joined?;
    announce(core, publisher, id, u::NL80211_CMD_NEW_INTERFACE, &net);
    Ok(())
}

fn generation(registry: &Registry<'_, Profile>) -> u32 {
    let [a, b, c, d, _, _, _, _] = registry.discovery_revision().to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

// The exact create/delete work is still retained across this event. Like
// cfg80211, multicast is best effort; a transport error is not rollback.
fn announce(
    core: &Core,
    publisher: genl::Publisher,
    id: InterfaceId,
    command: u8,
    net: &genl::Net,
) {
    let result = core.notify(
        id.wiphy(),
        EventPhase::Live,
        publisher,
        Some(net),
        0,
        |frontend, registry, output| {
            let r = frontend.records[frontend.index(id)?]
                .as_ref()
                .ok_or(Error::STALE)?;
            let (view, generation) = if let State::Deleting { view, generation } = r.state {
                (view, generation)
            } else {
                (
                    registry.resolve(
                        r.namespace,
                        Selector {
                            wdev: Some(id.wire().get()),
                            ..Selector::default()
                        },
                    )?,
                    generation(registry),
                )
            };
            Ok((
                frontend
                    .report(view, generation)?
                    .event(command, r.namespace, output)?,
                (),
            ))
        },
        |_, _, (), delivered| delivered,
    );
    match result {
        Ok(Ok(())) => (),
        Ok(Err(_)) => pr_err!("wireless-redox interface multicast failed\n"),
        Err(mut error) => {
            if let Some(delivered) = error.delivery {
                if core
                    .finish_notification(&mut error.retained, delivered, |_, _, (), result| result)
                    .is_err()
                {
                    pr_err!("wireless-redox interface event receipt did not rejoin\n");
                }
            }
            pr_err!("wireless-redox interface event reservation or join failed\n");
        }
    }
}

fn remove(core: &Core, publisher: genl::Publisher, registered: Registered) -> InterfaceId {
    let id = registered.id();
    if let Ok(net) = genl::Net::initial() {
        announce(core, publisher, id, u::NL80211_CMD_DEL_INTERFACE, &net);
    }
    drop(registered);
    id
}

impl Work {
    pub(super) fn run(self, publisher: genl::Publisher) -> Completion {
        match self {
            Self::Create {
                core,
                notifier,
                id,
                registration,
                name,
            } => Completion::Created(
                id,
                create(&core, publisher, notifier, id, registration, &name),
            ),
            Self::Delete { core, registered } => {
                Completion::Deleted(remove(&core, publisher, registered))
            }
        }
    }
}

impl Device {
    pub(super) fn new(
        radio: NonZeroU64,
        notifier: Arc<native_netdev::Notifier>,
    ) -> kernel::error::Result<Self> {
        let mut records = KVec::with_capacity(4, GFP_KERNEL)?;
        for _ in 0..4 {
            records.push(None, GFP_KERNEL)?;
        }
        Ok(Self {
            radio,
            notifier,
            core: None,
            records,
            closing: false,
        })
    }

    pub(super) fn set_core(&mut self, core: Core) {
        self.core = Some(core);
    }

    fn index(&self, id: InterfaceId) -> dispatch::Result<usize> {
        self.records
            .iter()
            .position(|r| r.as_ref().is_some_and(|r| r.id == id))
            .ok_or(Error::STALE)
    }

    fn record_mut(&mut self, id: InterfaceId) -> dispatch::Result<&mut Record> {
        let i = self.index(id)?;
        self.records[i].as_mut().ok_or(Error::STALE)
    }

    fn delete(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        id: InterfaceId,
    ) -> dispatch::Result<Registered> {
        let r = self.record_mut(id)?;
        if !matches!(r.state, State::Live(_)) {
            return Err(Error::BUSY);
        }
        let view = registry.resolve(
            r.namespace,
            Selector {
                wdev: Some(id.wire().get()),
                ..Selector::default()
            },
        )?;
        let generation = generation(registry);
        registry.close_interface(id)?;
        match core::mem::replace(&mut r.state, State::Deleting { view, generation }) {
            State::Live(registered) => Ok(registered),
            _ => Err(Error::STALE),
        }
    }

    fn deleted(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        id: InterfaceId,
    ) -> dispatch::Result<()> {
        let i = self.index(id)?;
        if !self.records[i]
            .as_ref()
            .is_some_and(|r| matches!(r.state, State::Deleting { .. }) && r.active.is_none())
        {
            return Err(Error::BUSY);
        }
        registry.retire_interface_drained(id)?;
        self.records[i] = None;
        Ok(())
    }
}

pub(super) fn drain(
    core: &Core,
    wiphy: WiphyId,
    publisher: genl::Publisher,
) -> dispatch::Result<()> {
    loop {
        let next = core.live(wiphy, |frontend, registry| {
            let Some(id) = frontend.records.iter().flatten().next().map(|r| r.id) else {
                return Ok(None);
            };
            frontend.delete(registry, id).map(Some)
        })??;
        let Some(registered) = next else {
            return Ok(());
        };
        let id = remove(core, publisher, registered);
        core.terminal(wiphy, |frontend, registry| frontend.deleted(registry, id))??;
    }
}

impl Policy for Device {
    fn discovery_netdev(&self, namespace: Namespace, index: NonZeroU32) -> DiscoveryNetdev {
        self.records
            .iter()
            .flatten()
            .find_map(|r| match &r.state {
                State::Live(dev) | State::ReplyPending(dev)
                    if r.namespace == namespace && dev.ifindex() == index =>
                {
                    Some(DiscoveryNetdev::Wireless(r.id.wiphy().index()))
                }
                _ => None,
            })
            .unwrap_or(DiscoveryNetdev::Missing)
    }

    fn supports(&self, _: Option<WiphyId>, command: u8) -> bool {
        matches!(
            command,
            u::NL80211_CMD_GET_WIPHY
                | u::NL80211_CMD_GET_INTERFACE
                | u::NL80211_CMD_NEW_INTERFACE
                | u::NL80211_CMD_DEL_INTERFACE
        )
    }
    fn limits(&self, _: WiphyId) -> Limits<'_> {
        Limits::default()
    }
    fn interface_state(&self, _: InterfaceId) -> InterfaceState {
        InterfaceState::default()
    }
    fn ap_state(&self, _: Target, _: LinkTarget) -> ApState {
        ApState::Idle
    }
    fn scan_busy(&self, _: WiphyId) -> bool {
        false
    }
    fn scan_channel(&self, _: InterfaceId, _: u32) -> ScanChannel {
        ScanChannel::Disabled
    }
    fn scan_frequencies(&self, _: WiphyId) -> impl Iterator<Item = u32> + '_ {
        core::iter::empty()
    }
}

impl<B> Control<Profile, B> for Device {
    type Work = Work;
    type Completion = Completion;

    fn reserve(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        request: Reservation<'_, '_, B>,
    ) -> dispatch::Result<Accepted<Work>> {
        if self.closing {
            return Err(Error::NO_DEVICE);
        }
        match request.command().operation {
            Operation::NewInterface(wiphy, cfg)
                if cfg.role == Role::Station && !cfg.socket_owner =>
            {
                let core = self.core.clone().ok_or(Error::NO_DEVICE)?;
                let slot = self
                    .records
                    .iter_mut()
                    .find(|r| r.is_none())
                    .ok_or(Error::NO_SPACE)?;
                let bytes = cfg.name.ok_or(Error::INVALID)?;
                let mut name = [0; 16];
                name.get_mut(..bytes.len())
                    .ok_or(Error::INVALID)?
                    .copy_from_slice(bytes);
                let registration = InterfaceRegistration {
                    role: cfg.role,
                    address: cfg.address.unwrap_or([2, 0, 0, 0, 0, 1]),
                    radio: self.radio,
                };
                let namespace = request.transport().context.socket.namespace;
                registry.profile(namespace, wiphy)?;
                let id = registry.reserve_interface(wiphy, registration)?;
                *slot = Some(Record {
                    namespace,
                    id,
                    name,
                    active: None,
                    state: State::Creating,
                });
                Ok(Accepted::Execute(Work::Create {
                    core,
                    notifier: self.notifier.clone(),
                    id,
                    registration,
                    name,
                }))
            }
            Operation::DeleteInterface(target) => {
                let core = self.core.clone().ok_or(Error::NO_DEVICE)?;
                let registered = self.delete(registry, target.id())?;
                Ok(Accepted::Execute(Work::Delete { core, registered }))
            }
            _ => Err(Error::UNSUPPORTED),
        }
    }

    fn complete(
        &mut self,
        registry: &mut Registry<'_, Profile>,
        completion: Completion,
        output: replies::Encoding<'_>,
    ) -> dispatch::Result<Response> {
        match completion {
            Completion::Created(id, outcome) => {
                let i = self.index(id)?;
                if let Err(error) = outcome {
                    registry.cancel_interface(id)?;
                    self.records[i] = None;
                    return Err(error);
                }
                let record = self.records[i].as_mut().ok_or(Error::STALE)?;
                if !matches!(record.state, State::ReplyPending(_)) {
                    return Err(Error::STALE);
                }
                let State::ReplyPending(registered) =
                    core::mem::replace(&mut record.state, State::Creating)
                else {
                    return Err(Error::STALE);
                };
                record.state = State::Live(registered);
                let view = registry.resolve(
                    record.namespace,
                    Selector {
                        wdev: Some(id.wire().get()),
                        ..Selector::default()
                    },
                )?;
                let [a, b, c, d, _, _, _, _] = registry.discovery_revision().to_le_bytes();
                Ok(Response::Reply(
                    self.report(view, u32::from_le_bytes([a, b, c, d]))?
                        .encode(output)?,
                ))
            }
            Completion::Deleted(id) => {
                self.deleted(registry, id)?;
                Ok(Response::Ack)
            }
        }
    }

    fn socket_closed(&mut self, _: &mut Registry<'_, Profile>, _: Socket) {}
}

impl Device {
    fn report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> dispatch::Result<replies::Interface<'_>> {
        let r = self.records[self.index(view.id)?]
            .as_ref()
            .ok_or(Error::STALE)?;
        let (State::Live(_) | State::ReplyPending(_) | State::Deleting { .. }) = r.state else {
            return Err(Error::STALE);
        };
        let name = r.name.split(|b| *b == 0).next().ok_or(Error::INVALID)?;
        Ok(replies::Interface {
            view,
            name: Some(name),
            generation,
            four_addr: false,
            radio_mask: 1,
            ssid: None,
            channel: None,
            power: None,
            links: &[],
        })
    }
}
impl<B> Frontend<Profile, B> for Device {
    fn with_wiphy_report<R>(
        &self,
        consume: impl FnOnce(WiphyReport<'_>) -> dispatch::Result<R>,
    ) -> dispatch::Result<R> {
        consume(WiphyReport { bands: &BANDS })
    }
    fn interface_report(
        &self,
        view: InterfaceView,
        generation: u32,
    ) -> dispatch::Result<replies::Interface<'_>> {
        self.report(view, generation)
    }
    fn scan_generation(&self) -> Option<u32> {
        None
    }
    fn next_bss(
        &self,
        _: InterfaceView,
        _: Option<dispatch::bss::Id>,
        _: u64,
    ) -> dispatch::Result<Option<replies::ScanResult<'_>>> {
        Err(Error::UNSUPPORTED)
    }
    fn close(&mut self, _: &mut Registry<'_, Profile>, _: WiphyId) {
        self.closing = true;
    }
    fn drained(&self) -> bool {
        self.records.iter().all(Option::is_none)
    }
}
