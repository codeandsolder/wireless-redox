// SPDX-License-Identifier: GPL-2.0-only
//! Retained Linux OF node graph and the native WSI group assembly.
//! Physical slot order is decided by the portable topology, not probe order.

use core::{
    num::{NonZeroU32, NonZeroU64},
    ptr::NonNull,
};
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::Arc,
};
use wireless_ath12k::{
    ce_hw::Chip,
    platform_group::{Node, NodeId, Topology},
    platform_lifecycle::{Admission, MAX_DEVICES},
    radio_profile::Wave7Rf,
};

#[repr(C)]
#[derive(Default)]
struct RawNode {
    next: *mut c_void,
    previous: *mut c_void,
    chip: u32,
    controller: u32,
}

unsafe extern "C" {
    fn wireless_redox_wave7_board_id(device: *mut c_void, board_id: *mut u32) -> c_int;
    fn wireless_redox_platform_node(device: *mut c_void) -> *mut c_void;
    fn wireless_redox_platform_node_put(node: *mut c_void);
    fn wireless_redox_platform_node_info(node: *mut c_void, info: *mut RawNode) -> c_int;
}

/// Preserve the original error while identifying the actual acquisition
/// stage. A deferred dependency is not a permanent probe failure.
pub(super) fn probe_stage<T>(
    device: &Device<Bound>,
    stage: &'static str,
    result: Result<T>,
) -> Result<T> {
    result.inspect_err(|error| {
        if *error == EPROBE_DEFER {
            kernel::dev_info!(device, "native Wave7 {} deferred: {:?}\n", stage, error);
        } else {
            kernel::dev_err!(device, "native Wave7 {} failed: {:?}\n", stage, error);
        }
    })
}

/// Exact OF reference. Linux owns the immutable target DT and its lifetime.
struct NodeRef(NonNull<c_void>);

// SAFETY: Linux OF reference acquisition and release support process-context
// use across threads. No mutable node pointer escapes this owner.
unsafe impl Send for NodeRef {}
// SAFETY: all accesses are immutable OF queries on the retained reference.
unsafe impl Sync for NodeRef {}

impl NodeRef {
    fn from_raw(raw: *mut c_void) -> Option<Self> {
        NonNull::new(raw).map(Self)
    }

    fn id(&self) -> Result<NodeId> {
        let address = u64::try_from(self.0.as_ptr().addr()).map_err(|_| EOVERFLOW)?;
        Ok(NodeId(NonZeroU64::new(address).ok_or(EINVAL)?))
    }

    fn read(&self) -> Result<Observation> {
        let mut raw = RawNode::default();
        // SAFETY: original retained node and writable ABI result. On success
        // each non-null peer is a new OF reference, transferred immediately.
        kernel::error::to_result(unsafe {
            wireless_redox_platform_node_info(self.0.as_ptr(), &mut raw)
        })?;
        let next = Self::from_raw(raw.next);
        let previous = Self::from_raw(raw.previous);
        let chip = match raw.chip {
            0 => Chip::Ipq5332,
            1 => Chip::Qcn6432,
            _ => return Err(ENODEV),
        };
        let node = Node {
            id: self.id()?,
            chip,
            next: next.as_ref().map(Self::id).transpose()?,
            previous: previous.as_ref().map(Self::id).transpose()?,
            controller: raw.controller != 0,
        };
        Ok(Observation {
            node,
            next,
            previous,
        })
    }
}

impl Drop for NodeRef {
    fn drop(&mut self) {
        // SAFETY: release exactly the original acquired OF reference.
        unsafe { wireless_redox_platform_node_put(self.0.as_ptr()) };
    }
}

struct Observation {
    node: Node,
    next: Option<NodeRef>,
    previous: Option<NodeRef>,
}

struct Lease {
    _node: NodeRef,
    _previous: Option<NodeRef>,
}

/// Complete immutable graph with every original node lease retained.
/// Identity comparisons remain valid across independently bound members.
pub(crate) struct Graph {
    topology: Topology,
    origin: NodeId,
    _leases: [Option<Lease>; MAX_DEVICES],
}

impl Graph {
    /// Resolve the entire physical ring from any original bound member.
    /// No hardware access, allocation publication or independent-group
    /// fallback for broken DT edges.
    pub(crate) fn discover(device: &Device<Bound>) -> Result<Self> {
        // SAFETY: Device is repr(transparent) over the live Linux device.
        // The helper returns its own OF reference, not a borrowed pointer.
        let raw =
            unsafe { wireless_redox_platform_node(core::ptr::from_ref(device).cast_mut().cast()) };
        let mut next = Some(NodeRef::from_raw(raw).ok_or(ENODEV)?);
        let origin = next.as_ref().ok_or(ENODEV)?.id()?;
        let mut observations = KVec::with_capacity(MAX_DEVICES, GFP_KERNEL)?;
        let mut leases = core::array::from_fn(|_| None);
        for slot in &mut leases {
            let current = next.take().ok_or(EINVAL)?;
            let info = current.read()?;
            if observations
                .iter()
                .any(|node: &Node| node.id == info.node.id)
            {
                return Err(EINVAL);
            }
            observations.push(info.node, GFP_KERNEL)?;
            *slot = Some(Lease {
                _node: current,
                _previous: info.previous,
            });
            next = info.next;
            if next.as_ref().map(NodeRef::id).transpose()? == Some(origin) {
                next = None;
                break;
            }
            if next.is_none() {
                break;
            }
        }
        if next.is_some() {
            return Err(EINVAL);
        }
        let topology = Topology::new(&observations).map_err(|_| EINVAL)?;
        Ok(Self {
            topology,
            origin,
            _leases: leases,
        })
    }

    pub(crate) const fn topology(&self) -> &Topology {
        &self.topology
    }

    pub(crate) const fn origin(&self) -> NodeId {
        self.origin
    }
}

use super::{
    firmware_memory, hif_start, peer_group, platform_resources, recovery, remoteproc, wlfw,
    wlfw_files, wlfw_group,
};
use wireless_ath12k::{
    platform_group::{Assembly, Binding},
    platform_lifecycle::Inventory,
    transport::BootIdentity,
};

/// Acquired original platform member. No boot, socket, ring or callback has
/// been published. Every partially acquired resource can roll back normally.
pub(crate) struct PreparedMember {
    rf: Wave7Rf,
    graph: Graph,
    resources: platform_resources::Prepared,
    firmware: remoteproc::UserPd,
    files: wlfw_files::Files,
}

impl PreparedMember {
    /// SAFETY: the platform callback owns exclusive original binding and
    /// power-control serialization, retained until the complete group retires.
    pub(crate) unsafe fn acquire(device: &Device<Bound>, boot: BootIdentity) -> Result<KBox<Self>> {
        let storage = probe_stage(
            device,
            "member allocation",
            KBox::new_uninit(GFP_KERNEL).map_err(Into::into),
        )?;
        let graph = probe_stage(device, "member graph", Graph::discover(device))?;
        // SAFETY: exact original bound device under exclusive probe lifetime.
        let resources = probe_stage(device, "platform resources", unsafe {
            platform_resources::Prepared::acquire(device, boot)
        })?;
        let node = graph
            .topology()
            .nodes()
            .find(|node| node.id == graph.origin())
            .ok_or(EINVAL)?;
        if node.chip != resources.chip() {
            return Err(EINVAL);
        }
        let mut board_id = 0;
        // SAFETY: the original bound device remains live and the output is
        // writable. The helper only reads its immutable device tree.
        let board_id = match kernel::error::to_result(unsafe {
            wireless_redox_wave7_board_id(resources.device().raw().cast(), &mut board_id)
        }) {
            Ok(()) => Some(board_id),
            Err(ENOENT) => None,
            Err(error) => return Err(error),
        };
        let rf = probe_stage(
            device,
            "physical RF selector",
            Wave7Rf::from_board(node.chip, board_id).map_err(|_| EINVAL),
        )?;
        // SAFETY: caller retains original device and owns UserPD control.
        let firmware = probe_stage(device, "remoteproc acquisition", unsafe {
            remoteproc::UserPd::acquire(resources.device().clone(), boot, node.chip)
        })?;
        let files = probe_stage(
            device,
            "firmware manifest",
            wlfw_files::Files::acquire(&firmware),
        )?;
        kernel::dev_info!(
            device,
            "native Wave7 member prepared: boot={:?} rf={:?} instance={:?} image_mlo={:?}\n",
            boot,
            rf,
            firmware.instance(),
            files.mlo()
        );
        Ok(storage.write(Self {
            rf,
            graph,
            resources,
            firmware,
            files,
        }))
    }

    pub(crate) const fn topology(&self) -> &Topology {
        self.graph.topology()
    }

    pub(super) fn device(&self) -> &super::streaming::DeviceRef {
        self.resources.device()
    }

    pub(crate) fn binding(&self) -> Binding {
        Binding {
            node: self.graph.origin(),
            rf: self.rf,
            boot: self.firmware.boot(),
            firmware_mlo: self.files.mlo(),
        }
    }
}

/// A complete physical group is formed from original acquired members, not
/// a second independent inventory. All fallible preparation is before boot.
pub(crate) struct PendingGroup {
    assembly: Assembly<KBox<PreparedMember>>,
    peers: Option<peer_group::Group>,
}

impl PendingGroup {
    pub(crate) fn new(
        first: &mut Option<KBox<PreparedMember>>,
        peers: Option<peer_group::Group>,
    ) -> Result<Self> {
        let topology = *first.as_ref().ok_or(EINVAL)?.graph.topology();
        let mut group = Self {
            assembly: Assembly::new(topology),
            peers,
        };
        group.admit(first)?;
        Ok(group)
    }

    /// Retain the exact candidate in the input slot on failed admission.
    pub(crate) fn admit(&mut self, input: &mut Option<KBox<PreparedMember>>) -> Result {
        let member = input.as_ref().ok_or(EINVAL)?;
        if member.graph.topology() != self.assembly.topology() {
            return Err(EINVAL);
        }
        for other in self.assembly.owners() {
            if !other.firmware.same_root(&member.firmware) {
                return Err(EINVAL);
            }
            // Validate the actual complete private reservations before
            // either member can open firmware or publish a DMA grant.
            member
                .resources
                .fixed()
                .check_peer(other.resources.fixed())
                .map_err(|reason| {
                    pr_err!(
                        "Wave7 conflicting group reservations: {:?} {:?} {:?}\n",
                        member.binding().boot,
                        other.binding().boot,
                        reason
                    );
                    EINVAL
                })?;
        }
        let binding = member.binding();
        self.assembly.admit(binding, input).map_err(|_| EINVAL)
    }

    /// Withdraw the original private member on an aborted binding.
    pub(crate) fn withdraw(&mut self, binding: Binding) -> Result<KBox<PreparedMember>> {
        self.assembly.withdraw(binding).map_err(|_| EINVAL)
    }

    /// Build the original shared peer/memory/WLFW authorities only after
    /// all members are present, with exact chip and selected image evidence.
    /// No hardware-visible owner is created on failure.
    pub(crate) fn seal(
        input: &mut Option<Self>,
        group_id: u8,
        admission: Arc<Admission>,
    ) -> Result<ReadyGroup> {
        let pending = input.as_mut().ok_or(EINVAL)?;
        let plan = pending.assembly.plan().map_err(|_| EAGAIN)?;
        for member in pending.assembly.owners_mut() {
            member.firmware.verify_preboot()?;
        }
        let inventory = *plan.inventory();
        let mut ordered = KVec::with_capacity(MAX_DEVICES, GFP_KERNEL)?;
        for member in plan.members() {
            ordered.push(member, GFP_KERNEL)?;
        }
        let peers = match pending.peers.as_ref() {
            Some(peers) if peers.inventory() == inventory => peers.clone(),
            Some(_) => return Err(EINVAL),
            None => peer_group::Group::new(&inventory)?,
        };
        let memory = firmware_memory::Group::new(&inventory)?;
        let wlfw =
            wlfw_group::Group::new(group_id, &inventory, &ordered, false, &peers, admission)?;
        let (_, members) = pending.assembly.seal().map_err(|_| EINVAL)?;
        *input = None;
        Ok(ReadyGroup {
            inventory,
            resources: recovery::GroupResources {
                peers,
                memory,
                wlfw,
            },
            members,
        })
    }
}

/// The private group owner is still automatically destructible; no socket
/// registration or firmware start can occur during this stage.
pub(crate) struct ReadyGroup {
    inventory: Inventory,
    resources: recovery::GroupResources,
    members: [Option<KBox<PreparedMember>>; MAX_DEVICES],
}

/// Exact original physical and firmware owners, along with a prepared HIF
/// and registered-but-not-started WLFW worker. Dropping this private owner
/// joins the worker and automatically unwinds unexposed resources.
pub(crate) struct PreparedDevice<C: wlfw::Control> {
    pub(super) qmi: Arc<wlfw::Registration<C>>,
    pub(super) hif: hif_start::Owner<C::Protocol>,
    pub(super) resources: platform_resources::Owner,
    pub(super) firmware: remoteproc::UserPd,
    pub(super) graph: Graph,
}

pub(crate) struct BootGroup<C: wlfw::Control> {
    pub(super) inventory: Inventory,
    pub(super) resources: recovery::GroupResources,
    pub(super) devices: [Option<KBox<PreparedDevice<C>>>; MAX_DEVICES],
}

impl ReadyGroup {
    pub(crate) fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    /// The original epoch gate covers platform startup, WLFW, HIF and
    /// upper submission. Never allocate a second admission barrier.
    pub(crate) fn admission(&self) -> Arc<Admission> {
        self.resources.wlfw.admission().clone()
    }

    /// Share the original paired runtime gate with process producers.
    pub(crate) fn wlfw(&self) -> wlfw_group::Group {
        self.resources.wlfw.clone()
    }

    /// Share the exact already allocated peer authority, not a second
    /// registry populated from firmware IDs. The upper owners and every
    /// physical controller retain the same allocation through recovery.
    pub(crate) fn peers(&self) -> peer_group::Group {
        self.resources.peers.clone()
    }

    /// The original sparse device ordering and binding evidence.
    pub(crate) fn bindings(&self) -> impl Iterator<Item = Binding> + '_ {
        self.members.iter().flatten().map(|member| member.binding())
    }

    /// Prepare all HIF storage and exact WLFW workers without opening any
    /// socket. The supplied upper owners are constructed once per member.
    pub(crate) fn prepare<C: wlfw::Control>(
        self,
        mut upper: impl FnMut(Binding) -> Result<(C::Protocol, C)>,
    ) -> Result<BootGroup<C>> {
        let wait_ms = platform_resources::startup_wait_ms()?;
        let mut devices = core::array::from_fn(|_| None);
        for (input, output) in self.members.into_iter().zip(&mut devices) {
            let Some(member) = input else {
                continue;
            };
            *output = Some(Self::prepare_member(
                member,
                &self.resources,
                wait_ms,
                &mut upper,
            )?);
        }
        Ok(BootGroup {
            inventory: self.inventory,
            resources: self.resources,
            devices,
        })
    }

    // Move one physical member at a time; the group owns only heap handles.
    #[inline(never)]
    fn prepare_member<C: wlfw::Control>(
        member: KBox<PreparedMember>,
        group: &recovery::GroupResources,
        wait_ms: NonZeroU32,
        upper: &mut impl FnMut(Binding) -> Result<(C::Protocol, C)>,
    ) -> Result<KBox<PreparedDevice<C>>> {
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let (protocol, control) = upper(member.binding())?;
        let PreparedMember {
            rf: _,
            graph,
            resources,
            firmware,
            files,
        } = KBox::into_inner(member);
        let resources = resources.share_private()?;
        let hif = resources.with(|armed| {
            // Owner::prepare obtains the same resource mutex; do not
            // hold it across the call. Retain the exact device first.
            Ok(armed.device().clone())
        })?;
        // SAFETY: original group binding survives every prepared owner
        // and callbacks are not exposed at this point.
        let bound = unsafe { hif.device().as_bound() };
        let hif = hif_start::Owner::prepare(
            bound,
            &resources,
            &group.peers,
            group.wlfw.admission().clone(),
            wait_ms,
            protocol,
        )?;
        let qmi = Arc::new(
            wlfw::Registration::new(
                resources.clone(),
                group.memory.clone(),
                group.wlfw.clone(),
                files,
                hif.clone(),
                wait_ms,
                control,
            )?,
            GFP_KERNEL,
        )?;
        Ok(storage.write(PreparedDevice {
            qmi,
            hif,
            resources,
            firmware,
            graph,
        }))
    }
}

impl<C: wlfw::Control> BootGroup<C> {
    /// Bind the concrete physical backend and group upper owner to recovery
    /// before the first publication attempt. The returned owner alone can
    /// start and retire this hardware epoch. A private failure drops all
    /// exact prepared resources normally.
    pub(crate) fn bind<B: recovery::Platform, U: recovery::GroupUpper>(
        self,
        mut platform: impl FnMut(BootIdentity, &platform_resources::Owner) -> Result<B>,
        upper: U,
        fault: Arc<dyn super::ath12k_production::FaultSignal>,
    ) -> Result<recovery::Group<B, C::Protocol, U>> {
        let mut devices = core::array::from_fn(|_| None);
        for (input, output) in self.devices.into_iter().zip(&mut devices) {
            let Some(device) = input else {
                continue;
            };
            let mut device = KBox::into_inner(device);
            device
                .firmware
                .prepare_watch(fault.clone(), self.resources.wlfw.admission().clone())?;
            let backend = platform(device.firmware.boot(), &device.resources)?;
            let qmi: Arc<dyn wlfw::Callbacks<C::Protocol>> = device.qmi;
            *output = Some(recovery::Device::new(
                backend,
                device.resources,
                device.firmware,
                device.graph,
                recovery::Parts {
                    qmi: Some(qmi),
                    hif: Some(device.hif),
                    monitor: None,
                },
            )?);
        }
        let shared =
            recovery::Shared::new(&self.inventory, &mut Some(self.resources), &mut Some(upper))?;
        recovery::bind(&self.inventory, &mut Some(devices), &mut Some(shared))
    }
}

/// Retain the original root OF node while copying its model. Linux's
/// property API validates the string and retains removed property storage
/// until the node reference is released. QMI copies at most 64 bytes.
pub(super) fn root_model() -> Result<Option<KVec<u8>>> {
    use kernel::{bindings, str::CStr};
    // SAFETY: static NUL-terminated path, no alias-options output requested;
    // a nonnull return owns an OF reference.
    let raw = unsafe {
        bindings::of_find_node_opts_by_path(
            kernel::c_str!("/").as_char_ptr(),
            core::ptr::null_mut(),
        )
    };
    let Some(node) = NodeRef::from_raw(raw.cast()) else {
        return Ok(None);
    };
    let mut value = core::ptr::null();
    // SAFETY: original retained node and valid writable pointer output.
    let ret = unsafe {
        bindings::of_property_read_string(
            node.0.as_ptr().cast(),
            kernel::c_str!("model").as_char_ptr(),
            &mut value,
        )
    };
    if ret == EINVAL.to_errno() {
        return Ok(None);
    }
    kernel::error::to_result(ret)?;
    if value.is_null() {
        return Err(EIO);
    }
    // SAFETY: successful property read guarantees a terminated string;
    // the original node reference keeps the property storage alive.
    let bytes = unsafe { CStr::from_char_ptr(value) }.to_bytes();
    let mut output = KVec::new();
    output.extend_from_slice(&bytes[..bytes.len().min(64)], GFP_KERNEL)?;
    Ok(Some(output))
}
