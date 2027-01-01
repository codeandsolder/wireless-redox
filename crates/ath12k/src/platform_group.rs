// SPDX-License-Identifier: GPL-2.0-only
//! Physical WSI topology and exact preboot membership. Probe completion order
//! is never an input to firmware chip IDs, descriptor slots or radio ordering.

use core::num::{NonZeroU8, NonZeroU64};

use crate::{
    ce_hw::Chip,
    platform_lifecycle::{Inventory, MAX_DEVICES, Restart},
    qmi_group::Member,
    radio_profile::Wave7Rf,
    transport::BootIdentity,
};

/// An identity of an original retained platform firmware node. The
/// platform must retain its node lease while using this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NodeId(pub NonZeroU64);

/// Exact adjacency from the device-tree graph (port 0 TX, port 1 RX).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Node {
    /// Original device node.
    pub id: NodeId,
    /// Supported physical chip.
    pub chip: Chip,
    /// Device receiving this node's TX.
    pub next: Option<NodeId>,
    /// Device transmitting into this node's RX.
    pub previous: Option<NodeId>,
    /// Declared WSI controller.
    pub controller: bool,
}

/// Rejected physical topology or binding.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Empty or oversized topology.
    Count,
    /// Duplicate original node.
    Duplicate,
    /// Missing, disconnected, or nonreciprocal WSI edge.
    Edge,
    /// A declared graph must have exactly one controller.
    Controller,
    /// The binding is not in this topology or has a different chip.
    Foreign,
    /// A node or physical boot already has an owner.
    Occupied,
    /// Not every physical member has acquired its original binding.
    Incomplete,
    /// No original resource owner was supplied.
    MissingOwner,
    /// The original binding epoch is no longer admitting this transition.
    Closed,
}

/// Canonical WSI order beginning at the controller, or a standalone
/// node with no declared graph. No fallback from malformed graph data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Topology {
    ordered: [Option<Node>; MAX_DEVICES],
}

impl Topology {
    /// Validate the complete graph, independent of discovery order.
    ///
    /// # Errors
    /// Invalid size, missing controller, duplicate or nonreciprocal
    /// nodes, or a graph that does not form one complete ring.
    pub fn new(nodes: &[Node]) -> Result<Self, Error> {
        if nodes.is_empty() || nodes.len() > MAX_DEVICES {
            return Err(Error::Count);
        }
        for (i, node) in nodes.iter().enumerate() {
            if nodes[..i].iter().any(|other| other.id == node.id) {
                return Err(Error::Duplicate);
            }
        }
        let mut ordered = [None; MAX_DEVICES];
        if let [node] = nodes
            && node.next.is_none()
            && node.previous.is_none()
        {
            ordered[0] = Some(*node);
            return Ok(Self { ordered });
        }
        let mut controllers = nodes.iter().filter(|n| n.controller);
        let start = *controllers.next().ok_or(Error::Controller)?;
        if controllers.next().is_some() {
            return Err(Error::Controller);
        }
        let mut current = start;
        for slot in ordered.iter_mut().take(nodes.len()) {
            *slot = Some(current);
            let next = nodes
                .iter()
                .find(|n| Some(n.id) == current.next)
                .ok_or(Error::Edge)?;
            if next.previous != Some(current.id) {
                return Err(Error::Edge);
            }
            current = *next;
        }
        if current != start {
            return Err(Error::Edge);
        }
        // A shorter cycle may return to start after an integral number
        // of iterations, so explicitly require each node exactly once.
        if nodes
            .iter()
            .any(|n| ordered.iter().flatten().filter(|o| o.id == n.id).count() != 1)
        {
            return Err(Error::Edge);
        }
        Ok(Self { ordered })
    }

    /// The physically qualified Wave7 ring has the integrated IPQ5332
    /// as WSI controller and one QCN6432 companion. A generic valid
    /// topology is not sufficient to authorize this board's powered
    /// recovery sequence (standalone or larger groups need their own
    /// physical backend).
    #[must_use = "qualify the actual paired physical topology"]
    pub const fn wave7_pair(&self) -> bool {
        matches!(
            self.ordered,
            [
                Some(Node {
                    chip: Chip::Ipq5332,
                    controller: true,
                    ..
                }),
                Some(Node {
                    chip: Chip::Qcn6432,
                    controller: false,
                    ..
                }),
                None
            ]
        )
    }

    /// Original nodes in physical WSI order.
    pub fn nodes(&self) -> impl Iterator<Item = Node> + '_ {
        self.ordered.iter().flatten().copied()
    }

    /// WSI slot of an original node.
    #[must_use = "use the physical slot for descriptor and firmware ordering"]
    pub fn slot(&self, id: NodeId) -> Option<usize> {
        self.ordered
            .iter()
            .position(|n| n.is_some_and(|n| n.id == id))
    }
}

/// One original bound device and its selected firmware evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    /// Node from this physical topology.
    pub node: NodeId,
    /// Physical RF path established by the original platform owner.
    pub rf: Wave7Rf,
    /// Exact fresh physical boot allocated by the binding owner.
    pub boot: BootIdentity,
    /// MLO feature from the actual selected image, if present.
    pub firmware_mlo: Option<bool>,
}

impl Binding {
    /// Host advertisement for the original bound Wave7 radio.
    ///
    /// Pinned backports 7.2 `wifi7/hw.c` and `OpenWrt` patch 701 select
    /// QDSS configuration-missing for IPQ5332, and the actual root DT
    /// model for QCN6432. Neither uses the internal sleep clock.
    /// Memory mode and completed calibration remain platform-owned.
    #[must_use = "use the settings for the original physical radio"]
    pub fn host_settings(
        self,
        memory_mode: u8,
        calibration_done: u8,
        model: Option<&[u8]>,
    ) -> crate::firmware_boot::HostSettings<'_> {
        let (features, platform_name) = match self.rf.chip() {
            Chip::Ipq5332 => (NonZeroU64::new(1 << 3), None),
            Chip::Qcn6432 => (None, model.map(|name| &name[..name.len().min(64)])),
        };
        crate::firmware_boot::HostSettings {
            memory_mode,
            calibration_done,
            internal_sleep_clock: false,
            features,
            platform_name,
        }
    }
}

#[derive(Debug)]
struct Owned<T> {
    binding: Binding,
    owner: T,
}

/// Collects exact original owners and immutable binding evidence in a
/// single physical slot inventory before any group controller starts.
#[derive(Debug)]
pub struct Assembly<T> {
    topology: Topology,
    members: [Option<Owned<T>>; MAX_DEVICES],
}

impl<T> Assembly<T> {
    /// Create a private, initially empty group assembly.
    #[must_use = "collect every exact binding before group startup"]
    pub const fn new(topology: Topology) -> Self {
        Self {
            topology,
            members: [const { None }; MAX_DEVICES],
        }
    }

    /// Canonical physical topology of every retained owner.
    #[must_use = "compare complete physical topology before admitting a member"]
    pub const fn topology(&self) -> &Topology {
        &self.topology
    }

    /// Original resource owners in physical order.
    pub fn owners(&self) -> impl Iterator<Item = &T> {
        self.members.iter().flatten().map(|member| &member.owner)
    }

    /// Mutably borrow the original resource owners without changing their
    /// physical binding evidence.
    pub fn owners_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.members
            .iter_mut()
            .flatten()
            .map(|member| &mut member.owner)
    }

    /// Admit a new original binding into its physical slot. The exact
    /// owner stays in the input slot on every failed preflight.
    ///
    /// # Errors
    /// Foreign node/chip, repeated binding, reused physical device,
    /// or missing original owner.
    pub fn admit(&mut self, binding: Binding, input: &mut Option<T>) -> Result<(), Error> {
        let slot = self.topology.slot(binding.node).ok_or(Error::Foreign)?;
        if self.topology.ordered[slot].is_none_or(|node| node.chip != binding.rf.chip()) {
            return Err(Error::Foreign);
        }
        if self.members[slot].is_some()
            || self
                .members
                .iter()
                .flatten()
                .any(|member| member.binding.boot.device == binding.boot.device)
        {
            return Err(Error::Occupied);
        }
        let owner = input.take().ok_or(Error::MissingOwner)?;
        self.members[slot] = Some(Owned { binding, owner });
        Ok(())
    }

    /// Remove an unpublished exact binding, without affecting its peers.
    ///
    /// # Errors
    /// Foreign node or stale/different original boot.
    pub fn withdraw(&mut self, binding: Binding) -> Result<T, Error> {
        let slot = self.topology.slot(binding.node).ok_or(Error::Foreign)?;
        if self.members[slot]
            .as_ref()
            .is_none_or(|member| member.binding != binding)
        {
            return Err(Error::Foreign);
        }
        Ok(self.members[slot].take().ok_or(Error::Foreign)?.owner)
    }

    /// Form the complete immutable firmware and physical owner plan.
    /// Partial groups cannot publish a plan.
    ///
    /// # Errors
    /// Missing original binding or invalid physical owner inventory.
    pub fn plan(&self) -> Result<Plan, Error> {
        let mut boots = [None; MAX_DEVICES];
        let mut members = [None; MAX_DEVICES];
        for (i, (node, binding)) in self.topology.ordered.iter().zip(&self.members).enumerate() {
            if node.is_none() {
                continue;
            }
            let binding = binding.as_ref().ok_or(Error::Incomplete)?.binding;
            let index = u8::try_from(i).map_err(|_| Error::Count)?;
            // Wave 7 patch 714: one default PHY, max_mlo_peer = 256
            // on both IPQ5332 and QCN6432. Patch 105 uses WSI device ID.
            let radios = NonZeroU8::new(binding.rf.chip().wmi_endpoints()).ok_or(Error::Foreign)?;
            boots[i] = Some(binding.boot);
            members[i] = Some(Member {
                boot: binding.boot,
                chip_id: index,
                wsi_index: index,
                default_radios: radios,
                firmware_mlo: binding.firmware_mlo,
                max_peers: 256,
            });
        }
        let inventory = Inventory::new(&boots).map_err(|_| Error::Occupied)?;
        Ok(Plan { inventory, members })
    }

    /// Transfer the complete physical owner set and matching plan together.
    /// A partial group retains every original resource; a successful seal
    /// leaves the assembly empty.
    ///
    /// # Errors
    /// Incomplete assembly or an invalid plan.
    pub fn seal(&mut self) -> Result<(Plan, [Option<T>; MAX_DEVICES]), Error> {
        let plan = self.plan()?;
        let members = core::mem::replace(&mut self.members, [const { None }; MAX_DEVICES]);
        Ok((
            plan,
            members.map(|member| member.map(|member| member.owner)),
        ))
    }
}

/// Exact physical owner inventory plus matching WLFW host-capability members.
#[derive(Debug)]
pub struct Plan {
    inventory: Inventory,
    members: [Option<Member>; MAX_DEVICES],
}

impl Plan {
    /// Inventory used by the sole peer, firmware-memory and recovery owners.
    #[must_use = "retain the original group inventory"]
    pub const fn inventory(&self) -> &Inventory {
        &self.inventory
    }

    /// Members in WSI order for the original group capability barrier.
    pub fn members(&self) -> impl Iterator<Item = Member> + '_ {
        self.members.iter().flatten().copied()
    }
}

/// Runtime readiness of the exact current physical boot inventory.
///
/// A firmware fault during initial startup must not spin through repeated
/// boots. Only a group whose every original member reached runtime can
/// automatically restart after a successful physical retirement.
#[derive(Clone, Debug)]
pub struct BootProgress {
    inventory: Inventory,
    ready: u32,
    intent: RecoveryIntent,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecoveryIntent {
    Live,
    Restart,
    Diagnostic,
    Retire,
}

/// Snapshot of the deliberately selected complete runtime inventory.
///
/// Take it after joining the original callbacks and rechecking the intent.
/// The parked recovery owner checks this identity and consumes its own
/// one-shot operation independently; this is never a quiescence proof.
#[derive(Debug)]
pub struct DiagnosticAdmission {
    inventory: Inventory,
}

impl DiagnosticAdmission {
    pub(crate) const fn inventory(&self) -> &Inventory {
        &self.inventory
    }
}

impl BootProgress {
    /// Start with no member ready, including on an automatic restart.
    #[must_use = "retain the returned owner or validated protocol value"]
    pub const fn new(inventory: Inventory) -> Self {
        Self {
            inventory,
            ready: 0,
            intent: RecoveryIntent::Live,
        }
    }

    /// Whether this notification belongs to the current epoch.
    #[must_use = "reject notifications outside the original boot inventory"]
    pub fn contains(&self, boot: BootIdentity) -> bool {
        self.inventory.contains(boot)
    }

    /// Record actual native runtime publication of one original member.
    /// Duplicate notifications cannot complete a different member.
    /// # Errors
    /// The callback is from another physical group or boot.
    pub fn ready(&mut self, boot: BootIdentity) -> Result<(), Error> {
        let index = self.inventory.device_index(boot).ok_or(Error::Foreign)?;
        if self.invalidated() {
            return Err(Error::Closed);
        }
        self.ready |= 1 << index;
        Ok(())
    }

    /// Permanently invalidate this original epoch for a correlated fault.
    /// The first fault requests retirement; only a fully ready group can
    /// request a successor. A later terminal fault may revoke that request,
    /// including during private successor preparation, but never upgrade it.
    ///
    /// # Errors
    /// A foreign or stale boot cannot change the current recovery intent.
    pub fn invalidate(&mut self, boot: BootIdentity, recover: bool) -> Result<bool, Error> {
        if !self.contains(boot) {
            return Err(Error::Foreign);
        }
        if self.invalidated() {
            if !recover || self.diagnostic_requested() {
                self.halt();
            }
            return Ok(false);
        }
        self.intent = if recover && self.complete() {
            RecoveryIntent::Restart
        } else {
            RecoveryIntent::Retire
        };
        Ok(true)
    }

    /// Select a separately admitted diagnostic after all original runtime
    /// callbacks. Never upgrade a failed or already closed epoch.
    /// The binding coordinator closes its producer gate on success.
    #[must_use = "close ordinary admission only for a newly selected diagnostic"]
    pub fn request_diagnostic(&mut self) -> bool {
        if self.invalidated() || !self.complete() {
            return false;
        }
        self.intent = RecoveryIntent::Diagnostic;
        true
    }

    /// Whether a deliberate diagnostic park, rather than a fault, is pending.
    #[must_use = "reject fault-driven diagnostic entry"]
    pub const fn diagnostic_requested(&self) -> bool {
        matches!(self.intent, RecoveryIntent::Diagnostic)
    }

    /// Snapshot a still-selected diagnostic for the exact original group.
    #[must_use = "do not diagnose a fault-invalidated or incomplete epoch"]
    pub const fn diagnostic_admission(&self) -> Option<DiagnosticAdmission> {
        if self.diagnostic_requested() {
            Some(DiagnosticAdmission {
                inventory: self.inventory,
            })
        } else {
            None
        }
    }

    /// Revoke all successor permission, including after a private
    /// preparation has started. Used for local startup failure and unbind.
    pub const fn halt(&mut self) {
        self.intent = RecoveryIntent::Retire;
    }

    /// Whether ordinary admission is permanently invalidated.
    #[must_use = "do not reopen a terminally invalidated owner"]
    pub const fn invalidated(&self) -> bool {
        !matches!(self.intent, RecoveryIntent::Live)
    }

    /// Whether this exact original epoch still permits a successor.
    /// Recheck at commit, not just before private preparation. The caller
    /// also owes the complete physical retirement proof and producer join.
    #[must_use = "recheck restart admission at the commit boundary"]
    pub const fn restart_allowed(&self) -> bool {
        matches!(self.intent, RecoveryIntent::Restart)
    }

    /// Every populated physical slot actually reached runtime.
    #[must_use = "require actual runtime readiness of every member"]
    pub fn complete(&self) -> bool {
        self.inventory
            .boots()
            .iter()
            .enumerate()
            .all(|(index, boot)| boot.is_none() || self.ready & (1 << index) != 0)
    }
}

/// Linux binding lifetime, independent of the hardware recovery cursor.
/// The original callback leases survive resource retirement and prevent
/// replacement of a partly removed group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingPhase {
    /// Waiting for the complete original topology.
    Collecting,
    /// All original callbacks admitted, startup pending.
    Starting,
    /// Group startup handed off to the native runtime.
    Running,
    /// Admission closed; original hardware owners still retained.
    Closing,
    /// Hardware retired; exact successor proof or original Linux detach.
    Retired,
    /// A non-fallible removal failed. Never retry using a lost DMA domain.
    Quarantined,
}

/// Result of inspecting one original Linux platform device under its own lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProbeState {
    /// Linux may still be completing a probe or removal.
    Busy,
    /// The driver core committed this member and installed its private data.
    Bound,
    /// The original driver or its private data is absent.
    Detached,
}

/// The exact callback inventory remains valid even after assembly is consumed.
#[derive(Clone, Debug)]
pub struct Bindings {
    topology: Topology,
    slots: [Option<Binding>; MAX_DEVICES],
    current: Option<Inventory>,
    phase: BindingPhase,
}

impl Bindings {
    /// Start collecting the original Linux callback leases.
    #[must_use = "retain callback identities through whole-group retirement"]
    pub const fn new(topology: Topology) -> Self {
        Self {
            topology,
            slots: [None; MAX_DEVICES],
            current: None,
            phase: BindingPhase::Collecting,
        }
    }

    /// Current binding lifetime.
    #[must_use = "reject admission after the original epoch is invalidated"]
    pub const fn phase(&self) -> BindingPhase {
        self.phase
    }

    /// Admit a callback. Return the complete boot inventory only when the
    /// final physical slot is filled. Callers commit this alongside private
    /// resource admission, before making startup visible.
    ///
    /// # Errors
    /// Closed group, foreign node/chip or repeated physical device.
    pub fn admit(&mut self, binding: Binding) -> Result<Option<Inventory>, Error> {
        if self.phase != BindingPhase::Collecting {
            return Err(Error::Closed);
        }
        let slot = self.topology.slot(binding.node).ok_or(Error::Foreign)?;
        if self.topology.ordered[slot].is_none_or(|node| node.chip != binding.rf.chip()) {
            return Err(Error::Foreign);
        }
        if self.slots[slot].is_some()
            || self
                .slots
                .iter()
                .flatten()
                .any(|b| b.boot.device == binding.boot.device)
        {
            return Err(Error::Occupied);
        }
        let mut next = self.slots;
        next[slot] = Some(binding);
        let complete = next
            .iter()
            .zip(&self.topology.ordered)
            .all(|(binding, node)| binding.is_some() == node.is_some());
        let inventory = if complete {
            Some(Inventory::new(&next.map(|b| b.map(|b| b.boot))).map_err(|_| Error::Occupied)?)
        } else {
            None
        };
        self.slots = next;
        if complete {
            self.current = inventory;
            self.phase = BindingPhase::Starting;
        }
        Ok(inventory)
    }

    /// Confirm that this is the original, still attached callback.
    #[must_use = "reject foreign or stale Linux callbacks"]
    pub fn contains(&self, binding: Binding) -> bool {
        self.topology
            .slot(binding.node)
            .is_some_and(|slot| self.slots[slot] == Some(binding))
    }

    /// Check every original device before exposing a collected group.
    /// A busy driver core defers the whole group. Recheck all slots on
    /// the next pass, even those which were previously bound.
    ///
    /// # Errors
    /// Startup is no longer pending or a device lost its original binding.
    pub fn probes_complete(
        &self,
        mut inspect: impl FnMut(usize) -> ProbeState,
    ) -> Result<bool, Error> {
        if self.phase != BindingPhase::Starting {
            return Err(Error::Closed);
        }
        let mut complete = true;
        for (slot, binding) in self.slots.iter().enumerate() {
            if binding.is_some() {
                match inspect(slot) {
                    ProbeState::Busy => complete = false,
                    ProbeState::Bound => (),
                    ProbeState::Detached => return Err(Error::MissingOwner),
                }
            }
        }
        Ok(complete)
    }

    /// Complete startup, only if not already invalidated.
    ///
    /// # Errors
    /// The original startup is not pending.
    pub fn running(&mut self) -> Result<(), Error> {
        if self.phase != BindingPhase::Starting {
            return Err(Error::Closed);
        }
        self.phase = BindingPhase::Running;
        Ok(())
    }

    /// Invalidate the entire original binding epoch.
    pub const fn close(&mut self) {
        if matches!(
            self.phase,
            BindingPhase::Collecting | BindingPhase::Starting | BindingPhase::Running
        ) {
            self.phase = BindingPhase::Closing;
        }
    }

    /// Record the result of original hardware retirement.
    ///
    /// # Errors
    /// The group is not closing.
    pub fn finish(&mut self, quarantined: bool) -> Result<(), Error> {
        if self.phase != BindingPhase::Closing {
            return Err(Error::Closed);
        }
        self.phase = if quarantined {
            BindingPhase::Quarantined
        } else {
            BindingPhase::Retired
        };
        Ok(())
    }

    /// Reopen the same fully bound Linux topology only after the actual
    /// complete physical retirement issued this exact successor proof.
    /// Keep the original callback tokens unchanged; new firmware epochs
    /// are not new Linux probe leases.
    ///
    /// # Errors
    /// Group not retired, stale/foreign proof or a detached member.
    pub fn restart(
        &mut self,
        proof: &Restart,
        replacement: &[Option<Binding>; MAX_DEVICES],
    ) -> Result<(), Error> {
        if self.phase != BindingPhase::Retired {
            return Err(Error::Closed);
        }
        if self.current.as_ref() != Some(proof.old())
            || self
                .slots
                .iter()
                .zip(proof.next().boots())
                .zip(replacement)
                .any(
                    |((original, boot), candidate)| match (original, boot, candidate) {
                        (None, None, None) => false,
                        (Some(original), Some(boot), Some(candidate)) => {
                            original.node != candidate.node
                                || original.rf != candidate.rf
                                || candidate.boot != *boot
                                || original.boot.device != boot.device
                        }
                        _ => true,
                    },
                )
        {
            return Err(Error::Foreign);
        }
        self.current = Some(*proof.next());
        self.phase = BindingPhase::Starting;
        Ok(())
    }

    /// The original Linux topology remains immutable across firmware boots.
    #[must_use = "retain the immutable original Linux topology"]
    pub const fn topology(&self) -> &Topology {
        &self.topology
    }

    /// Consume one exact Linux callback after retirement or terminal quarantine.
    ///
    /// # Errors
    /// Foreign or stale callback, or retirement has not completed.
    pub fn detach(&mut self, binding: Binding) -> Result<(), Error> {
        if !matches!(
            self.phase,
            BindingPhase::Retired | BindingPhase::Quarantined
        ) {
            return Err(Error::Closed);
        }
        let slot = self.topology.slot(binding.node).ok_or(Error::Foreign)?;
        if self.slots[slot] != Some(binding) {
            return Err(Error::Foreign);
        }
        self.slots[slot] = None;
        Ok(())
    }

    /// The registry may release this topology only after every original
    /// Linux callback is gone and the hardware retirement succeeded.
    #[must_use = "keep the registry entry until all original callbacks detach"]
    pub fn reapable(&self) -> bool {
        self.phase == BindingPhase::Retired && self.slots.iter().all(Option::is_none)
    }
}
