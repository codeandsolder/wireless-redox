// SPDX-License-Identifier: GPL-2.0-only
//! Retained Linux OF node graph and the native WSI group assembly.
//! Physical slot order is decided by the portable topology, not probe order.

use core::{num::NonZeroU64, ptr::NonNull};
use kernel::{
    device::{Bound, Device},
    prelude::*,
};
use wireless_ath12k::{
    ce_hw::Chip,
    platform_group::{Node, NodeId, Topology},
    platform_lifecycle::MAX_DEVICES,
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
    fn wireless_redox_platform_node(device: *mut c_void) -> *mut c_void;
    fn wireless_redox_platform_node_put(node: *mut c_void);
    fn wireless_redox_platform_node_info(node: *mut c_void, info: *mut RawNode) -> c_int;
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
