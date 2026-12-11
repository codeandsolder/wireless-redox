// SPDX-License-Identifier: GPL-2.0-only
//! Group-owned native WSI publication. The actual upper topology owner
//! serializes this object with association and primary-migration commits.
//! No independent worker, polling loop, peer registry or profile inference.

use core::num::NonZeroU64;
use kernel::{error::Error as KernelError, prelude::*};
use wireless_ath12k::{
    htc_ingress,
    platform_lifecycle::{DevicesDrained, Inventory, MAX_DEVICES},
    transport::{self, Radio, RetirementError},
    wmi::Services,
    wsi_load as wsi,
};

use super::super::{hif_start::Runtime, htc, peer_group};

pub(crate) enum Error {
    Kernel(KernelError),
    Topology(wsi::Error),
    Ingress(htc_ingress::Error),
    Publish(htc::PublishError),
    Retirement(transport::Error),
}

impl core::fmt::Debug for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Kernel(error) => f.debug_tuple("Kernel").field(error).finish(),
            Self::Topology(error) => f.debug_tuple("Topology").field(error).finish(),
            Self::Ingress(error) => f.debug_tuple("Ingress").field(error).finish(),
            Self::Publish(error) => f.debug_tuple("Publish").field(error).finish(),
            Self::Retirement(error) => f.debug_tuple("Retirement").field(error).finish(),
        }
    }
}

type Result<T> = core::result::Result<T, Error>;

/// The actual acknowledged radio and services of one runtime. Current
/// native Wave7 composition owns one local PDEV per physical boot.
pub(crate) struct Member {
    peers: peer_group::Group,
    radio: Radio,
    services: Services,
    profile: wsi::Profile,
}

impl Member {
    /// Capture the original boot, radio, and raw service map from the
    /// existing runtime. Profile must be qualified from the actual image,
    /// not guessed from its service bits or a host version string.
    #[inline(never)]
    pub(crate) fn observe<P: htc::Protocol>(
        runtime: &Runtime<'_, P>,
        profile: wsi::Profile,
    ) -> Result<Self> {
        let controller = runtime.controller;
        let ready = controller
            .radio_ready()
            .map_err(Error::Ingress)?
            .ok_or(Error::Topology(wsi::Error::Identity))?;
        let radio = ready.radio();
        let caps = controller
            .phy_capabilities()
            .map_err(Error::Ingress)?
            .ok_or(Error::Topology(wsi::Error::Identity))?;
        if caps.boot != radio.boot
            || u32::from(caps.radio.pdev()) != radio.firmware_pdev
            || !controller.peers().contains(radio.boot)
        {
            return Err(Error::Topology(wsi::Error::Identity));
        }
        Ok(Self {
            peers: controller.peers().clone(),
            radio,
            services: caps.services,
            profile,
        })
    }
}

/// One device's original unpublished packet or unmapped reservation.
/// Descriptor failures do not destroy either owner.
#[derive(Default)]
struct Pending {
    mapped: Option<htc::Pending>,
    unmapped: Option<RetirementError>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Progress {
    /// All current words already submitted on this radio.
    Idle,
    /// Topology authority is blocked, closed, or has not observed a revision.
    Blocked,
    /// Wait for a real HTC credit event.
    Credits,
    /// Wait for the original CE pipe to become writable.
    Ring,
    /// An obsolete reservation was retired; a new revision may be prepared.
    Cancelled,
    /// Exact snapshot reached the CE doorbell (not firmware application).
    Submitted,
}

/// Retained once by the original upper physical-group owner. Construct
/// only after all acknowledged runtimes and image qualifications exist.
#[must_use = "retain through topology closure and original group retirement"]
pub(crate) struct Group {
    peers: peer_group::Group,
    inventory: Inventory,
    owner: KBox<wsi::Owner>,
    pending: KVec<Pending>,
    topology: KVec<wsi::Peer>,
}

impl Group {
    #[inline(never)]
    pub(crate) fn new(identity: NonZeroU64, members: &[Member]) -> Result<Self> {
        let first = members
            .first()
            .ok_or(Error::Topology(wsi::Error::Topology))?;
        let peers = first.peers.clone();
        let inventory = peers.inventory();
        let mut qualified =
            KVec::with_capacity(members.len(), GFP_KERNEL).map_err(|_| Error::Kernel(ENOMEM))?;
        for member in members {
            if !peers.same_group(&member.peers) {
                return Err(Error::Topology(wsi::Error::Identity));
            }
            qualified
                .push(
                    wsi::Member {
                        boot: member.radio.boot,
                        radios: core::slice::from_ref(&member.radio),
                        services: &member.services,
                        profile: member.profile,
                    },
                    GFP_KERNEL,
                )
                .map_err(|_| Error::Kernel(ENOMEM))?;
        }
        let owner = wsi::Owner::new(identity, inventory, &qualified).map_err(Error::Topology)?;
        let owner = KBox::new(owner, GFP_KERNEL).map_err(|_| Error::Kernel(ENOMEM))?;
        let mut pending =
            KVec::with_capacity(MAX_DEVICES, GFP_KERNEL).map_err(|_| Error::Kernel(ENOMEM))?;
        for _ in 0..MAX_DEVICES {
            pending
                .push(Pending::default(), GFP_KERNEL)
                .map_err(|_| Error::Kernel(ENOMEM))?;
        }
        Ok(Self {
            peers,
            inventory,
            owner,
            pending,
            topology: KVec::new(),
        })
    }

    /// The upper topology owner supplies every committed MLD once,
    /// including an explicit empty participation mask. The same group
    /// registry lock validates the authoritative primary and live links.
    /// Hold upper topology serialization until this method returns.
    pub(crate) fn observe(&mut self, revision: NonZeroU64, topology: &[wsi::Peer]) -> Result<()> {
        let mut retained =
            KVec::with_capacity(topology.len(), GFP_KERNEL).map_err(|_| Error::Kernel(ENOMEM))?;
        for peer in topology {
            retained
                .push(*peer, GFP_KERNEL)
                .map_err(|_| Error::Kernel(ENOMEM))?;
        }
        self.peers.with_peers(|peers| {
            let peers = peers.ok_or(Error::Topology(wsi::Error::Identity))?;
            self.owner
                .observe(revision, peers, &retained)
                .map_err(Error::Topology)
        })?;
        self.topology = retained;
        Ok(())
    }

    pub(crate) fn block(&mut self) -> Result<()> {
        self.owner.block().map_err(Error::Topology)
    }

    pub(crate) fn allow(&mut self) -> Result<()> {
        self.owner.allow().map_err(Error::Topology)
    }

    pub(crate) fn close(&mut self) {
        self.owner.close();
    }

    /// Group transport completion is not an observed hardware selector.
    pub(crate) fn submitted_revision(&self) -> Option<NonZeroU64> {
        self.owner.submitted_revision()
    }

    fn index<P: htc::Protocol>(&self, runtime: &Runtime<'_, P>) -> Result<usize> {
        if !self.peers.same_group(runtime.controller.peers()) {
            return Err(Error::Topology(wsi::Error::Identity));
        }
        self.inventory
            .device_index(runtime.controller.boot())
            .map(usize::from)
            .ok_or(Error::Topology(wsi::Error::Identity))
    }

    /// Advance exactly one original runtime without blocking on another
    /// radio or waiting for firmware. The frontend wakes on real credits,
    /// CE space or topology changes; the group owns the mapped packet
    /// across all such wakeups. No new work is admitted after close.
    #[inline(never)]
    pub(crate) fn advance<P: htc::Protocol>(
        &mut self,
        runtime: &Runtime<'_, P>,
    ) -> Result<Progress> {
        let index = self.index(runtime)?;
        let pending = self
            .pending
            .get_mut(index)
            .ok_or(Error::Topology(wsi::Error::Identity))?;
        if let Some(retirement) = pending.unmapped.take() {
            if let Err(failed) = runtime
                .controller
                .cancel_wsi_load_unmapped(&mut self.owner, retirement.reservation)
            {
                let reason = failed.reason;
                pending.unmapped = Some(failed);
                return Err(Error::Retirement(reason));
            }
            return Ok(Progress::Cancelled);
        }
        if pending.mapped.is_none() {
            match runtime.controller.prepare_wsi_load(&mut self.owner) {
                Ok(Some(mapped)) => pending.mapped = Some(mapped),
                Ok(None) => return Ok(Progress::Idle),
                Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                    transport::Error::NoCredits { .. },
                ))) => return Ok(Progress::Credits),
                Err(htc::PrepareError::Ingress(htc_ingress::Error::Transport(
                    transport::Error::WsiLoad(wsi::Error::Busy),
                ))) => return Ok(Progress::Blocked),
                Err(htc::PrepareError::Ingress(error)) => return Err(Error::Ingress(error)),
                Err(htc::PrepareError::Mapping {
                    reason, retirement, ..
                }) => {
                    pending.unmapped = retirement;
                    return Err(Error::Kernel(reason));
                }
            }
        }
        Self::publish(&mut self.owner, &self.topology, pending, runtime)
    }

    #[inline(never)]
    fn publish<P: htc::Protocol>(
        owner: &mut wsi::Owner,
        topology: &[wsi::Peer],
        pending: &mut Pending,
        runtime: &Runtime<'_, P>,
    ) -> Result<Progress> {
        let mapped = pending
            .mapped
            .as_mut()
            .ok_or(Error::Topology(wsi::Error::Identity))?;
        let Some(htc::Ticket::WsiLoad(ticket)) = mapped.ticket() else {
            return Err(Error::Topology(wsi::Error::Identity));
        };
        match owner.validate(ticket) {
            Ok(()) => (),
            Err(wsi::Error::Busy) => {
                runtime
                    .controller
                    .cancel_wsi_load(mapped, owner)
                    .map_err(Error::Publish)?;
                pending.mapped = None;
                return Ok(Progress::Cancelled);
            }
            Err(error) => return Err(Error::Topology(error)),
        }
        if !runtime
            .controller
            .publish_wsi_load(runtime.hif, mapped, owner, topology)
            .map_err(Error::Publish)?
        {
            return Ok(Progress::Ring);
        }
        pending.mapped = None;
        Ok(Progress::Submitted)
    }

    /// Retire the entire original topology owner only after the actual
    /// group-wide producer fence and device drains, even when some
    /// unpublished mappings or unresolved reservations remain.
    pub(crate) fn retire_fenced(&mut self, proof: &DevicesDrained<'_>) -> Result<()> {
        self.owner
            .fenced(proof.quiesced())
            .map_err(Error::Topology)?;
        for slot in self.pending.iter_mut() {
            *slot = Pending::default();
        }
        Ok(())
    }
}
