// SPDX-License-Identifier: GPL-2.0-only
//! Management TX joins original MPDU and HTC command ownership at CE
//! publication. DMA mapping, unmapping and upper callbacks never happen
//! under IRQ-save locks. Firmware completion is independent of CE TX.
use super::super::wireless_core::Arena;
use super::{
    Controller, Fault, Hif, Protocol, PublishError,
    streaming::{CpuPacket, Tx},
};
use core::num::NonZeroU64;
use kernel::prelude::*;
use wireless_ath12k::{
    ce_owner::{HtcSend, Identity},
    htc_ingress,
    mgmt_tx::{self, Intent, Mapped, Mapping, Prefix, Slot, Table},
    platform_lifecycle::Quiesced,
    transport::{self, Radio, Reservation, VifTarget},
};

/// Original CPU MPDU and optional upper-layer management status cookie.
/// The upper layer owns crypto/tailroom preparation before supplying it.
pub(crate) struct Packet {
    pub packet: CpuPacket,
    pub cookie: Option<NonZeroU64>,
    status_frame: Option<KVVec<u8>>,
}

impl Packet {
    pub(crate) fn new(
        packet: CpuPacket,
        cookie: Option<NonZeroU64>,
        original: &[u8],
    ) -> Result<Self> {
        let status_frame = if cookie.is_some() && packet.bytes() != original {
            let mut bytes = KVVec::with_capacity(original.len(), GFP_KERNEL)?;
            bytes.resize(original.len(), 0, GFP_KERNEL)?;
            bytes.copy_from_slice(original);
            Some(bytes)
        } else {
            None
        };
        Ok(Self {
            packet,
            cookie,
            status_frame,
        })
    }

    /// The original userspace frame, not the IV/MIC-expanded MPDU.
    pub(crate) fn status_frame(&self) -> Option<&[u8]> {
        self.cookie.map(|_| {
            self.status_frame
                .as_ref()
                .map_or_else(|| self.packet.bytes(), |bytes| bytes.as_slice())
        })
    }
}

pub(super) struct Dma {
    packet: Tx,
    cookie: Option<NonZeroU64>,
    status_frame: Option<KVVec<u8>>,
}

impl Dma {
    fn into_cpu(self) -> Packet {
        Packet {
            packet: self.packet.into_cpu(),
            cookie: self.cookie,
            status_frame: self.status_frame,
        }
    }
}

/// Terminal ownership transfer. The MPDU has already been unmapped.
pub(crate) struct Retired {
    pub identity: mgmt_tx::Identity,
    pub status: mgmt_tx::Status,
    pub original: Packet,
}

impl From<mgmt_tx::Retirement<Dma>> for Retired {
    fn from(retirement: mgmt_tx::Retirement<Dma>) -> Self {
        Self {
            identity: retirement.identity,
            status: retirement.status,
            original: retirement.owner.into_cpu(),
        }
    }
}

type Storage = Arena<Slot<Dma>>;
type Owner = Table<Dma, Storage>;

/// Preallocated once per boot. The acknowledged radio qualifies storage
/// before the first packet, without allocating under an IRQ-save lock.
pub(super) struct State {
    storage: Option<Storage>,
    table: Option<Owner>,
}

impl State {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            storage: Some(Arena::allocate(mgmt_tx::MAX_PENDING, Slot::vacant)?),
            table: None,
        })
    }

    fn table(&mut self, radio: Radio) -> core::result::Result<&mut Owner, ErrorKind> {
        if self.table.is_none() {
            let storage = self
                .storage
                .take()
                .ok_or(ErrorKind::State(mgmt_tx::Error::WrongRadio))?;
            self.table = Some(Table::new(radio, storage)?);
        }
        self.table
            .as_mut()
            .ok_or(ErrorKind::State(mgmt_tx::Error::WrongRadio))
    }

    fn active(&mut self) -> core::result::Result<&mut Owner, ErrorKind> {
        self.table
            .as_mut()
            .ok_or(ErrorKind::State(mgmt_tx::Error::WrongRadio))
    }

    pub(super) fn has_vif(&self, target: VifTarget) -> bool {
        self.table
            .as_ref()
            .is_some_and(|table| table.has_vif(target))
    }

    pub(super) fn complete(
        &mut self,
        boot: transport::BootIdentity,
        completion: mgmt_tx::Completion,
    ) -> core::result::Result<mgmt_tx::Retirement<Dma>, mgmt_tx::Error> {
        self.table
            .as_mut()
            .ok_or(mgmt_tx::Error::NotPublished)?
            .complete(boot, completion)
    }
}

#[derive(Debug)]
pub(crate) enum ErrorKind {
    Kernel(Error),
    Ingress(htc_ingress::Error),
    State(mgmt_tx::Error),
    Publish(PublishError),
    Input,
}
impl From<Error> for ErrorKind {
    fn from(error: Error) -> Self {
        Self::Kernel(error)
    }
}
impl From<htc_ingress::Error> for ErrorKind {
    fn from(error: htc_ingress::Error) -> Self {
        Self::Ingress(error)
    }
}
impl From<transport::Error> for ErrorKind {
    fn from(error: transport::Error) -> Self {
        Self::Ingress(htc_ingress::Error::Transport(error))
    }
}
impl From<mgmt_tx::Error> for ErrorKind {
    fn from(error: mgmt_tx::Error) -> Self {
        Self::State(error)
    }
}

/// The caller retains this owner even when preparation fails. A failed
/// command allocation leaves the original unmapped HTC reservation here.
/// A ring-full result retains both original mapping owners for retry.
#[must_use = "retain through publication, cancellation or fenced recovery"]
pub(crate) struct Pending {
    pipe: Identity,
    original: Option<mgmt_tx::Reservation>,
    command: Option<HtcSend<Tx>>,
    unmapped: Option<Reservation>,
}

impl Pending {
    pub(crate) fn identity(&self) -> Option<mgmt_tx::Identity> {
        self.original.as_ref().map(mgmt_tx::Reservation::identity)
    }
}

impl<P: Protocol> Controller<P> {
    fn map_management(
        &self,
        input: &mut Option<Packet>,
    ) -> core::result::Result<Mapped<Dma>, ErrorKind> {
        let prefix = Prefix::new(input.as_ref().ok_or(ErrorKind::Input)?.packet.bytes())?;
        let Packet {
            packet,
            cookie,
            status_frame,
        } = input.take().ok_or(ErrorKind::Input)?;
        let packet = match Tx::from_cpu(self.shared.device.clone(), packet) {
            Ok(packet) => packet,
            Err(error) => {
                *input = Some(Packet {
                    packet: error.owner,
                    cookie,
                    status_frame,
                });
                return Err(error.reason.into());
            }
        };
        let dma = Dma {
            packet,
            cookie,
            status_frame,
        };
        let (address, length) = dma.packet.extent();
        let mapping = NonZeroU64::new(address)
            .ok_or(mgmt_tx::Error::Extent)
            .and_then(|address| Mapping::new(address, u32::from(length.get())));
        let mapping = match mapping {
            Ok(mapping) => mapping,
            Err(error) => {
                *input = Some(dma.into_cpu());
                return Err(error.into());
            }
        };
        match Mapped::new(prefix, mapping, dma) {
            Ok(mapped) => Ok(mapped),
            Err(error) => {
                *input = Some(error.owner.into_cpu());
                Err(error.reason.into())
            }
        }
    }

    /// Process-context prepare. On every error, either input or pending
    /// still retains the original packet. No published descriptor exists
    /// until publish_management succeeds. The caller cancels a partial
    /// pending owner after any preparation error.
    pub(crate) fn prepare_management(
        &self,
        intent: Intent,
        input: &mut Option<Packet>,
        pending: &mut Option<Pending>,
    ) -> core::result::Result<(), ErrorKind> {
        if pending.is_some() {
            return Err(ErrorKind::Input);
        }
        let mut mapped = Some(self.map_management(input)?);
        let mut scratch = [0; mgmt_tx::COMMAND_BYTES];
        let encoded = self.reserve_management(intent, &mut mapped, pending, &mut scratch);
        if let Some(mapped) = mapped {
            *input = Some(mapped.into_owner().into_cpu());
        }
        let bytes = encoded?;
        let pending = pending.as_mut().ok_or(ErrorKind::Input)?;
        let header = pending
            .unmapped
            .as_ref()
            .ok_or(ErrorKind::Input)?
            .header()
            .to_wire();
        let buffer = self.map_parts(&header, &scratch[..bytes])?;
        let reservation = pending.unmapped.take().ok_or(ErrorKind::Input)?;
        pending.command = Some(HtcSend {
            buffer,
            reservation,
        });
        Ok(())
    }

    #[inline(never)]
    fn reserve_management(
        &self,
        intent: Intent,
        mapped: &mut Option<Mapped<Dma>>,
        pending: &mut Option<Pending>,
        scratch: &mut [u8],
    ) -> core::result::Result<usize, ErrorKind> {
        let mut ingress = self.shared.ingress.lock();
        self.admission()?;
        let transport = ingress.transport_mut()?;
        let ready = transport
            .radio_ready()
            .ok_or(transport::Error::RadioNotReady)?;
        let pipe = transport
            .binding(ready.plan().endpoint())
            .ok_or(transport::Error::UnboundEndpoint)?
            .tx_pipe;
        let mut state = self.shared.management.lock();
        let table = state.table(ready.radio())?;
        let original = match table.reserve(intent, mapped.take().ok_or(ErrorKind::Input)?) {
            Ok(original) => original,
            Err(error) => {
                *mapped = Some(error.owner);
                return Err(error.reason.into());
            }
        };
        let pending = pending.insert(Pending {
            pipe: Identity {
                boot: self.shared.boot,
                pipe,
            },
            original: Some(original),
            command: None,
            unmapped: None,
        });
        let frame = transport.prepare_management(
            table,
            pending.original.as_ref().ok_or(ErrorKind::Input)?,
            scratch,
        )?;
        let bytes = frame.bytes();
        pending.unmapped = Some(frame.into_reservation());
        Ok(bytes)
    }

    /// The real CE doorbell commits the independent original MPDU. Only
    /// this path can publish its HTC reservation; CE completion cannot
    /// retire the original mapped packet.
    pub(crate) fn publish_management(
        &self,
        hif: &Hif<Self>,
        pending: &mut Option<Pending>,
    ) -> core::result::Result<Option<mgmt_tx::Identity>, ErrorKind> {
        let owner = pending.as_mut().ok_or(ErrorKind::Input)?;
        let identity = owner.identity().ok_or(ErrorKind::Input)?;
        if owner.pipe.boot != self.shared.boot || owner.command.is_none() {
            return Err(ErrorKind::Input);
        }
        let published = {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let transport = ingress.transport_mut()?;
            let mut state = self.shared.management.lock();
            hif.submit_management(owner.pipe, transport, &mut owner.command, state.active()?)
                .map_err(|error| ErrorKind::Publish(PublishError::Ring(error)))?
        };
        if published == 0 {
            return Ok(None);
        }
        *pending = None;
        Ok(Some(identity))
    }

    /// Cancel only an unpublished original. Retain the complete pending
    /// state if cancellation is rejected, including a failed map's credits.
    /// Return the original CPU packet and identity outside both locks.
    pub(crate) fn cancel_management(
        &self,
        pending: &mut Option<Pending>,
    ) -> core::result::Result<Retired, ErrorKind> {
        let owner = pending.as_mut().ok_or(ErrorKind::Input)?;
        if owner.pipe.boot != self.shared.boot {
            return Err(transport::Error::WrongBoot.into());
        }
        let mut command_buffer = None;
        let retired = {
            let mut ingress = self.shared.ingress.lock();
            let mut state = self.shared.management.lock();
            let table = state.active()?;
            table.check_prepared(owner.original.as_ref().ok_or(ErrorKind::Input)?)?;
            if let Some(send) = owner.command.take() {
                match ingress.cancel(send.reservation, None) {
                    Ok(_) => command_buffer = Some(send.buffer),
                    Err(error) => {
                        owner.command = Some(HtcSend {
                            buffer: send.buffer,
                            reservation: error.reservation,
                        });
                        return Err(error.reason.into());
                    }
                }
            } else if let Some(reservation) = owner.unmapped.take()
                && let Err(error) = ingress.cancel(reservation, None)
            {
                owner.unmapped = Some(error.reservation);
                return Err(error.reason.into());
            }
            match table.cancel(owner.original.take().ok_or(ErrorKind::Input)?) {
                Ok(retired) => retired,
                Err(error) => {
                    owner.original = Some(error.reservation);
                    return Err(error.reason.into());
                }
            }
        };
        drop(command_buffer);
        *pending = None;
        Ok(retired.into())
    }

    /// A timeout fences the original boot, retaining every published map
    /// until the actual hardware fence. A stale timeout cannot fault a new MPDU.
    pub(crate) fn management_timeout(
        &self,
        identity: mgmt_tx::Identity,
    ) -> core::result::Result<(), ErrorKind> {
        {
            let mut ingress = self.shared.ingress.lock();
            self.admission()?;
            let mut state = self.shared.management.lock();
            ingress
                .transport_mut()?
                .management_timeout(state.active()?, identity)?;
            ingress.close();
        }
        self.report_fault(Fault::ManagementTimeout(identity));
        Ok(())
    }

    /// Called only after CE/work joins and physical DMA quiescence. Move
    /// the original table out of the IRQ-safe lock before unmap/callbacks.
    pub(crate) fn drain_management(&self, proof: &Quiesced) -> Result {
        if !proof.contains(self.shared.boot) {
            return Err(EINVAL);
        }
        let table = self.shared.management.lock().table.take();
        if let Some(table) = table
            && let Err(table) = table.drain_quiesced(proof, |retired| {
                self.shared.protocol.management_retired(retired.into())
            })
        {
            self.shared.management.lock().table = Some(table);
            return Err(EINVAL);
        }
        Ok(())
    }

    pub(super) fn complete_management(
        &self,
        completion: mgmt_tx::Completion,
    ) -> core::result::Result<mgmt_tx::Retirement<Dma>, htc_ingress::Error> {
        self.shared
            .management
            .lock()
            .complete(self.shared.boot, completion)
            .map_err(|error| htc_ingress::Error::Transport(error.into()))
    }

    pub(super) fn deliver_management(
        &self,
        retired: core::result::Result<mgmt_tx::Retirement<Dma>, htc_ingress::Error>,
    ) {
        match retired {
            Ok(retired) => self.shared.protocol.management_retired(retired.into()),
            Err(error) => self.shared.protocol.rejected(self.shared.boot, error),
        }
    }
}
