// SPDX-License-Identifier: GPL-2.0-only
//! Join the actual native associated-action receipt to the shared TWT owner.

use core::num::NonZeroU64;
use wireless_mac80211::{
    telemetry::Stamp,
    twt::{Authority, PacketStage, Slot},
};

use crate::{
    management_tx::{ActionClass, Purpose, Receipt},
    station::Registry,
    twt_dialog::{Associated, Error, negotiation::Dialog, teardown::Local},
};

/// Borrow the original host action while the station's existing native
/// management slot is reserved, armed or joined.
///
/// The full physical receipt
/// remains in that slot/account; the shared authority retains its serial.
/// No second management queue, packet owner or action counter is introduced.
#[derive(Debug)]
pub enum HostPacket<'a> {
    /// Exact original host setup dialogue.
    Setup(&'a mut Dialog),
    /// Exact original local teardown.
    Teardown(&'a Local),
}

impl HostPacket<'_> {
    fn serial(&self, receipt: &Receipt) -> Result<NonZeroU64, Error> {
        let (route, expected) = match self {
            Self::Setup(dialog) => (dialog.route(), ActionClass::TwtSetup),
            Self::Teardown(local) => (local.route(), ActionClass::TwtTeardown),
        };
        match receipt.purpose() {
            Purpose::Action {
                serial,
                class,
                key: None,
            } if class == expected && receipt.binding() == route => Ok(serial),
            _ => Err(Error::Stale),
        }
    }

    /// The actual original station slot has reserved this exact action.
    /// Call while retaining the private packet and its original account.
    /// # Errors
    /// Foreign receipt, frame or unavailable private action.
    pub fn bind<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<A>,
        receipt: &Receipt,
        frame: &[u8],
    ) -> Result<(), Error> {
        let serial = self.serial(receipt)?;
        receipt.check_frame(frame).map_err(|_| Error::Wire)?;
        match self {
            Self::Setup(dialog) if frame.get(24..) == Some(dialog.body().as_slice()) => {
                dialog.bind_packet(authority, serial)
            }
            Self::Teardown(local) if frame.get(24..) == Some(local.body().as_slice()) => {
                local.bind_packet(authority, serial)
            }
            _ => Err(Error::Wire),
        }
    }

    /// Join the original shared action at the same physical publication
    /// gate as the native slot, RF proof and packet DMA/PID accounting.
    /// # Errors
    /// Stale receipt, association, frame or action.
    pub fn arm<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &mut self,
        authority: &mut Authority<A>,
        receipt: &Receipt,
        current: &Associated,
        registry: &Registry,
        now: Stamp,
        frame: &[u8],
    ) -> Result<(), Error> {
        let serial = self.serial(receipt)?;
        match self {
            Self::Setup(dialog) => dialog.arm(current, authority, registry, now, serial, frame),
            Self::Teardown(local) => local.arm(current, authority, registry, now, serial, frame),
        }
    }

    /// The original physical queue proved that the armed descriptor never
    /// became visible. Both owners retain the same private slot.
    /// # Errors
    /// Foreign or already joined physical packet.
    pub fn rollback<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<A>,
        receipt: &Receipt,
    ) -> Result<(), Error> {
        let serial = self.serial(receipt)?;
        match self {
            Self::Setup(dialog) => dialog.rollback(authority, serial),
            Self::Teardown(local) => local.rollback(authority, serial),
        }
    }

    /// The original physical terminal owner has checked the exact receipt
    /// and joined DMA/token/PID. A never-visible return releases only the
    /// private slot; a visible return joins the original packet regardless
    /// of ACK. Neither is firmware installation or peer acceptance.
    /// # Errors
    /// Wrong physical packet or already joined original slot.
    pub fn finish<A: AsRef<[Slot]> + AsMut<[Slot]>>(
        &self,
        authority: &mut Authority<A>,
        receipt: &Receipt,
    ) -> Result<(), Error> {
        let serial = self.serial(receipt)?;
        let ticket = match self {
            Self::Setup(dialog) => dialog.ticket(),
            Self::Teardown(local) => local.ticket(),
        };
        let stage = authority
            .view(ticket.id())
            .and_then(|view| view.pending)
            .filter(|pending| pending.ticket == ticket)
            .and_then(|pending| pending.packet)
            .ok_or(Error::Stale)?;
        match (self, stage) {
            (Self::Setup(dialog), PacketStage::Private(original)) if original == serial => {
                dialog.discard_packet(authority, serial)
            }
            (Self::Teardown(local), PacketStage::Private(original)) if original == serial => {
                local.discard_packet(authority, serial)
            }
            (Self::Setup(dialog), PacketStage::Visible(original)) if original == serial => {
                dialog.retired(authority, serial)
            }
            (Self::Teardown(local), PacketStage::Visible(original)) if original == serial => {
                local.retired(authority, serial)
            }
            _ => Err(Error::Stale),
        }
    }
}
