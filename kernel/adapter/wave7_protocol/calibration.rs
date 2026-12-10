// SPDX-License-Identifier: GPL-2.0-only
//! Explicit cold-start calibration statistics qualification. No RF role,
//! clock correlation or counter continuity is inferred from this exchange.

use core::{fmt, num::NonZeroU64};
use kernel::{
    prelude::*,
    time::{ClockSource, Monotonic},
};
use wireless_ath12k::{
    calibration_cache::{
        Context,
        exchange::{Progress, owner::Ticket},
    },
    ce_hw::Chip,
    diagnostic_catalog::{LoadedImage, Profile},
    htc_ingress::Event,
    transport::BootIdentity,
};
use wireless_mac80211::telemetry::{Clock, Stamp};

use super::{CpuPacket, Protocol, htc, htc::calibration_cache as cal};

const RESPONSE_MS: u64 = 3000;
const NS_PER_MS: u64 = 1_000_000;
const HOST_HZ: NonZeroU64 = NonZeroU64::MIN.saturating_add(999_999_999);

// Stable receipt format consumed by the offline content replay checker.
// Keep each kernel log record bounded and independently keyed.
struct Key(Ticket);
impl fmt::Display for Key {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let radio = self.0.radio();
        write!(
            out,
            "{} {} {} {}",
            radio.boot.device,
            radio.boot.generation,
            radio.firmware_pdev,
            self.0.cookie()
        )
    }
}

struct Hex<'a>(&'a [u8]);
impl fmt::Display for Hex<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(out, "{byte:02x}")?;
        }
        Ok(())
    }
}

pub(super) enum Cancel {
    Mapped(cal::Mapped),
    Unmapped(cal::Unmapped),
}

/// Single serialized original member exchange. The receive callback never
/// acquires the HIF mutex or waits for work. Unretired mappings retain their
/// exact exchange and controller; no invalid state can lose a mapping.
pub(super) enum State {
    New,
    Await {
        exchange: KBox<cal::Exchange>,
        ticket: Ticket,
        context: Context,
        expires_ns: u64,
    },
    Cancelling {
        exchange: KBox<cal::Exchange>,
        controller: htc::Controller<Protocol>,
        ticket: Ticket,
        pending: Cancel,
    },
    Done,
}

impl State {
    pub(super) const fn new() -> Self {
        Self::New
    }

    fn timestamp(boot: BootIdentity) -> Result<Stamp> {
        Ok(Stamp {
            clock: Clock {
                // Boot-scoped observation of the original host monotonic
                // clock. Context binds the full physical boot identity.
                domain: boot.device,
                hz: HOST_HZ,
            },
            ticks: u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?,
        })
    }

    pub(super) fn deadline(&mut self) -> Option<u64> {
        let Self::Await {
            ticket,
            context,
            expires_ns,
            ..
        } = self
        else {
            return None;
        };
        // This is a host-local published exchange, not a live mapping.
        // Expire even if the group runtime is temporarily paused.
        if Self::timestamp(context.radio.boot).is_ok_and(|stamp| stamp.ticks < *expires_ns) {
            return Some(*expires_ns);
        }
        pr_warn!("Wave7 calibration response timeout: {:?}\n", ticket);
        *self = Self::Done;
        None
    }

    fn cancel(
        &mut self,
        mut exchange: KBox<cal::Exchange>,
        controller: htc::Controller<Protocol>,
        ticket: Ticket,
        pending: Cancel,
    ) -> Result {
        let retained = match pending {
            Cancel::Mapped(mut mapped) => {
                match cal::cancel(&controller, &mut exchange, &mut mapped) {
                    Ok(()) => None,
                    Err(cal::OperationFailure::Exchange(reason)) => {
                        pr_warn!(
                            "Wave7 calibration cancellation receipt: {:?} {:?}\n",
                            ticket,
                            reason
                        );
                        None
                    }
                    Err(cal::OperationFailure::Transport(reason)) => {
                        pr_err!(
                            "Wave7 calibration mapping retained: {:?} {:?}\n",
                            ticket,
                            reason
                        );
                        Some(Cancel::Mapped(mapped))
                    }
                }
            }
            Cancel::Unmapped(unmapped) => {
                match cal::cancel_unmapped(&controller, &mut exchange, unmapped) {
                    Ok(()) => None,
                    Err(cal::UnmappedFailure::Exchange { reason, .. }) => {
                        pr_warn!(
                            "Wave7 calibration reservation receipt: {:?} {:?}\n",
                            ticket,
                            reason
                        );
                        None
                    }
                    Err(cal::UnmappedFailure::Retained(unmapped)) => {
                        Some(Cancel::Unmapped(unmapped))
                    }
                }
            }
        };
        if let Some(pending) = retained {
            *self = Self::Cancelling {
                exchange,
                controller,
                ticket,
                pending,
            };
            // Group recovery retains and retries the original resource.
            Err(EIO)
        } else {
            *self = Self::Done;
            Ok(())
        }
    }

    /// Called only under the existing runtime gate and HIF borrow.
    #[inline(never)]
    pub(super) fn advance(
        &mut self,
        runtime: super::super::hif_start::Runtime<'_, Protocol>,
        image: &LoadedImage,
    ) -> Result<bool> {
        match self {
            Self::Await {
                ticket,
                context,
                expires_ns,
                ..
            } => {
                if Self::timestamp(context.radio.boot)?.ticks >= *expires_ns {
                    pr_warn!("Wave7 calibration response timeout: {:?}\n", ticket);
                    *self = Self::Done;
                }
                return Ok(false);
            }
            Self::Done => return Ok(false),
            Self::Cancelling { .. } => return Err(EIO),
            Self::New => (),
        }
        let controller = runtime.controller;
        let boot = controller.boot();
        let profile = match Profile::from_loaded_image(boot, image.chip, image) {
            Ok(profile) => profile,
            Err(reason) => {
                pr_info!(
                    "Wave7 calibration qualification unavailable: {:?} {:?}\n",
                    boot,
                    reason
                );
                *self = Self::Done;
                return Ok(false);
            }
        };
        let ready = controller.radio_ready().map_err(|_| EIO)?.ok_or(EINVAL)?;
        if ready.radio().boot != boot || ready.plan().chip() != profile.chip() {
            return Err(EINVAL);
        }
        let stamp = Self::timestamp(boot)?;
        let context = Context {
            radio: ready.radio(),
            chip: profile.chip(),
            // No RF or calibration incarnation asserted by discovery.
            phy: None,
            board: None,
            configuration: None,
            calibration: None,
            stamp,
        };
        let mut exchange = match cal::allocate(boot, profile)
            .and_then(|exchange| KBox::new(exchange, GFP_KERNEL).map_err(Error::from))
        {
            Ok(exchange) => exchange,
            Err(reason) => {
                pr_warn!(
                    "Wave7 calibration allocation unavailable: {:?} {:?}\n",
                    boot,
                    reason
                );
                *self = Self::Done;
                return Ok(false);
            }
        };
        let mut mapped = match cal::prepare(controller, &mut exchange, context) {
            Ok(mapped) => mapped,
            Err(cal::PrepareFailure::Mapping {
                ticket,
                retained: Some(unmapped),
                ..
            }) => {
                self.cancel(
                    exchange,
                    controller.clone(),
                    ticket,
                    Cancel::Unmapped(unmapped),
                )?;
                return Ok(false);
            }
            Err(reason) => {
                pr_warn!(
                    "Wave7 calibration request unavailable: {:?} {:?}\n",
                    boot,
                    reason
                );
                *self = Self::Done;
                return Ok(false);
            }
        };
        let ticket = mapped.ticket();
        match cal::publish(controller, runtime.hif, &mut exchange, &mut mapped) {
            Ok(true) => {
                let expires_ns = Self::timestamp(boot)?
                    .ticks
                    .saturating_add(RESPONSE_MS * NS_PER_MS);
                *self = Self::Await {
                    exchange,
                    ticket,
                    context,
                    expires_ns,
                };
                let chip = match image.chip {
                    Chip::Ipq5332 => "ipq5332",
                    Chip::Qcn6432 => "qcn6432",
                };
                pr_info!(
                    "WR_CAL1 request {} {} {} {} {} {} {} {}\n",
                    Key(ticket),
                    chip,
                    stamp.ticks,
                    expires_ns,
                    image.loadable_segments,
                    image.file_bytes,
                    Hex(&image.metadata_digest),
                    Hex(&image.payload_digest)
                );
            }
            result => {
                pr_warn!(
                    "Wave7 calibration request not published: {:?} {:?}\n",
                    ticket,
                    result
                );
                if mapped.pending() {
                    self.cancel(exchange, controller.clone(), ticket, Cancel::Mapped(mapped))?;
                } else {
                    // Doorbell consumed the mapping but receipt failed.
                    *self = Self::Done;
                }
            }
        }
        Ok(false)
    }

    /// Ordered CE callback, never obtains the HIF runtime from this lock.
    #[inline(never)]
    pub(super) fn observe(
        &mut self,
        boot: BootIdentity,
        event: Event,
        packet: &CpuPacket,
    ) -> Result {
        let Self::Await {
            ticket,
            context,
            expires_ns,
            exchange,
            ..
        } = self
        else {
            return Ok(());
        };
        let ticket = *ticket;
        let mut context = *context;
        context.stamp = Self::timestamp(boot)?;
        if context.stamp.ticks >= *expires_ns {
            pr_warn!("Wave7 calibration response timeout: {:?}\n", ticket);
            *self = Self::Done;
            return Ok(());
        }
        match cal::observe(exchange, boot, context, event, packet) {
            Ok(Progress::Unrelated | Progress::Pending) => return Ok(()),
            Ok(Progress::Complete) => match exchange.report(ticket) {
                Ok(report) => {
                    pr_info!(
                        "WR_CAL1 report {} {} {}\n",
                        Key(ticket),
                        report.context.stamp.ticks,
                        report.raw().len()
                    );
                    for (index, chunk) in report.raw().chunks(64).enumerate() {
                        pr_info!(
                            "WR_CAL1 raw {} {} {}\n",
                            Key(ticket),
                            index * 64,
                            Hex(chunk)
                        );
                    }
                    pr_info!("WR_CAL1 end {}\n", Key(ticket));
                    for group in report.groups() {
                        pr_info!(
                            "Wave7 calibration group: {:?} group={:?} count={}\n",
                            ticket,
                            group.kind,
                            group.rows().len()
                        );
                        for row in group.rows() {
                            pr_info!(
                                "Wave7 calibration row: {:?} group={:?} row={:?}\n",
                                ticket,
                                group.kind,
                                row
                            );
                        }
                    }
                }
                Err(reason) => pr_warn!(
                    "Wave7 calibration report rejected: {:?} {:?}\n",
                    ticket,
                    reason
                ),
            },
            Err(reason) => pr_warn!(
                "Wave7 calibration response rejected: {:?} {:?}\n",
                ticket,
                reason
            ),
        }
        // Terminal firmware reply is evidence, not DMA or RF retirement.
        *self = Self::Done;
        Ok(())
    }

    /// After closing the runtime gate, before joining device callbacks.
    pub(super) fn join(&mut self) -> Result {
        match core::mem::replace(self, Self::Done) {
            Self::Cancelling {
                exchange,
                controller,
                ticket,
                pending,
            } => self.cancel(exchange, controller, ticket, pending),
            Self::Await { .. } | Self::New | Self::Done => Ok(()),
        }
    }
}
