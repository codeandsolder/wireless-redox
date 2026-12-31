// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU32;
use wireless_ath12k::{
    dp_irq::Direct,
    platform_irq::{Error, HYBRID_COUNT, Routing, Vector},
    srng_hw::Msi,
};

fn vectors() -> [Vector; HYBRID_COUNT] {
    let mut next = NonZeroU32::MIN;
    core::array::from_fn(|_| {
        let irq = next;
        next = next.saturating_add(3);
        Vector {
            irq,
            message: Msi {
                address: 0x1000 + u64::from(irq.get() % 2) * 4,
                data: u32::MAX - irq.get() * 5,
            },
        }
    })
}

#[test]
fn hybrid_routes_share_actual_ce_vector_and_preserve_every_message() -> Result<(), Error> {
    let actual = vectors();
    let routing = Routing::hybrid(&actual, None)?;
    let active = [0, 1, 2, 3, 5, 9];
    for (index, pipe) in active.into_iter().enumerate() {
        let vector = actual[1 + index % 5];
        assert_eq!(routing.ce().line(pipe), Some(vector.irq));
        assert_eq!(
            routing.ce_messages()[usize::from(pipe)],
            Some(vector.message)
        );
    }
    assert_eq!(routing.umac_reset_irq(), None);
    assert_eq!(routing.ce().iter().count(), 5);
    assert_eq!(routing.ce_messages()[4], None);
    assert_eq!(routing.dp().lines().count(), 12);
    let messages = routing.dp_messages().ok_or(Error::Message)?;
    assert_eq!(messages.vector_count().get(), 15);
    for group in 0u8..12 {
        let vector = actual[6 + usize::from(group)];
        assert_eq!(messages.group(group), vector.message);
        assert_eq!(routing.dp().groups(vector.irq), Some(1 << group));
    }
    Ok(())
}

#[test]
fn rejects_aliases_even_in_reserved_vectors() {
    let mut actual = vectors();
    actual[31].irq = actual[1].irq;
    assert_eq!(Routing::hybrid(&actual, None), Err(Error::Alias));
    let mut actual = vectors();
    actual[31].message = actual[6].message;
    assert_eq!(Routing::hybrid(&actual, None), Err(Error::Alias));
    let mut actual = vectors();
    actual[31].message.address = 0;
    assert_eq!(Routing::hybrid(&actual, None), Err(Error::Message));
}

#[test]
fn direct_ce_and_dp_share_no_lines_or_messages() -> Result<(), Error> {
    let actual = vectors();
    let ce = [
        Some(actual[0].irq),
        Some(actual[1].irq),
        Some(actual[2].irq),
        Some(actual[3].irq),
        None,
        Some(actual[4].irq),
        None,
        None,
        None,
        Some(actual[5].irq),
        None,
        None,
    ];
    let mut dp = Direct {
        tx: core::array::from_fn(|index| actual[6 + index].irq),
        reo: core::array::from_fn(|index| actual[10 + index].irq),
        exception: actual[14].irq,
        rx_release: actual[15].irq,
        status: actual[16].irq,
        monitor: actual[17].irq,
    };
    let reset = NonZeroU32::new(109).ok_or(Error::Alias)?;
    let routing = Routing::direct(ce, dp, Some(reset))?;
    assert_eq!(routing.umac_reset_irq(), Some(reset));
    for active in ce.into_iter().flatten().chain(dp.tx).chain(dp.reo).chain([
        dp.exception,
        dp.rx_release,
        dp.status,
        dp.monitor,
    ]) {
        assert_eq!(Routing::direct(ce, dp, Some(active)), Err(Error::Alias));
    }
    assert_eq!(routing.ce_messages(), &[None; 12]);
    assert!(routing.dp_messages().is_none());
    dp.monitor = actual[0].irq;
    assert_eq!(Routing::direct(ce, dp, None), Err(Error::Alias));
    Ok(())
}

#[test]
fn separate_recovery_line_may_not_alias_even_unassigned_msi_vectors() -> Result<(), Error> {
    let actual = vectors();
    let reset = NonZeroU32::new(109).ok_or(Error::Alias)?;
    let routing = Routing::hybrid(&actual, Some(reset))?;
    assert_eq!(routing.umac_reset_irq(), Some(reset));
    assert!(!routing.ce().iter().any(|irq| irq == reset));
    assert!(!routing.dp().lines().any(|irq| irq == reset));
    for vector in actual {
        assert_eq!(
            Routing::hybrid(&actual, Some(vector.irq)),
            Err(Error::Alias)
        );
    }
    Ok(())
}

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_irq::{self, Io},
    platform_irq::{RecoveryError, RecoveryGate, RecoveryIo},
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

struct LineIo {
    line: NonZeroU32,
    depth: u8,
    masks: usize,
    unmasks: usize,
    clears: usize,
    source_asserted: bool,
    fail_clear: bool,
}

impl LineIo {
    const fn new(line: NonZeroU32) -> Self {
        Self {
            line,
            depth: 1,
            masks: 0,
            unmasks: 0,
            clears: 0,
            source_asserted: true,
            fail_clear: false,
        }
    }
}

impl Io for LineIo {
    fn mask_nosync(&mut self, line: NonZeroU32) {
        assert_eq!(line, self.line);
        assert_eq!(self.depth, 0, "double mask");
        self.depth += 1;
        self.masks += 1;
    }

    fn unmask(&mut self, line: NonZeroU32) {
        assert_eq!(line, self.line);
        assert_eq!(self.depth, 1, "unbalanced enable");
        assert!(!self.source_asserted, "uncleared source enabled");
        self.depth -= 1;
        self.unmasks += 1;
    }
}

impl RecoveryIo for LineIo {
    type Error = ce_irq::Error;

    fn clear_source(&mut self) -> Result<(), Self::Error> {
        assert_eq!(self.depth, 1, "source cleared while unmasked");
        self.clears += 1;
        if self.fail_clear {
            return Err(ce_irq::Error::State);
        }
        self.source_asserted = false;
        Ok(())
    }
}

#[test]
fn original_notification_masks_until_consumed_and_cannot_reopen_after_join()
-> Result<(), ce_irq::Error> {
    let line = NonZeroU32::new(109).ok_or(ce_irq::Error::Inventory)?;
    let wrong = NonZeroU32::new(110).ok_or(ce_irq::Error::Inventory)?;
    let mut io = LineIo::new(line);
    let mut gate = RecoveryGate::new(BOOT, line);
    assert!(gate.initially_masked());
    assert!(!gate.interrupt(BOOT, line, &mut io)?);
    assert_eq!(gate.rearm(&mut io), Err(RecoveryError::State));
    assert_eq!(gate.mark_joined(), Err(ce_irq::Error::State));
    gate.start(&mut io).map_err(|_| ce_irq::Error::State)?;
    assert_eq!(gate.start(&mut io), Err(RecoveryError::State));
    assert_eq!(
        gate.interrupt(BOOT, wrong, &mut io),
        Err(ce_irq::Error::UnknownLine)
    );
    let stale = BootIdentity {
        generation: NonZeroU64::new(2).ok_or(ce_irq::Error::WrongBoot)?,
        ..BOOT
    };
    assert_eq!(
        gate.interrupt(stale, line, &mut io),
        Err(ce_irq::Error::WrongBoot)
    );
    assert!(gate.enabled());
    assert!(!gate.initially_masked());
    assert!(gate.interrupt(BOOT, line, &mut io)?);
    assert!(gate.pending());
    io.source_asserted = true;
    assert!(!gate.interrupt(BOOT, line, &mut io)?);
    assert_eq!(io.depth, 1);
    gate.rearm(&mut io).map_err(|_| ce_irq::Error::State)?;
    assert!(gate.interrupt(BOOT, line, &mut io)?);
    gate.close(&mut io);
    gate.close(&mut io);
    gate.mark_joined()?;
    assert!(gate.joined());
    assert!(!gate.initially_masked());
    assert_eq!(gate.rearm(&mut io), Err(RecoveryError::State));
    assert_eq!(gate.start(&mut io), Err(RecoveryError::State));
    assert!(!gate.interrupt(BOOT, line, &mut io)?);
    assert_eq!((io.depth, io.masks, io.unmasks, io.clears), (1, 2, 2, 2));
    Ok(())
}

#[test]
fn close_masks_only_an_enabled_line_and_never_undoes_join() -> Result<(), ce_irq::Error> {
    let line = NonZeroU32::MIN;
    for started in [false, true] {
        let mut gate = RecoveryGate::new(BOOT, line);
        let mut io = LineIo::new(line);
        if started {
            gate.start(&mut io).map_err(|_| ce_irq::Error::State)?;
        }
        gate.close(&mut io);
        assert!(gate.closed());
        gate.mark_joined()?;
        gate.close(&mut io);
        assert!(gate.joined());
        assert_eq!(io.depth, 1);
        assert_eq!(io.masks, usize::from(started));
        assert_eq!(io.unmasks, usize::from(started));
    }
    Ok(())
}

#[test]
fn uncertain_source_clear_permanently_masks_the_original_irq() -> Result<(), ce_irq::Error> {
    let line = NonZeroU32::MIN;
    for started in [false, true] {
        let mut io = LineIo::new(line);
        let mut gate = RecoveryGate::new(BOOT, line);
        if started {
            gate.start(&mut io).map_err(|_| ce_irq::Error::State)?;
            io.source_asserted = true;
            assert!(gate.interrupt(BOOT, line, &mut io)?);
        }
        io.fail_clear = true;
        let result = if started {
            gate.rearm(&mut io)
        } else {
            gate.start(&mut io)
        };
        assert_eq!(result, Err(RecoveryError::Source(ce_irq::Error::State)));
        assert!(gate.closed());
        assert_eq!(io.depth, 1);
        assert!(io.source_asserted);
        assert_eq!(io.unmasks, usize::from(started));
        let clears = io.clears;
        io.fail_clear = false;
        assert_eq!(gate.start(&mut io), Err(RecoveryError::State));
        assert_eq!(gate.rearm(&mut io), Err(RecoveryError::State));
        assert_eq!(io.clears, clears, "uncertain clear retried");
        assert!(!gate.interrupt(BOOT, line, &mut io)?);
        gate.mark_joined()?;
        assert!(gate.joined());
    }
    Ok(())
}
