// SPDX-License-Identifier: GPL-2.0-only
use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_irq::{Error, Gate, Io},
    ce_owner::Identity,
    transport::BootIdentity,
};

const BOOT: BootIdentity = BootIdentity {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

const fn pipe(pipe: u8) -> Identity {
    Identity { boot: BOOT, pipe }
}

#[derive(Debug, Default)]
struct Backend {
    depth: [u8; 12],
    masks: Vec<u8>,
    unmasks: Vec<u8>,
}

impl Backend {
    fn registered() -> Self {
        Self {
            depth: [1; 12],
            ..Self::default()
        }
    }
}

impl Io for Backend {
    fn mask_nosync(&mut self, pipe: u8) {
        self.depth[usize::from(pipe)] += 1;
        self.masks.push(pipe);
    }
    fn unmask(&mut self, pipe: u8) {
        self.depth[usize::from(pipe)] -= 1;
        self.unmasks.push(pipe);
    }
}

#[test]
fn shutdown_cannot_double_mask_or_rearm_running_work() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT);
    let mut io = Backend::registered();
    assert!(gate.interrupt(pipe(1), &mut io)?.is_none());
    gate.start(&mut io)?;
    assert_eq!(io.unmasks, [0, 1, 2, 3, 5, 9]);
    assert!(gate.poll_tx(pipe(4))?);
    assert!(!gate.poll_tx(pipe(3))?);
    let queued = gate.interrupt(pipe(1), &mut io)?.ok_or(Error::State)?;
    assert!(gate.interrupt(pipe(1), &mut io)?.is_none());
    let running = gate.begin(queued)?.ok_or(Error::State)?;
    let queued = gate.interrupt(pipe(2), &mut io)?.ok_or(Error::State)?;
    let cancel = gate.interrupt(pipe(3), &mut io)?.ok_or(Error::State)?;
    gate.close(&mut io)?;
    assert_eq!(io.masks, [1, 2, 3, 0, 5, 9]);
    assert_eq!(io.depth, [1; 12]);
    assert!(!gate.poll_tx(pipe(4))?);
    assert!(!gate.drained());
    gate.complete(running, &mut io)?;
    assert!(gate.begin(queued)?.is_none());
    assert!(!gate.drained());
    gate.cancel(cancel).map_err(|failure| failure.reason)?;
    assert!(gate.drained());
    gate.close(&mut io)?;
    assert_eq!(io.masks, [1, 2, 3, 0, 5, 9]);
    assert_eq!(io.unmasks, [0, 1, 2, 3, 5, 9]);
    assert_eq!(gate.start(&mut io), Err(Error::State));
    Ok(())
}

#[test]
fn completed_work_rearms_exactly_once_and_stale_boot_cannot_touch_irqs() -> Result<(), Error> {
    let mut gate = Gate::new(BOOT);
    let mut io = Backend::registered();
    gate.start(&mut io)?;
    let stale = Identity {
        boot: BootIdentity {
            generation: BOOT.generation.saturating_add(1),
            ..BOOT
        },
        pipe: 1,
    };
    assert!(matches!(
        gate.interrupt(stale, &mut io),
        Err(Error::WrongBoot)
    ));
    assert!(matches!(
        gate.interrupt(pipe(12), &mut io),
        Err(Error::Pipe)
    ));
    assert!(gate.interrupt(pipe(4), &mut io)?.is_none());
    for _ in 0..10 {
        let ticket = gate.interrupt(pipe(1), &mut io)?.ok_or(Error::State)?;
        let running = gate.begin(ticket)?.ok_or(Error::State)?;
        assert!(gate.interrupt(pipe(1), &mut io)?.is_none());
        gate.complete(running, &mut io)?;
    }
    assert_eq!(io.masks, [1; 10]);
    assert_eq!(&io.unmasks[6..], &[1; 10]);
    assert_eq!(io.depth[1], 0);
    gate.close(&mut io)?;
    assert!(gate.drained());
    assert_eq!(io.depth, [1; 12]);
    Ok(())
}
