// SPDX-License-Identifier: GPL-2.0-only
//! Live identity and deferred command queue of the qualified HIF result path.

use super::{GateObservation, PcieGateLayout, classify_identity, combine};

// GP is 0x02212800 in the captured downloaded firmware. Slot 6 of
// the e00850e6 event-route table selects e008516c. The original task
// owns both the direct command pump and the deferred retry callback.
const OWNER_REGISTERS: [u32; 7] = [
    0x0221_8fac,
    0x0222_e18c,
    0x0226_05c8,
    0x0226_05e4,
    0x0226_0604,
    0x0226_0608,
    0x0226_060c,
];
const TASK: u32 = 0x0226_05b0;
const QUEUE: u32 = 0x0226_0604;
const OWNER: [u32; 4] = [0xe008_516c, TASK, 0xe008_68d4, 0xe008_68e4];

#[derive(Clone, Copy)]
struct Sample([u32; 13]);

impl Sample {
    fn observe(self) -> GateObservation {
        let [
            cid,
            handler,
            ser_cid,
            ser_handler,
            ser_state,
            ser_progress,
            route,
            task,
            pump,
            retry,
            head,
            tail,
            count,
        ] = self.0;
        if self.0.contains(&u32::MAX) {
            return GateObservation::Unavailable;
        }
        if let Some(fault) =
            classify_identity([cid, handler, ser_cid, ser_handler, ser_state, ser_progress])
        {
            return fault;
        }
        if [route, task, pump, retry] != OWNER {
            return GateObservation::LayoutMismatch;
        }
        if count != 0 || head != QUEUE || tail != QUEUE {
            return GateObservation::Pending;
        }
        GateObservation::Confirmed
    }
}

impl PcieGateLayout {
    /// Observe the original HIF dispatch, event route, direct command
    /// pump, retry callback and empty deferred command list in both
    /// directions, bracketed by the original firmware/SER identity.
    ///
    /// The original BASIC-only command allocates its result before
    /// publication. Allocation failure retries the original command;
    /// after a result is submitted, its successful handler return
    /// releases the command rather than entering that retry list.
    ///
    /// The caller still owns exclusive HIF publication and must exclude
    /// older device-side event producers before sequence reuse. An empty
    /// firmware retry list does not identify a currently executing
    /// command or prove hardware/host RX drainage.
    ///
    /// # Errors
    /// A checked physical register read failed.
    pub fn observe_result_source<E>(
        self,
        mut read: impl FnMut(u32) -> Result<u32, E>,
    ) -> Result<GateObservation, E> {
        let before = self.result_sample(&mut read, false)?;
        let after = self.result_sample(&mut read, true)?;
        Ok(combine([before.observe(), after.observe()]))
    }

    fn result_sample<E>(
        self,
        read: &mut impl FnMut(u32) -> Result<u32, E>,
        reverse: bool,
    ) -> Result<Sample, E> {
        let mut words = [0; 13];
        let (identity, owner) = words.split_at_mut(6);
        let entries = identity
            .iter_mut()
            .zip(self.0.iter().take(6).copied())
            .chain(owner.iter_mut().zip(OWNER_REGISTERS));
        if reverse {
            for (slot, address) in entries.rev() {
                *slot = read(address)?;
            }
        } else {
            for (slot, address) in entries {
                *slot = read(address)?;
            }
        }
        Ok(Sample(words))
    }
}
