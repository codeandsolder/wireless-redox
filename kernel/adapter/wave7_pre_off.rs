// SPDX-License-Identifier: GPL-2.0-only
//! Retained paired Wave7 pre-OFF producer admission. Actual WLFW
//! diagnostics are sent on the original joined service, with powered
//! epoch checks outside every blocking QMI exchange. Neither these
//! local gates nor their OFF readbacks prove fabric DMA quiescence.

use kernel::prelude::*;
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{
        peer::admission::{self, Sample, Session},
        tqm,
    },
    firmware_boot::Off,
    platform_lifecycle::Inventory,
    qmi::diagnostic::{Command, PeerMlo, ReadResult, RegisterWord, Reply, TqmPrefetch},
    qmi_session::Identity,
    wlfw::StopOutcome,
};

use super::{
    htc, platform_resources::Owner as Resources, recovery::JoinedMember, remoteproc::UserPd,
    wave7_dma_fence as fence,
};

const CHIPS: [Chip; 2] = [Chip::Ipq5332, Chip::Qcn6432];

/// The exact pair for the original group, in physical chip order rather
/// than probe order. Only the original recovery cursor can create members.
pub(crate) struct Pair<'a, P: htc::Protocol> {
    inventory: Inventory,
    members: [JoinedMember<'a, P>; 2],
}

impl<'a, P: htc::Protocol> Pair<'a, P> {
    pub(crate) fn new(
        inventory: &Inventory,
        mut members: [JoinedMember<'a, P>; 2],
    ) -> Result<Self> {
        if members[0].resources.chip() == Chip::Qcn6432 {
            members.swap(0, 1);
        }
        if inventory.boots().iter().flatten().count() != 2
            || members[0].boot() == members[1].boot()
            || !members[0].firmware.same_root(members[1].firmware)
        {
            return Err(EINVAL);
        }
        for (member, chip) in members.iter().zip(CHIPS) {
            if member.resources.chip() != chip
                || !inventory.contains(member.boot())
                || member.firmware.boot() != member.boot()
            {
                return Err(EINVAL);
            }
        }
        Ok(Self {
            inventory: *inventory,
            members,
        })
    }

    /// Original chip-ordered joined members, for the subsequent local
    /// stop stages (including the original HIF host-source stop plan).
    pub(crate) const fn members(&self) -> &[JoinedMember<'a, P>; 2] {
        &self.members
    }

    pub(crate) fn firmware(&self) -> [&UserPd; 2] {
        self.members.each_ref().map(|member| member.firmware)
    }

    pub(crate) fn resources(&self) -> [&Resources; 2] {
        self.members.each_ref().map(|member| member.resources)
    }

    fn powered(&self) -> Result {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || Ok(()))
    }

    fn origins(&self) -> Result<[Identity; 2]> {
        self.powered()?;
        let origins = [
            self.members[0].diagnostic_origin()?,
            self.members[1].diagnostic_origin()?,
        ];
        self.powered()?;
        Ok(origins)
    }

    fn diagnostic(&self, member: usize, origin: Identity, command: Command) -> Result<Reply> {
        self.powered()?;
        // Never hold the remoteproc transition locks while awaiting a
        // reply from firmware. Recheck the original epoch before using it.
        let reply = self
            .members
            .get(member)
            .ok_or(EINVAL)?
            .diagnostic(origin, command)?;
        self.powered()?;
        Ok(reply)
    }

    fn read(&self, member: usize, origin: Identity, word: RegisterWord) -> Result<u32> {
        match self.diagnostic(member, origin, Command::Read(word))? {
            Reply::Read(ReadResult::Word(value)) => Ok(value),
            _ => Err(EIO),
        }
    }

    fn write(&self, member: usize, origin: Identity, command: Command) -> Result {
        match self.diagnostic(member, origin, command)? {
            Reply::Write(status) if status.result == 0 && status.error == 0 => Ok(()),
            _ => Err(EIO),
        }
    }

    #[inline(never)]
    fn sample(&self, origins: [Identity; 2], family: PeerMlo) -> Result<[Sample; 2]> {
        let read = |member: usize| {
            Sample::read(origins[member].boot, CHIPS[member], family, |word| {
                self.read(member, origins[member], word)
            })
            .map_err(|reason| {
                pr_warn!(
                    "Wave7 pre-OFF peer sample failed: {:?} {:?} {:?}\n",
                    family,
                    CHIPS[member],
                    reason
                );
                EIO
            })
        };
        Ok([read(0)?, read(1)?])
    }

    fn prefetch(&self) -> Result<[tqm::Observation; 2]> {
        fence::observe_group_tqm_prefetch(self.resources(), self.firmware())
    }

    fn host(&self, family: PeerMlo) -> Result<[admission::HostSample; 2]> {
        fence::observe_group_peer_admission(self.resources(), self.firmware(), family)
    }

    /// Bounded host-ring access under both original powered locks.
    /// Waiting for DMA status must occur outside those locks.
    fn cache_retirement_step(
        &self,
        member: usize,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::CacheProgress> {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || {
            self.members
                .get(member)
                .ok_or(EINVAL)?
                .cache_retirement_step(deadline_ns)
        })
    }

    fn off(&self, member: usize, origin: Identity) -> Result<Off> {
        self.powered()?;
        let StopOutcome::Off(off) = self.members.get(member).ok_or(EINVAL)?.stop_wlan()? else {
            return Err(EIO);
        };
        self.powered()?;
        if off.identity() != origin || off.chip() != CHIPS[member] {
            return Err(EINVAL);
        }
        Ok(off)
    }
}

/// The original paired admission cursor. Retain across every failed
/// operation, including ambiguous diagnostic writes and one-sided OFF.
/// There is deliberately no restore operation: retirement never reopens
/// the original firmware or software admission.
pub(crate) struct Owner {
    inventory: Inventory,
    origins: [Identity; 2],
    prefetch_baseline: bool,
    prefetch_attempted: u8,
    prefetch: Option<tqm::HeldPair>,
    rx: Option<KBox<Session>>,
    tx: Option<KBox<Session>>,
    cache_deadline: Option<u64>,
    cache_flush: [Option<wireless_ath12k::reo::CacheFlush>; 2],
    off_started: bool,
    off: [Option<Off>; 2],
}

impl Owner {
    pub(crate) fn new<P: htc::Protocol>(pair: &Pair<'_, P>) -> Result<Self> {
        Ok(Self {
            inventory: pair.inventory,
            origins: pair.origins()?,
            prefetch_baseline: false,
            prefetch_attempted: 0,
            prefetch: None,
            rx: None,
            tx: None,
            cache_deadline: None,
            cache_flush: [None, None],
            off_started: false,
            off: [None, None],
        })
    }

    fn matches<P: htc::Protocol>(&self, pair: &Pair<'_, P>) -> Result {
        if self.inventory != pair.inventory
            || self.origins.each_ref().map(|origin| origin.boot)
                != pair.members.each_ref().map(JoinedMember::boot)
        {
            return Err(EINVAL);
        }
        pair.powered()
    }

    #[inline(never)]
    fn hold_prefetch<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        let word = RegisterWord::new(0x00a3_c000).ok_or(EINVAL)?;
        if !self.prefetch_baseline {
            // Observe both original enabled controls before either change.
            for (member, origin) in self.origins.into_iter().enumerate() {
                if pair.read(member, origin, word)? != 1 {
                    return Err(EBUSY);
                }
            }
            self.prefetch_baseline = true;
        }
        for (member, origin) in self.origins.into_iter().enumerate() {
            let bit = 1 << member;
            let current = pair.read(member, origin, word)?;
            if self.prefetch_attempted & bit != 0 {
                // A failed command is never blindly reissued. The original
                // gate must have actually closed before we can advance.
                if current != 9 {
                    return Err(EBUSY);
                }
                continue;
            }
            if current != 1 {
                return Err(EBUSY);
            }
            self.prefetch_attempted |= bit;
            pair.write(member, origin, Command::Tqm(TqmPrefetch::Block))?;
            if pair.read(member, origin, word)? != 9 {
                return Err(EBUSY);
            }
        }
        let held = tqm::HeldPair::new(self.origins, pair.prefetch()?).map_err(|_| EBUSY)?;
        if self.prefetch.is_none() {
            self.prefetch = Some(held);
        }
        Ok(())
    }

    /// Drive the same source-first portable session on both original
    /// members. The session itself retains its pending operation before
    /// publication and cannot advance without exact fresh readback.
    #[inline(never)]
    fn close_family<P: htc::Protocol>(
        slot: &mut Option<KBox<Session>>,
        origins: [Identity; 2],
        pair: &Pair<'_, P>,
        family: PeerMlo,
    ) -> Result {
        if slot.is_none() {
            *slot = Some(Self::prepare_family(origins, pair, family)?);
        }
        let session = slot.as_mut().ok_or(EINVAL)?;
        loop {
            let current = pair.sample(origins, family)?;
            let Some(operation) = session.next(&current).map_err(|reason| {
                pr_warn!(
                    "Wave7 pre-OFF peer gate failed: {:?} {:?}\n",
                    family,
                    reason
                );
                EBUSY
            })?
            else {
                return Ok(());
            };
            pair.write(
                operation.member,
                operation.origin,
                Command::Mlo(operation.control),
            )?;
        }
    }

    #[inline(never)]
    fn prepare_family<P: htc::Protocol>(
        origins: [Identity; 2],
        pair: &Pair<'_, P>,
        family: PeerMlo,
    ) -> Result<KBox<Session>> {
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let original = pair.sample(origins, family)?;
        let session = Session::new(origins, original).map_err(|reason| {
            pr_warn!(
                "Wave7 original peer gate rejected: {:?} {:?}\n",
                family,
                reason
            );
            EBUSY
        })?;
        Ok(storage.write(session))
    }

    #[inline(never)]
    fn host_held<P: htc::Protocol>(&self, pair: &Pair<'_, P>) -> Result {
        // Reobserve every original independently accessible gate, before
        // and after each OFF and before subsequent powered local stops.
        let held = self.prefetch.as_ref().ok_or(EINVAL)?;
        tqm::HeldPair::new(held.origins(), pair.prefetch()?).map_err(|_| EBUSY)?;
        self.rx
            .as_ref()
            .ok_or(EINVAL)?
            .verify_host(&pair.host(PeerMlo::RxDmaReo)?)
            .map_err(|_| EBUSY)?;
        self.tx
            .as_ref()
            .ok_or(EINVAL)?
            .verify_host(&pair.host(PeerMlo::Tqm)?)
            .map_err(|_| EBUSY)
    }

    #[inline(never)]
    fn hold_peers<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        self.hold_prefetch(pair)?;
        Self::close_family(&mut self.rx, self.origins, pair, PeerMlo::RxDmaReo)?;
        Self::close_family(&mut self.tx, self.origins, pair, PeerMlo::Tqm)?;
        Self::close_family(&mut self.rx, self.origins, pair, PeerMlo::RxDmaReo)?;
        self.host_held(pair)
    }

    /// Drive the status-bearing entire-cache operation before OFF and
    /// before host source-ring stops. This is separate from the current
    /// qualified local stop sequence: command success alone does not
    /// establish an aggregate cache/idle barrier.
    #[inline(never)]
    pub(crate) fn flush_reo<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<[wireless_ath12k::reo::CacheFlush; 2]> {
        use kernel::time::{ClockSource, Delta, Monotonic, delay};
        use wireless_ath12k::reo::CacheProgress;
        self.matches(pair)?;
        if self.off_started {
            return Err(EBUSY);
        }
        self.hold_peers(pair)?;
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        // Match the existing five-second REO queue command deadline.
        // Retain one absolute group deadline across all retries.
        let deadline = *self
            .cache_deadline
            .get_or_insert(now.saturating_add(5_000_000_000));
        loop {
            for member in 0..2 {
                if self.cache_flush[member].is_some() {
                    continue;
                }
                if let CacheProgress::Complete(receipt) =
                    pair.cache_retirement_step(member, deadline)?
                {
                    if receipt.boot() != self.origins[member].boot {
                        return Err(EINVAL);
                    }
                    self.cache_flush[member] = Some(receipt);
                }
            }
            if let [Some(first), Some(second)] = self.cache_flush {
                self.hold_peers(pair)?;
                return Ok([first, second]);
            }
            // Normal NAPI is joined and IRQs are masked. Only this
            // original recovery owner polls the destination ring.
            delay::fsleep(Delta::from_millis(1));
        }
    }

    /// Hold both originally qualified peer families, then obtain the
    /// original paired WLAN OFF acknowledgements. Success does not
    /// establish local idle or interconnect isolation.
    #[inline(never)]
    pub(crate) fn stop<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result<[Off; 2]> {
        self.matches(pair)?;
        if !self.off_started {
            // Do not bypass an attempted but incomplete cache command.
            if self.cache_deadline.is_some() && self.cache_flush.iter().any(Option::is_none) {
                return Err(EBUSY);
            }
            self.hold_peers(pair)?;
            self.off_started = true;
        }
        for (member, origin) in self.origins.into_iter().enumerate() {
            self.host_held(pair)?;
            if self.off[member].is_none() {
                self.off[member] = Some(pair.off(member, origin)?);
            }
            self.host_held(pair)?;
        }
        self.verify_after_off(pair)
    }

    /// Recheck the exact retained original OFF witnesses and all accessible
    /// gates during later powered stages. RXDMA cannot be sampled after OFF.
    #[inline(never)]
    pub(crate) fn verify_after_off<P: htc::Protocol>(
        &self,
        pair: &Pair<'_, P>,
    ) -> Result<[Off; 2]> {
        self.matches(pair)?;
        let off = [self.off[0].ok_or(EINVAL)?, self.off[1].ok_or(EINVAL)?];
        self.prefetch
            .as_ref()
            .ok_or(EINVAL)?
            .verify_after_off(off, pair.prefetch()?)
            .map_err(|_| EBUSY)?;
        self.rx
            .as_ref()
            .ok_or(EINVAL)?
            .verify_host_after_off(off, &pair.host(PeerMlo::RxDmaReo)?)
            .map_err(|_| EBUSY)?;
        self.tx
            .as_ref()
            .ok_or(EINVAL)?
            .verify_host_after_off(off, &pair.host(PeerMlo::Tqm)?)
            .map_err(|_| EBUSY)?;
        Ok(off)
    }
}

/// Original powered local stop sequence. The physical group backend
/// retains this cursor from before the first diagnostic through the last
/// powered register check. Completion is not a DMA retirement witness:
/// the independently qualified aggregate and fabric barriers still follow.
pub(crate) struct PoweredStops {
    pre_off: Owner,
    ce: [fence::PoweredCe; 2],
    sources: [Option<KBox<wireless_ath12k::dp_hw::HostSourceStop>>; 2],
    wbm: KBox<wireless_ath12k::dp_hw::wbm::admission::Session>,
    parser: wireless_ath12k::dp_hw::wbm::parser::Session,
    parser_deadline: Option<u64>,
}

impl PoweredStops {
    #[inline(never)]
    pub(crate) fn new<P: htc::Protocol>(pair: &Pair<'_, P>) -> Result<Self> {
        let pre_off = Owner::new(pair)?;
        let wbm = KBox::new(
            wireless_ath12k::dp_hw::wbm::admission::Session::new(
                pre_off.origins.map(|origin| origin.boot),
            ),
            GFP_KERNEL,
        )?;
        Ok(Self {
            parser: wireless_ath12k::dp_hw::wbm::parser::Session::new(
                pre_off.origins.map(|origin| origin.boot),
            ),
            parser_deadline: None,
            pre_off,
            ce: pair.resources().map(fence::PoweredCe::new),
            sources: [None, None],
            wbm,
        })
    }

    /// Retain the actual host-source geometry before any firmware gate
    /// write. Failure transferring the second member must not discard the
    /// first member's already transferred stop plan.
    fn prepare_sources<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        for (slot, member) in self.sources.iter_mut().zip(pair.members()) {
            if slot.is_none() {
                *slot = Some(member.take_host_source_stop()?);
            }
        }
        Ok(())
    }

    /// Hold the actual qualified local stages in the observed order.
    /// Each successful local operation retains its original state and
    /// rechecks earlier local barriers on retry. The entire peer hold
    /// is independently reobserved between stages.
    #[inline(never)]
    pub(crate) fn halt<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        self.pre_off.matches(pair)?;
        self.prepare_sources(pair)?;
        let off = self.pre_off.stop(pair)?;
        let [first, second] = &mut self.ce;
        let [first_stop, second_stop] = &mut self.sources;
        let first_stop = first_stop.as_deref_mut().ok_or(EINVAL)?;
        let second_stop = second_stop.as_deref_mut().ok_or(EINVAL)?;
        let firmware = pair.firmware();

        first.halt_group(second, firmware, off)?;
        self.pre_off.verify_after_off(pair)?;
        first.halt_host_sources_group(second, firmware, [first_stop, second_stop])?;
        self.pre_off.verify_after_off(pair)?;
        first.halt_tcl_group(second, firmware, [first_stop, second_stop])?;
        self.pre_off.verify_after_off(pair)?;
        first.halt_receive_group(second, firmware, [first_stop, second_stop])?;
        self.pre_off.verify_after_off(pair)?;
        first.close_mlo_admission_group(
            second,
            firmware,
            [first_stop, second_stop],
            &mut self.wbm,
        )?;
        self.pre_off.verify_after_off(pair)?;
        Ok(())
    }

    /// Hold the actual mode-20 parser cache-1 completion after the
    /// original powered local and peer gates. This is separate from
    /// the mandatory stop: no aggregate idle or fabric proof follows.
    /// No remoteproc transition lock is held during the bounded wait.
    #[inline(never)]
    pub(crate) fn flush_parser<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<[wireless_ath12k::dp_hw::wbm::ParserCache; 2]> {
        use kernel::time::{ClockSource, Delta, Monotonic, delay};
        use wireless_ath12k::dp_hw::wbm::parser::Progress;
        self.halt(pair)?;
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        // Physical trial: 1000 polls separated by 50 microseconds.
        // One absolute deadline is retained across every retry.
        let deadline = *self
            .parser_deadline
            .get_or_insert(now.saturating_add(50_000_000));
        loop {
            match self.parser_step(pair, deadline)? {
                Progress::Held(samples) => return Ok(samples),
                Progress::Waiting => delay::fsleep(Delta::from_micros(50)),
            }
        }
    }

    #[inline(never)]
    fn parser_step<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
        deadline: u64,
    ) -> Result<wireless_ath12k::dp_hw::wbm::parser::Progress> {
        self.pre_off.verify_after_off(pair)?;
        let [first, second] = &mut self.ce;
        let [first_stop, second_stop] = &self.sources;
        let stops = [
            first_stop.as_deref().ok_or(EINVAL)?,
            second_stop.as_deref().ok_or(EINVAL)?,
        ];
        let progress = first.parser_step_group(
            second,
            pair.firmware(),
            stops,
            &mut self.wbm,
            &mut self.parser,
            deadline,
        )?;
        self.pre_off.verify_after_off(pair)?;
        Ok(progress)
    }

    /// Read the actual paired common idle controller only after
    /// reobserving the original parser and local/peer closure. This
    /// does not write an idle request or authorize physical retirement.
    #[inline(never)]
    pub(crate) fn observe_idle_after_parser<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<[wireless_ath12k::dp_hw::observation::IdleObservation; 2]> {
        use wireless_ath12k::dp_hw::wbm::parser::Progress;
        let deadline = self.parser_deadline.ok_or(EINVAL)?;
        // A read-only observation after a previously completed parser
        // request; never initiate a new parser request here.
        if !self.parser.held() {
            return Err(EBUSY);
        }
        if !matches!(self.parser_step(pair, deadline)?, Progress::Held(_)) {
            return Err(EBUSY);
        }
        let observed = fence::observe_group_umac_idle(pair.resources(), pair.firmware())?;
        if !matches!(self.parser_step(pair, deadline)?, Progress::Held(_)) {
            return Err(EBUSY);
        }
        Ok(observed)
    }
}
