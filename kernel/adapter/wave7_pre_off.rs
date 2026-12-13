// SPDX-License-Identifier: GPL-2.0-only
//! Retained paired Wave7 pre-OFF producer admission. Actual WLFW
//! diagnostics are sent on the original joined service, with powered
//! epoch checks outside every blocking QMI exchange. Neither these
//! local gates nor their OFF readbacks prove fabric DMA quiescence.

use kernel::prelude::*;
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{
        observation::ReoCacheBlock,
        peer::admission::{
            self, Sample,
            fetch::{FetchSession, HostObservation, Prefetch, PrefetchSample, Step},
        },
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

// Keep each failure in one bounded printk record, preserving the original
// firmware reply or local transport error rather than logging only EIO.
#[inline(never)]
fn diagnostic_failure(member: usize, command: Command, result: Result<Reply>) -> Error {
    pr_warn!(
        "Wave7 pre-OFF diagnostic rejected: member={} command={:?} reply={:?}\n",
        member,
        command,
        result
    );
    result.err().unwrap_or(EIO)
}

#[inline(never)]
fn prefetch_word(member: usize, actual: u32, expected: u32) -> Result {
    if actual == expected {
        return Ok(());
    }
    pr_warn!(
        "Wave7 pre-OFF TQM control mismatch: member={} actual={:#x} expected={:#x}\n",
        member,
        actual,
        expected
    );
    Err(EBUSY)
}

#[inline(never)]
fn verify_prefetch(
    origins: [Identity; 2],
    samples: [tqm::Observation; 2],
) -> Result<tqm::HeldPair> {
    tqm::HeldPair::new(origins, samples).map_err(|reason| {
        for (member, sample) in samples.iter().enumerate() {
            pr_warn!(
                "Wave7 pre-OFF TQM hold rejected: member={} reason={:?} sample={:?}\n",
                member,
                reason,
                sample
            );
        }
        EBUSY
    })
}

#[inline(never)]
fn report_peer_sample(samples: &[Sample; 2]) {
    for (member, sample) in samples.iter().enumerate() {
        for (ring, endpoint) in sample
            .family
            .rings(sample.chip)
            .into_iter()
            .zip(sample.endpoints.iter())
        {
            pr_warn!(
                "Wave7 pre-OFF peer endpoint: member={} family={:?} ring={:?} sample={:?}\n",
                member,
                sample.family,
                ring,
                endpoint
            );
        }
    }
}

// Capture the original and observed endpoints from the same failed
// verification, not a later hardware read that may hide the difference.
#[inline(never)]
fn verify_peer_host(
    session: &FetchSession,
    family: PeerMlo,
    current: &HostObservation,
    off: Option<[Off; 2]>,
) -> Result {
    let checked = match off {
        Some(off) => session.verify_host_after_off(off, &current.0, &current.1),
        None => session.verify_host(&current.0, &current.1),
    };
    checked.map_err(|reason| {
        pr_warn!("Wave7 peer host hold rejected: family={:?} reason={:#x?}\n", family, reason);
        for (member, prefetch) in current.1.iter().enumerate() {
            pr_warn!("Wave7 peer host prefetch: member={} sample={:#x?}\n", member, prefetch);
        }
        for (member, (original, observed)) in session.original().iter().zip(&current.0).enumerate() {
            let (start, endpoints): (usize, &[admission::Endpoint]) = match &observed.endpoints {
                admission::HostEndpoints::Reo(rings) => (2, rings),
                admission::HostEndpoints::Tqm(rings) => (0, rings),
            };
            for (index, endpoint) in endpoints.iter().enumerate() {
                let index = index + start;
                pr_warn!(
                    "Wave7 peer host comparison: member={} family={:?} ring={:?} original={:#x?} observed={:#x?}\n",
                    member, family, original.family.rings(original.chip)[index],
                    original.endpoints[index], endpoint
                );
            }
        }
        EBUSY
    })
}

#[inline(never)]
fn report_cache_results(probe: &wireless_ath12k::reo::CacheProbe<Error>) {
    for member in 0..2 {
        pr_warn!(
            "Wave7 retained paired REO result: member={} result={:?}\n",
            member,
            probe.result(member)
        );
    }
}

/// Keep each sample in its own bounded kernel log record.
#[inline(never)]
fn report_idle_trial(trial: &wireless_ath12k::dp_hw::idle_trial::Session<Error>) {
    pr_info!(
        "Wave7 ordinary idle diagnostic: outcome={:?} polls={} max_polls={} deadline_ns={} block_cutoff={:?} failure={:?}\n",
        trial.outcome(),
        trial.polls(),
        trial.max_polls(),
        trial.deadline(),
        trial.block_cutoff(),
        trial.failure()
    );
    for (member, record) in trial.members().iter().enumerate() {
        pr_info!(
            "Wave7 ordinary idle member: member={} attempted={} confirmed={} restore_attempted={} restore_failure={:?} samples={} changes={}\n",
            member,
            record.attempted,
            record.confirmed,
            record.restore_attempted,
            record.restore_failure,
            record.held.samples(),
            record.held.changes()
        );
        pr_info!(
            "Wave7 ordinary idle baseline: member={} sample={:?}\n",
            member,
            record.baseline
        );
        for transition in record.held.transitions() {
            pr_info!(
                "Wave7 ordinary idle transition: member={} sample={:?}\n",
                member,
                transition
            );
        }
        pr_info!(
            "Wave7 ordinary idle last held: member={} sample={:?}\n",
            member,
            record.held.last()
        );
        pr_info!(
            "Wave7 ordinary idle first poll: member={} sample={:?}\n",
            member,
            record.first_poll
        );
        pr_info!(
            "Wave7 ordinary idle first blocks: member={} sample={:?}\n",
            member,
            record.blocks.first
        );
        pr_info!(
            "Wave7 ordinary idle last blocks: member={} sample={:?}\n",
            member,
            record.blocks.last
        );
        if let Some(rejected) = record.rejected {
            pr_warn!(
                "Wave7 ordinary idle rejected: member={} sample={:?}\n",
                member,
                rejected
            );
        }
        pr_info!(
            "Wave7 ordinary idle restored: member={} sample={:?}\n",
            member,
            record.restored
        );
    }
}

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
        let command = Command::Read(word);
        match self.diagnostic(member, origin, command) {
            Ok(Reply::Read(ReadResult::Word(value))) => Ok(value),
            result => Err(diagnostic_failure(member, command, result)),
        }
    }

    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn firmware_snapshot(&self, phase: &str, origin: Identity) -> Result {
        use wireless_ath12k::qmi::diagnostic::FirmwareWord;
        let read = |address| {
            let command =
                Command::FirmwareWord(FirmwareWord::new(Chip::Qcn6432, address).ok_or(EINVAL)?);
            match self.diagnostic(1, origin, command) {
                Ok(Reply::Read(ReadResult::Word(value))) => Ok(value),
                result => Err(diagnostic_failure(1, command, result)),
            }
        };
        pr_info!("Wave7 firmware counters begin: phase={}\n", phase);
        if read(0xd035_d758)? != 0x5a02_6ef6 || read(0xd035_d75c)? != 0xa09d_c009 {
            pr_warn!("Wave7 firmware counter fingerprint mismatch\n");
            return Err(EINVAL);
        }
        for (name, address) in [
            ("fast_isr", 0xd057_f5c4),
            ("partner_recovery", 0xd059_0ae0),
            ("entry_ts", 0xd059_0ae8),
            ("progress_ts", 0xd059_0aec),
            ("no_setup", 0xd04c_dc4c),
            ("alternate", 0xd04c_dc50),
            ("configured", 0xd04c_dc54),
            ("dispatch_b5", 0xd04c_dc5c),
            ("dispatch_b6", 0xd04c_dc64),
            ("deinit", 0xd05b_222c),
            ("shadow_ptr", 0xd057_f360),
            ("recipe_ptr", 0xd057_f364),
            ("recipe_enable", 0xd057_f460),
            ("phy_mode", 0xd05b_1270),
        ] {
            let value = read(address)?;
            pr_info!(
                "Wave7 firmware counter: phase={} name={} va={:#x} value={:#x}\n",
                phase,
                name,
                address,
                value
            );
        }
        // The firmware-private heap has the same addresses in two captures
        // and on the live stock firmware; never dereference an unqualified pointer.
        if read(0xd057_f364)? == 0x4ce9_2da0 && read(0xd057_f360)? == 0x4ce9_2c28 {
            for (name, address) in [
                ("phy_recipe_final", 0x4ce9_2da8),
                ("phy_recipe_alternate", 0x4ce9_2db0),
                ("pmac_desired", 0x4ce9_2d94),
                ("phy_shadow_flags", 0x4ce9_2d48),
            ] {
                let value = read(address)?;
                pr_info!(
                    "Wave7 firmware counter: phase={} name={} va={:#x} value={:#x}\n",
                    phase,
                    name,
                    address,
                    value
                );
            }
        } else {
            pr_warn!(
                "Wave7 firmware counter heap identity changed: phase={}\n",
                phase
            );
        }
        pr_info!("Wave7 firmware counters complete: phase={}\n", phase);
        Ok(())
    }

    fn write(&self, member: usize, origin: Identity, command: Command) -> Result {
        match self.diagnostic(member, origin, command) {
            Ok(Reply::Write(status)) if status.result == 0 && status.error == 0 => Ok(()),
            result => Err(diagnostic_failure(member, command, result)),
        }
    }

    #[inline(never)]
    fn sample_member(&self, member: usize, origin: Identity, family: PeerMlo) -> Result<Sample> {
        let chip = *CHIPS.get(member).ok_or(EINVAL)?;
        Sample::read(origin.boot, chip, family, |word| {
            self.read(member, origin, word)
        })
        .map_err(|reason| {
            pr_warn!(
                "Wave7 pre-OFF peer sample failed: {:?} {:?} {:?}\n",
                family,
                chip,
                reason
            );
            EIO
        })
    }

    #[inline(never)]
    fn sample(&self, origins: [Identity; 2], family: PeerMlo) -> Result<[Sample; 2]> {
        Ok([
            self.sample_member(0, origins[0], family)?,
            self.sample_member(1, origins[1], family)?,
        ])
    }

    #[inline(never)]
    fn peer_prefetch_member(
        &self,
        member: usize,
        origin: Identity,
        family: PeerMlo,
    ) -> Result<PrefetchSample> {
        let chip = *CHIPS.get(member).ok_or(EINVAL)?;
        PrefetchSample::read(origin.boot, chip, family, |word| {
            let command = Command::Read(word);
            match self.diagnostic(member, origin, command) {
                Ok(Reply::Read(value)) => Ok(value),
                result => Err(diagnostic_failure(member, command, result)),
            }
        })
    }

    #[inline(never)]
    fn peer_prefetch(&self, origins: [Identity; 2], family: PeerMlo) -> Result<Prefetch> {
        Ok([
            self.peer_prefetch_member(0, origins[0], family)?,
            self.peer_prefetch_member(1, origins[1], family)?,
        ])
    }

    fn prefetch(&self) -> Result<[tqm::Observation; 2]> {
        fence::observe_group_tqm_prefetch(self.resources(), self.firmware())
    }

    fn host(&self, family: PeerMlo) -> Result<HostObservation> {
        fence::observe_group_peer_admission(self.resources(), self.firmware(), family)
    }

    /// Drain the two old command namespaces before a paired baseline.
    fn cache_prepare_step(&self, deadline_ns: u64) -> Result<bool> {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || {
            let first = self.members[0].cache_prepare_step(deadline_ns)?;
            let second = self.members[1].cache_prepare_step(deadline_ns)?;
            Ok(first && second)
        })
    }

    /// Bounded original host-ring access under both powered locks.
    /// No waiting for DMA status while holding remoteproc transitions.
    fn cache_flush_step(
        &self,
        member: usize,
        original: ReoCacheBlock,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::CacheProgress> {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || {
            let owners = self.resources();
            let owner = owners.get(member).ok_or(EINVAL)?;
            let address = owner.with(|armed| armed.cache_queue_address())?;
            self.members
                .get(member)
                .ok_or(EINVAL)?
                .cache_flush_step(original, address, deadline_ns)
        })
    }

    // Prepare both original physical owners before publishing either
    // command. A partial allocation failure retains the first owner.
    fn prepare_cache_queues(&self) -> Result {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || {
            for owner in self.resources() {
                owner.with(|armed| armed.prepare_cache_queue())?;
            }
            Ok(())
        })
    }

    fn cache_unblock_step(
        &self,
        member: usize,
        deadline_ns: u64,
    ) -> Result<wireless_ath12k::reo::RestoreProgress> {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || {
            self.members
                .get(member)
                .ok_or(EINVAL)?
                .cache_unblock_step(deadline_ns)
        })
    }

    /// Reobserve the same joined source/status lanes under one original
    /// powered group lock. Restored commands may not be republished here.
    #[inline(never)]
    fn revalidate_cache(&self, probe: &mut wireless_ath12k::reo::CacheProbe<Error>) -> Result {
        let [first, second] = self.firmware();
        first.with_powered_group(second, || {
            if probe.revalidate(|member| self.members.get(member).ok_or(EINVAL)?.cache_revalidate())
            {
                Ok(())
            } else {
                Err(EIO)
            }
        })
    }

    fn report_cache_context(&self, phase: &str) {
        let [first, second] = self.firmware();
        let result = first.with_powered_group(second, || {
            for owner in self.resources() {
                owner.with(|armed| armed.fixed_mapping()?.report_reo_cache_context(phase))?;
            }
            Ok(())
        });
        if let Err(error) = result {
            pr_warn!(
                "Wave7 REO cache context unavailable: phase={} reason={:?}\n",
                phase,
                error
            );
        }
    }

    fn cache_blocks(&self) -> Result<[ReoCacheBlock; 2]> {
        fence::observe_group_reo_cache_block(self.resources(), self.firmware())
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
    rx: Option<KBox<FetchSession>>,
    tx: Option<KBox<FetchSession>>,
    cache_prepare_deadline: Option<u64>,
    cache_probe: Option<KBox<wireless_ath12k::reo::CacheProbe<Error>>>,
    cache_recheck_failure: Option<Error>,
    #[cfg(wireless_redox_powered_idle_trial)]
    early_gates: [Option<wireless_ath12k::qmi::diagnostic::PreResetPair>; 3],
    #[cfg(wireless_redox_powered_idle_trial)]
    early_gate_attempted: bool,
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
            cache_prepare_deadline: None,
            cache_probe: None,
            cache_recheck_failure: None,
            #[cfg(wireless_redox_powered_idle_trial)]
            early_gates: [None; 3],
            #[cfg(wireless_redox_powered_idle_trial)]
            early_gate_attempted: false,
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
                prefetch_word(member, pair.read(member, origin, word)?, 1)?;
            }
            self.prefetch_baseline = true;
        }
        for (member, origin) in self.origins.into_iter().enumerate() {
            let bit = 1 << member;
            let current = pair.read(member, origin, word)?;
            if self.prefetch_attempted & bit != 0 {
                // A failed command is never blindly reissued. The original
                // gate must have actually closed before we can advance.
                prefetch_word(member, current, 9)?;
                continue;
            }
            prefetch_word(member, current, 1)?;
            self.prefetch_attempted |= bit;
            pair.write(member, origin, Command::Tqm(TqmPrefetch::Block))?;
            prefetch_word(member, pair.read(member, origin, word)?, 9)?;
        }
        let held = verify_prefetch(self.origins, pair.prefetch()?)?;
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
        slot: &mut Option<KBox<FetchSession>>,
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
            let prefetch = pair.peer_prefetch(origins, family)?;
            let Some(operation) = session.next(&current, &prefetch).map_err(|reason| {
                pr_warn!(
                    "Wave7 pre-OFF peer gate failed: {:?} {:?}\n",
                    family,
                    reason
                );
                report_peer_sample(&current);
                for (member, sample) in prefetch.iter().enumerate() {
                    pr_warn!(
                        "Wave7 peer prefetch rejected: member={} sample={:#x?}\n",
                        member,
                        sample
                    );
                }
                EBUSY
            })?
            else {
                return Ok(());
            };
            Self::publish_peer_step(pair, operation)?;
        }
    }

    // The full-pair observation spans many QMI transactions. Recheck
    // the exact target word as the final read before submitting a write.
    // The pending operation is already retained, even if this read fails.
    #[inline(never)]
    fn publish_peer_step<P: htc::Protocol>(pair: &Pair<'_, P>, step: Step) -> Result {
        let (member, origin, register, command) = match step {
            Step::Fetch(operation) => (
                operation.member(),
                operation.origin(),
                operation.register().ok_or(EINVAL)?,
                Command::MloFetch(operation),
            ),
            Step::Enable(operation) => (
                operation.member,
                operation.origin,
                operation.control.ring().control(),
                Command::Mlo(operation.control),
            ),
        };
        let actual = pair.read(member, origin, register)?;
        let matches = match step {
            Step::Fetch(operation) => operation.matches_before(actual),
            Step::Enable(operation) => operation.control.matches_before(actual),
        };
        if !matches {
            pr_warn!(
                "Wave7 peer target changed before publication: member={} register={:#x} observed={:#x} step={:#x?}\n",
                member,
                register.offset(),
                actual,
                step
            );
            return Err(EBUSY);
        }
        pr_info!(
            "Wave7 peer gate publication: member={} register={:#x} original={:#x} step={:#x?}\n",
            member,
            register.offset(),
            actual,
            step
        );
        pair.write(member, origin, command)
    }

    #[inline(never)]
    fn prepare_family<P: htc::Protocol>(
        origins: [Identity; 2],
        pair: &Pair<'_, P>,
        family: PeerMlo,
    ) -> Result<KBox<FetchSession>> {
        let original = pair.sample(origins, family)?;
        let prefetch = pair.peer_prefetch(origins, family)?;
        Self::create_session(origins, &original, &prefetch).map_err(|reason| {
            pr_warn!(
                "Wave7 original peer gate rejected: {:?} {:?}\n",
                family,
                reason
            );
            report_peer_sample(&original);
            for (member, sample) in prefetch.iter().enumerate() {
                pr_warn!(
                    "Wave7 original peer prefetch rejected: member={} sample={:#x?}\n",
                    member,
                    sample
                );
            }
            reason
        })
    }

    // Keep the sampled geometry in the caller's frame, not alongside
    // the by-value Session construction and its result.
    #[inline(never)]
    fn create_session(
        origins: [Identity; 2],
        original: &[Sample; 2],
        prefetch: &Prefetch,
    ) -> Result<KBox<FetchSession>> {
        let storage = KBox::new_uninit(GFP_KERNEL)?;
        let session = FetchSession::new(origins, *original, prefetch).map_err(|reason| {
            pr_warn!("Wave7 original peer admission rejected: {:?}\n", reason);
            EBUSY
        })?;
        Ok(storage.write(session))
    }

    #[inline(never)]
    fn host_held<P: htc::Protocol>(&self, pair: &Pair<'_, P>) -> Result {
        // Reobserve every original independently accessible gate, before
        // and after each OFF and before subsequent powered local stops.
        let held = self.prefetch.as_ref().ok_or(EINVAL)?;
        verify_prefetch(held.origins(), pair.prefetch()?)?;
        verify_peer_host(
            self.rx.as_ref().ok_or(EINVAL)?,
            PeerMlo::RxDmaReo,
            &pair.host(PeerMlo::RxDmaReo)?,
            None,
        )?;
        verify_peer_host(
            self.tx.as_ref().ok_or(EINVAL)?,
            PeerMlo::Tqm,
            &pair.host(PeerMlo::Tqm)?,
            None,
        )
    }

    #[inline(never)]
    fn hold_peers<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        self.hold_prefetch(pair)?;
        Self::close_family(&mut self.rx, self.origins, pair, PeerMlo::RxDmaReo)?;
        Self::close_family(&mut self.tx, self.origins, pair, PeerMlo::Tqm)?;
        Self::close_family(&mut self.rx, self.origins, pair, PeerMlo::RxDmaReo)?;
        self.host_held(pair)
    }

    /// Exercise the exact whole-cache flush and unblock on both original
    /// command/status lanes before OFF. Both original clear block words
    /// are captured before either publication. If one member fails, still
    /// restore every successfully flushed member; a failed pair may never
    /// advance to OFF or release any DMA owner.
    #[inline(never)]
    fn probe_reo<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<[wireless_ath12k::reo::CacheRestore; 2]> {
        use kernel::time::{ClockSource, Delta, Monotonic, delay};
        use wireless_ath12k::reo::ProbeProgress;
        self.matches(pair)?;
        if let Some(reason) = self.cache_recheck_failure {
            return Err(reason);
        }
        if self.off_started {
            return Err(EBUSY);
        }
        self.hold_peers(pair)?;
        if self.cache_probe.is_none() {
            self.prepare_cache_probe(pair)?;
        }
        loop {
            self.host_held(pair)?;
            let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
            let probe = self.cache_probe.as_mut().ok_or(EINVAL)?;
            match probe.advance(
                now,
                |member, original, deadline| pair.cache_flush_step(member, original, deadline),
                |member, deadline| pair.cache_unblock_step(member, deadline),
            ) {
                ProbeProgress::Restored => {
                    let receipts = probe.restored().ok_or(EINVAL)?.map(|receipt| *receipt);
                    self.verify_cache_restored(pair)?;
                    self.host_held(pair)?;
                    return Ok(receipts);
                }
                ProbeProgress::Failed => {
                    report_cache_results(probe);
                    pair.report_cache_context("failed");
                    return Err(EIO);
                }
                // Normal NAPI and callbacks are joined. Only the original
                // joined owner polls the two destination rings.
                ProbeProgress::Waiting => delay::fsleep(Delta::from_millis(1)),
            }
        }
    }

    #[inline(never)]
    fn prepare_cache_probe<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        use kernel::time::{ClockSource, Delta, Monotonic, delay};
        use wireless_ath12k::reo::CacheProbe;
        const BUDGET: u64 = 5_000_000_000;
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        let deadline = *self
            .cache_prepare_deadline
            .get_or_insert(now.saturating_add(BUDGET));
        loop {
            self.host_held(pair)?;
            let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
            if now >= deadline {
                return Err(ETIMEDOUT);
            }
            if pair.cache_prepare_step(deadline)? {
                break;
            }
            delay::fsleep(Delta::from_millis(1));
        }
        let original = pair.cache_blocks()?;
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        pair.prepare_cache_queues()?;
        pair.report_cache_context("before");
        self.cache_probe = Some(KBox::new(
            CacheProbe::new(original, now.saturating_add(BUDGET), BUDGET).ok_or_else(|| {
                for (member, sample) in original.iter().enumerate() {
                    pr_warn!(
                        "Wave7 original REO cache baseline rejected: member={} sample={:?}\n",
                        member,
                        sample
                    );
                }
                EBUSY
            })?,
            GFP_KERNEL,
        )?);
        Ok(())
    }

    #[inline(never)]
    fn verify_cache_restored<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        if let Some(reason) = self.cache_recheck_failure {
            return Err(reason);
        }
        if self.cache_prepare_deadline.is_some() {
            let probe = self.cache_probe.as_mut().ok_or(EBUSY)?;
            if probe.restored().is_none() {
                return Err(EBUSY);
            }
            // Latch every failed reobservation, including loss of group
            // power before either lane could be examined. Do not recover
            // authority from a later coincidentally matching block word.
            let result = pair.revalidate_cache(probe).and_then(|()| {
                let original = probe.original();
                let current = pair.cache_blocks()?;
                if !current[0].restored_to(original[0]) || !current[1].restored_to(original[1]) {
                    return Err(EIO);
                }
                Ok(())
            });
            if let Err(reason) = result {
                self.cache_recheck_failure = Some(reason);
                pr_warn!(
                    "Wave7 retained paired REO revalidation failed: {:?}\n",
                    reason
                );
                report_cache_results(probe);
                return Err(reason);
            }
        }
        Ok(())
    }

    /// The live firmware lane is available only before that member's OFF.
    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn verify_early_member<P: htc::Protocol>(
        &self,
        pair: &Pair<'_, P>,
        member: usize,
        origin: Identity,
    ) -> Result {
        for receipt in self.early_gates {
            let receipt = receipt.ok_or(EBUSY)?;
            let actual = pair.read(member, origin, receipt.gate.register())?;
            pr_info!(
                "Wave7 early pre-OFF: gate={:?} member={} held={:#x} observed={:#x}\n",
                receipt.gate,
                member,
                receipt.held[member],
                actual
            );
            if actual != receipt.held[member] {
                return Err(EBUSY);
            }
        }
        Ok(())
    }

    // Only the selected radio still has a live command lane after the
    // first OFF. Verify its original RXDMA and TQM fetch controls directly
    // rather than inferring them from the other member's host mapping.
    #[inline(never)]
    fn verify_peer_member<P: htc::Protocol>(
        &self,
        pair: &Pair<'_, P>,
        member: usize,
        origin: Identity,
    ) -> Result {
        for (family, session) in [(PeerMlo::RxDmaReo, &self.rx), (PeerMlo::Tqm, &self.tx)] {
            let session = session.as_ref().ok_or(EINVAL)?;
            let current = pair.sample_member(member, origin, family)?;
            let prefetch = pair.peer_prefetch_member(member, origin, family)?;
            session.verify_member(member, &current, &prefetch).map_err(|reason| {
                pr_warn!("Wave7 final peer member check failed: member={} family={:?} reason={:#x?}\n", member, family, reason);
                pr_warn!("Wave7 final peer member prefetch: member={} sample={:#x?}\n", member, prefetch);
                for (index, endpoint) in current.endpoints.iter().enumerate() {
                    pr_warn!("Wave7 final peer comparison: member={} ring={:?} original={:#x?} observed={:#x?}\n",
                        member, family.rings(current.chip)[index], session.original()[member].endpoints[index], endpoint);
                }
                EBUSY
            })?;
        }
        Ok(())
    }

    /// Hold both originally qualified peer families, then obtain the
    /// original paired WLAN OFF acknowledgements. Success does not
    /// establish local idle or interconnect isolation.
    #[inline(never)]
    pub(crate) fn stop<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result<[Off; 2]> {
        self.matches(pair)?;
        if !self.off_started {
            #[cfg(wireless_redox_powered_idle_trial)]
            if self.early_gates.iter().any(Option::is_none) {
                return Err(EBUSY);
            }
            // Never bypass an incomplete or failed reversible diagnostic,
            // including by making further gate writes after a failed one.
            if let Some(reason) = self.cache_recheck_failure {
                return Err(reason);
            }
            if self.cache_prepare_deadline.is_some()
                && self
                    .cache_probe
                    .as_ref()
                    .and_then(|probe| probe.restored())
                    .is_none()
            {
                return Err(EBUSY);
            }
            self.hold_peers(pair)?;
            self.verify_cache_restored(pair)?;
            self.off_started = true;
        }
        for (member, origin) in self.origins.into_iter().enumerate() {
            self.host_held(pair)?;
            if self.off[member].is_none() {
                #[cfg(wireless_redox_powered_idle_trial)]
                self.verify_early_member(pair, member, origin)?;
                self.verify_peer_member(pair, member, origin)?;
                #[cfg(wireless_redox_powered_idle_trial)]
                if member == 0 {
                    pair.firmware_snapshot("before-first-off", self.origins[1])?;
                }
                self.off[member] = Some(pair.off(member, origin)?);
                #[cfg(wireless_redox_powered_idle_trial)]
                if member == 0 {
                    pair.firmware_snapshot("after-first-off", self.origins[1])?;
                }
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
        verify_peer_host(
            self.rx.as_ref().ok_or(EINVAL)?,
            PeerMlo::RxDmaReo,
            &pair.host(PeerMlo::RxDmaReo)?,
            Some(off),
        )?;
        verify_peer_host(
            self.tx.as_ref().ok_or(EINVAL)?,
            PeerMlo::Tqm,
            &pair.host(PeerMlo::Tqm)?,
            Some(off),
        )?;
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
    destinations: [Option<KBox<wireless_ath12k::dp_hw::HostDestinationStop>>; 2],
    wbm: KBox<wireless_ath12k::dp_hw::wbm::admission::Session>,
    parser: wireless_ath12k::dp_hw::wbm::parser::Session,
    parser_deadline: Option<u64>,
    general: wireless_ath12k::dp_hw::general_stop::Session,
    idle: Option<KBox<wireless_ath12k::dp_hw::idle_trial::Session<Error>>>,
}

impl PoweredStops {
    #[inline(never)]
    pub(crate) fn new<P: htc::Protocol>(pair: &Pair<'_, P>) -> Result<KBox<Self>> {
        let output = KBox::new_uninit(GFP_KERNEL)?;
        let pre_off = Owner::new(pair)?;
        let wbm = KBox::new(
            wireless_ath12k::dp_hw::wbm::admission::Session::new(
                pre_off.origins.map(|origin| origin.boot),
            ),
            GFP_KERNEL,
        )?;
        Ok(output.write(Self {
            parser: wireless_ath12k::dp_hw::wbm::parser::Session::new(
                pre_off.origins.map(|origin| origin.boot),
            ),
            parser_deadline: None,
            general: wireless_ath12k::dp_hw::general_stop::Session::new(
                pair.members().each_ref().map(JoinedMember::boot),
            ),
            idle: None,
            pre_off,
            ce: pair.resources().map(fence::PoweredCe::new),
            sources: [None, None],
            destinations: [None, None],
            wbm,
        }))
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

    /// Sample the three earlier firmware pre-reset stages through the
    /// original live WLFW lane, never through direct host LMAC MMIO.
    /// Explicit firmware refusals and unavailable words are evidence;
    /// transport or identity failures terminate the diagnostic.
    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn observe_early_gates<P: htc::Protocol>(&self, pair: &Pair<'_, P>, phase: &str) -> Result {
        self.pre_off.matches(pair)?;
        if self.pre_off.off_started {
            return Err(EBUSY);
        }
        for (member, origin) in self.pre_off.origins.into_iter().enumerate() {
            for offset in [
                0x0094_4078,
                0x00aa_12b8,
                0x00b3_c000,
                0x00b3_c004,
                0x00b3_d01c,
                0x00aa_12cc,
                0x00a8_70e0,
            ] {
                let command = Command::Read(RegisterWord::new(offset).ok_or(EINVAL)?);
                let reply = pair.diagnostic(member, origin, command);
                match reply {
                    Ok(Reply::Read(value)) => pr_info!(
                        "Wave7 early pre-reset sample: phase={} member={} register={:#x} reply={:?}\n",
                        phase,
                        member,
                        offset,
                        value
                    ),
                    result => return Err(diagnostic_failure(member, command, result)),
                }
            }
        }
        self.pre_off.matches(pair)
    }

    /// Sample vendor recovery predicates independently; neither a successful
    /// predicate nor the entire sequential sample authorizes retirement.
    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn observe_predicates<P: htc::Protocol, const N: usize>(
        &self,
        pair: &Pair<'_, P>,
        phase: &str,
        family: &str,
        predicates: &[wireless_ath12k::qmi::diagnostic::RegisterPredicate; N],
    ) -> Result {
        use wireless_ath12k::qmi::diagnostic::PredicateSample;
        self.pre_off.matches(pair)?;
        if self.pre_off.off_started {
            return Err(EBUSY);
        }
        for (member, origin) in self.pre_off.origins.into_iter().enumerate() {
            let sample = PredicateSample::read(predicates, |register| {
                let command = Command::Read(register);
                match pair.diagnostic(member, origin, command) {
                    Ok(Reply::Read(value)) => Ok(value),
                    result => Err(diagnostic_failure(member, command, result)),
                }
            })?;
            pr_info!(
                "Wave7 recovery predicates: phase={} family={} member={} matches={:?} words={:#x?}\n",
                phase,
                family,
                member,
                sample.matches,
                sample.words
            );
        }
        self.pre_off.matches(pair)
    }

    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn observe_mxi<P: htc::Protocol>(&self, pair: &Pair<'_, P>, phase: &str) -> Result {
        use wireless_ath12k::qmi::diagnostic::{MxiInterface, MxiSample};
        self.pre_off.matches(pair)?;
        if self.pre_off.off_started {
            return Err(EBUSY);
        }
        for (member, origin) in self.pre_off.origins.into_iter().enumerate() {
            for interface in [MxiInterface::Umac, MxiInterface::Dmac, MxiInterface::Pmac0] {
                let sample = MxiSample::read(interface, |register| {
                    let command = Command::Read(register);
                    match pair.diagnostic(member, origin, command) {
                        Ok(Reply::Read(value)) => Ok(value),
                        result => Err(diagnostic_failure(member, command, result)),
                    }
                })?;
                pr_info!(
                    "Wave7 MXI sample: phase={} interface={:?} member={} matches={:?} fifo_within_word={:?} sample={:#x?}\n",
                    phase,
                    interface,
                    member,
                    sample.matches(),
                    sample.fifo_balanced_words(),
                    sample
                );
            }
        }
        self.pre_off.matches(pair)
    }

    /// WSI interrupt state is an observation only: the firmware owns its
    /// acknowledgement and may complete recovery between any two reads.
    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn observe_wsi<P: htc::Protocol>(&self, pair: &Pair<'_, P>, phase: &str) -> Result {
        use wireless_ath12k::qmi::diagnostic::WsiInterruptSample;
        self.pre_off.matches(pair)?;
        if self.pre_off.off_started {
            return Err(EBUSY);
        }
        for (member, (origin, chip)) in self.pre_off.origins.into_iter().zip(CHIPS).enumerate() {
            let sample = WsiInterruptSample::read(chip, |register| {
                let command = Command::Read(register);
                match pair.diagnostic(member, origin, command) {
                    Ok(Reply::Read(value)) => Ok(value),
                    result => Err(diagnostic_failure(member, command, result)),
                }
            })?;
            pr_info!(
                "Wave7 WSI sample: phase={} member={} fast_recovery_pending={:?} masked={:#x?} words={:#x?}\n",
                phase,
                member,
                sample.fast_recovery_pending(),
                sample.masked_status(),
                sample.words
            );
        }
        self.pre_off.matches(pair)
    }

    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn observe_firmware_state<P: htc::Protocol>(&self, pair: &Pair<'_, P>, phase: &str) -> Result {
        use wireless_ath12k::qmi::diagnostic::{
            HWMLO_RECOVERY_PREDICATES, PMAC_RECOVERY_PREDICATES, STAGE_TEN_PREDICATES,
        };
        self.observe_early_gates(pair, phase)?;
        self.observe_predicates(pair, phase, "pmac-credit", &PMAC_RECOVERY_PREDICATES)?;
        self.observe_predicates(pair, phase, "stage-ten", &STAGE_TEN_PREDICATES)?;
        self.observe_predicates(pair, phase, "hwmlo", &HWMLO_RECOVERY_PREDICATES)?;
        self.observe_mxi(pair, phase)
    }

    /// Exercise an early hardware gate on the original parked pair.
    /// The stage-one shadow update and stage-two reset/master-sync
    /// sequence are deliberately not reproduced by these controls.
    #[cfg(wireless_redox_powered_idle_trial)]
    #[inline(never)]
    fn hold_early_gate<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
        slot: usize,
        gate: wireless_ath12k::qmi::diagnostic::PreResetGate,
    ) -> Result {
        use wireless_ath12k::qmi::diagnostic::{PreResetPair, PreResetPairError};
        self.pre_off.matches(pair)?;
        let origins = self.pre_off.origins;
        let result = PreResetPair::hold(
            gate,
            |register| {
                self.pre_off.host_held(pair).inspect_err(|error| {
                    pr_warn!(
                        "Wave7 early gate host hold: gate={:?} error={:?}\n",
                        gate,
                        error
                    );
                })?;
                // Check all previously held controls during each paired observation.
                for receipt in self.pre_off.early_gates.into_iter().flatten() {
                    for (member, origin) in origins.into_iter().enumerate() {
                        let actual = pair.read(member, origin, receipt.gate.register())?;
                        if actual != receipt.held[member] {
                            pr_warn!(
                                "Wave7 earlier gate mismatch: active={:?} held_gate={:?} member={} expected={:#x} observed={:#x}\n",
                                gate,
                                receipt.gate,
                                member,
                                receipt.held[member],
                                actual
                            );
                            return Err(EBUSY);
                        }
                    }
                }
                Ok([
                    pair.read(0, origins[0], register)?,
                    pair.read(1, origins[1], register)?,
                ])
            },
            |member, command| {
                pr_info!(
                    "Wave7 early gate write: gate={:?} member={} word={:#x}\n",
                    gate,
                    member,
                    command.word()
                );
                pair.write(member, origins[member], Command::PreReset(command))
            },
        );
        pr_info!(
            "Wave7 early hardware gate: gate={:?} result={:?}\n",
            gate,
            result
        );
        if result.is_err() {
            // Capture the interrupt state only after the gate has failed.
            // Do not lengthen the successful gate-to-gate interval or replace
            // the original failure with a secondary diagnostic error.
            if let Err(error) = self.observe_wsi(pair, "early-gate-failed") {
                pr_warn!("Wave7 WSI failure observation unavailable: {:?}\n", error);
            }
        }
        let held = result.map_err(|reason| match reason {
            PreResetPairError::Access { error, .. } => error,
            _ => EIO,
        })?;
        self.pre_off.early_gates[slot] = Some(held);
        self.pre_off.matches(pair)
    }

    /// Reversible cache diagnostic on the same retained powered-stop
    /// cursor. Preserve both original host-source plans before issuing
    /// any diagnostic gate writes, and never permit a failed probe to
    /// be bypassed by a newly constructed pre-OFF owner.
    #[inline(never)]
    pub(crate) fn probe_reo<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<[wireless_ath12k::reo::CacheRestore; 2]> {
        self.pre_off.matches(pair)?;
        self.prepare_sources(pair)?;
        #[cfg(wireless_redox_powered_idle_trial)]
        {
            self.observe_firmware_state(pair, "before-peer-hold")?;
            self.observe_wsi(pair, "before-peer-hold")?;
        }
        let receipts = self.pre_off.probe_reo(pair)?;
        #[cfg(wireless_redox_powered_idle_trial)]
        {
            self.observe_firmware_state(pair, "after-cache-restore")?;
            use wireless_ath12k::qmi::diagnostic::PreResetGate;
            if self.pre_off.off_started || self.pre_off.early_gate_attempted {
                return Err(EBUSY);
            }
            self.pre_off.early_gate_attempted = true;
            self.hold_early_gate(pair, 0, PreResetGate::Dmac)?;
            self.observe_firmware_state(pair, "after-stage-zero")?;
            self.hold_early_gate(pair, 1, PreResetGate::PmacBit12)?;
            self.observe_firmware_state(pair, "after-pmac-bit12")?;
            self.hold_early_gate(pair, 2, PreResetGate::WsibPause)?;
            self.observe_firmware_state(pair, "after-wsib-pause")?;
        }
        Ok(receipts)
    }

    /// Hold the actual qualified local stages in the observed order.
    /// Each successful local operation retains its original state and
    /// rechecks earlier local barriers on retry. The entire peer hold
    /// is independently reobserved between stages.
    #[inline(never)]
    pub(crate) fn halt<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        use wireless_ath12k::dp_hw::idle_trial::Outcome;
        if let Some(trial) = &self.idle
            && !matches!(
                trial.outcome(),
                Some(Outcome::Indicated | Outcome::NotIndicated)
            )
        {
            return Err(EBUSY);
        }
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

    #[inline(never)]
    fn halt_destinations<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        self.pre_off.verify_after_off(pair)?;
        for (slot, member) in self.destinations.iter_mut().zip(pair.members()) {
            if slot.is_none() {
                *slot = Some(member.take_host_destination_stop()?);
            }
        }
        let [first, second] = &mut self.ce;
        let [first_dest, second_dest] = &mut self.destinations;
        first.halt_host_destinations_group(
            second,
            pair.firmware(),
            [
                self.sources[0].as_deref().ok_or(EINVAL)?,
                self.sources[1].as_deref().ok_or(EINVAL)?,
            ],
            [
                first_dest.as_deref_mut().ok_or(EINVAL)?,
                second_dest.as_deref_mut().ok_or(EINVAL)?,
            ],
            &mut self.wbm,
            &mut self.parser,
        )?;
        self.pre_off.verify_after_off(pair)?;
        pr_info!(
            "wireless_redox: paired host destination rings stopped
"
        );
        Ok(())
    }

    #[inline(never)]
    fn halt_general<P: htc::Protocol>(&mut self, pair: &Pair<'_, P>) -> Result {
        self.pre_off.verify_after_off(pair)?;
        let [first, second] = &mut self.ce;
        first.halt_general_group(
            second,
            pair.firmware(),
            [
                self.sources[0].as_deref().ok_or(EINVAL)?,
                self.sources[1].as_deref().ok_or(EINVAL)?,
            ],
            [
                self.destinations[0].as_deref().ok_or(EINVAL)?,
                self.destinations[1].as_deref().ok_or(EINVAL)?,
            ],
            &mut self.wbm,
            &mut self.parser,
            &mut self.general,
        )?;
        self.pre_off.verify_after_off(pair)?;
        Ok(())
    }

    /// Reversible ordinary common idle diagnostic after the corrected
    /// REO trial, original WLAN OFF and every previously qualified local
    /// stop including parser cache-1. Retain the single cursor even when
    /// a request, readback or outer barrier fails. Never call this in a
    /// normal runtime recovery or as a substitute for a physical fence.
    #[inline(never)]
    pub(crate) fn probe_idle<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<wireless_ath12k::dp_hw::idle_trial::Outcome> {
        use kernel::time::{ClockSource, Delta, Monotonic, delay};
        use wireless_ath12k::dp_hw::idle_trial::{Progress, Session};
        self.pre_off.matches(pair)?;
        if let Some(trial) = self.idle.as_ref() {
            // Terminal diagnostic evidence is historical and never
            // authorizes repeating the experiment.
            return trial.outcome().ok_or(EBUSY);
        }
        if self
            .pre_off
            .cache_probe
            .as_ref()
            .and_then(|probe| probe.restored())
            .is_none()
        {
            return Err(EBUSY);
        }
        self.flush_parser(pair)?;
        self.halt_destinations(pair)?;
        self.halt_general(pair)?;
        // Mode 22 used 2000 polls; a separate monotonic deadline bounds
        // actual MMIO time. Give restoration an independent bounded pass.
        const BUDGET: u64 = 2_000_000_000;
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        self.idle = Some(KBox::new(
            Session::new(
                self.pre_off.origins.map(|origin| origin.boot),
                now.saturating_add(BUDGET),
                BUDGET,
                2000,
            )
            .ok_or(EINVAL)?,
            GFP_KERNEL,
        )?);
        loop {
            let progress = self.idle_step(pair);
            match progress {
                Ok(Progress::Waiting) => delay::fsleep(Delta::from_micros(50)),
                Ok(Progress::Finished(outcome)) => {
                    report_idle_trial(self.idle.as_deref().ok_or(EINVAL)?);
                    return Ok(outcome);
                }
                Err(reason) => {
                    let trial = self.idle.as_deref_mut().ok_or(EINVAL)?;
                    trial.abandon(reason);
                    report_idle_trial(trial);
                    return Err(reason);
                }
            }
        }
    }

    #[inline(never)]
    fn idle_step<P: htc::Protocol>(
        &mut self,
        pair: &Pair<'_, P>,
    ) -> Result<wireless_ath12k::dp_hw::idle_trial::Progress> {
        self.pre_off.verify_after_off(pair)?;
        let [first, second] = &mut self.ce;
        let stops = [
            self.sources[0].as_deref().ok_or(EINVAL)?,
            self.sources[1].as_deref().ok_or(EINVAL)?,
        ];
        let progress = first.idle_step_group(
            second,
            pair.firmware(),
            stops,
            [
                self.destinations[0].as_deref().ok_or(EINVAL)?,
                self.destinations[1].as_deref().ok_or(EINVAL)?,
            ],
            &mut self.wbm,
            &mut self.parser,
            &mut self.general,
            self.idle.as_deref_mut().ok_or(EINVAL)?,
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
