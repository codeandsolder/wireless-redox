// SPDX-License-Identifier: GPL-2.0-only
//! Serialized admission for one deferred worker. Scheduling and joining
//! belong to the platform; this state owns no callback or allocation.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admission {
    Open,
    Paused,
    Sealed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Work {
    Idle,
    Queued,
    Running,
}

/// The platform must queue the original worker under the same gate lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "apply the required scheduling action under the gate lock"]
pub enum Schedule {
    /// No new scheduling operation.
    None,
    /// Queue the original worker immediately.
    Immediate,
    /// Queue the original worker at its next retry or deadline.
    Delayed,
}

/// The original worker cannot be reopened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeError {
    /// Terminal close has superseded the pause.
    Sealed,
    /// The original queued or running callback has not joined.
    Unjoined,
}

/// A single deferred worker's wake, pause and terminal-close state.
///
/// All methods are serialized with queue publication. Pause/close prevent
/// rearming but do not claim that a previously queued or running callback
/// has joined. The platform must flush that original work outside the lock.
#[derive(Debug)]
pub struct Gate {
    admission: Admission,
    work: Work,
    requested: bool,
}

impl Default for Gate {
    fn default() -> Self {
        Self::new()
    }
}

impl Gate {
    /// Initially admitting, with no scheduled work.
    #[must_use = "retain the producer scheduling gate"]
    pub const fn new() -> Self {
        Self {
            admission: Admission::Open,
            work: Work::Idle,
            requested: false,
        }
    }

    /// Retain a wake unless permanently sealed. When already queued, an
    /// earlier deadline may require rescheduling the existing work item.
    pub fn request(&mut self, earlier: bool) -> Schedule {
        if self.admission == Admission::Sealed {
            return Schedule::None;
        }
        self.requested = true;
        if self.admission == Admission::Open
            && (self.work == Work::Idle || (earlier && self.work == Work::Queued))
        {
            self.work = Work::Queued;
            Schedule::Immediate
        } else {
            Schedule::None
        }
    }

    /// Enter one queued callback. A callback flushed during pause or close
    /// returns without accessing its producer; its original wake is kept
    /// across pause. A false result must not execute producer work.
    #[must_use = "execute producer work only when admitted"]
    pub fn begin(&mut self) -> bool {
        if self.work != Work::Queued {
            return false;
        }
        if self.admission != Admission::Open {
            self.work = Work::Idle;
            return false;
        }
        self.work = Work::Running;
        self.requested = false;
        true
    }

    /// Complete a running callback. A racing request takes priority over
    /// its own delayed retry. The caller retains the actual producer state.
    pub fn finish(&mut self, pending: bool) -> Schedule {
        if self.work != Work::Running {
            return Schedule::None;
        }
        self.work = Work::Idle;
        if self.admission != Admission::Open {
            return Schedule::None;
        }
        let next = if self.requested {
            Schedule::Immediate
        } else if pending {
            Schedule::Delayed
        } else {
            Schedule::None
        };
        if next != Schedule::None {
            self.work = Work::Queued;
        }
        next
    }

    /// Stop new scheduling, without discarding the producer or wake state.
    /// Returns false for a permanently closed worker.
    #[must_use = "check whether reversible pause succeeded"]
    pub fn pause(&mut self) -> bool {
        if self.admission == Admission::Sealed {
            return false;
        }
        self.admission = Admission::Paused;
        true
    }

    /// Restore the original worker after a joined pause. A resumed
    /// worker is already restored; rollback must not schedule it again.
    ///
    /// # Errors
    /// Terminal seal or the original callback has not joined.
    pub fn resume(&mut self) -> Result<Schedule, ResumeError> {
        match self.admission {
            Admission::Open => return Ok(Schedule::None),
            Admission::Sealed => return Err(ResumeError::Sealed),
            Admission::Paused if !self.joined() => return Err(ResumeError::Unjoined),
            Admission::Paused => {}
        }
        self.admission = Admission::Open;
        self.requested = true;
        self.work = Work::Queued;
        Ok(Schedule::Immediate)
    }

    /// Permanently prevent rearming, including from later resume attempts.
    pub const fn seal(&mut self) {
        self.admission = Admission::Sealed;
        self.requested = false;
    }

    /// No queued or running callback remains.
    #[must_use = "join callbacks before retiring the producer"]
    pub fn joined(&self) -> bool {
        self.work == Work::Idle
    }

    /// Terminal close has been requested (not necessarily joined).
    #[must_use = "distinguish terminal seal from reversible pause"]
    pub fn sealed(&self) -> bool {
        self.admission == Admission::Sealed
    }
}

/// Admission and callback state for a bounded, ordered owner FIFO.
///
/// Unlike a wake-only worker, a sealed FIFO must drain its original
/// entries. A paused FIFO retains entries (including terminal receipts)
/// without executing them. All operations are under the FIFO's lock.
#[derive(Debug)]
pub struct DrainGate {
    admission: Admission,
    work: Work,
}

impl Default for DrainGate {
    fn default() -> Self {
        Self::new()
    }
}

impl DrainGate {
    /// Initially accepting and idle.
    #[must_use = "retain the deferred consumer scheduling gate"]
    pub const fn new() -> Self {
        Self {
            admission: Admission::Open,
            work: Work::Idle,
        }
    }

    /// New entries can be retained during pause, subject to capacity.
    #[must_use = "do not accept entries after terminal seal"]
    pub fn accepting(&self) -> bool {
        self.admission != Admission::Sealed
    }

    /// Whether a callback may take another original FIFO entry.
    #[must_use = "consume entries only while admitted"]
    pub fn consuming(&self) -> bool {
        self.admission != Admission::Paused && self.work == Work::Running
    }

    /// Schedule the original callback only if work actually exists.
    pub fn schedule(&mut self, pending: bool) -> Schedule {
        if pending && self.admission != Admission::Paused && self.work == Work::Idle {
            self.work = Work::Queued;
            Schedule::Immediate
        } else {
            Schedule::None
        }
    }

    /// Enter the queued callback, without consuming when paused.
    #[must_use = "run the consumer only when admitted"]
    pub fn begin(&mut self) -> bool {
        if self.work != Work::Queued {
            return false;
        }
        if self.admission == Admission::Paused {
            self.work = Work::Idle;
            return false;
        }
        self.work = Work::Running;
        true
    }

    /// Join the running callback and rearm only for an outstanding entry.
    pub fn finish(&mut self, pending: bool) -> Schedule {
        if self.work != Work::Running {
            return Schedule::None;
        }
        self.work = Work::Idle;
        self.schedule(pending)
    }

    /// Stop consumption, but retain the ability to accept bounded entries.
    #[must_use = "check whether reversible pause succeeded"]
    pub fn pause(&mut self) -> bool {
        if self.admission == Admission::Sealed {
            return false;
        }
        self.admission = Admission::Paused;
        true
    }

    /// Restore a joined temporary pause. Schedule separately while
    /// holding the same FIFO lock, according to the actual retained entries.
    /// Already-open ingress is unchanged.
    ///
    /// # Errors
    /// Terminal seal or the original callback has not joined.
    pub fn resume(&mut self) -> Result<(), ResumeError> {
        match self.admission {
            Admission::Open => return Ok(()),
            Admission::Sealed => return Err(ResumeError::Sealed),
            Admission::Paused if !self.joined() => return Err(ResumeError::Unjoined),
            Admission::Paused => {}
        }
        self.admission = Admission::Open;
        Ok(())
    }

    /// Stop ingress permanently, but permit the existing entries to drain.
    pub const fn seal(&mut self) {
        self.admission = Admission::Sealed;
    }

    /// No queued or running callback; retained entries may still exist.
    #[must_use = "join callbacks before releasing retained entries"]
    pub fn joined(&self) -> bool {
        self.work == Work::Idle
    }
}
