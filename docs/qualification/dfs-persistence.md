# Installation-bound ETSI DFS persistence

Shared RF authority and durable storage transport, #376. Production integration
and physical qualification are separate from the isolated transport probe.

## Contract

- Qualified ETSI CAC is indefinite for the same installation, subject to current
  regulatory and detector qualification. Equivalent policy replacement and clean
  owner restart retain it; relocation requires explicit new installation.
- NOP is per affected spectral channel. Radar invalidates overlapping grants and
  availability. A 60 s CAC (600 s where nominal spectrum overlaps 5600–5650 MHz)
  may run receive-only during NOP, but cannot authorize TX before NOP expires.
- Unknown or damaged history is not a new installation. Restore a conservative
  NOP only for supplied physically possible DFS channels. An unclean session
  invalidates persisted credit and conservatively restores NOP for its marked
  exposure, not for unaffected channels.
- The owner gates actual CAC/monitor activation on the exact durable exposure
  checkpoint. Successful completion and radar events dirty the journal.
  Confirm only the original checkpoint; failed writes cannot authorize an
  unpersisted detector activation. Retain exposure until physical drain.
- Within a boot use monotonic elapsed time. Across boots, retain known remaining
  NOP and optionally reduce it using qualified UTC bounds (never a bare wall
  clock). Linux daemon uses read-only adjtimex, rejects TIME_ERROR, STA_UNSYNC
  and STA_CLOCKERR, includes maxerror, sampling and rate uncertainty. A later
  qualified clock can reconcile a restored NOP. Valid CAC and unrelated
  channels do not depend on clock synchronization.

## Storage and integration

`wireless-dfs-store serve` uses /etc/wireless-redox-dfs and
/dev/wireless-redox-dfs by default. Root-owned 0700 directory, 0600 journals,
stable physical radio keys, exclusive file lock (CONFIG_FILE_LOCKING=y),
same-directory replacement, file fsync and directory fsync before ACK.
Preserve the live directory through sysupgrade and package reinstall; a stale
backup is not a safe replacement. Storage never grants RF authority itself.

`wireless-dfs-store install RADIO_KEY [directory]` explicitly initializes an
installation after physical relocation or qualified first installation, only
while the radio is drained and daemon stopped. Never invoke automatically at
boot, upgrade or package installation.

Production module must own the broker registration and file-operation
lifetime. Recover with the stable physical hardware key, a new runtime radio
epoch, complete physical primary inventory, qualified possible DFS exposure
candidates (a subset of that inventory), and applicable NOP. The journal
loads before allocating the history: supply an allocator callback, e.g.
`|count| Arena::allocate(count, DfsSlot::empty)`. The capacity includes
the exact union of validated retained records and current physical primaries,
not merely the currently selected band or enabled regulatory channels.
Consequently the QCN6432 may select 6 GHz without losing retained 5 GHz
CAC/NOP or blocking non-DFS operation. Previously recorded channels outside
today's inventory are not interpreted as permission for new channels.
Unknown-history candidates must be unique and physically possible; an invalid
inventory is a caller error, not evidence of physical relocation. Reconcile current
detector qualification. Obtain optional clock sample and allocate snapshot
buffer outside the owner lock; under the lock call Journal::begin, then write
outside the lock and complete against the original owner under the lock.
Schedule dirty journal writes on real CAC, radar, monitor and physical drain
events. The delivered storage request is not abandoned while a writer may
still commit it. Concurrent independent radios serialize storage I/O through
one sleepable transaction lock outside all RF locks. A journal reserves its
stable key and original radio incarnation through retirement of its last
pending/completed snapshot, so overlapping recovery cannot replace a live
owner's journal. A completed response survives daemon close; an unanswered
request is retired only when the exclusive file releases. The daemon retries
interrupted reads/writes without repeating storage operations. An unavailable
service must not prevent unrelated non-DFS operation.

The kernel/probe/dfs_store_helper.c registration is a small C file-operation
shim; the protocol, broker, ownership and journal are Rust. The test-only
device is excluded from production.

## Evidence

- #383: ARM64 actual kernel transport module linked (maximum probe stack
  frame 1744 bytes). Native x86_64 Linux 6.18.64 guest exercised the real
  daemon and transport through two module lifecycles. With the daemon
  stopped by SIGSTOP, two independent radio recovery calls blocked until
  SIGCONT, then both completed. Duplicate physical key and duplicate radio
  incarnation were rejected while the original journal, pending snapshot,
  or completed snapshot held its reservation; recovery succeeded after
  retirement. This test initially exposed an interrupted-read daemon exit;
  retrying interrupted I/O fixed it. Three filesystem tests and strict
  daemon Clippy also passed.

- 47 regulatory, 6 constraints, 27 dispatch and 8 runtime tests passed;
  three filesystem store tests passed; all-target Clippy for cfg80211 and
  dfs-store passed with warnings denied.
- Native x86_64 Linux 6.18.64 module/daemon guest test passed with no qualified
  wall clock: missing journal, durable acknowledgement, actual owner gate,
  daemon stop/module unload, reload and retained journal.
- Initial minimized guest lacked CONFIG_FILE_LOCKING; full target kernel
  configuration supports it. ARM64 transport module linked against the
  prepared target ABI; the probe maximum compiler-reported stack frame is
  1712 bytes (2048-byte limit). This is not on-air radar qualification.
- Managed sccache timed out during musl daemon build; native daemon build and
  guest tests passed. No compiler wrapper bypass.

Production Wave7 detector callbacks, delegated detector relationship, stable
key selection, nl80211 events and package lifecycle integration require the
concrete driver work in #355/#356/#272 and physical qualification. Do not
advertise radar capability without actual qualification.

Normative source: ETSI EN 301 893 V2.2.1 §4.2.6.1.4.1, §4.2.6.2.6.2, Table D.1.
Linux clock API: adjtimex(2).

## Physical inventory changes (#393)

The shared recovery capacity calculation validates the complete physical
inventory and committed journal, counting each retained channel exactly once.
The kernel Journal::recover loads under its exclusive lease before invoking
the allocator callback. Unknown-exposure candidates must be a unique subset
of the supplied inventory. Retained channels absent from the current band
remain in history without conferring admission.

Qualification on Asus: twelve focused persistence tests passed, including
5-to-6-to-5 GHz authority startup with unaffected 6 GHz AP admission,
retained 5 GHz CAC, and independent NOP. The actual broker/daemon guest
passed all six independent boots and eleven retained-inventory union checks
(three old 5 GHz records plus two new 6 GHz primaries). Full strict cfg80211
Clippy passed. Both native modules linked; ARM64 probe maximum frame 1584
bytes. No physical RF detector or band-switch test is claimed.

## Interrupted directory provisioning (#394)

On every successful Store::open, acquire the exclusive writer lock,
synchronize the journal directory and its existing same-filesystem
ancestor chain before any journal acknowledgement. This includes
directories visible after an earlier process was interrupted between
mkdir and parent fsync. Stop at a filesystem boundary; no periodic
sync or whole-system sync is required. Normalize relative paths
after opening the original directory without following a final
symlink. Retain the directory descriptor for the final post-rename
fsync. Explicitly unlock at Store retirement so a concurrently
forked process cannot transiently retain ownership via an inherited
open file description.

Asus qualification: five daemon filesystem/CLI tests and strict
Clippy passed. Actual strace fault injection on an existing nested
directory forced the parent fsync to fail with EIO: installation
failed before creating a journal. Normal retry synchronized each
ancestor up to the /home ZFS mount root (not the enclosing filesystem),
then synchronized the new file, renamed it and synchronized the
original directory. Linux 6.18.64 UBIFS directory fops implement
ubifs_fsync, which synchronizes the inode and related write buffers.
All six actual kernel/daemon guest boots on ext4 passed with the
updated daemon, including the abrupt-power-loss, qualified-clock and
inventory recovery checks. This is not a physical NAND power-cut test.

## Deferred durable recovery at startup (#397)

A storage-free RAM boot and late daemon startup must not prevent ordinary
RF operation. Journal::prepare reserves the actual physical key before
loading. It returns Recovery::Ready(journal, history) after successful
storage access, or Recovery::Deferred(token, history) only for unavailable
storage. Invalid physical inventory and failed allocations still propagate
errors. The deferred history has conservative NOP on possible physical
DFS exposure candidates, no positive CAC credit and no Journal capable
of committing a durable exposure marker. Non-DFS admission is independent
of the daemon and UTC. Never synthesize a durable acknowledgement.

When storage becomes available, close and drain the original authority,
then pass its extracted History to DeferredJournal::retry with a
fresh never-reused proposed runtime radio identity and the arena allocator.
The token retains the original complete physical inventory. For a valid
existing journal, allocate the complete retained/physical union and
transfer the physical key atomically to the new incarnation. For confirmed
missing/damaged history, retain the original conservative history and
runtime ticket sequence rather than restart the NOP. In either case use
the returned History::radio() as the actual incarnation. Recovery failure
returns the original token and drained history, permitting a later retry
or ordinary non-DFS restart without losing ownership. No provisional
history replaces a valid retained journal on disk.

The guest module now initializes two deferred radios before the actual
daemon starts. The actual shared RF authority admits channel 36 AP TX
reservation, denies DFS initiation and denies detector observation
before a durable exposure ACK. After drain and service startup the valid
journal recovers exact retained CAC and independent NOPs; an independently
missing journal keeps its original monotonic deadline and identity.
The probe checks invalid input, allocation failure, duplicate physical
key, repeated unavailable retry, invalid incarnation reuse, and collision
with a different live radio. It verifies the old file remains byte-identical.
All RF operations are model transitions in the isolated kernel, not on-air
detector tests. The production frontend must consume this typed outcome.
