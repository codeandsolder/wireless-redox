# DFS journal qualification across independent kernel boots

The isolated native kernel/daemon qualification uses two separate QEMU
processes booting Linux 6.18.64 with the same 32 MiB ext4 disk attached
through virtio-blk (raw image, cache=none). No host mount or root access
is needed. The guest mounts /persistent, starts the actual Rust
wireless-dfs-store daemon and exercises the actual kernel broker.
Each boot reloads the module and restarts the daemon once.

The test-only RF model seeds one completed 60-second ETSI CAC, two
different radar timestamps, and a fourth unaffected usable channel,
all at a virtual monotonic epoch deliberately distinct from guest
uptime. Every exposure checkpoint and final snapshot is acknowledged
by actual durable daemon I/O. No physical detector or TX is present.

The first boot must commit the fixture exactly once. Every subsequent
module lifecycle must recover through Journal::recover and the shared
RF authority with a fresh runtime incarnation and real monotonic time.
The tests require exact retained CAC duration, per-channel NOP remaining
times (1750000 and 1780000 ms), and unaffected usable state. The second
boot must never seed the fixture again. Both boots must also pass the
existing invalid-frame, exclusive journal ownership, overlapping
radio recovery, daemon interruption and module lifetime tests.

Actual qualification on Asus: four successful module/daemon lifecycles,
three retained-history verifications, two clean ext4 unmounts and
independent kernel boots. All four daemon clock responses were None.
The ARM64 probe links against the actual target ABI with a maximum
reported stack frame of 1520 bytes (2048-byte limit).
The native production radio itself has not been qualified on air.

Requirements: kernel built-in CONFIG_EXT4_FS, CONFIG_VIRTIO_BLK,
CONFIG_VIRTIO_PCI, CONFIG_FILE_LOCKING and CONFIG_DEVTMPFS, actual
matching native test module, gen_init_cpio, mkfs.ext4, QEMU/KVM and
the managed compiler wrapper. Scratch disk and initramfs are removed
by the qualification script's exit trap.

The full target Linux image at
qualification-20261205-genl/wyse-native-6.18.64-13a2e57e/native-kernel
supports these options; the older minimal same-kernel-client image
does not. Run scripts/dfs-store-qualification.sh with that image,
the matching WIRELESS_REDOX_DFS_STORE_TEST=1 module and actual daemon.

## Abrupt loss of power (#390)

After the two independent clean boots, the qualification creates another
test-only journal with completed 60-second CAC on channels 52 and 56,
a modeled radar report on channel 60, and untouched channel 64. It
reserves AP initiation on channel 52, verifies TX admission is closed
before the real durable exposure ACK, acknowledges the modeled monitor
start, verifies admission, then models a radar event and immediate
revocation. The final radar report is deliberately never checkpointed.

The guest signals readiness only after the actual durable exposure ACK
and the unsaved modeled radar transition. The host sends SIGKILL to
the QEMU process, with no guest unmount, synchronization, daemon exit,
or orderly kernel restart. A separate QEMU process boots the same
disk; ext4 journal recovery must preserve the acknowledged exposure
snapshot. Both module lifecycles verify the restored state and actual
RF reservation gates:

- Channel 52: full 1800000 ms NOP from recovery; AP initiation denied.
- Channel 56: original indefinite 60000 ms CAC credit; AP reservation
  succeeds (no physical TX is attempted).
- Channel 60: independently retained 1770001 ms remaining NOP;
  AP initiation denied.
- Channel 64: unchanged usable state; AP initiation still needs CAC.

No qualified UTC clock was present. The clean fixture was independently
retained across the abrupt power cut. Asus qualification completed all
four separate kernel boots, including ext4 recovery and two explicit
crash-history verifications, with the original concurrent daemon and
module-lifetime tests. The matching ARM64 module linked with a maximum
1520-byte probe frame. The test only models RF events; this establishes
the real storage and restart behavior, not physical detector operation.

## Qualified Linux clock evidence (#392)

Two additional independent QEMU boots use the actual daemon's read-only
adjtimex implementation and kernel broker, not an injected clock provider.
The isolated guest sets its own realtime clock to a fixed test epoch and
sets Linux time quality with ADJ_STATUS, ADJ_MAXERROR (2000000 us) and
ADJ_ESTERROR. No host clock is changed; controlled time quality is a
fixture, not evidence that a real NTP source is synchronized.

The seed boot verifies that the unsynchronized clock supplies no bounds,
then qualifies the clock and saves the original modeled CAC and two
independent radar histories with an actual UTC sample. Both bounds must
retain the supplied nonzero error (interval width at least 4000 ms).
The verification boot starts 600 seconds later, initially unsynchronized.
The real Journal::recover retains both original remaining NOPs until
qualified time becomes available. A guest process establishes qualified
time while the original RF authority remains live. Journal::clock and
Owner::reconcile_dfs_clock refine both deadlines, retaining their
independent 30-second separation and unaffected CAC/usable states.
A separate recovery under qualified time checks the actual Load response
path. With that authority still live, the guest steps realtime backward
600 seconds, requalifies the clock and confirms neither established
deadline changes. All transitions use the actual daemon and kernel clock
sample; only RF observations and elapsed offline time are modeled.

Actual Asus qualification: all six independent guest boots passed,
including the clean, abrupt-power-loss and qualified-clock cases.
Both x86_64 and ARM64 modules linked; the ARM64 probe maximum compiler
reported frame remains 1520 bytes. No production RF or host-time changes.
