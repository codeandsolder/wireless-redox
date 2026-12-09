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
