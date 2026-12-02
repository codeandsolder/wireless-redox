# Native Kbuild integration probe

These diagnostic modules compile the five existing no_std crates as kernel
objects using the selected kernel's Rust flags and generated core metadata.
The shared wireless probe links the IEEE 802.11, MAC, cfg80211 and ath12k
crates; the independent MT7925 probe links the MT7925 core. Both use common
Linux DMA helpers. No Cargo
userspace target, separate Rust runtime, raw packet pointer, or driver
registration is involved.

Requires a prepared **Rust-enabled** target kernel, its exact compiler and
bindgen, and a complete Module.symvers for final modpost. For example, with
the same toolchain flags used for the kernel build:

```sh
make -C "$KERNEL_SOURCE" O="$KERNEL_OUTPUT" ARCH=arm64 \
    M="$REPO/kernel/probe" MO="$PROBE_OUTPUT" modules
```

Pass the original CROSS_COMPILE, CC, HOSTCC, RUSTC, RUST_LIB_SRC and BINDGEN
arguments used to prepare the target. On the managed fleet these must
retain its compiler-cache wrappers. The output directory must be outside
the repository. The C helper uses the effective <net/mac80211.h> header;
when built inside the OpenWrt wireless package the backports include
paths must be retained. This probe does not provide production driver or
firmware initialization, and must not be loaded on the production router
as part of a host compilation check.

## Target qualification checkpoint

On the Wave 7 patched 6.18.64 kernel, Rust 1.99.1 and bindgen 0.73.2
pass `rustavailable` and `olddefconfig` enables CONFIG_RUST. GCC 14.4
with CONFIG_WERROR exposed packed-member atomic accesses in objpool_slot.
The included isolated preparation patch restores natural alignment: the
four u32 fields already fill the 16 bytes before the flexible pointer
array, and slot allocation supplies pointer alignment. ARM64 assembly
offsets compile successfully after this correction. Apply the patch only
if the target source still has the packed attribute. It does not change
field offsets or suppress compiler diagnostics.

The mixed-object probe is an integration prototype pending actual target
Kbuild, symbol-table/modpost and runtime qualification. Do not treat this
source as a successful module build.

## CE kernel adapter

The diagnostic includes `kernel/adapter/ce.rs` and
`kernel/adapter/streaming.rs` for target-kernel type checking. They supply:

- checked coherent allocation with a prepared/armed ownership transition;
  armed allocations remain retained even after a partially successful
  ring initialization and require a matching group quiescence proof for
  release;
- direct IPQ5332 resource access and verified QCN6432 fixed BAR windows;
- exact backing-region validation, bounded DMA word writes and the
  architecture's DMA write barrier before ring enable;
- exclusive descriptor leases, checked word access, single-copy remote
  pointer loads, ordered UMAC source head writes and full-barrier
  destination tail writes;
- uniquely owned linear skb streaming mappings, with exact unmap extent
  and direction. RX initializes the mapped tailroom, unmaps before CPU
  access and exposes only validated completed bytes.

The owning platform still configures the DMA mask, obtains mapped resource
guards, establishes the boot epoch and serializes reset and selector changes.
The diagnostic never invokes the hardware-facing adapter. Actual target
compilation and link qualification remain pending.

## CE IRQ and refill work

The compile-only modules `kernel/adapter/irq.rs` and
`kernel/adapter/refill.rs` connect the native generation-bound gates to
the target Linux IRQ/workqueue APIs. The IRQ set registers each actual
dedicated GIC line with NO_AUTOEN and preallocates one delayed work item
per line. An IRQ-save raw spinlock serializes the small gate and queue
handoff, not packet work. Continuations keep the line masked; a pending
destination-pointer visibility retry delays one jiffy. The refill retry
uses a single delayed work item per device and the original 50-jiffy
interval. The service must update debt under its ring serialization.
Close prevents new scheduling and rearming; join synchronizes each
registered IRQ and flushes all IRQ, poll-only TX and refill delayed work
outside locks. Flushing returns queued Arc references through the Rust work
trampoline. Poll-only TX continues at one-jiffy intervals while descriptors
remain outstanding; high occupancy or receive-side polling requests can
request immediate service.

## Whole-device HIF service

`kernel/adapter/service.rs` allocates per-pipe locks and scratch batches,
then registers all IRQs masked before transferring initialized owners.
The HIF facade enables the IRQ path, replenishes RX and confirms the
native device handoff. Completion and replenishment operate in batches
of at most 32 entries. Mapping, unmapping and protocol callbacks run
outside ring locks. Partial publication retains the committed prefix;
allocation pressure reports actual refill debt to the retry worker.
Shutdown closes admission, masks, joins and then drains each pipe only
with a matching group DMA fence. Retired coherent allocations remain
owned until the group resource-release phase.

The platform must supply the actual IRQ-domain inventory, hardware DMA
stop/reset fence, protocol handler, firmware transport, and external
NAPI and QRTR callback retirement. These modules remain subject to target
Kbuild qualification; host CI qualifies only the native state machines.

## MT7925 Linux adapter

The independent `wireless_mt7925_probe.o` target links the native MT7925
core and `mt7925_adapter_check.o` using real Kbuild flags. The latter can
also be built on its own with the same make command, replacing `modules`
with `mt7925_adapter_check.o`, to qualify the adapter without depending on
the unrelated ath12k stack or module-entry procedural macro. Shared
MMIO and streaming DMA primitives have no chip-specific dependencies;
the CE and WFDMA geometry adapters sit above them.

The adapter type-checks `kernel/adapter/mt7925.rs`. The latter binds fixed WFDMA
register blocks to an exclusive BAR mapping, allocates and initializes
coherent descriptors, arms them before register publication, and retains
coherent and streaming owners until explicit retirement. Its RX readback
observes DMA-done once and applies the architecture's acquire barrier
before the other descriptor fields. The shared streaming skb allocator
and exact mapping guard are reused for the MT7925 32-bit/14-bit geometry.
The metadata storage belongs to the ring, so it can move into a kernel
worker without self-referential borrows. Device and epoch matching is
required before a coherent allocation can be released.

The diagnostic never invokes the hardware-facing paths. Actual PCI
registration, IRQ/NAPI synchronization, wait queues, firmware request and
live qualification are still required. The compile-only adapter needs a
prepared target kernel; host Cargo CI qualifies the portable core.
