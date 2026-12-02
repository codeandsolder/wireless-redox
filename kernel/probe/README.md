# Native Kbuild integration probe

This diagnostic module compiles the four existing no_std crates as kernel
objects using the selected kernel's Rust flags and generated core metadata.
It links them and one C layout witness into a single GPL module. No Cargo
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

The adapter requires the owning platform to configure the actual DMA
mask, obtain mapped resource guards, establish a fresh device epoch,
serialize reset and selector changes, and perform real IRQ/work/DMA
quiescence. It does not own platform registration, IRQs, callback joining, actual
hardware DMA fencing, long-lived cross-context ring integration, page
pools, or firmware transport.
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
registered IRQ and flushes the actual delayed work outside all locks.
Flushing rather than cancellation returns queued Arc references through
the Rust work trampoline. The platform must still join poll-only TX,
NAPI, QRTR and other callbacks and actually fence all device DMA before
releasing any mappings. IRQ-domain acquisition and the service callback
implementation are platform obligations. These modules remain subject to
target Kbuild qualification; host CI only qualifies the native gates.
