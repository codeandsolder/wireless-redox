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
