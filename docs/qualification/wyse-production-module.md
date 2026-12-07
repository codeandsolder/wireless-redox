# Wyse native MT7925 production module

Issue #359: concrete module ownership and firmware-boot entry. The module
is not the diagnostic witness: its PCI probe takes the actual physical
owner, derives the board identity, programs the acknowledged regulatory
policy from #358, and publishes discovery through the shared native family.
There is one family registration, one native notifier and one PCI driver
registration; unregister the PCI driver before releasing the family.
Callbacks retain the device epoch, coalesce recovery work under an IRQ-safe
lock, and seal/join the deferred work before retiring physical ownership.
Firmware assertion and terminal failures cause containment, not fabricated
successful recovery or an unqualified automatic reset.

The initial qualified profile is discovery only. It accepts no mutable
netlink command, has no scan service or operational station admission, and
has no positive RF transmit grant. The country is the observed PL
installation, with unknown indoor/outdoor environment and an explicit
bounded receive-only lease. Board power/SAR evidence and actual
scan/association/data owners remain independent prerequisites. No PCI
bind, firmware boot, or RF test is claimed from a static build.

## Reproduction

Use the original managed make wrapper and fully prepared target kernel
output, with legacy cfg80211/mac80211 disabled:

```sh
scripts/mt7925-production-qualification.sh arm64 KERNEL_OUTPUT SCRATCH MANAGED_KERNEL_MAKE -j8
scripts/mt7925-production-qualification.sh x86_64 KERNEL_OUTPUT SCRATCH MANAGED_KERNEL_MAKE -j8
```

The check builds the real Kbuild entry, checks the ELF architecture,
module name, kernel release, PCI alias, required target kernel exports,
forbidden legacy/wide arithmetic imports, and compiler-reported stack
frames against CONFIG_FRAME_WARN. Scratch is removed even on failure.

The ARM64 prepared 6.18.64 kernel produced the real
wireless_mt7925_native.ko with PCI alias 14c3:7925, no module dependencies,
and vermagic 6.18.64 SMP mod_unload aarch64. The prepared target
.config SHA256 is ee495825e4b8f774ac605744417372ad7278c49098d3791430b859896639ecb7;
Module.symvers SHA256 is 0fd886b3de8143c6f792dbf05ad09d09e22e4f47ad4dc29072275043e4bdce37.
The first link passed modpost but exposed a 2224-byte control-port
enqueue frame (limit 2048). A final stack-gate receipt is required before
publishing this issue. Non-allocatable .stack_sizes metadata produces
modpost warnings; it is retained for measurement.

Exact Wyse x86-64 kernel build remains gated by #353 and
sccache-deduplicated #1089 (managed standalone Rust host executable link
fails with unsupported --emit). The ARM64 build does not establish
x86-64 compatibility or actual hardware boot.

## 7 December stack investigation

Separating shared control-frame qualification and status-credit
construction reduced the measured maximum from 2224 to 2128 bytes.
Separating the subsequent RF gate and scheduler admission did not improve
it further, so those additional annotations were reverted.
The remaining oversized frame is Datapath::enqueue_control, in the
station adapter owned by #360. This issue is checkpointed rather than
published until the 2048-byte stack gate passes. No stack-limit override.

Focused board-policy, behavior_mcu_boot and lifecycle tests: 22 passed.
Three control-port dispatch regressions passed; cfg80211 library Clippy
with warnings denied passed. The native module linked successfully after
the measured stack reduction, including modpost.
