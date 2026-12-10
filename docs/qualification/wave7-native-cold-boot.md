# Wave7 diagnostic cold boot (#404)

## Current contract

This is an independent initial-operation milestone. It does not replace
#354 physical DMA retirement, #355 production module composition, #272
production packaging, #362 production bind/recovery or #311 production
encrypted network qualification.

Use the same original native driver, frontend, physical platform, HIF
and firmware owners through #355's explicit
`WIRELESS_REDOX_COLD_BOOT=1` build. The separate module and platform
driver identity is `wireless_ath12k_coldboot_native`. It must retain
every exposed owner, including partial/failed probe, until a separately
verified full-board reset. Suppress bind/unbind attributes; do not
unload, unbind, restart, hot-remove, force reset or enter a new kernel.
Do not treat an unproven physical fence as successful. The normal
production path must retain its independent physical fence requirement.

#272 owns the exact RAM-only OpenWrt diagnostic profile
`acer_wave7_native_coldboot`, distinct package
`kmod-wireless-redox-ath12k-coldboot`, exact policy
`wireless_ath12k_coldboot_native separate` and both RF firmware
manifests. The diagnostic DT bootargs append is:

    root=/dev/ram0 rdinit=/init panic=0 wave7.coldboot=1 clk_ignore_unused ubi.no_autoattach=1

Do not emit/install a production NAND image for this path. Build with
MODULE_UNLOAD, MODULE_FORCE_UNLOAD, KEXEC, KEXEC_CORE, KEXEC_FILE, KEXEC_HANDOVER,
CRASH_DUMP, OF_DYNAMIC, OF_OVERLAY, WATCHDOG, QCOM_WDT, MAGIC_SYSRQ and DEBUG_FS disabled;
PANIC_TIMEOUT=0 and IKCONFIG/IKCONFIG_PROC/MODULES enabled. Disabling
Linux's watchdog interface does not prove a preexisting secure/bootloader
watchdog stopped. #272 owns preinit/startup no-autoprobe and failsafe
policy; #355 owns actual retained lifetime and driver callbacks.

#403 established that actual QSEE PSCI SYSTEM_RESET can select different
reset paths and RESET2 is unsupported. No demonstrated reset-domain
contract covers QCN6432, its firmware-managed PCIe root port, integrated
WCSS and DDR. An ordinary warm reboot, new boot ID, device outage, PSCI
return or UART banner alone cannot authorize release. Require independent
evidence of complete board power loss, including both radio and DDR
supplies, and absence of external backfeed; or independently qualify
the exact whole-board reset contract. Record evidence from the operator
or actual power instrumentation; the harness must never synthesize it.
Before exposing any DMA, ensure the operator can complete full cold
restoration within the lease, including on loss of SSH. No unattended
diagnostic start while that reset/rollback path is unavailable.

## Supervised diagnostic harness

The preparation and observations below never invoke the one-shot startup,
change boot selection, flash, alter firmware, write bootfail, unload,
reboot or power-cycle. Physical actions require a canonical #404 lease.
Do not nest these commands inside hardware-run; the harness invokes
the scheduler operation itself. Only the explicit start command invokes
the image's original one-shot startup. Maintain the lease continuously across
the diagnostic transition and recovery. No other worker may exercise
the device while retained DMA owners are exposed.

First complete #272's actual diagnostic FIT, linked initramfs and
selected-root verification. Use its exact artifacts, not staging files
that were never compared to the emitted image. The pin extractor is
not another package verifier:

```sh
scripts/physical-wireless/wave7-cold-boot.sh prepare \
    "$RAM_FIT" "$VERIFIED_RAM_ROOT" "$LINKED_RAM_ELF" "$FLAT_RAM_KERNEL" \
    "$KERNEL_CONFIG" "$RELEASE" "$OPENWRT_REV" "$WIRELESS_REV" "$OUT/pins"
```

This reuses the #400 note-extraction functions to reproduce the actual
flat kernel from the linked ELF, verify allocated kernel notes at
the original linker symbols, and extract the original module GNU note.
It pins exact FIT hash, source revisions, config bytes, module file,
kernel/module notes and a selected runtime payload manifest (common
boot policy, module closure, all preinit scripts and all original
firmware bytes). The full emitted FIT/initramfs/DTB proof remains #272's
responsibility. Pins are sealed using fixed filenames. Status
`observation-pins` is not production image acceptance or cold-reset
authority.

Take the original stock snapshot under lease before any boot changes:

```sh
scripts/physical-wireless/wave7-cold-boot.sh stock \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stock"
```

Before any boot changes or exposure, establish the durable recovery hold:

```sh
"$CAMPAIGN" hardware-hold "$WORKER" "$LEASE" 'Cold-boot diagnostic; independent power restoration required' Wave7
```

This survives expiry, release or worker replacement. The observation
and diagnostic traffic proof both require the same active hold; the
original hold record is sealed into their evidence. A replacement #404
worker can acquire a recovery lease, but other issues cannot acquire
Wave7 while held. Do not clear the hold merely because the lease expires.
The ordinary exclusive operation lease is still required for every command.

Use the separately qualified external cold-power and RAM boot procedure.
Do not use the stock production auto-probe/watchdog or ordinary warm
reboot workflow. When the verified RAM diagnostic is running but before
the one-shot startup, after the image's offline preflight completes:

The physical operator must remount /sys read-only before observing or
exposing the diagnostic driver (in the actual startup mount namespace).
All sysfs aliases must have read-only VFS and superblock options, with
exactly one complete, unshadowed sysfs at /sys and no debugfs or tracefs
mount anywhere. The observer also calls the exact image's shared mount
admission function. The observer
checks this before and after each observation, including traffic identity.
The shared image admission must enforce the same policy immediately
before the single exposure; observation does not authorize later
remounts. The observer itself makes no mount changes. The exact live DT must also
carry the zero-length /chosen/wireless-redox,coldboot-diagnostic boolean.
Both sealed observations must bind the DT, read-only sysfs and disabled
Linux reboot policy; older receipts lacking those observations cannot
authorize diagnostic traffic.

```sh
scripts/physical-wireless/wave7-cold-boot.sh observe unexposed \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$OUT/stock" none "$OUT/unexposed"
```

The observation requires actual changed boot ID, wired management on the
physical bridge FDB port, RAM root without NAND mount, exact diagnostic
command-line keys (no conflicting duplicates), immutable marker,
running kernel notes, exact decompressed /proc/config.gz, module file
and runtime payload. It checks disabled Linux reboot mechanisms, no
watchdog interface, original completed preflight and no attempted
exposure. It reuses the verified image's actual radio guard and live
firmware guard, including the original DT phandle links and no
autoload/competing-module policy. Both original platform devices and
three original root/UserPD remoteprocs must be unbound/offline.

After independent power/reset admission, the supervising physical
operator invokes #272/#355's original one-shot startup through the
scheduler. Supply the actual external cold-power evidence file, including
the verified restoration path. The file is preserved verbatim; its
presence is not itself proof of a physical reset. The harness rechecks
the sealed unexposed receipt and same live boot immediately before
calling the shared startup helper, records the raw output, return code
and external evidence, and seals the result. Do not retry if exposure
fails; retained resources may already be visible to hardware. Failure
leaves the receipt incomplete and the original recovery hold active.

```sh
scripts/physical-wireless/wave7-cold-boot.sh start \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$OUT/stock" \
    "$OUT/unexposed" "$INITIAL_POWER_EVIDENCE" "$OUT/start"
```

Only a sealed successful start receipt authorizes a running observation.
Collect the same original boot and artifact identity:

```sh
scripts/physical-wireless/wave7-cold-boot.sh observe running \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$OUT/stock" "$OUT/start" "$OUT/running"
```

Requires the exact one-shot attempt directory, same boot and sealed pins,
both original platform devices bound to the exact diagnostic module
and driver, no bind/unbind attributes, both distinct physical wiphys,
three running original remoteprocs, actual iw observations and exact
loaded module GNU note. The payload and RF guards use the original
shared implementation. Neither observation can write a production
`native-verified` or cycle/retirement status. Failed receipts remain
incomplete. Observation seals bind exact captured outputs and inputs, including
the successful start receipt's seal for the running phase.

The diagnostic AP proof uses #402's existing original AP/traffic
identity logic and the shared negotiated-security, peer, route and
counter measurements. The original boot and sealed pins must match the
completed running observation; the diagnostic runtime observation is
repeated before and after the traffic. Acquire Wave7 and Wyse together
and invoke the entire measurement inside one hardware-run (unlike the
stock/boot observer commands above):

```sh
"$CAMPAIGN" hardware-run "$WORKER" "$LEASE" \
    scripts/physical-wireless/wave7-native-proof.sh coldboot-run \
    "$OUT/traffic" "$LEASE" "$OUT/pins" "$OUT/running" none \
    "$AP_IF" "$STA_IF" "$BSSID" "$FREQ_MHZ" "$WIDTH_MHZ" SAE CCMP CCMP yes \
    "$STA_IP" "$SERVER_IF" "$SERVER_IP" 30 1 3 "$PORT"
```

The mode requires issue #404 and both devices. A production lease cannot
emit a diagnostic proof, and a diagnostic lease cannot emit a production
proof. Use actual expected security and authorized channel/width, not
example values as RF permission. The stock peer argument `none` makes
no claim about the station driver. Every direction's actual iw AP sample
must match the original physical parent, ifindex, WDEV and wiphy.
Outer receipt directory starts with wave7-coldboot-run and status is
`diagnostic-measured` (or `diagnostic-checked` for coldboot-check).
No production `measured` or `native-verified` receipt is created by
this outer path. The ordinary inner measurement remains reusable evidence
but cannot by itself authorize #311/#246. Native encrypted association
and sustained bidirectional traffic are still required; no physical
positive run yet. The diagnostic does not establish production recovery.

Restore by the independently witnessed whole-board cold power procedure,
not ordinary software reboot. Verify the original stock contents and
physical management/AP, with a boot ID different from both the original
stock and the diagnostic:

```sh
scripts/physical-wireless/wave7-cold-boot.sh restored \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stock" "$OUT/unexposed" \
    "$RESTORE_POWER_EVIDENCE" "$OUT/restored"
# Only after independent power-loss evidence AND successful stock verification:
"$CAMPAIGN" hardware-unhold "$WORKER" "$LEASE" "Cold-power witness and restored stock: $OUT/restored/restoration.sha256" Wave7
"$CAMPAIGN" hardware-release "$WORKER" "$LEASE"
```

This reuses the exact #400 stock restoration comparison inside the
`stock/` subreceipt. The outer `diagnostic-restored` receipt seals the
external restoration power evidence, both boot identities, original
stock and diagnostic receipt hashes and original active recovery hold.
It does not itself clear that hold. If no diagnostic boot was observed,
use `none` only for that missing observation; it is not evidence that
no DMA was exposed. Stock identity equality does not by itself prove
supply loss. The physical operator must independently verify the
external evidence before clearing the hold.

## Implementation and evidence, 2026-12-10

The observer and explicit one-shot start transaction are implemented; candidate-specific positive observations,
actual diagnostic image/startup and independently witnessed cold power
transition remain outstanding. #355 and #272 are implementing those
candidate pieces. No native driver was loaded and no radio configuration,
boot or firmware was changed by this checkpoint.

Real read-only stock negative under lease.HRZ9TqwV, 13:15 Warsaw:
original boot b916552d-0815-4b7b-b39b-0a49020f2117; kernel 6.18.64,
wired lan, original two-link AP and stock ath12k bound on both physical
nodes. The actual three remoteproc DT nodes were
/soc@0/remoteproc@d100000, /remoteproc-pd1, /remoteproc-pd2, with
expected root/AHB/PCIe compatible strings. The actual BusyBox ash
remote observer rejected the bound stock radio as unexposed. The stock
snapshot completed, and the lease was released immediately.

Evidence under
`/home/jan/build/wireless-redox/quality/issue-campaign-20261205/build/wr-coldboot-coordinator-1210/stock-negative.3smbsaoq`:
topology.txt SHA256 f7e346dc6018d6ed8e52cc0256b37d6fe2a2c3de11603c156b4d37bf530512d3,
negative.stderr e25cdef9fd02210fc3ced6bf9bb3dfa48689749a870f6989519dfd5daf52daa3,
stock/stock.txt ce32865d8b3f401ab9ca63af7c2e6f7391eb55b11a751370d732b45e6e243f13.

Actual generic ELF note extraction tested against the existing rebuilt
production normal ARM64 kernel and actual cmac.ko; these are not a
diagnostic image. All original input hashes were unchanged. The actual
84-byte allocated kernel note SHA256 is
e7be6e14d70eddc6e0e9a417f0222867fbb9f107212b9a89eba658af218b5dfd;
36-byte module note
dcf053b02b4a42a1a512dac42c4297001f4a5c1e700706a9d65ba70163d584fc.
Existing stripped-note negative tests pass on the same inputs.
Evidence actual-note-test.Q72bIWt8 in the same worker build directory.

Hosted checks pass: actual config policy rejects enabled unload,
watchdog, crash/reboot, dynamic OF and missing config access; command
line rejects conflicting and missing diagnostic keys; sealed payload
tampering, changed physical module/wiphy owner, exposed unbind,
incorrect remoteproc state and unrelated UserPD topology are rejected.
Existing Wave7 smoke, Wave7 native identity and Wyse native identity
self-tests pass; full ShellCheck passes. These are harness fixtures,
not positive diagnostic hardware acceptance.

The diagnostic traffic join subsequently passed its sealed running
receipt negative cases (production status, unexposed phase, modified
payload), both directions of lease-class rejection, the existing
Wave7/Wyse owner fixtures and shared actual bidirectional loopback
lifecycle/security/counter tests. The same shared measurement is used;
no separate throughput engine or synthetic production boot receipt.
