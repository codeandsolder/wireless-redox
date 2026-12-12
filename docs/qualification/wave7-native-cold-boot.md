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

Artifact preparation and observations never invoke the one-shot startup,
change boot selection, flash, alter firmware, write bootfail, unload,
reboot or power-cycle. Only the explicitly named NAND stage, arm and
cleanup commands below perform the separately authorized flash operations. Physical actions require a canonical #404 lease.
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
    "$OUT/unexposed" "$INITIAL_POWER_EVIDENCE" "$OBSERVATION_SECONDS" "$OUT/start"
```

Choose the observation budget explicitly from the actual startup
protocol bounds and available lease. It bounds only the host SSH
observation, not the radio's physical ownership or module insertion.
For the first trial, the outer 100-second command limit expired while
the second platform probe was still executing; the remote process
continued, so that expiry did not cancel the insertion. Keep the
external command execution budget above the start and independent
diagnostic observation budgets combined, with setup/sealing margin.
For example, 180 seconds for each observation fits a 600-second
outer execution limit. This is not a radio protocol timeout.

The harness seals the start output, exit code and requested observation
budget even when its own observation times out. On any incomplete
start, it automatically attempts a second, read-only diagnostic
collection using the original unexposed receipt and same persistent
hold. It captures the actual kernel log, module and original platform
driver inventory, remoteproc states, attempt marker, process list and
available module insertion waiter stacks. It independently verifies
the same boot, kernel note, module, config and payload, and seals
the capture even on transport failure. It does not require successful
startup or attempt any second insertion. If an external supervisor
interrupts the harness itself, collect the same evidence separately:

```sh
scripts/physical-wireless/wave7-cold-boot.sh diagnose \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$OUT/stock" \
    "$OUT/unexposed" "$OBSERVATION_SECONDS" "$OUT/failure-diagnostic"
```

During the one-shot insertion, the same leased SSH session also
streams the live OpenWrt logd records into the sealed start.stderr.
The logread follow subscription must first deliver a real initial
record (bounded by a five-second device-side handshake) before the
single insertion is permitted. The successful start receipt requires
the live-log readiness marker before ABOUT_TO_MODPROBE. The follower
and relay are read-only; only these children are stopped on normal
completion, with already-streamed records retained if a hard lockup
later prevents SSH diagnostics. This is best-effort streaming of
emitted records, not a guarantee of receiving the final panic record.
Offline fixtures exercise subscription failure before insertion,
successful and failed insertion with live records, and reader cleanup.

A completed diagnostic capture is not a successful start, physical
retirement receipt, or permission to release the hold. Preserve the
original attempt and recover through a whole-board cold cycle.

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

## UART-free network boot and stock fallback investigation

The operator can provide independently witnessed physical cold power
cycling. UART is not inherently required if the original U-Boot network
boot and NAND fallback are qualified. No persistent environment change
or power transition has yet been performed. The exact negative
missing-file trial must precede any positive diagnostic boot.

### Exact live bootloader and environment

Read-only capture under scheduler lease.5ieoTIoD, stock boot
b916552d-0815-4b7b-b39b-0a49020f2117:

- Both APPSBL copies (mtd14 and mtd15) SHA256
  dd53893371e7641296a2dc4868ac32074687d4be614835f08691b8be076cc937.
- Both bootconfig copies SHA256
  021ebe92d0e77855b14f11952f3a15e587e66da5e3ba7e41c4b75ba2f1b0024e.
- mtd13 is 512 KiB, erase size 128 KiB, exact fw_env.config
  `/dev/mtd13 0x0 0x40000 0x20000 0x2`.
- Complete raw environment SHA256
  72d3b3741cfc1b6fa9615f2806840a196acf108046cb202187b68ff862ec9641.
  First 256 KiB stores little-endian IEEE CRC32 0x9bf91ecd over
  bytes [4,0x40000); remaining 256 KiB all FF. Zero bad blocks and ECC
  failures, seven corrected bits. All 22 decoded variables match
  fw_printenv. This is a **single-copy** environment, not an atomic
  redundant update.
- Original bootcmd=bootipq, bootfail=0, ipaddr=192.168.10.10,
  serverip=192.168.10.1, netmask=255.255.255.0,
  fdt_high=0x48500000. Preserve all unrelated variables exactly.
- The coordinator matched live APPSBL to the archived exact image:
  default env at 0x4a497280 contains bootcmd=bootipq, and the warning
  path FUN_4a4614ac imports defaults. Recovered command descriptors:
  setenv 0x4a4a8b00, tftpboot 0x4a4a8ba0, bootm 0x4a4a8678,
  bootipq 0x4a4a8664. Hush reserved-word table at 0x4a4a3790.
  FUN_4a4911cc implements netretry=no -> no restart;
  FUN_4a49115c uses tftptimeout and tftptimeoutcountmax (minimum
  timeout 1000 ms); FUN_4a457b68 only automatically boots for
  autostart=yes. Exact-image evidence on Acer:
  /home/jan/analysis/wave7-uboot-network-20261210.
  FUN_4a456eb0 recognizes && (connector 2) and semicolon (connector
  1); FUN_4a4569d0 implements short-circuit behavior. FUN_4a456940
  copies the running command to allocated storage, allowing its own
  bootcmd variable to be restored in RAM. FUN_4a453238 increments
  bootfail and dispatches the normal env save before bootipq.
  The default recovery path is static evidence, not proof of an
  atomic write or a successful physical boot following CRC failure.

### Offline and read-only harness

`wave7-bootenv.sh capture` takes the exact current bootloader/env
identity, checks the live partition layout and NAND health, binds raw
bytes to the device hash and the complete printed variable set, and
requires a stable boot and unchanged partition hashes throughout.
Use a fresh capture under #404 lease before arming:

```sh
scripts/physical-wireless/wave7-bootenv.sh capture \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/original-env"
scripts/physical-wireless/wave7-bootenv.sh network-plan \
    "$OUT/original-env/appsblenv.bin" "$OUT/original-env/fw_printenv.txt" \
    "$ACTIVE_PORT" "$OUT/network-plan"
```

Choose ACTIVE_PORT from verified physical cable attachment (0 = switch,
1 = direct QCA8081); it is restored or deleted before stock fallback.

The plan seals the original raw bytes, exact original and candidate
variable sets, trial and inverse fw_setenv batch scripts. The network
plan changes only bootcmd persistently. It conditionally applies
volatile network settings and a single bounded TFTP attempt, calls
bootm only on TFTP success, restores the original volatile values
(including transfer bookkeeping), and reaches bootipq if the setup,
TFTP, or bootm returns. Direct host link: Asus enp4s0f4u2u4 at
192.168.76.2/24, Wave7 192.168.76.1. Dedicated TFTP root:
 /home/jan/firmware/wave7/tftp/coldboot-404; exact requested file
wave7-native-coldboot-404.itb. No diagnostic file has been staged.
Do not persist global network settings or explicitly save volatile
changes. The exact Hush command-list lifetime and original bootfail
save dispatch have been recovered. Before calling bootipq, restore
bootcmd=bootipq in RAM along with all original network variables.
The physical negative control must prove automatic persistence of
the original complete environment. If bootm transfers control,
bootcmd remains armed for later cold restoration with TFTP disabled.

Hosted behavior tests cover setup failure, missing file, returning
bootm, successful transfer, original variable restoration and invalid
environment CRC/geometry/duplicates, unexpected variables and modified
plan receipts. The actual Wave7 fw_setenv/printenv binaries were
tested under lease.RdabPShk using a regular-file copy and explicit
alternate config and lock (not /dev/mtd13). Both trial and inverse
scripts matched complete CRC-qualified variable sets. The regular-file
backend truncates to 256 KiB; the known erased half was appended
**only to simulated partition fixtures** for the offline parser.
The actual NAND environment before and after the fixture was byte-
identical to the original capture. The fixture proves userspace batch
semantics, not actual NAND write atomicity or U-Boot execution.
Both leases were released. Detailed binary evidence is in the
worker build directory bootloader-readonly.

### Physical negative control (pending)

Coordinate exact command-list short-circuit semantics and explicit
operator handoff with the coordinator. Do not interrupt #354's current
hardware lease. Once the device is available, take a fresh stock and
environment snapshot, establish the persistent #404 recovery hold and
verify the complete trial plan. A root TFTP-only server on the dedicated
wired address must serve the **empty** root, with no DNS or DHCP
service and no diagnostic file. Capture actual U-Boot ARP/RRQ and
missing-file error on the direct interface. Confirm root and packet
capture readiness before any environment write.

Only under the supervised handoff, apply the exact sealed
trial.setenv using the actual stock fw_setenv batch tool, capture and
verify all resulting variables and CRC against the trial plan before
requesting physical power. No writes by the offline harness. Do not
power-cycle mid-write. If the readback fails, restore while original
stock SSH is still available; do not proceed. The original bootcmd
must be the only persistent delta.

After the independent cold power cycle, require the missing-file
packet trace, a changed stock boot ID, original stock identity and
bootfail=0. Capture the full environment again and verify the
original complete variable set. A still-armed bootcmd means the
automatic fallback has not qualified; restore the original bootcmd
using the sealed inverse batch script from working stock, read back
and investigate rather than crediting the negative control.
The trial check is performed before power; the restored check after:

```sh
scripts/physical-wireless/wave7-bootenv.sh verify trial \
    "$AFTER_ARM/appsblenv.bin" "$AFTER_ARM/fw_printenv.txt" "$OUT/network-plan"
scripts/physical-wireless/wave7-bootenv.sh verify restored \
    "$AFTER_RESTORE/appsblenv.bin" "$AFTER_RESTORE/fw_printenv.txt" "$OUT/network-plan"
```

Stop the temporary server/capture. Record the arm and restored
observation timestamps as absolute ISO-8601 values. Verify the closed
capture independently:

```sh
scripts/physical-wireless/wave7-bootenv.sh negative-trace \
    "$OUT/network.pcapng" "$OUT/armed-at" "$OUT/restored-at" \
    "$OUT/network-plan" >"$OUT/negative-trace.txt"
```

The packet check requires an RRQ for the exact missing filename from
an original board Ethernet identity to the dedicated host's UDP/69,
and a subsequent file-not-found response to the same client MAC and
UDP port. It rejects unrelated requests/replies, data transfers,
truncated frames and incomplete exchanges. It seals capture and plan
hashes and the time interval. No packet proof implies stock restoration:
the independently witnessed cold cycle, changed boot ID, original stock
identity, and restored environment are all still required. Clear the
recovery hold only with the actual external power and stock restoration
evidence. A boot
without the observed TFTP request/error does not establish this
network fallback. If any unexpected env side effects occur, preserve
the capture and determine their source before proceeding. No native
DMA is exposed during the negative control.

### Positive diagnostic FIT memory gate

Before serving any exact emitted #272 artifact, independently verify
the actual FIT, linked flat ARM64 Image, root, DT and config through
#272's complete verifier; then run:

```sh
scripts/physical-wireless/wave7-bootenv.sh fit-layout "$RAM_FIT" "$FLAT_RAM_KERNEL"
```

The layout gate checks exact default FIT kernel/DT references, ARM64
kernel type and load/entry 0x41000000, ARM64 Image magic and header
image_size. Both actual flat byte extent and declared in-memory extent
must end at or below 0x44000000 (48 MiB from load); the complete FIT
at 0x44000000 must end below 0x48400000 (strictly less than 68 MiB).
This leaves margin below fdt_high and the observed reserved range.
The same layout gate runs automatically during diagnostic `prepare`;
its output is sealed with the observation pins, with exact FIT and
flat kernel hashes correlated. A prepared receipt cannot omit or
substitute that layout result.
Do not move addresses or bypass the gate if the actual diagnostic
image exceeds the window: qualify a new staging range against exact
bootloader and physical memory evidence. A missing-file negative
control has no payload extent and does not qualify positive loading.
After any native exposure, disable the diagnostic TFTP path before
independently witnessed whole-board cold restoration. Never warm boot
from retained DMA ownership.

### 2026-12-10 physical stock fallback and exact Ethernet selector

The first cold missing-file trial restored stock with changed boot ID
b916552d-0815-4b7b-b39b-0a49020f2117 -> 9d44b760-9399-4181-959f-5fc3b7a3cc37.
The full 512 KiB original environment was restored byte-for-byte, SHA256
72d3b3741cfc1b6fa9615f2806840a196acf108046cb202187b68ff862ec9641.
The packet trace (SHA256
3d56b81eb12839bd90ffaa5f66f381cba70a3b70a12e861af4ef4bec27436ba1)
contained 667 frames, zero capture drops and zero TFTP requests.
Stock recovery is physically proven; TFTP is not.

Exact APPSBL SHA256 dd53893371e7641296a2dc4868ac32074687d4be614835f08691b8be076cc937
matches both live copies. Its gzip member at file offset 0x699d0
decodes five FDTs (27344 bytes, SHA256
34afeab63f484863137cf452b831b402eda7c9d28c8b9b24ec1438c08b347f25).
At 0x4a489904 the selector reads SMEM board identity via 0x4a450da4,
then translates it via 0x4a455170. The explicit mapping
0x08060007 -> 0x08060004 selects the mi04.1 FDT at decoded offset
0x2dc0 (SHA256 30034b22c247c1a6d5c39fe1cef680cd74802543e91655a7fb6c2126c7aa89fa).
Its two PHYs match the Linux board descriptions:

| U-Boot active_port | MDIO | PHY type | Connection |
| --- | --- | --- | --- |
| 0 | 0x1d | 8 | RTL8367S switch |
| 1 | 0x18 | 2 | QCA8081 direct port |

FUN_4a47259c registers one eth0; its Thumb init callback 0x4a4716e5
reads active_port at 0x4a471714, accepts 0/1 and uses -1 when absent.
At 0x4a471762-0x4a471772 it disables the nonselected PHY.
ethact/ethprime are not physical selectors. Verify actual cable via
stock bridge FDB before selecting a port. The next negative control
explicitly selects that port in volatile environment only, preserving
the proven stock fallback; it must still demonstrate the RRQ and
missing-file reply. Static port mapping does not prove carrier.

Evidence: Asus /home/jan/analysis/wave7-uboot-port-404-20261210.
Physical trial: coordinator-negative-1519 under the original worker
build directory. The #272 exact FIT passed offline admission, SHA256
292f92dfc58cb78456608a2a9eadc69ad0050e52e20c2f90f8c17b98da7cd267,
17367040 bytes; load/entry 0x41000000, kernel end 0x42af0000.
Coordinator sealed observation pins at coordinator-fit-pins-1551.
Do not serve this artifact until the independent negative network
control succeeds.

### Qualified UART-free NAND staging and recovery (2026-12-10)

Explicit volatile active_port=1 (direct 2.5G PHY) and active_port=0
(switch game port, 1G link) negative trials both restored the original
environment and stock AP, but neither captured any TFTP request.
Consequently the network negative-control requirement remains unmet
and the following independently qualified NAND path replaces TFTP
for this board. It does not claim that bootloader Ethernet works.

The owner authorized temporary writes to the otherwise unused acerdata
partition. The exact live partition, not just its historical backup,
was verified before the first write:

- mtd26, acerdata, physical offset 0x10340000, 265027584 bytes,
  131072-byte eraseblocks, 2048-byte NAND pages.
- Neither UBI nor any mounted filesystem owns mtd26. Both original
  OS slots and the bootloader partitions remain outside the staging
  area. The complete partition read matched the all-erased factory
  backup SHA256
  258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6.
- Zero bad blocks and uncorrectable ECC errors. Recheck the live
  geometry, ownership, boot environment and complete erased hash
  under an exclusive lease before each new staging operation.

The actual admitted FIT was 17367040 bytes (133 eraseblocks), SHA256
292f92dfc58cb78456608a2a9eadc69ad0050e52e20c2f90f8c17b98da7cd267.
Use the sealed observation pins from the complete package/DT/FIT
verifier, and generate a new plan for each artifact:

```sh
scripts/physical-wireless/wave7-bootenv.sh nand-plan \
    "$ORIGINAL/appsblenv.bin" "$ORIGINAL/fw_printenv.txt" \
    "$RAM_FIT" "$PINS" "$OUT/nand-plan"
```

The plan seals the original/trial environment, artifact hash, exact
length, CRC32, bounded erase count and expected complete staged
partition hash (FIT followed by the erased tail). The original
APPSBL's registered commands and exact handlers were recovered:
nand 0x4a45e225, saveenv 0x4a460abd, crc32 0x4a45c029,
itest 0x4a45bc81. The CRC writer at 0x4a48e6b0 stores network
byte order; itest.l reads a native little-endian word. The
generated command restores and persists bootcmd=bootipq **before**
reading the exact FIT and checksumming it. A sentinel preinitializes
the checksum output word to the complement of the expected value.
Failure of any step prevents bootm; a returning bootm falls back
to stock. The first successful boot physically exercises this path.

With an issue-owned persistent recovery hold already in place,
the exact verified image was streamed into a temporary RAM file,
hash-checked there, and written to the still-erased acerdata using
stock mtd -n write (no prior erase, offset zero). The entire staged
partition SHA256 matched
6f8b49abf35fbadd9442e5cafd311d701fb9e9cd125b3be48b57fa7aea0eea6d.
Only after readback and health verification was the planned
environment applied and captured. Never use mtd erase on the
whole partition or modify either OS slot.

The operator cold-cycled the board; new diagnostic boot
f1be93f2-f8b3-43d3-9bb3-e5f8d8d9c258 was reachable on the direct
2.5G port. The exact linked kernel note, module, config, payload,
DT and preflight marker passed runtime checks. The immutable
diagnostic image did not initially enforce the full live policy:
default OpenWrt sysctl set panic=3 and sysfs remained writable.
Before any radio exposure, all three processors were independently
confirmed offline and the operator-supervised coordinator set
/proc/sys/kernel/panic to 0 and remounted sysfs read-only. Full
unexposed admission then passed. This is a runtime correction of a
packaging defect, not qualification of automatic enforcement; #272
must fix the image for future boots.

The first one-shot module insertion reached both original platform
probes, which returned -ETIMEDOUT at uptime 381.915893 and 443.355842.
The module remained Live, no wiphy appeared and all three remote
processors remained offline. No retry or warm reboot was performed.
The exact source b422395b requests optional firmware-2.bin via
firmware_request_nowarn, while both admitted firmware directories
lack that file and the exact kernel enables forced userspace firmware
fallback. Its 60-second timeout is consistent with the physical
failures. #355 owns direct firmware loading and stage-specific
diagnostics; physical confirmation still requires a new admitted
artifact and independent cold boot.

The second operator cold cycle booted stock
8f9239ba-03c9-42f5-bebc-9d798beebadd. Exact stock AP identity,
original strict SSH host key and complete 512 KiB APPSBLENV hash
matched the pretrial state. The original bootcmd was restored
automatically, without another env write from Linux. The temporary
staging area was cleaned with the existing target ARM64 flash_erase
tool, exact offset zero and count 133, after revalidating the staged
partition and stock identity. The entire partition returned to its
original erased hash; zero bad blocks or uncorrectable ECC errors,
one corrected bit on final readback. The transient diagnostic SSH
key was removed from the dedicated trust file and strict stock
SSH was verified again. Only then was the hold cleared and the
hardware lease released.

Evidence directory on Asus:
`/home/jan/build/wireless-redox/quality/issue-campaign-20261205/build/wr-coldboot-coordinator-1708/nand-stage-1739`.
Sealed original/staged hashes, NAND plan, armed and restored env,
operator witnesses, corrected unexposed receipt, native dmesg and
state, restoration receipt and cleanup receipt are retained there.
The physical result is recorded in #404
(https://github.com/codeandsolder/wireless-redox/issues/404#issuecomment-7594131013).
The UART-free boot and stock recovery are qualified; native startup
and physical radio traffic are not.

### Reusable NAND staging, arming and cleanup

The physically proven operations above are now integrated into the
existing supervised harness. These are explicit mutations, not
observations. The operator must first establish the canonical #404
lease and issue-owned persistent recovery hold and authorize the
temporary use of the original erased acerdata staging region.

After #272 admits the new candidate and the diagnostic prepare
receipt is sealed, retain the exact ARM64 flash_erase binary used in
the successful physical recovery (SHA256
3960efd691a0018558874a9bd45babc8ab6bbad47374a889a010326a4e152e28).
The staging receipt keeps a small sealed copy of this essential
recovery tool so a later build cleanup cannot remove the recovery path.

A separate read-only readiness observation can be taken before the
operator is available, without creating a persistent recovery hold:

```sh
scripts/physical-wireless/wave7-cold-boot.sh nand-preflight \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$RAM_FIT" \
    "$FLASH_ERASE" "$OUT/preflight"
```

This shares the stock, bootloader capture, exact FIT plan and remote
NAND guard with staging, but exits after the complete original erased
partition hash and final health check. It requires the canonical #404
lease and produces only `nand-preflight` and `preflight.sha256` evidence,
not a staged receipt or mutation authorization. It never writes NAND,
changes the environment, creates a hold, reboots or exposes DMA. A later
stage must independently repeat all fresh checks under the recovery hold.
The arm readback and preflight share strict read-only result validation,
including rejection of early completion and any mutation marker.

```sh
scripts/physical-wireless/wave7-cold-boot.sh nand-stage \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$RAM_FIT" \
    "$FLASH_ERASE" "$OUT/stage"
scripts/physical-wireless/wave7-cold-boot.sh nand-arm \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stage" "$OUT/arm"
```

Stage creates a fresh exact stock snapshot, complete bootloader
capture and new sealed NAND plan before any write. The full partition
must match its original erased hash, with the original boot and env,
exact geometry, unique acerdata MTD name, no UBI attachment/mount,
and no bad blocks or uncorrectable ECC errors. It writes the exact
hash-checked FIT with stock mtd -n and independently reads the entire
partition back. A successful stage is not armed. Arm repeats the
same stock and staged partition admission, writes only the exact
planned environment and independently captures and verifies the
complete raw environment before writing the armed timestamp. Neither
command reboots the board. Only a complete nand-armed receipt permits
requesting the operator's physical cold cycle. If a transport or outer
supervisor interruption occurred after the arm mutation marker, do not
write the same environment again. Use the independent read-only path:

```sh
scripts/physical-wireless/wave7-cold-boot.sh nand-arm-verify \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stage" "$OUT/arm" "$OUT/arm-verified"
```

This requires the complete sealed original stage and the exact prewrite
staged partition hash preceding one mutation marker in the interrupted
arm. It verifies the original stock boot, captures and fully decodes the
actual trial environment, hashes the complete staged partition, and
rechecks that the raw environment and boot are unchanged. Neither the
environment nor NAND is written. Its distinct nand-arm-verified status
and arm-verification.sha256 receipt qualify the same next cold-cycle
decision without reconstructing a successful mutation receipt. Tests
exercise the actual remote program, wrong raw environment, wrong staged
image, ambiguous/early/duplicate mutation markers, and the original
historical second-trial interrupted arm receipt offline.

Use the stage's stock snapshot for the existing observation and
one-shot start transaction. If a separate diagnostic SSH key is
needed, retain the original stock trust file, pin the observed
diagnostic key only for this held physical board, and restore the
original trust after recovery. Obtain the actual external whole-board
cold-power witness before exposure and before restoration.

```sh
scripts/physical-wireless/wave7-cold-boot.sh restored \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stage/stock" \
    "$OUT/unexposed" "$RESTORATION_POWER_EVIDENCE" "$OUT/restored"
scripts/physical-wireless/wave7-cold-boot.sh nand-cleanup \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stage" "$OUT/restored" \
    "$OUT/cleanup"
```

Cleanup requires the exact cold-restored stock receipt, same
persistent hold, new stock boot ID, original raw environment,
geometry and stored erase tool. It erases only the original bounded
staging blocks and verifies the entire erased partition. An already
erased partition is verified without another erase; interrupted
staging or erasure may resume only with the original sealed admission
and observed erased preimage before mutation, plus the independently
verified erased tail beyond the original staging region. An altered
tail, changed environment, unqualified tool, or missing evidence
leaves the hold intact. A corrected ECC bit is recorded rather than
treated as a reason to repeat an erase; uncorrectable errors and bad
blocks fail. The cleanup receipt does not itself clear the hold.
Before releasing the hold, independently verify the full nested
restoration chain against the active hold:

```sh
scripts/physical-wireless/wave7-cold-boot.sh nand-release-check \
    "$LEASE" "$OUT/stage" "$OUT/restored" "$OUT/cleanup"
```

The check is offline: it verifies the stage admission and preimage,
cold stock identity, original raw environment and its nested capture
seal, exact restoration binding, the qualified erase tool, and the
ordered NAND preimage/mutation/postimage/completion evidence with
zero bad blocks and uncorrectable ECC errors. It neither contacts the
board nor clears the hold. The original live cleanup also performs
the same chain validation before emitting nand-restored. Restore
the original stock SSH trust and verify it independently before the
operator clears the hold. The actual second-trial cleanup receipt
passed the new offline verifier; altered operation output, altered
raw environment, a different restoration digest even with a recomputed
outer seal, and uncorrectable ECC evidence even with recomputed seals
were all rejected. No hardware was touched in these tests.

All three operations have been exercised through the actual shell
program against ordinary-file simulated NAND, including SSH command
quoting, exact pre/post hash, wrong boot/geometry, attached or mounted
partition, changed tail/input, repeated stage, refusal to erase an
armed target, resumed partial erase and already-erased recovery.
The historical actual FIT/environment independently regenerated the
same original boot command and complete staged hash and passed the
new receipt admission. These fixtures qualify the harness logic,
not a second physical trial. The new reusable commands must still
be exercised on the next admitted diagnostic image.

For the corrected automatic boot-policy image, the diagnostic payload
manifest also binds the exact non-symlink 99-wave7-coldboot.conf bytes
(kernel.panic=0) and the literal relative S99wave7-firstboot-failsafe
enablement link. New preparation rejects the earlier uncorrected image;
its historical receipts remain preserved. Live read-only admission still
requires panic=0 and every sysfs mount read-only independently of those
file identities. Missing, changed, substituted or differently targeted
policy entries fail the manifest fixture.

The actual stock board's read-only NAND admission was independently
exercised again on 2026-12-10, using the reusable remote program's
unmodified guard, complete partition read and health functions over
the same leased SSH shell transport. Stock snapshot and complete
bootloader capture passed; the full erased acerdata hash matched,
with zero bad blocks, zero uncorrectable ECC errors and one corrected
bit. No flash or environment mutation occurred. The lease was
released. Evidence on Asus:
`/home/jan/build/wireless-redox/quality/issue-campaign-20261205/build/wr-coldboot-coordinator-2015/stock-guard-2027`
(sealed guard.stdout, guard.stderr and executed read-only program).
This qualifies the actual stock admission/transport, not the yet
unexercised reusable write or cleanup operation.

### Second corrected diagnostic artifact (2026-12-10)

The direct-loader correction a7ec8b6f and OpenWrt automatic policy
f3b470d063 are linked into a separately admitted FIT (17367040 bytes,
SHA256 70b9ca4b9873991ebf7fa6f0692e9de7a69e58d427a02044acded27bc6964424).
The signed package, complete independent root replay and embedded
initramfs/DT/ABI verification passed with the published read-only
host regulatory verifier 96743e13a10f605c44cd55fd268c939a763976a0.
The image source remains unchanged. Exact observation pins and
physical handoff are under the coordinator admission
wave7-coldboot-direct-20261210. Original artifact hashes are intact.

The reusable NAND stage was physically exercised on the original
stock boot 8f9239ba-03c9-42f5-bebc-9d798beebadd. Exact erased
preimage, original environment and partition geometry passed;
full staged partition hash
c539d5faced4b77346d73c37fd797c6f0093684c22e586b982ee12842e549425
matched the new plan. Zero bad blocks and uncorrectable ECC,
one corrected bit. The combined 240-second external command
budget expired during the subsequent arm's final partition
readback, after the mutation marker. Do not retry the arm:
the independent complete environment capture verified the
exact planned trial and the original boot identity. Complete
the separate read-only partition check and seal its recovery
receipt before permitting the operator cold cycle. Use
separate adequately bounded stage and arm executions next
time; the whole partition reads dominate their wall time.

### Second corrected trial result and restoration

The independently read-back arm and sealed staged NAND were correct.
The 2026-12-10 second diagnostic cold boot (boot ID
6ccd69b6-c7a5-482b-b24f-a17fb1cc99d7) reached wired management and
loaded the original module. All three remote processors reached
running, unlike the first attempt. The IRQ-context QRTR callback
warned at __local_bh_enable_ip; device 1 then failed first HTC
control ticket serial 1 (HTT service CONNECT response timeout).
There were no successful native wiphys or associated data. The
software publication alone does not establish CE consumption.

The operator cold-restored stock (boot
bc721f2a-fe3c-4afa-a074-4ab57ecacc0c) with the observed LEDs
extinguished plus five seconds, retaining the wired management
cable. The reusable cleanup verified the byte-identical original
raw boot environment, original MLO links, automatic bootfail=0
and entire erased acerdata partition SHA256
258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6.
Zero bad blocks/uncorrectable ECC; final readback corrected_bits=5.
Original SSH trust restored, receipt seal verified, recovery hold
cleared and lease released. Evidence under
build/wr-coldboot-coordinator-2231/direct-nand-2240
in the campaign state. No new exposure until #355's corrected
startup candidate and #272's exact FIT admission.

### Boot-bound interrupt evidence for the next trial

The one-shot harness now records raw /proc/interrupts and
/proc/softirqs, bracketed by monotonic uptime and exact boot ID,
immediately before insertion and after return (including failure).
The independent read-only diagnostic records the same observation
on the admitted boot. A successful receipt requires complete,
unique before/after markers from that boot in order around the
actual insertion. A missing or foreign observation never admits
a start; a timeout or lockup retains the earlier snapshot, live
log and original recovery hold. No automatic retry or hardware
operation is added. Interrupt counts are service evidence, not
descriptor consumption, firmware response or physical DMA fencing;
#355's original mapped CE owner observations remain required.
The real shell self-test covers complete/missing/foreign snapshots
and retains the original NAND and supervised start rejection tests.

The second physical restoration also qualified the shorter operator
procedure (remove DC power, wait until the LEDs extinguish, then five
additional seconds; reconnect with original direct Ethernet). The
operator's physical witness and independently observed new stock boot
remain required; this is not a measured discharge guarantee for every
rail. On the second trial the original stock MLO links, original raw
boot environment and complete original erased acerdata hash all
returned. The reusable bounded 133-block cleanup passed on actual
NAND, zero bad blocks and uncorrectable ECC, five corrected bits.
Original SSH trust was restored and the hold and lease cleared.
Use separate adequately bounded stage/arm/cleanup calls, rather than a
combined transport budget that can expire during full readback.

### Third corrected diagnostic FIT: actual read-only readiness (2026-12-11)

Exact independently admitted diagnostic FIT SHA256
`c92e5d8ae68261ce8e7e6b472facc423d62e19440ea74d3b7242121c037c3817`
(OpenWrt 45d60d4cca354a781f4c04d7852121358d1ee74d, wireless
 d51cc1e632dbdbd959db7b70e1e461ca3a94d11b). All four final linked artifact
hashes match the #272 handoff. Fresh observation pins and exact NAND plan:
17,367,040 bytes, CRC32 aa5a1165, 133 eraseblocks, expected full staged
partition SHA256
`f917a8c5b2ef805b46d73af85347878e62732b56525f961c86edeffb64f1148a`.

New explicit read-only preflight (0401c193) passed both shell self-tests,
including original stage/arm/cleanup fixtures, early completion rejection,
foreign boot rejection and staged-partition rejection, and ShellCheck
with source following. Actual leased board readback passed on original
stock boot bc721f2a-fe3c-4afa-a074-4ab57ecacc0c. Complete original raw
boot environment SHA256
`72d3b3741cfc1b6fa9615f2806840a196acf108046cb202187b68ff862ec9641`,
complete erased acerdata SHA256
`258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6`.
Zero bad blocks, zero uncorrectable ECC errors, corrected_bits=5.
Exact stock identity and bootloader capture, original erase tool, new
plan and preflight evidence seals all verified. Durable evidence:
`/home/jan/build/wireless-redox/quality/coordinator-20261205/admissions/wave7-coldboot-physical-preflight-20261211-0209`.

No flash or environment mutation, hold creation, reboot or module
insertion occurred. Lease released. The next physical trial requires an
available operator for both cold transitions and an active #404 recovery
hold; repeat fresh stage admission under that lease. This preflight is
not a native startup or traffic acceptance receipt.

### Fourth corrected diagnostic FIT: actual read-only readiness (04:12 CET)

The independent #272 final admission passed for wireless 8078400f and
OpenWrt 49b23401; exact FIT SHA256
097507437b3636c5705ace81ab00cd4ba1904edd1b1727af4db301704a7919fe.
All final linked artifact hashes verified before observation pin creation.
Fresh leased read-only preflight passed on original stock boot
9072ae65-b366-4ee6-b150-7f5b8d175176. Original two MLO links, raw boot
environment SHA256 72d3b3741cfc1b6fa9615f2806840a196acf108046cb202187b68ff862ec9641
and complete erased acerdata SHA256
258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6
match. Zero bad blocks and uncorrectable ECC, corrected_bits=2.
Exact offline NAND plan and evidence sealed, lease released.
Evidence: coordinator-20261205/admissions/wave7-coldboot-fourth-preflight-20261211-0406/read-only-retry.
The initial preflight invocation incorrectly nested hardware-run and was
rejected before board observation; invoking the harness directly lets
it acquire its original per-operation lock. No NAND/environment mutation,
hold, reboot or module insertion occurred. An available operator is
required for both cold transitions; repeat fresh stage admission under
the original #404 hold. Physical startup and traffic remain untested.

### Retained development session after fourth trial

Fourth diagnostic boot 3e35f1d5 reproduced the RX monitor fault as
Wire(Value(293)) in a 95-byte PPDU status record. The reference
wifi7/dp_mon.c ends interpretation on HAL_DUMMY, HAL_RX_PPDU_END_STATUS_DONE
and tag 0 without consuming their advertised value; the old parser
incorrectly bounded that unused payload before recognizing the marker.
e36b0750 corrects all terminal markers and the QCA5332/QCN6432 MRV
header length (bit 25 selects the 9-bit length instead of 12-bit).
Actual raw status bytes were not retained, so the 95-byte regression
reconstructs the observed extent rather than claiming exact replay.
166 focused tests, actual linked admitted RAM-kernel module, 2870
frames max2032 B, unchanged ABI. Stripped development module SHA256
ea511eb87d9492ae02eceb94819e5827f36326af7200436791f42b9303a402c9;
build-id note SHA256 e7f02ab3b7622079e6087920a3696d66e71b84931c827fecb9705d10dfc429b3.
Evidence: fourth physical trial/dev-parser-e36b0750.

Keep the original #404 hold and staged FIT for the development
session. Re-arm only the original sealed one-shot boot command
after verifying the current environment and check planned env once
after write. No restaging or partition erasure. The U-Boot command
itself verifies staged FIT CRC. After operator's cold power cycle,
upload the exact new module to /tmp/wave7-development/<sha256>.ko;
invoke coldboot-dev-start with previous/current boot IDs, original
kernel release/note and new module hash/note under hardware-run.
The original firmware/offline/one-shot admission guard is reused,
the immutable package module is not replaced, and one explicit
insmod loads the new module. Development results are not a formal
image qualification. Keep wired control, original DMA/IRQ/firmware
owners and hold across attempts; no unload, warm restart or stock
restoration until the session ends. First rearm passed at 04:42 CET.

### First retained development boot: native PHY discovery succeeds

2026-12-11 04:45 CET: operator cold-cycled the original staged FIT.
New boot 9d6abf84-9d58-4b1c-8e5e-1348ebd0036e, three remoteprocs
initially offline. Uploaded the corrected e36b0750 module to tmpfs;
exact digest verified, one insertion, loaded module note matched.
COLD_BOOT_DEVELOPMENT_START_PASS, rc=0. Both original platform
devices now have native PHYs (phy0 IPQ5332, phy1 QCN6432); all three
remoteprocs running. Between uptime 61.30 and 79.63 seconds native
DP IRQ 74 advanced 30->77 and IRQ 109 advanced 3789->8246.
No recurrence of marker-293 fault, epoch retention, Oops or BUG in
captured logs. Actual positive discovery result, not production
recovery or AP/association/traffic qualification. Current diagnostic
frontend remains discovery-only. Leave this boot running, retain
#404 hold and wired management; no needless stock transition.
Evidence in dev-parser-e36b0750/{initial.txt,upload.log,start.stdout,
start.stderr,start.rc,running-observation.txt,running-later.txt,
running-final.txt}. The original sealed FIT was reused unchanged.

### Powered-idle trial on the retained diagnostic image (08:16 CET, December 11)

Reused the fourth staged FIT, confirmed fresh boot
e838c767-53a0-4bf7-8695-309f09753958 and original kernel note, all
three remoteprocs initially offline. Uploaded exact module 7976e7bc,
SHA256 66d5be340a4923620366b6f3a85eb3fa3134a7070acf9dac53ad5ff85133db24.
One insertion, loaded note
b78f209fb0ee2d41cd9a70cb63f0c70adf9885bb6e3e96f4ccb84ab18d68e2da.
Both native PHYs published and reached Runtime; deliberate diagnostic
selected, then original RXDMA/REO admission rejected Topology(Unpaired),
EBUSY. Member 0 RxDmaOut1 and member 1 RxDmaOut2 configured, enabled,
empty, route doorbells 68730622000 and 68730622024 respectively.
All four REO input samples have zero base/writeback/id/status/route/engine
and misc=128. No paired REO restoration or ordinary idle trial occurred.
Original epoch retained, all remoteprocs running, wired management
reachable. No reset, stock restoration, or NAND write after failure.

Original full endpoint evidence and loaded identity:
admissions/wave7-powered-idle-physical-trial-20261211-0718/terminal.txt,
sealed by terminal.sha256. #354 owner notified (GitHub issue comment
7613136499). Need determine actual receiver geometry/address or absent
MLO peer setup; do not waive topology admission. The operator's
continuation followed the cold-cycle request; fresh boot and offline
remoteprocs verified, but no separate explicit physical-duration report.

The durable shell harness now has explicit coldboot-powered-start
and retains loaded note evidence even on failure. It waits for the
actual powered diagnostic terminal result, not initial PHY registration
or the preceding generic retention message. Completion alone is not
a physical fence or an Indicated idle outcome. Read the actual paired
REO and idle receipts. No repeated insertion in the same epoch.

### Typed MLO startup successor armed (10:46 CET)

Recovered the existing #404 hold with a fresh worker and exclusive lease.
Parked diagnostic boot e838c767-53a0-4bf7-8695-309f09753958, original
three running remote processors and original powered diagnostic module
confirmed. Original terminal evidence and prior arm seals verified.
Read the exact 17,367,040-byte staged FIT prefix, SHA256
097507437b3636c5705ace81ab00cd4ba1904edd1b1727af4db301704a7919fe;
original boot environment and bootfail=0 confirmed. No new FIT write.
Re-armed only the original verified one-shot boot command; complete
post-write environment identical to previous verified arm.

Exact native source cda9f06a, module SHA256
57f792424d539a50b37b3f626669cd809e6af75bb6907016f05ce82494f14f5a,
linked note ca1310e85e0b6c61b63d1df83d06f5ad0930441de225f3fc90b0ab2afd041222.
Diagnostic branch 1fd8e837 and production branch 780bc2d4 contain only
fixture refactorings from the previously qualified native source.
Focused regressions 177 diagnostic and 212 production passed; both
strict Clippy gates passed. No native rebuild required for test-only
changes. Full evidence under admissions/wave7-powered-mlo-physical-trial-20261211-1044.
Operator cold transition required before one-shot module insertion.

### 15:53 CET — unexpected stock boot and stock-side rearm

Operator confirmed cold transition after the 10:46 arm. New boot
4bf675ef-b4d5-4d0d-a344-082e72ccc61a is stock NAND root, original SSH
identity and both MLO links active. No native insertion. Stock commit
cleared bootfail normally; original raw environment SHA256 72d3b374...
matched. Reason for one-shot diagnostic not remaining booted is unknown
without bootloader console evidence. Exact 17,367,040-byte FIT prefix
still hashes 09750743..., zero bad blocks and uncorrectable ECC errors
(corrected_bits=47 after read). No FIT rewrite or erase. Re-armed from
stock with exact original one-shot command and verified complete decoded
environment against previous sealed arm. Original #404 recovery hold
retained. New lease 4EoOd7qz. Receipts under admissions/
wave7-powered-mlo-rearm-20261211-1553 and prior 1044 trial directory.
Next operator cold cycle and fresh diagnostic admission required.

### 16:30 CET — MLO startup physically confirmed; paired cache flush fails

Operator cold-cycled after stock-side rearm. Boot 362512f0-3ca6-49a6-85ad-ad840e3776d9
is the original fourth RAM FIT, kernel note 8d4ccdbc..., panic=0,
sysfs ro, all three remoteprocs initially offline. Exact cda9f06a module
57f79242... inserted once; loaded note ca1310e8... matched. Both original
WMI MLO setups acknowledged max_ml_peer_ids=548, reciprocal partner
selectors [1] and [0], both READY published, both native wiphys and
Runtime reached at 3.698/3.749 s. Previous Topology(Unpaired) did not
recur; paired REO path reached command execution. Both original cache
flush commands #1 received explicit uniform execution Failed, time=0,
command-specific word=0, device 1 timestamp=6544807, device 2=5798628.
Both retained results Failed { flush: None, reason: Access(EIO) }.
No successful flush or idle proof. Exact start and independent same-boot
terminal capture sealed in admissions/wave7-powered-mlo-physical-trial-20261211-1628.
Keep diagnostic epoch parked, original persistent hold, no repeated
insertion or stock restoration until next corrected physical trial.

### Address-bearing cache flush trial, 2026-12-11 16:52 CET

The previous paired MLO admission completed and both zero-address entire-cache commands returned uniform Failed. The generated hardware layout declares the address ignored, but QSDK MLO migration supplies a valid TID0 queue address. The controlled diagnostic changes only this command input, using private initialized coherent queue storage retained for the powered epoch, and logs submitted bytes and read-only REO context. Native source e4b2e0dd70bfef95694a763fbfd18566fee0e8b2; linked module SHA256 5a3e83c20d3069c593d3f70a61b64ef30cc20f4f7c7b1b180b8ebd9eca7acf74; note SHA256 e777b98f9489887acf938b16d809174ecf4332035e23d82ca3cabace4f85a3a9. Host tests and strict Clippy passed (test-only follow-up 555d88f6); all 3391 ARM64 stack frames within 2048 bytes. Retained kernel/module closure verified. Artifact: coordinator admissions/wave7-development-reo-address-20261211-1643.

Rearmed existing staged fourth FIT from verified parked diagnostic boot 362512f0-3ca6-49a6-85ad-ad840e3776d9. All three remoteprocs running, stock boot environment initially exact, staged 17,367,040-byte FIT hash unchanged, zero bad blocks/ECC failures. Reused exact prior one-shot boot command; complete environment readback matched previously sealed armed environment. No image rewrite. Sealed receipt admissions/wave7-powered-reo-address-physical-trial-20261211-1651/armed.sha256. Persistent recovery hold remains. Await operator cold power cycle; physical result unknown. This is a diagnostic hypothesis, not a production correction.

### 17:20 CET — addressed whole-cache command physically succeeds on both radios

Operator confirmed cold transition. Fresh boot eb29028c-f7f5-4243-8f8b-8bc2012e93d3, exact original kernel note, sysfs ro and three offline remoteprocs before insertion; module hash and loaded build-ID note matched e4b2e0dd. Both MLO setups and READY completed. Exact tag 283/40-byte-body flushes #1 used initialized coherent TID0 addresses 0x515cd000 and 0x515ce000. Both returned Success (execution_us 1/0, status detail zero). Both tag 284 unblock #2 returned Success, detail 2 (whole-cache subtype), and paired original cache-block words 0 were restored and revalidated. Unlike both prior zero-address experiments, this controlled address-bearing experiment succeeded; no per-TID preflush or admission-order change. Preserve valid descriptor address through production retirement and bind lifetime to the original physical DMA owner; do not assume address ignored. Diagnostic-only private descriptors remain retained.

Subsequent original local stop/parser stages completed; ordinary idle request 0x7de -> 0x7df -> 0x7de on each member, WBM general 0x7d unchanged. 1330 paired polls, 2 s deadline, NotIndicated, no access/restore failures. Signals 0x14, nonempty=0, WBM status 0x174fff sequence 0, REO idle=0, common sequencer state 0 -> 0x11, interface 0x30000 -> 0x63000f -> 0x3000f, error 0. REO state words IPQ [0x40000000,0], QCN [0,0x10]; TQM sources 0xfefef3ff, sequence 0x71d1e1a1. Common sequencer still busy after request restored; do not infer aggregate idle or fabric isolation. The exact diagnostic returned completion with retained epoch, not quiescence. Independent same-boot terminal receipt and full start logs sealed in admissions/wave7-powered-reo-address-physical-trial-20261211-1651/terminal.sha256. Keep persistent #404 hold and park this epoch; next #354 resolve actual common-idle prerequisites and integrate addressed command lifetime before production use.

### Paired original completion-ring idle trial (December 11, 17:56 CET)

The successful physical addressed REO command is now required in both
production and diagnostic integration: nonzero aligned 40-bit queue
address, initialized coherent TID0 storage owned by the original
platform DMA lifetime, retained until the original group-drained
fence. The exact successful physical command/status capture is replayed
in the portable tests.

The preceding common idle trial left eleven host-consumed destination
rings enabled on each member despite holding seven host-source rings.
The new diagnostic tests whether disabling the original empty, idle
completion rings after parser completion changes aggregate idle. Both
members' exact geometry, ring identifiers, original writeback addresses,
empty cursors and local idle must pass before either member writes.
The resulting disable/idle/cursor witnesses are revalidated before
and after each paired idle step. No idle-link or firmware-owned ring
is changed. No DMA release authority is inferred from this experiment.

Production linked composition ecce10ba: 3840 frames, maximum 2048 bytes.
Focused source/destination and REO regression suite 34 passed; strict
Clippy passed after naming/constant/test-format refinements on both
integration branches. Production module entry remains a separate gate.
Exact diagnostic 7e7dea15c8e091da761b4a91f7f21b8094bb7f9c:
3411 frames, maximum 2048 bytes, existing admitted ABI and development
module contract passed. Module SHA256 009e52ce21fa8db12b64750314535d98e8283e8d62bcf89911dd0f285634d329;
linked note SHA256 61ce5f4c6876a750ee4dccf54bcef48f571b23e278d3d15af36d96c5e5be71f3.
Later lint-only commits are not represented as the exact linked source.

Retained diagnostic boot eb29028c-f7f5-4243-8f8b-8bc2012e93d3
and original kernel note verified, original three running remoteprocs,
stock bootcmd=bootipq and bootfail=0, full decoded environment equal
to previous sealed original. Staged FIT prefix unchanged at 09750743...,
zero bad blocks and uncorrectable ECC errors. Corrected_bits=53.
Rearmed only the original one-shot boot command and verified complete
decoded environment against the prior sealed arm. No FIT rewrite.
Persistent #404 hold retained. Lease fH32azyt; receipt
admissions/wave7-destination-idle-physical-trial-20261211-1754/armed.sha256;
module admission wave7-destination-idle-20261211-1752.
Await operator full cold transition, then verify fresh original RAM
boot with three offline remoteprocs before one insertion.

### 2026-12-12 14:50 CET — paired destination stop succeeds; aggregate idle unchanged

Operator confirmed cold transition. Fresh boot eedc4b29-3cec-4f84-a65e-061d13371338,
original kernel note 8d4ccdbc..., panic=0, sysfs ro, three offline remoteprocs,
wired bridge intact. Exact module 009e52ce... and loaded note 61ce5f4c...
verified. Both radios reached complete runtime readiness. Addressed REO
flushes #1 at DMA addresses 0x458f9000 and 0x44a48000 succeeded (execution
1/0 us, detail 0); both unblock #2 succeeded (detail 2), both original
block words 0 restored and revalidated. Platform-owned descriptors work
with a new allocation geometry.

Both original eleven-ring destination inventories passed preflight,
disable, and held-state checks; paired host destination rings stopped.
1057 paired idle polls in 2 s, NotIndicated, no access or restore
failure. Signals 0x14, nonempty=0, WBM status 0x174fff, sequence 0;
common sequencer state 0 -> 0x11, interface 0x30000 -> 0x63000f ->
0x3000f, error 0. Request 0x7de -> 0x7df -> 0x7de and WBM general
0x7d unchanged. REO idle=0, states IPQ [0x40000000,0], QCN [0,0x10];
TQM control=0, sources=0xfefef3ff, sequence=0x71d1e1a1. These match
the preceding trial, despite now holding all 18 original common host
rings on each member. Do not repeat this experiment or treat local
disable as aggregate idle. Investigate internal REO/TQM/WBM sequencers
and firmware-owned/free-buffer inventory instead. No terminal DMA
fence. Retained parked epoch, wired management and persistent #404 hold.
Evidence: admissions/wave7-destination-idle-physical-trial-20261211-1754/
terminal.sha256 (all entries verified); resumed lease BIifftw9.

### Fourth-image general-enable trial, 2026-12-12

The destination-stop experiment stopped all 18 host rings on each radio
but did not change the aggregate-idle state. Firmware PD1 and PD2
pre-reset stages 7/8 independently establish WBM mask 0x1d and REO
enable bit 0 as additional shutdown operations. Diagnostic source
7ad3568aa91a9a3ff118d34bbe92ea9d9ddb25c6 applies paired WBM then paired
REO clears after the existing qualified shutdown sequence, before
the ordinary idle request. It retains all DMA ownership and validates
both full register words before and after each operation. This is a
controlled diagnostic, not yet a production DMA fence.

74 focused hosted tests passed. Strict Clippy passed after doc/const
qualification on integration branch 91ca0605. Exact candidate linked
against retained fourth kernel; 3428 frames checked, maximum 2048 bytes.
Development module contract passed. Module SHA256:
5583ba5e850f10d1e6aace203cb4f0cd705d172702d1547f33751fc829541753.
Note SHA256: cd0ee2cd0e79c9faed50965d22bd8d2583bca992323aceb2cf17f0f832d11491.
Admission: wave7-general-stop-20261212-1523.
Physical receipt: wave7-general-stop-physical-trial-20261212-1530.
Previous boot eedc4b29-3cec-4f84-a65e-061d13371338; existing FIT
097507437b3636c5705ace81ab00cd4ba1904edd1b1727af4db301704a7919fe
unchanged. No bad blocks or ECC failures, 129 corrected bits.
Boot environment armed and verified at 2026-12-12T14:31:30Z.
Awaiting operator full cold transition; no autonomous reboot.

### 2026-12-12 15:51 CET — paired general gates change idle state

Operator full power cycle produced fresh boot
646615d5-6698-4e72-ade9-23e005e70aea, original RAM kernel note,
three offline remoteprocs and no prior insertion. Exact diagnostic
5583ba5e... loaded note cd0ee2cd... matched. Both addressed cache
flush/unblock operations, original block restores and all 36 host-ring
stops succeeded. Both WBM words 0x7d -> 0x60; REO words
0x7bf10d -> 0x7bf10c (clear bit 0) on both, full paired checks OK.
1050 paired polls over 2 s, NotIndicated, no access/restore failures.
Common sequencer changed from the previous 0x11 to 0x13, interface
0x63001f held and 0x3001f after request restore. Signals 0x14,
nonempty 0, WBM status 0x174fff, REO idle 0, REO state words
IPQ [0x40000000,0], QCN [0,0x10], TQM sources 0xfefef3ff and
sequence 0x71d1e1a1 unchanged. This establishes that the general gates
change sequencer behavior but not aggregate idle; do not infer a DMA
fence or reinsert the module. Both radios retained, wired management
intact, persistent #404 hold remains. Exact independent terminal
capture and start logs sealed and verified in admissions/
wave7-general-stop-physical-trial-20261212-1530/terminal.sha256.

### Follow-up: earlier firmware pre-reset operations

The zero TQM debug control in the physical receipt is **not** the
TQM prefetch control. `dp_hw::tqm::Observation` reads 0xa3c000
and requires 9 before/after each sample, zero prefetch-count bits and
four zero state words. `wave7_pre_off::Owner::verify_after_off` rechecks that paired
contract around the general gate and every idle step. Stage 6 is
therefore already covered. Stage 5 is also covered by the native
TCL common halt with exact PD1 mask 0x378 and PD2 mask 0x778.
WBM status 0x174fff identifies all application logic and each named
FIFO as idle, but not aggregate consumer/producer-ring idle; the
missing aggregate signals remain WBM, REO and TQM.

Reinspection of the actual WBE1.4-01734 pre-reset dispatchers
PD1 b014d11c (table b0434068) and PD2 d0167e90 (table d0494fa0)
identified earlier operations absent from the diagnostic source
7ad3568a (checked exact register literals and typed QMI commands):

- Stage 0 calls b006f488 / d0076038 with argument zero. These
  read-modify-write bit 0 at firmware device offset 0x944078
  (PD1 alias 0xe5944078); all other bits are retained.
- Stage 1 calls b006dcc0 / d00746bc with argument one and a
  firmware-local context. Stores 1 at the object pointed to by
  context+0xa8, offset 0x16c, and sets bit 12 at the base pointed
  to by context+8, offset 0x212b8. The runtime base is not yet
  resolved; do not assume a host address or issue a raw write.
- Stage 2 calls b006dc24 / d0074640 with argument one, setting
  bit 7 at device offset 0xb3c000 (PD1 0xe5b3c000). The helpers
  subsequently conditionally read 0xb3d01c; PD1 also pulses bit 2
  at 0xb60120. The full semantics and runtime prerequisites of
  this path have not yet been established.
- Stage 3 invokes b00ee55c / d010bf6c and stores firmware-side
  timing and state; PD2 helper updates the original firmware
  context under a lock. Stage 4 increments a firmware counter.
  Neither is evidence for an equivalent host register write.

Exact sources: PD1 q6_fw1.b02 SHA256
 e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c;
PD2 q6_fw2.b02 SHA256
 5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1.
The next diagnostic hypothesis is to establish the stage-0/2
register semantics and resolve the stage-1 runtime base, then
sample the original live firmware via typed ATHDIAG_READ before
WLAN OFF. Earlier direct host LMAC access faulted; do not repeat
it. The present boot has already consumed its one-shot experiment
and retains owners: no additional register write or cold transition
until a specifically qualified next candidate is ready.

### Earlier pre-reset DMAC/PMAC/WSIB gates, 2026-12-12

Exact deployed firmware stage 0 is the symmetrical DMAC gate:
PD1 b006f488 and PD2 d0076038 clear only bit 0 at device 0x944078.
PD2 d0168628..d0168634 sets the same bit during post-reset. Its
particular DMAC sub-block name is not established by the public UMAC
headers; both generated chip maps place it inside DMAC (0x900000).
PD2 d0077b20 clears that bit and the bit-1 gates at 0x945538/0x946738;
d007a478 sets bit 0 and then selects one of those two additional
controls. Do not equate any of these with aggregate hardware idle.

Stage 1's runtime base is resolved: PD1 b00610a8..b00610e4 initializes
the exact original context b0516010+8 to 0xe5a80000. PD2
d0067190..d00671dc initializes d057f2b8+8 to the mapped base plus
0xa80000. Both exact generated chip headers identify PMAC0 base
0xa80000. Therefore the stage-1 register is device offset 0xaa12b8,
bit 12; the same helper also changes a separate firmware-local
state word (context+0xa8 dereference, +0x16c). PD2 post-reset
d01684e8..d01684f0 invokes the helper with argument zero. A raw PMAC
register write alone would not reproduce the firmware contract.

Stage 2 is not merely another enable. The exact generated QCA5332
and QCN6432 headers identify 0xb3c000 as MAC_WSIB and 0xb60000 as
WFSS_CC. PD2 d0074640 sets WSIB bit 7 and logs through descriptor
d05ce600 whose original format is "MLO_SSR WSIB-pause:%u done"
(whal_mlo_ssr.c, d0381310/d03812d8). For nonzero argument, it
conditionally reads 0xb3d01c a configured number of times; the
loop has no value-based exit. It then invokes d0074560, pulsing
WFSS_CC 0xb60124 bit 2 and writing 1 to 0xb3c004. PD1 b006dc24
instead pulses 0xb60120 bit 2 in the corresponding path. Do not
infer a successful idle acknowledgement from the status reads
or reproduce the reset as a single WSIB register write.

Candidate d66a5001 exercises only stage 0 in the retained powered-idle
diagnostic after the original peer holds and successful addressed
REO flush/unblock, before WLAN OFF. It uses the original WLFW
ATHDIAG lane; both exact control words are sampled before either
write, any already-clear member needs no write, and each actual
write is bracketed by full paired revalidation. Both held words
are retained and separately rechecked immediately before the
correlated OFF requests. No post-OFF DMAC observation is inferred:
firmware diagnostics no longer respond at that point. The original
one-shot diagnostic retains all owners and prevents replay after
uncertainty. Additional read-only samples of 0x944078, 0xaa12b8,
0xb3c000 and 0xb3d01c are logged before peer holds, after cache
restore and after stage 0. Explicit firmware refusals or unavailable
words remain distinguishable; transport/identity failure stops the
diagnostic. No direct LMAC host access, stage-1 write, WSIB reset
or production retirement changes. 83 focused hosted tests pass;
final strict lint and linked ARM64 admission pending at this checkpoint.

#### Early DMAC candidate admission and physical handoff

The exact diagnostic source `d66a50014ba167a9d485a375cb5c7acbfb5fc589`
passed 83 focused hosted tests, focused strict Clippy, and retained fourth
FIT kernel ARM64 module admission. Maximum compiled frame is 2048 bytes
against the 2048-byte limit. Module SHA256:
`4bc2bb97fb7586151013678b395a97791720bcfc62b0e4e39d9c8d994eb14b65`.
Admission receipt: `wave7-early-dmac-20261212-1639/linked`.
Three unrelated existing all-target test lint failures remain on this
integration branch (platform_lifecycle, monitor, monitor_status).
The physical preflight confirmed the previous parked boot, all three
remote processors running, Ethernet reachable and stock bootcmd restored.
The staged-FIT verification tool request was blocked before execution;
no new boot environment write or cold transition was performed. Physical
receipt: `wave7-early-dmac-physical-trial-20261212-1644`. Do not request
operator power removal until the staged FIT is verified and the one-shot
boot is armed. The persistent #404 hold remains.

#### PMAC fast-recovery cross-check and all-target lint repair

The stage-one PMAC control has an independently identified consumer:
both deployed firmwares use it in the separate hardware MLO fast-recovery
recipe. PD1 b0076f80..b0076fc8 / PD2 d007e0ec..d007e134 set bits
0x1f0 then 0xe00 in PMAC0+0x2131c, and set bits 5 and 12 of
PMAC0+0x212b8. The corresponding restoration PD1
b0077210..b0077238 / PD2 d007e384..d007e3b8 clears the
0x2131c register, clears PMAC control bits 5 and 12, and masks
WSIB+0x1010 by 0xffff80ff. These belong to a larger recovery recipe,
not an isolated terminal gate. Do not copy the full reset sequence
into terminal retirement.

An additional useful observational contract is the four PMAC0
words at 0xa86960/64/68/6c. PD1 b0077128..b0077154 and PD2
d007e2a0..d007e2cc inspect bits 13:0 in each and finish the wait
only when all four are zero. Otherwise the firmware invokes further
recovery operations for up to 1000 iterations. Their exact register
names are not present in the recovered public UMAC header; the
mask and polarity are directly observed. These observations could
disambiguate PMAC activity from UMAC aggregate idle during a future
firmware-accessible diagnostic. They do not prove a fabric DMA fence.

Both deployed wal_tx_dbg.c handlers (PD1 b0191b4c..b0191b90,
PD2 d01acbb8..d01acbfc) also bracket a separate firmware-driven
unit-test path with stage-one and stage-two operations. It sets
PMAC/WSIB, invokes the second WSIB helper and another firmware
operation, then clears WSIB and PMAC. It is not a permanent
retirement primitive and must not be used to replace stage-zero
isolation testing. This cross-reference reinforces the coupling
of PMAC and WSIB state. The original stage-one firmware state
object remains unresolved; matching unrelated +0x16c offsets
are not evidence for the object's identity.

Fourth-image integration test-only commit
8e26d89cd3a11d8d0b16f6ef27f05e695df3fba0 corrects the
three previously reported unrelated all-target test lints and one
formatting issue. Full workspace format check, strict all-target
ath12k Clippy and 44 affected regression tests pass. No linked
driver source change; d66a5001 remains the qualified physical
module source. Receipts:
wave7-early-dmac-20261212-1639/lint-repair/results.sha256.
The earlier staged-FIT verification remains unavailable; no new
hardware mutation or cold transition.

#### PMAC recovery observation follow-up

Both deployed firmware diagnostic format descriptors explicitly
name the four PMAC words as USED_CLIENT6_PMAC_INI:
PD1 b0076810..b0076868, descriptor b0550b40, format b035cec8;
PD2 d007d8f4..d007d94c, descriptor d05ceb70, format d03828e8.
Both extract precisely the low 14 bits of each word at PMAC0+0x6960,
+0x6964, +0x6968, +0x696c. This identifies the original firmware
label; exact credit/count units remain unknown. The same format
prints other WSIB/SFM state; do not infer their register semantics
from positional labels alone without verifying arguments.

The RX-suspend path is another firmware-side lead. PD2
d01485fc (wal_rx_control.c, line 2403, descriptor d05dd3c0)
calls d0075430 at d014877c and consumes the return status.
The corresponding whalStopPcuReceive recipe has distinct PHY OFF
timeout, PMAC not idle/no backpressure, and RX flush failure
messages (PD1 b006e914, PD2 d0075430). Thus RX suspend is a
multi-stage firmware recipe, not equivalent to stopping a host
ring. The current native powered trial already sends WLAN OFF,
but the call chain from that request to this particular suspend
recipe is not established by this cross-reference.

Commit 69dd59f0ddd68320338aaeea372f8323be1305a0 adds four
read-only PMAC observations per member at each of the three pre-OFF
phases: before peer hold, after cache restoration, after stage zero.
The sample records all four raw diagnostic replies; bit i of the
nonzero mask represents a nonzero low-14-bit field in word i and
bit i of the unavailable mask represents a refused/unavailable
read. Transport failures abort rather than manufacture a partial
sample. A zero/zero pair describes sequential observations only,
not a coherent sample or fabric fence. Existing DMAC gate and
later idle sequence unchanged. All 85 focused tests, workspace
formatting and strict all-target ath12k Clippy passed.
Evidence: admissions/wave7-pmac-observation-20261212/.

The new retained-kernel powered-idle ARM64 module passed actual
development admission, complete linked-image module closure and
all original ABI/image witnesses. 3441 measured stack frames,
maximum 2048 bytes (limit 2048). Source 69dd59f0, module SHA256
a2e3e09a41471b8bffc276e02649511cff032f9ca5a8bd2e320966efd18f34bf,
linked note SHA256
262b4920c5133c9eece3cc9a37ee2d66927d1debd0d6ffb3cdc8968d50739f42.
All host-results.sha256 and linked/module.sha256 entries verified.
The new candidate is preferred for the next physical trial.
Temporary build source/objects/worktree were removed by the
admission helper. No hardware session, boot arming or FIT change.

#### PMAC observation physical rearm

The previous sealed arm and terminal receipts verify. Fresh
preflight confirms parked boot 646615d5-6698-4e72-ade9-23e005e70aea,
exact kernel note, all three running remoteprocs and decoded stock
environment byte-for-byte by sorted fields. The staged fourth FIT
was not rewritten. Reused the prior sealed one-shot command, which
checks the entire staged image CRC before booting and restores
bootipq first. No additional Linux NAND read; the previous readback
request was blocked, not a reported checksum mismatch.
Full armed environment matches the previous sealed arm exactly.
Receipt: admissions/wave7-pmac-physical-trial-20261212/armed.sha256.
Module source 69dd59f0, SHA256 a2e3e09a41471b8bffc276e02649511cff032f9ca5a8bd2e320966efd18f34bf.
Exclusive temporary lease mRUt29rJ; persistent #404 hold remains.
Await operator full cold power transition, then admit exactly one
RAM module insertion using the existing remote-powered.sh harness.

#### WBE1.4 CE shutdown callback registration

Static registration now corroborates the earlier archived WBE1.3
runtime callback evidence. PD1 b031e4ac..b031e4c4 reads
b0541a74 and, when equal to 9, passes b053b8d4 to
b031f4e8. PD2 d0341138..d0341150 reads d05ae30c and,
under the same condition, passes d05a7e14 to d034217c.
The initializers store b031e590/d034121c at table +8
(b031f4f8..b031f4fc / d034218c..d0342190), precisely
the slots b053b8dc/d05a7e1c used by platform_deinit.
Initialization callsites include b0279630/d029a97c,
themselves guarded by the same value 9, and the mode
dispatch b01d64d0/d01f19b0. Each cleanup implementation
walks twelve CE handles, offset 0x18 through 0x7a8,
stride 0xb0, calls b000fbbc/d000feb0 and zeros the slot.
No new live callback readback; exact guard semantics and
other potential runtime overrides remain unverified.

The QMI OFF path and unchecked CE halt result were already
documented in wave7-dma-fence.md. This closes the missing
static registration link, not the physical DMA fence.

#### 2026-12-12: physical paired DMAC stage-zero and PMAC observation trial

Source 69dd59f0ddd68320338aaeea372f8323be1305a0, module
a2e3e09a41471b8bffc276e02649511cff032f9ca5a8bd2e320966efd18f34bf.
Physical receipt:
admissions/wave7-pmac-physical-trial-20261212/terminal.sha256
under the Asus coordinator root. Prior armed manifest remains immutable.
Fresh diagnostic boot f4cf0278-7193-495d-9e1e-526ccdfd078c,
exact 6.18.64 kernel note, all three remoteprocs offline at entry,
bootcmd=bootipq, bootfail=0, wired port lan. Reached native
runtime on both original processors; addressed REO cache flush and
unblock successful, original block restored. Both radios gave identical
early samples at all three phases (before peer hold, after cache
restore, after stage zero), except 0x944078 changed 0x21 -> 0x20
at stage zero. The full held word remained 0x20 immediately before
OFF for both members. PMAC 0xaa12b8=0xc00, WSIB
0xb3c000=0, 0xb3d01c=0xf throughout. All four USED_CLIENT6_PMAC_INI
words were exactly zero on both devices in all three phases; all
reads available. The stage-zero gate therefore works physically,
but the observed PMAC counters were already zero before intervention.

Existing general gates applied successfully, WBM 0x7d -> 0x60,
REO 0x7bf10d -> 0x7bf10c, with paired destination rings stopped.
1048 paired ordinary idle polls over 2s, NotIndicated, no access
or restore failure. Both sequencers held state 0x13, interface
0x63001f, signals 0x14, nonempty=0, WBM 0x174fff, sequence=0;
REO idle=0, PD1 states [0x40000000,0], PD2 [0,0x10];
TQM sources 0xfefef3ff and sequence 0x71d1e1a1.
Restored ordinary request and interface 0x3001f. This reproduces
the previous general-gate result despite the additional DMAC gate.
No idle/fence qualification. Module completed, note matches,
all remoteprocs still running in retained cold-only epoch.
Terminal and initial receipts verified; temporary lease released,
persistent recovery hold retained. No second insertion or rearm.
Next hypothesis: stage-one PMAC control and stage-two WSIB pause
sequence, accounting for firmware-local state and acknowledgement,
rather than repeating the stage-zero experiment.

Operational note: existing wave7-openwrt SSH alias works using
the current verified diagnostic host key and dedicated wired route.
The SentinelO2 Python wrapper authenticated but BusyBox timeout
rejects its GNU long options (upstream fix PR #343).
The established hardware-run + OpenSSH alias executed the checked
one-shot harness normally; no helper deployment required for this trial.

#### PMAC bit-12 isolated hardware hypothesis (next trial)

The completed stage-zero trial left the PMAC/WSIB observations
unchanged and the UMAC ordinary sequencer at 0x13. The next
candidate d4130ff6722ade7b1ca7306cf03a9de4eb9094ab holds DMAC
stage zero, then sets PMAC0 bit 12 at device 0xaa12b8 through the
original firmware QMI lane. Both full words are read before and after
each write; earlier DMAC readback is checked throughout the PMAC
operation. Both controls must be observed before each member's OFF.
There is no retry of an attempted early gate sequence. The expected
PMAC transition on the last observed baseline is 0xc00 -> 0x1c00.
This is explicitly the hardware-only hypothesis, not a reconstruction
of the full firmware stage-one routine, which also writes the local
object at [context+0xa8]+0x16c. Independent firmware HWMLO recipes
(b0076fc8 / d007e134) confirm direct set of the same bit; they also
use additional controls, so neither recipe is claimed reproduced.

Stage-two configuration resolved from the initialized ELF data:
PD1 b0464868 (file offset 0x467868), PD2 d04cd1f0 (file offset
0x4d01f0) both contain 0x001400c8. Both WSIB pause helpers use
the upper halfword (default 20) as a fixed read count. Each reads
0xb3d01c after delay(1); the value is not a loop-exit condition.
PD1 b0342700 and PD2 d03670a0 multiply delay argument by 24
and wait on the 64-bit c31:30 counter (24 ticks per unit; clock
frequency not independently measured here). The reset helper then
sets bit 2 of WFSS_CC (PD1 0xb60120, PD2 0xb60124), delay(100),
clears bit 2, and writes 1 at 0xb3c004. Post-reset/unpause writes
0 at 0xb3c004 on the observed configuration branch. Initialized
defaults are not proof that runtime overrides never change them.
Stage two is deliberately not included in this single-variable trial.

Qualification evidence directory:
admissions/wave7-pmac-bit12-20261212 under the Asus coordinator.
Do not arm another physical trial before linked module and host
qualification are complete. Existing diagnostic boot remains parked.

The HWMLO diagnostic format has two constant-zero arguments for
wsib_r1_idle and wsib_r1_sm_states; these are not hardware samples.
PD1 b0076830..b0076868 and PD2 d007d914..d007d94c load r18
from PMAC0+0x212cc and r19 from PMAC0+0x70e0, then place them
at outgoing stack offsets 0x1c and 0x20, respectively. Matching
the format descriptors b0550b40 / d05ceb70 identifies these
as sfm_clr (device 0xaa12cc) and sfm_wr_ovflow (0xa870e0).
These are useful future read-only observations, not qualified
idle indications. They are not included in the already-building
bit-12 candidate.

The firmware-local object referenced at context+0xa8 also stores
PMAC configuration mirrors: PD1 b006d4f8 / PD2 d0073eb8 store
at object+0x130 and update PMAC0+0x212fc; neighboring helpers
mirror halfwords at +0x126 and +0x128 into PMAC0+0x21300.
This supports a configuration/shadow role for that object, rather
than an assumption that stage-one's +0x16c store is debug-only.

#### Stage-one shadow allocation and DMAC debug register cross-check

The original PMAC configuration shadow is dynamically allocated, not
an unidentified fixed firmware register. PD1 b006db14..b006db74
and PD2 d00744d4..d0074534 allocate 0x178 bytes and store the pointer
at b05160b8/d057f360 (the stage-one context +0xa8). A second 0x40
allocation occupies context+0xac. The initialization is called from
b0061218/d006730c. The stage-one +0x16c
write is near the end of the original 0x178-byte shadow allocation.
Other PMAC helpers also update this object. No raw DSP memory writes
are part of the native diagnostic; the isolated PMAC bit experiment
remains independent of firmware-local shadow state.

The vendor whal_debug.c line 305 format (PD1 descriptor b0550000,
PD2 d05ce030) correlates seven actual DMAC words, in argument order:

| Firmware label | Device offset |
| --- | --- |
| DMAC_IDLE | 0x90a004 |
| TLV_READY | 0x90a000 |
| ISR_S7 | 0x90301c |
| ISR_S8 | 0x903020 |
| TXOLE_CONFIG | 0x90c000 |
| TXOLE SM_STATES M0_R1 | 0x91000c |
| TXOLE SM_STATES M1_R1 | 0x91300c |

PD2 d00732f8..d0073358 loads these offsets directly relative to
the mapped device base and places the values at outgoing stack
offsets 0..0x18. PD1 b006c9b8..b006c9fc uses GP-relative pointers
for the first four: initialized GP b0549000 from b0000014 and
b0001024, GP+0x22b0 file offset 0x54e2b0 contains e5903008 and
e590a000. The remaining three use direct device-mapped addresses.
Both images therefore agree on the exact register routes. The
neighboring CRYPTO debug format (PD1 b0550020, PD2 d05ce050)
records an iteration index and reads TLV_READY 0x90a000,
IDLE_STATUS 0x94c018 and TLV_INTF_STATE 0x94c020 three times.
Do not infer a mask or idle polarity from format names; these are
future observation candidates, not a DMA fence. The firmware reads
the ISR words during an error-handler path; read side effects need
independent qualification before adding these to the native trial.

The initial host checks and linked build both timed out at the
600-second execution limit; abandoned build directories and helper
worktree removed, evidence retained. Subsequent host lint diagnosed
one unreadable hexadecimal test literal, fixed in 01ab6433 (test
only, no module source change). Strict all-target ath12k Clippy
passed on the pinned nightly. The replacement linked build continues
against exact d4130ff6, preserving the isolated experiment.

#### Vendor stage-ten idle predicates

The later dispatcher is not just another reset-register write.
PD1 b014dd9c table b04341dc (file offset 0x4371dc) and PD2
d0168b38 table d0495114 (file offset 0x498114) dispatch stages
10..14. Their first entries b014ddd4/d0168b70 call
b014dc64/d01689e0. On the common branch, b0062780/d0068690
poll device words 0x906020 and 0x909020 for mask 0x01800000,
with 1000 iterations and delay(10). Each successful word is
latched, so this is not necessarily a simultaneous sample.
The following b0062750/d006865c requires the full word
0x9030a4 == 0x7f, also bounded to 1000 iterations.
The watchdog log (PD1 descriptor b05504d0 at b006d06c..b006d0a0,
PD2 d05ce500 at d0073a2c..d0073a60) independently identifies
the first two registers as dmcmn_idle_wlan0 and dmcmn_idle_wlan1.
The active-PMAC branch instead uses b006270c/d0068618 to poll
PMAC0+0x9288 (0xa89288) for mask 0x01800000. Further conditions
in b006263c/d0068548 and b00624f0/d0068410 remain to be mapped.
The common-branch failure assertion is conditional on config byte
bit 3; initialized bytes b0471da5/d04d96cd both equal 0x02,
so a successful vendor recovery alone cannot prove these checks
passed. Runtime configuration may differ. These read predicates
provide concrete next observations, not proof of DMA isolation.

#### PMAC bit-12 candidate qualified and armed

2026-12-12 17:52:32 UTC: exact driver d4130ff6722ade7b1ca7306cf03a9de4eb9094ab
linked successfully. Test-only literal correction 01ab6433 passed
strict all-target Clippy and 13 QMI tests; original 87 focused tests
passed. Host results sealed in admissions/wave7-pmac-bit12-20261212/host-results.sha256.
Module 271590a192710805097d744216fc5671c5c96784f00385ed1bea24db4cac847e,
note 5350c881db0a3d6ce557fbd844b874e4f181c9d151a8db09f0611dba6545b112.
ABI closure and 3444 function stack frames passed (maximum 2048).
Known non-allocatable .stack_sizes modpost warning; no link failure.
Temporary helper worktree/build directories removed.
Old armed and terminal receipts, host and module receipts verified.
Parked boot f4cf0278-7193-495d-9e1e-526ccdfd078c, original kernel
notes, three running remoteprocs and decoded stock environment
matched the previous trial except for boot UUID. Reused sealed
one-shot trial.setenv; complete armed environment exactly matched
the prior sealed environment. FIT unchanged. Physical receipt:
admissions/wave7-pmac-bit12-physical-trial-20261212/armed.sha256.
Awaiting operator full cold power transition. No diagnostic module
insertion in the old powered epoch. Stage-ten observations and
WSIB reset intentionally deferred until this isolated test returns.

#### 2026-12-12 — physical isolated stage-one PMAC bit trial

Fresh cold boot 9d02a4dc-83a0-484b-8a5a-379c5365a0f2, original
kernel note, all three remoteprocs offline at entry, bootcmd=bootipq,
bootfail=0. Physical wired carrier returned; fresh ED25519 key
corroborated by dedicated route and original MAC. Source d4130ff6,
module 271590a192710805097d744216fc5671c5c96784f00385ed1bea24db4cac847e,
loaded note 5350c881db0a3d6ce557fbd844b874e4f181c9d151a8db09f0611dba6545b112.
Native runtime reached on both radios; addressed cache flush/unblock
succeeded on both, original block restored. Stage zero held
0x944078=0x20; paired stage-one hardware gate returned
original [0xc00,0xc00], held [0x1c00,0x1c00]. Both exact held
PMAC words rechecked immediately before WLAN OFF. WSIB words
0xb3c000=0, 0xb3d01c=0xf, all four PMAC credit samples zero and
available, including after bit12. General WBM/REO gates succeeded
on both. Ordinary aggregate idle NotIndicated, 1049 paired polls
over two seconds, no access/restore failure. Held sequencer=0x13,
interface=0x63001f, signals=0x14, nonempty=0, WBM=0x174fff,
WBM sequence=0, REO idle=0, PD1 states [0x40000000,0],
PD2 [0,0x10], TQM sources=0xfefef3ff and sequence=0x71d1e1a1.
These match the previous stage-zero-only result. Isolated
stage-one hardware bit is not sufficient; original firmware shadow
and WSIB stage were not replicated. No release authority.

Receipt: admissions/wave7-pmac-bit12-physical-trial-20261212/
terminal.sha256; armed and terminal manifests verified. One-shot
harness completed and exact loaded note matched. Both radio
processors and common remoteproc remain running in retained
cold-only owner; wired management remains accessible. Temporary
lease released; persistent #404 hold remains. Keep this boot
parked. Next investigation should instrument the already mapped
vendor stage-ten DMCMN and PMAC idle predicates and resolve stage-two
WSIB pause semantics before selecting the next controlled experiment.

#### Stage-two pause-only candidate and vendor diagnostic predicates

Candidate 559f211bd4295d48ceceed02b30649ccb9671225 retains both
physically qualified early gates, then holds WSIB bit 7 at
0xb3c000 on both members. Expected baseline 0 -> 0x80.
The same typed paired-gate machinery rechecks both full words
and all earlier gates during each write and before each member's
WLAN OFF. It does NOT pulse WFSS_CC or drive Master Sync, nor
claim to implement the entire vendor stage-two routine.
No new DSP writes or direct host LMAC MMIO accesses.

Refactored sequential QMI predicate observations into one shared
reader that retains every original read result and individual
Some(true), Some(false), or None (unavailable/refused) verdict.
Families are sampled before peer hold, after cache restore,
after DMAC, after PMAC bit12 and after WSIB pause:
- pmac-credit: existing four low-14-bit zero checks.
- stage-ten: 0x906020/0x909020 & 0x01800000 == 0x01800000,
  full 0x9030a4 == 0x7f, PMAC0 0xa89288 with same mask.
- hwmlo: PMAC0+0x24170 low four bits zero, +0x243a0 low three
  bits zero, and WSIB 0xb3d01c low two bits both set.
  These are individual comparisons, not the complete recovery
  state machine. PD2 d007db90..d007dc34 allows an alternate
  exit after 30 iterations when 0xb3d01c bits 0/1 are set
  and (PMAC+0x24170 & 0xd)==4. Next d007dc38..d007dc7c
  checks +0x243a0 & 7 == 0; d007dc80..d007dcd4 checks
  WSIB bits 0 and 1 from separate reads. Each loop has a
  1000-iteration bound. Previous physical WSIB value 0xf
  already satisfies the latter bit test. This is not a
  terminal DMA fence.
Raw additional observations: 0xb3c004 (master-sync control),
0xaa12cc (SFM clear), 0xa870e0 (SFM overflow), all original
firmware-relative offsets; no writes to these words.

Correction to earlier stage-two address transcription: exact PD1
b006dc90..b006dca0 loads r17 with signed immediate -0x1a49fee0,
i.e. 0xe5b60120, not 0xe5b60110. The PD1 device offset is
0xb60120, PD2 d0074570 uses 0xb60124. Both assert bit 2,
delay(100), clear bit 2, then write 1 to 0xb3c004 (log
"WSIB Reset done & Master sync high"). The post-reset helper
performs its fixed-count reads then writes zero to 0xb3c004
(log "WSIB-idle:%u & Master sync low"), unless the reset
option byte bit7 requires assertion. Initialized config
PD1 b0464858 / PD2 d04cd1e0 = 0x00000250. No QMI pulse timing
equivalence assumed. These reset operations are not in the
pause-only candidate.

Host focused tests passed 90/90, including exact WSIB write
encoding and masked versus full-word predicate tests. Clippy's
first pass requested a doc paragraph separator, corrected by
adceb3634cee73e240592030ecb740005a0f08aa (doc only).
Qualification: admissions/wave7-wsib-pause-20261212.

#### Vendor MXI idle tests and subsequent reset stage

Both exact images contain whal_umac_cmn.c assertion strings:
PD1 b0410798 (UMXI), b04107f8 (DMXI), b0410848 (PMXI);
PD2 d043bb78, d043bbd8, d043bc28 respectively.
PD1 b00624f0 / PD2 d0068410 select UMXI with argument 0,
DMXI with argument 1; PD1 b006263c / PD2 d0068548 implement PMXI.
Their predicates are:

| Interface | State word, ==0x211 | FIFO pointer word | Watchdog word, ==0 |
| --- | --- | --- | --- |
| UMXI | 0xa300c4 | 0xa30128 | 0xa300f8 |
| DMXI | 0x9000c4 | 0x900128 | 0x9000f8 |
| PMXI (PMAC0) | 0xa830c4 | 0xa83128 | 0xa830f8 |

The FIFO check makes four ordered reads a,b,c,d of the same word,
requiring (((b>>16) XOR (a>>24)) OR ((c>>8) XOR d)) & 0x3f == 0.
The three predicates latch independently in a bounded 1000-poll
loop with delay(10), not a simultaneous proof of idle. Exact
generated QCA5332/QCN6432 UMAC headers identify these UMXI offsets
as WMAC_GXI_SM_STATES_IX_0 (0x211: read address, write address,
write data fields all 1), MXI_CMD_FIFO_DBG_STS (four six-bit
pointers), and GXI_WDOG_WARN_STATUS. DMXI and PMXI routes come
from the actual instructions, not a purported matching header.
The option word at PD1 b0464858 / PD2 d04cd1e0 initializes to
0x250: bits 1/2/3 (UMXI/DMXI/PMXI panic on timeout) are clear.
The default vendor recovery can thus proceed despite failed
individual MXI idle checks. Separate stage-ten panic option
b0471da5/d04d96cd bit3 is likewise initially clear.

Stage 12 PD1 b014de20 -> b00767b4 / PD2 d0168bbc -> d007d870
requires device 0xa40008 == 0, writes 0x8f0, clears TQM
prefetch bit3 and TX-enable bit0 in 0xa3c000, delays 5, clears
0xa40008, and increments a firmware counter. Exact generated
headers identify 0xa40008 as UMRCM_SOFTRESET: 0x8f0 selects
MXI, WBM, TQM, TCL and REO; notably does NOT select NOC bit0,
CMEM bit1, TRC bit8, or debug bit10. The next helper handles
firmware software-owner cleanup. Stage 14 PD1 b014dd54 / PD2
d0168ad0 also toggles TQM bit0 set, delay10, clear, delay10, set.
These are recovery operations, not a retained fabric isolation
contract. No reset writes added to the candidate.

The pause-only experiment was deliberately frozen before this
new MXI evidence was found: additional instrumentation can be
chosen based on its result rather than rebuilding the same
candidate. Host strict all-target Clippy and formatting passed
after doc-only adceb363. Exact linked source 559f211b passed
ARM64 ABI/closure and all 3449 stack frames (max 2048 bytes).
Module SHA256 7c01349ff56c902a9c372f471132e7b15eb52abfeb4d4dca972c2f16e152ac7e.
On 2026-12-12 18:15:40Z, verified parked boot
9d02a4dc-83a0-484b-8a5a-379c5365a0f2, stock env and original
kernel note; rearmed sealed retained FIT, no image rewrite.
Receipt admissions/wave7-wsib-pause-physical-trial-20261212/
armed.sha256, lease.2ha7otI1. Await full cold power transition.

#### WSIB pause trial: physical result

Operator cold transition verified: new boot
efd8e328-ac78-4c83-a1c8-6159bc15593d, original kernel note,
all three remoteprocs initially offline, bootcmd=bootipq,
bootfail=0. Dedicated wired route and expected MAC confirmed;
fresh RAM-boot ED25519 key independently scanned on the same
route and used with strict host-key checking. Exact admitted
559f211b module loaded note 44e0b9b325c6b1b39a6896c85a2a41017023090e5c9697576ab489769997c9af.
Both members reached runtime and addressed REO flush/unblock
completed successfully. DMAC original 0x21 -> 0x20, PMAC
0xc00 -> 0x1c00 on both. WSIB gate returned Access(EBUSY)
before completion; no successful WSIB receipt, no WLAN OFF
or aggregate idle trial. No QMI diagnostic rejection or
logged host-hold mismatch preceding the failure. Current
log does not distinguish an earlier gate revalidation
mismatch from an unlogged owner/access failure, nor prove
whether a WSIB write was issued. Do not claim that WSIB
hardware rejected a write. One-shot epoch retained; all
three remoteprocs running, original module loaded and
wired management remains accessible.

Before peer hold, 0x906020 = 0x03870cf1 on both, matching
0x01800000; after DMAC gate it no longer matches on either.
The aggregate 0x9030a4 initially 0x6f on both, after DMAC
0x67/0x6f, after PMAC 0x67/0x67, expected 0x7f. Thus bits
3 and 4 are missing in the final sampled word. PMAC0
0xa89288 initially 0x0195f30d on both, after DMAC and PMAC
0x0094f10c/0x0195f30d: only member 0 loses the expected
0x01800000 predicate. 0x909020 and 0xb3c004 unavailable
(0xdeadc0de), not zero. All four PMAC credit words zero
throughout, HWMLO predicates match throughout, WSIB status
0xf; SFM diagnostic words zero. Last observed WSIB control
zero on both before entering failed gate operation.
These findings narrow remaining work to the failed
DMAC/PMAC and MXI conditions, not PMAC credit exhaustion.
Next: locate exact early gate/access failure (log stage,
member, actual and held words), add MXI observations and
resolve the missing aggregate status bits before choosing
another write experiment.

Receipt admissions/wave7-wsib-pause-physical-trial-20261212/
terminal.sha256; start.rc=1; verified all terminal artifacts.
Temporary lease released; persistent issue 404 hold retained.
No second insertion, reset or FIT modification.

#### MXI observation and precise WSIB error attribution

Candidate c4fc9f338f7d5c34a95415393cff5f9a526d0915 retains
the existing three-gate experiment, including the original
hold and no-retry requirements. The prior physical Access(EBUSY)
did not identify which phase failed. PreResetPairError now
records Baseline, BeforeWrite(member), Write(member), or
AfterWrite(member) and the original error; word mismatches
retain both complete expected and observed pairs. The adapter
logs each intended write before submission, prior gate mismatch
with active gate, held gate, member and full expected/actual
words, and host hold access failure. No relaxation of existing
admission checks. Tests inject failure at every paired read
phase and check exactly how many writes occurred.

MxiSample reads all three original interfaces at the five
existing pre-OFF observation phases: state, four ordered FIFO
reads, watchdog. It retains all raw ReadResult values and
separate optional comparison results. It evaluates exactly
the vendor six-bit pointer comparisons, not a simultaneous
FIFO snapshot. An inaccessible or refused word stays unavailable.
Correction to the previous description of the vendor loop:
state and FIFO successes are latched; watchdog reads are
also conditional on state not yet equalling 0x211, and the
loop substitutes zero after state succeeds. See PD2
d00684b0..d00684c8 and d00685b4..d00685c4; the native
observation deliberately reads watchdog even when state matches.
No MXI writes, resets or new direct MMIO routes.

Additional independent firmware cross-reference for aggregate
DMAC status: the whalDmacReset dispatcher (PD1 b0074db8,
PD2 d007bd60, format descriptors b0550990/d05ce9c0)
calls b006f018/d0075b88. Its conditional helper
b006efe4/d0075b50 requires bit5 in both 0x906020 and
0x909020 before returning bit4 of 0x9030a4. This is a
real firmware predicate for one reset branch, not merely
a debug label. Another helper b006efb8/d0075b08 selects
0x24 and 0x2f in 0x944564, reads 0x94455c, combines
five low bits of the first word and two low bits of the
second, and XORs 0x7f. These are selector-dependent debug
operations; no new selector writes are introduced. Exact
hardware block names for aggregate bits 3 and 4 remain
unresolved. Independent whal_sring.c descriptors
b0551010/d05cf050 confirm the label DMAC_IDLE_CMN for
0x9030a4. The stage-ten common branch checks both DMCMN
idle predicates before even reading the aggregate; default
panic-on-failure bit is clear. Native samples are individual
observations, not a claim that the firmware selected this
particular recovery branch at runtime.

93 focused regression tests passed; pinned nightly formatting
passed. Initial Clippy flagged doc paragraph length and exact
six-bit mask style. Corrected by 87e444519c11eeeefe39fda462706e9deb237012
(doc separator and narrow lint expectation, no runtime changes).
Host retry job job_e28b4160ce82 and original exact linked
source build job job_3467e0827376; admission directory
admissions/wave7-mxi-20261212. Prior WSIB trial remains parked;
no new arm before qualification.

MXI candidate qualification complete: 93 focused tests, pinned
nightly formatting and strict all-target Clippy passed. Exact
source c4fc9f33 linked to the retained kernel with ABI/closure
and all 3453 stack frames (maximum 2048 bytes) passing. Lint-only
87e44451 does not change runtime behavior. Module SHA256
c7dff4c92873880a16c88d3cf53860fa856b4e791a8a78b7a2a172d03d635224,
note SHA256 7e31cfeaee5f5b614ec29cabfae6e3f963a7c3834714f0292d15710b0a4575a9.
Temporary target and helper worktrees removed. Retained existing
non-allocatable .stack_sizes warning did not prevent successful link.
Old armed and terminal manifests, new host and module manifests
verified. Previous failed WSIB epoch efd8e328-ac78-4c83-a1c8-6159bc15593d
and original kernel note, powered remoteprocs and decoded stock
environment matched. At 2026-12-12 18:35:42Z rearmed the exact
retained FIT one-shot environment; complete readback matched.
Physical receipt admissions/wave7-mxi-physical-trial-20261212/
armed.sha256, lease.pVsYgXql. Await operator full cold transition.
No additional writes to radio registers in the parked epoch.

#### MXI physical trial: exact failure localized

Fresh boot c9396758-dc65-45b5-b358-3bc46211bb31, original
kernel note, all three remoteprocs initially offline. Both
radios reached native runtime. Exact c4fc9f33 module loaded,
note 7e31cfeaee5f5b614ec29cabfae6e3f963a7c3834714f0292d15710b0a4575a9.
DMAC and PMAC paired writes both acknowledged and independently
read back (0x21 -> 0x20, 0xc00 -> 0x1c00). At uptime 76.647491
the RXDMA/REO host-hold verification returned Changed; at
76.678516 WSIB returned Access { phase: Baseline, error: EBUSY }.
There was no WSIB write intent, no WLAN OFF, no aggregate idle
trial. This is the driver's held REO endpoint equality check,
NOT firmware refusal of a WSIB write. The failure path first
checks eligibility, then same_original, then enable. Changed
therefore means a currently eligible endpoint differed from
the original snapshot after masking MISC bits 6/7. Exact member,
endpoint and field are not yet logged. Do not remove the check
or presume a harmless change. Compare original and current
descriptor base/size/writeback, MISC, ring ID, occupancy, peer
routes and MLO engine control; identify the actual difference
before deciding how the admission invariant should be expressed.
Both exact generated UMAC headers define MLO SM_STATE3 mask
0x180 and MISC SM_STATE1/2 mask 0x3f00, which eligibility already
requires zero. MLO bit15 is FETCH_SAME_POINTER_ERR_INT_REG_CLR;
its actual physical change has not been demonstrated.

All 24 MXI observations before hold, after cache restore, after
DMAC and after PMAC had state 0x211 and watchdog zero. FIFO
comparison results (UMXI, DMXI, PMXI):
before hold: PD1 F,F,T; PD2 F,T,T;
after cache restore: PD1 T,F,T; PD2 F,F,T;
after DMAC: PD1 T,T,T; PD2 F,F,T;
after PMAC: PD1 T,T,F; PD2 T,F,T.
The four FIFO reads are separated by QMI exchanges; a mismatch
does not establish persistent occupancy. All compared fields
were accessible. No proof of aggregate DMA retirement.

Receipt admissions/wave7-mxi-physical-trial-20261212/terminal.sha256,
armed and terminal manifests verified, start.rc=1. Both radio
processors and common remoteproc remain running; wired management
accessible; temporary lease released, persistent 404 hold retained.
No second insertion, keep parked. Next work: audit the exact
held REO endpoint comparison and record original/current words
for the rejected endpoint without relaxing genuine invariants.

#### Peer hold comparison and MXI correction

Reanalysis of the 24 distinct MXI samples from the preceding
physical trial: all 96 raw FIFO words have equal six-bit read
and write pointers within each individual word. The mismatches
reported by the vendor four-read predicate were comparisons
across intervening pointer advancement, not evidence of
persistent FIFO occupancy. For example, PD2 DMXI after PMAC
bit12 read 0x00001818, 0x0c0c1d1d, 0x19191d1d, 0x0a0a0202.
All state words were 0x211 and watchdog words zero. Native
diagnostic now separately reports four same-word comparisons;
the firmware-exact comparison remains reported independently.
Neither observation is a fabric isolation witness.

Source dfa24d81 and type-inference correction 4f3bcde8 replace
the undifferentiated peer Changed result with exact member,
ring, field, original and observed values. The shared endpoint
verification preserves the previous equality and eligibility
conditions. On a host-hold failure the adapter logs the full
original and observed endpoint inventories from that very
comparison, including post-OFF failures. No second hardware
read needed to reconstruct the mismatch. No unsupported
normalization of MLO control or address fields.

Additional firmware evidence: stage 11 (PD1 b014dde4,
PD2 d0168b80) uses b00623d0/d00682f0 with mask 1 followed by
mask 2; stage 13 uses mask 2 followed by mask 4. The per-ring
handler b0061e8c/d0067e6c dispatches mode 0 (close), mode 1
(pointer reset), and mode 2 (reopen). In mode 0, the
b0061800/d00678ec helper writes zero to consumer prefetch
timer before b0061910/d00679d4 clears interval field 0x70
on both local producer and consumer, then b0061b30/d0067ba8
clears MISC enable 0x40. Mode 2 writes timer 3 and interval
1 before reenable. The enable helper waits on the state
machine predicate on reenable; the pointer reset helper
b0061c20/d0067c40 also invokes that bounded wait (200
iterations, delay100) before clearing pointer-related fields
and software-owned writebacks. These are recovery operations,
not a retirement witness.

Exact routes: PD2 d04b94b0 table entries 3/4 are 0xa38150
and 0xa381e0 (REO consumer prefetch timers). PD1 b0061870
and b0061878 write the same device offsets. Both generated
headers give timer mask 7, prefetch status at timer+4,
count mask 0xff0000. PD2 ring IDs 0x22/0x23 in the
d043b760 jump table select d00679b4/d00679bc, timer
0xa3c548/0xa3c5d8; PD1 b0410384 table selects
b00618f0/b00618f8, timer 0xa3c544/0xa3c5d4. Both are TQM
consumer timers. The paired interval helper addresses
RXDMA 0x94286c/0x9428fc and REO 0xa38184/0xa38214.
PD2 d04b8950/d04b8960 tables select TQM consumer/producer
engine words 0xa3c57c/0xa3c69c and 0xa3c60c/0xa3c72c.
PD1 counterparts are four bytes lower, per exact headers.
These controls are absent from our existing enable-only
peer closure. This is a concrete next implementation
hypothesis; runtime equivalence of interval zero and a
stopped fetch engine has not yet been demonstrated.
Do not silently treat an unexpected changed ring word as
benign. The current qualified candidate is deliberately
unchanged in write behavior to identify the actual field.

101 focused tests including peer-admission/rxdma-peer and
QMI regression cases passed; pinned nightly formatting and
strict all-target Clippy passed. Initial type-inference error
fixed by 4f3bcde8; failed build directories removed.
Exact 4f3bcde8 linked module ABI/closure and all 3460 stack
frames pass (maximum 2048). Module SHA256
d2657f0339793ed343b1c9b32b3a4d0f3f857d93e7f1b5498df9914f5423f8a7,
note SHA256 acee856b269984df43e32ed9174f0ee4981e9d75ab7ceb5fa0fccc1145c999ed.
Receipts verified. At 2026-12-12 18:56:33Z rearmed retained
FIT without rewriting it, old boot
c9396758-dc65-45b5-b358-3bc46211bb31. Exact stock environment
and armed readback matched. Physical receipt:
admissions/wave7-peer-difference-physical-trial-20261212/armed.sha256;
lease.dqvGC8P6. Await operator full cold power transition.

#### Peer fetch model and retained fresh boot

2026-12-12 20:04 CET: fresh peer-difference trial boot
7ee073fc-7211-4575-ab0b-f1f1b7b83578 verified, exact retained
kernel note, preflight marker present, all three remoteprocs
offline, bootipq and bootfail=0. Initial receipt saved.
The combined module transfer and harness invocation was
rejected before execution by the tool. No physical result
or additional cold transition. Preserve this ready boot.

Reanalysis of committed physical fixture files
wave7-rxmlo-admission.txt and wave7-tqmmlo-admission.txt:
all configured phase-zero endpoints have engine 0xa0415,
enabled and fetch interval 1. RXDMA/REO fixture contains
6 configured disabled phase-one and 2 phase-two observations;
TQM fixture contains 8 configured disabled phase-one and 4
phase-two observations. All 20 disabled observations retain
engine 0xa0415 and interval 1. These counts include both
firmware and independent host observations. Clearing enable
does not clear fetch configuration. This does not by itself
establish continuing bus requests.

Source 4ff47a81 implements shared MloRing engine and
consumer-only prefetch timer/status address mapping, exact
MloEngineWord field decoding (interval 0x70, state3 0x180),
and MloFetchSample/ConsumerPrefetch read-only inventory.
The model preserves refusals and unavailable words and
distinguishes timer mode, prefetch count and internal tail.
Configured captured 0xa0415 would become 0xa0405 under
the vendor interval-clear operation. This is a proposed
value, not a hardware write. Existing endpoint admission
uses the shared engine address. No new runtime writes.
26 targeted QMI/peer-admission tests passed. Host checks
under admissions/wave7-peer-fetch-model-20261212; strict
Clippy job job_2711e41a94d5. The previously qualified
4f3bcde8 module remains the pending physical candidate.

#### Vendor-derived fetch closure implementation

Source 3985321c implements the portable retained FetchSession
in dp_hw/peer/admission/fetch.rs; abefb689 binds prefetch
samples to the original boot, chip and link family and shares
consumer register decoding with the existing QMI model.
The existing Session retains the unmodified original geometry
and separate expected engine words; both paths use its same
endpoint verification. No rebasing on later hardware samples.

The proposed sequence clears configured consumer timer modes,
then clears both ends' pointer-fetch interval fields, then
uses existing source-first enable closure. Each proposed write
remains pending until independent complete paired readback
confirms the exact expected values and previously held controls.
No new write if a timer reopens, geometry/route/engine changes,
prefetch status unavailable or count nonzero, or original boot
or chip/family differs. Already closed controls are skipped;
unconfigured endpoints retain their original control words.
Independent host reobservation also checks original consumer
timers, prefetch counts and expected engines before/after OFF.
This is admission readback, not a DMA retirement witness.

The tests use physically captured RXDMA/REO and TQM geometry
with explicitly synthetic consumer timer/count observations
(the old physical captures did not include these registers).
They exercise both full ten-operation sequences, missing
readback, reopened timer/interval, busy/unavailable prefetch,
already held controls, dormant rings and foreign origin.
33 focused tests passed. First strict lint requested const
for propose(), fixed in abefb689. Final strict lint result
under admissions/wave7-peer-fetch-closure-20261212.

This is portable sequencing, not yet integrated into the
kernel diagnostic transport. No new physical trial launched.
The exact earlier 4f3bcde8 diagnostic remains the candidate
for resolving the original unexpected REO field. The previous
launch tool rejection was not retried through the repaired
SSH wrapper. SentinelO2 standard artifact c6ea5f8 deployed
on Asus from cold-storage; executable SHA256
4a9c2b58e2bb911ebe6126e87bd9a7dfb54a7fba8e11fb452d0225b898decb79.
Read-only wrapper smoke returned kernel 6.18.64 and
boot 7ee073fc-7211-4575-ab0b-f1f1b7b83578. Temporary physical
lease expired; persistent issue 404 hold remains. No further
cold transition requested.

#### Integration of fetch-stop sequence into original Wave7 owner

Source 275a00ef replaces the enable-only peer admission owner
in the kernel Wave7 adapter with FetchSession. Each original
firmware sample is followed by consumer timer/status observations
on the same original command lane, with existing powered epoch
checks. A single proposed timer/interval operation is encoded as
the standard four-byte WLFW diagnostic write, restricted to the
typed FetchWrite produced by the retained session; firmware boot
owner validates chip layout and original service identity before
reserving the request. The original source-first enable changes
retain their existing transport. Every next step requires a new
paired sample and exact prior-control readback. The original
inventory is not replaced. No new direct host register writes.

The independent host readback now includes consumer timer/status
under the same paired powered locks and fixed-window checks as
the original endpoint geometry. It accesses only qualified UMAC
consumer addresses (REO and TQM), never RXDMA via host. Prior
and post-OFF hold verification use the same original FetchSession.
Logs record exact issued fetch control and failed peer inventory
or timer samples. Runtime behavior has not been physically tested.

Prior portable model strict Clippy and sealed host receipt pass.
139 targeted regression tests passed for integrated source
275a00ef (includes firmware_boot and wlfw). Exact wire addresses
and four-byte payloads tested for both real fixture topologies;
foreign chip/service rejected before lane reservation, original
phase guard retained. Host prefetch observation tests include
exact addresses and unavailable read rejection. Fixture timer
and count values are synthetic, unlike original geometry.
Host strict lint and ARM64 qualification launched in
admissions/wave7-peer-fetch-transport-20261212.
The earlier qualified peer-difference candidate remains unexecuted.
No additional power cycle, deployment or diagnostic launch
performed in this checkpoint.

ARM64 exact integrated source 275a00ef qualified as development
module. ABI/closure and all 3480 stack-frame checks passed;
maximum 2048 bytes, wireless_ath12k.o max 1952. Module SHA256
b3ab2335e7ec9a061147d94160738dbe252d94f95fbe561e3179f35ba6ed7c96;
note SHA256 6a858bc69de92e061411382fd036bdfc544db7ffa42e99bd0281f7879b0e48e6.
Both checksums verified. Helper and module build worktrees removed.
The first integrated Clippy run flagged three test-only style
issues. 51972dec factors the exact wire assertion into a helper
and preserves the same byte comparisons. All ten peer-admission
tests passed again. Final strict lint job job_b14cce999275.
No physical invocation was performed in this turn.

#### Final live-member admission verification

Integrated source 275a00ef and test-only 51972dec host
qualification is complete, including strict all-target
Clippy; sealed host-results.sha256 verified. Re-review
identified two concrete temporal gaps: a whole paired QMI
sample spans many transactions before the selected register
write, and independent host readback does not see the local
RXDMA producers after the first member's WLAN OFF.

Source 32c055af retains each proposed fetch control's exact
before-word and verifies it immediately before publication.
The existing MloEnable similarly retains its original MISC
word, excluding only the separate read-only idle indication.
No write if the target has changed; no rebase on a changed
word. This is a narrowed check-to-write interval, not an
atomic hardware compare-and-swap. Exact expected full-word
readback and previous pair checks remain required.

Before each still-running member's own OFF, verify its full
original firmware-side RXDMA/REO and TQM inventories and
consumer fetch controls. This uses only that member's
original live command lane, not the already OFF peer. It
creates no new operation and shares original comparison
logic with paired verification. Initial and final rejection
logs preserve consumer timer/status and endpoint inventory.

66 focused tests passed for 32c055af, including immediate
prepublication target matches, already-disabled and restore
MISC semantics, post-closure reopening of a QCN RXDMA
interval or enable bit, nonempty prefetch, incomplete closure,
and foreign member. Host qualification job job_b4f9909c474e;
ARM64 qualification job job_79593b5193b0, admission directory
wave7-peer-final-live-20261212. No physical change yet.

#### Integrated fetch-stop physical result and dormant route root cause

Exact source 32c055af, 66 focused tests, strict Clippy and
ARM64 ABI/closure qualification passed, 3486 stack-frame
checks, max 2048 bytes. Module SHA256
8ae35fb10f28d1d93e62802ceadad2430392e1981fcf139e2bfd6e48b4a38344,
note SHA256 f0c061628c2110cf48f0d875a38601803050c2f5b1422f5ebf1bd0d4724b3e29.
Both host and module manifests verified. Temporary build
worktrees removed. Reused the unexposed verified boot
7ee073fc-7211-4575-ab0b-f1f1b7b83578 with the new qualified
module; admission receipt refers separately to the earlier
one-shot armed manifest, no FIT or env rewrite. Standard
campaign hardware-run/SSH development harness executed
successfully (not the rejected prior candidate invocation).

Physical receipt admissions/wave7-peer-final-live-physical-trial-20261212/
admission.sha256 and terminal.sha256 verified. Both radios
reached native runtime. All 20 fetch/enable operations
completed: per family two configured consumer timer 3->0,
four interval 0xa0415->0xa0405 and four enable 0x43->3.
Exact publication/readback and paired host checks succeeded
through the cache restoration and early DMAC and PMAC
gates. DMAC 0x21->0x20, PMAC 0xc00->0x1c00 on both.
Stage-ten DMCMN after PMAC remains 0x2840450/0x2860cd0;
aggregate 0x67 both. Fetch controls alone did not establish
aggregate idle. At uptime 3090.048198 WSIB baseline host
verification failed with exact Changed member 0, ReoIn2,
field Doorbell, original 0, observed 0x1000a99114.
No WSIB write, OFF or aggregate trial. start.rc=1.
Both configured REO consumers retained original geometry,
occupancy 0x3ff80000, original routes, cleared MISC=3 and
engine=0xa0405; configured timer/count zero. The rejected
IPQ dormant REO IN2 retains base/size/writeback/ID/status/
pointer-read/engine all zero, MISC=0x80, timer=3/count=0.
Its only changed field was the doorbell target. QCN dormant
IN1 remained zero in this run. Both original firmware
processors and common remoteproc remain powered, wired
management intact. Temp lease released; permanent #404
hold retained.

Corroboration: older physical RXDMA/REO, TQM and WBM
fixtures contain the same 0x1000a99114 route on unconfigured
rings. Exact vendor HWMLO recovery PD1 b0076be8..b0076c98
and PD2 d007dcdc..d007de0c program the same default doorbell
to all twelve local MLO endpoints without configuring
descriptor storage or enabling rings: low24 of PMAC base
+0x19114, high word 0x10. PD1 b0076c90 writes REO IN2
doorbell directly; caller b0076ff4 in HWMLO reset. PD2
caller d007e160. Restore helpers b0076c9c/d007de10
condition on registered ring object and its active flag
before restoring original doorbells; wrapper loops
b0076df8/d007df64. This explains why dormant endpoints
can retain default doorbells while configured endpoints
retain original routes. The observed change is consistent
with this recovery mechanism, but does not prove that the
full vendor reset ran at this moment. Do not equate discrete
held-control samples with continuous inactivity.

Source 688173b1 corrects the shared peer endpoint comparison:
doorbell-only changes are not treated as allocation/route
ownership changes when both original and current endpoints
are wholly dormant (no descriptor geometry or writeback,
enable clear, state fields clear, valid zero ID/occupancy/
pointer fetch, engine zero). Valid address width/alignment
still required; all other fields and active routes compared
exactly. Original raw inventory preserved. No additional
hardware writes. Regression recreates actual IPQ IN2
transition including timer 3/count0 and rejects malformed
address, newly active fetch/engine or changed configured
doorbell. Host job job_8443264462fc, ARM64 job
job_edb1927b112c in admissions/wave7-dormant-doorbell-20261212.
Router now parked; next full cold transition only after
new candidate qualification and one-shot rearm.

Dormant-doorbell source 688173b1 qualification complete:
37 focused tests, strict Clippy and formatting passed.
ARM64 ABI/closure and 3487 stack-frame checks passed
(maximum 2048 bytes). Module SHA256
07bf7f733df2a4c3b369c04b7be39f0cc466e2b6971a5ed6698aa48baf952648,
note SHA256 a00ec123f957f4d8f775f435fedadabb86bb60c047ebb2c2fcd955905e9a964f.
All prior physical, host and module manifests verified.
Retained FIT one-shot rearmed at 2026-12-12 20:03:54Z;
stock environment and armed readback matched exactly.
Previous powered boot 7ee073fc-7211-4575-ab0b-f1f1b7b83578.
Receipt admissions/wave7-dormant-doorbell-physical-trial-20261212/
armed.sha256; worker wr-peer-fetch-20261212, lease.Q0o16nCW.
Await operator full cold power transition. No FIT rewrite.

#### Dormant route correction physical result

Boot 6fef2779-f7d8-4fb6-944d-9e4d94630b5c, exact kernel
note and three offline remoteprocs at entry, bootcmd bootipq
and bootfail 0. Source 688173b1, module/note matched the
armed manifest. Standard campaign harness launched normally.
Both radios reached runtime and all twenty peer operations
passed again. Cache restoration and both early gate writes
completed. The dormant route comparison did not reject.

DMAC held 0x20 on both. PMAC gate receipt at uptime
110.342706 held 0x1c00 on both; individual reads at
110.359749 (PD1) and 110.450255 (PD2) agreed. At
111.240161 the WSIB baseline revalidation observed PD1
PMAC 0xc00 rather than 0x1c00. Host peer hold had passed;
no WSIB write was issued. start.rc=1; no OFF/aggregate
trial. Actual loss of bit12, not an endpoint equality error.
Terminal retains all three powered remoteprocs, original
module and wired management. Receipt
admissions/wave7-dormant-doorbell-physical-trial-20261212/
terminal.sha256 and armed.sha256 verified. Temporary lease
released, persistent issue 404 hold retained.

Exact firmware stage1 setter b006dcc0/d00746bc updates
both [context+0xa8]+0x16c shadow and PMAC bit12. Post-reset
b014d774/d01684e8 calls that setter with zero.
Separate HWMLO reset restore b0077234/d007e3a4 clears
bit12 directly, and immediately afterward invokes registered
ring doorbell restoration b0077244/d007e3c4. That is the
same recovery family that initializes default doorbells
on dormant rings, observed in the previous physical test.
Thus asynchronous firmware recovery is a concrete candidate
for both observations, not proven executed in this boot.
Trace the real recovery trigger and owner-side synchronization
before choosing further register changes. Do not mask the
lost bit or treat faster repeated writes as sustained closure.
No new trial armed; keep router powered pending a substantive
fix.

#### WSI fast-recovery trigger and firmware-owned suspend (2026-12-12)

Exact WBE1.4 PD1 interrupt handler b006a594 reads raw status
at device 0xb68350 (b006a5a4), then tests bit 1 (b006a5b8).
PD2 d0070c3c reads 0xb68354 (d0070c68/d0070c6c).
Both increment the WSIB interrupt reset counter (PD1 gp+0xb50,
PD2 gp+0xb68) and invoke the hardware-MLO fast-recovery
recipe, including the PMAC bit12 clear and conditional
registered-doorbell restoration previously traced. First and
fourth words are status; intervening words are the corresponding
masks, as shown by AND and status writeback in the handler.
PD1 b006a820/824 and PD2 d0070eec/ef8 explicitly acknowledge
status, then reread. Thus a zero post-failure sample does not
exclude prior autonomous recovery. Do not mask or acknowledge
these firmware-owned interrupts from the host.

Firmware descriptors b0550b60/b0550b70 and d05ceb90/d05ceba0
log fast-recovery entry/exit timestamps and interrupt reset
count (whal_hwmlo_reset.c:909/927). Callers b006a69c/6fc and
d0070d48/d0d90. The firmware also creates a diagnostic record
with base identifier 0x6000f and dynamic bits 8..12. Its live
host delivery/record format remains unqualified; do not assume
embedded descriptor ordinal is a wire log identifier.

WMI PDEV suspend command 0x11001 is present in both exact
images (PD1 table file offset 0x479d48, handler b0276db8;
PD2 0x4e1738, handler d0297fec). Dispatch b027712c/d0298364
reads PDEV and suspend option from parsed fields +4/+8.
PDEV 1 selects local index 0 at b0277454/d0298688. Option 1
invokes the WAL PDEV suspend path b01022bc/d011d4c4 (reason
0x1b and suspend request), stores suspend state in original
firmware owners, and calls HTC suspension b0320b60/d03437f4.
Option 0 skips the WAL request in this branch. PD1 HTC code
at b0320b70..0c04 checks outstanding transport counters via
b031f5a4 and can send control message 6 via b03203dc; the
native transport already parses SuspendAck, SuspendNack and
Wakeup. That is not evidence that the hardware interrupt
handler is joined or that all DMA is fenced. Investigate
owner-bound PDEV suspend before HIF join, and whether WLFW
remains usable afterward; do not add unqualified suspend to
the shutdown path or assume ACK proves WSI inactivity.

A read-only WSI sample in the existing powered-trial lane
now captures both banks before peer hold and after gate
failure, retaining refusal/unavailable semantics and original
error. No extra reads between successful gate operations.
No router operation or new cold trial was initiated.

#### Paired PDEV suspend candidate qualified and armed

Exact module source f38af86ca803220ca170698cd6766fa324a3a8ff
includes one-shot original-PDEV suspend before HIF closure
and codec visibility correction. 185 focused integration
tests plus the independent CE descriptor/publication/completion/
control-RX regression in 9ad8c371 passed. Strict all-target
Clippy and focused CE/suspend lint passed. Kernel ARM64
ABI and closure qualification passed, 3498 stack-frame
checks, maximum 2048 bytes (wireless_ath12k.o 1952).
Module SHA256
08abe1b56d481a02d1499a79cc898ff647311880ff5a02f381d376e5bdd6b8f0,
note SHA256
84f0d5682e3c4dc06e3a332ebd48a1f091bc997b79302d642f55aac6ade2b67d.
Both verified. Qualification path
admissions/wave7-paired-pdev-suspend-20261212/linked.
Sccache generation update interrupted the earlier builds;
normal managed resume used. First kernel visibility error
fixed by public codec export, no local compiler bypass.

Firmware trace correction in 68f01f37: WSI event tracer
call passes length 0x28 and uses a filtered circular
0x30-byte slot, not a 24-byte wire record. Status and counter
are at payload +8/+12 (slot +0x10/+0x14). HTC suspend itself
changes tracer suspend state; absent logs cannot establish
recovery inactivity. WAL suspend work is conditional on
original radio state, HTC ACK does not directly test its
completion. The actual register observations and original
WLFW lane remain the qualification boundary.

Previous parked boot 6fef2779-f7d8-4fb6-944d-9e4d94630b5c.
Prior armed and terminal manifests verified; exact current
stock environment and new armed readback matched. Retained
FIT one-shot rearmed at 2026-12-12T21:36:36Z, no FIT rewrite.
Worker wr-paired-suspend-20261212, lease.zI92st4P.
Receipt admissions/wave7-paired-pdev-suspend-physical-trial-20261212/
armed.sha256 (includes revised harness). Await full operator
cold power transition. No live suspend, module transfer or
launch yet. Next trial must distinguish paired HTC ACK,
original WLFW accessibility, peer and PMAC hold stability,
and actual aggregate idle outcome.

Fresh paired suspend trial boot 0ad1d38c-6e7a-4934-862a-fcafe6ead4e4
verified at 21:39 UTC: expected kernel note, preflight marker,
three offline remoteprocs, bootcmd bootipq, bootfail zero.
Dedicated wired route and original MAC verified; new host key
fingerprint SHA256:DF1KbbOesC01bkoCewohDiddXu+W86VCYRK1GuajvJg.
The combined module transfer and diagnostic launch request was
rejected by the tool safety check before execution. Independent
read-only inspection confirmed same boot, three offline remoteprocs,
and no attempt marker. No physical suspend result yet; retain this
unexposed fresh boot, no additional cold power transition required.
