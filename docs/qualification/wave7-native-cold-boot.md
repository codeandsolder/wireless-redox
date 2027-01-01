# Wave7 diagnostic cold boot (#404)

#404 covered the harness and #470 covered the physical AP trial.
The signed HE20 AP has since
completed protected association, bidirectional traffic, and periodic group
rekey under the diagnostic cold-boot flow, with stock return verified. See
[Wave 7 native AP traffic on 2.4 GHz](wave7-native-20mhz.md). These results
do not change production qualification or runtime recovery requirements.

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
the scheduler operation itself. Only the explicit `start` and `development-start` commands invoke a
one-shot radio startup. `development-start` inserts the separately
admitted replacement instead of the original image module. Maintain the lease continuously across
the diagnostic transition and recovery. No other worker may exercise
the device while retained DMA owners are exposed.

First complete #272's actual diagnostic FIT, linked initramfs and
selected-root verification. Use its exact artifacts, not staging files
that were never compared to the emitted image. The pin extractor is
not another package verifier:

```sh
scripts/physical-wireless/wave7-cold-boot.sh prepare \
    "$RAM_FIT" "$VERIFIED_RAM_ROOT" "$LINKED_RAM_ELF" "$FLAT_RAM_KERNEL" \
    "$RAM_KERNEL_CONFIG" "$RELEASE" "$OPENWRT_REV" "$WIRELESS_REV" "$OUT/pins"
```

For the integrated AP, insert `--ap "$AP_PACKAGE_EVIDENCE"` immediately
after `prepare`. Use the linked RAM kernel configuration
(`vmlinux-initramfs.config`) that the FIT verifier compared against
`extract-ikconfig`. The module-build `.config` can have a different
initramfs source and compressor even when the ABI matches.

This reuses the #400 note-extraction functions to reproduce the actual
flat kernel from the linked ELF, verify allocated kernel notes at
the original linker symbols, and extract the original module GNU note.
It pins exact FIT hash, source revisions, config bytes, module file,
kernel/module notes and a selected runtime payload manifest (common
boot policy, module closure, all preinit scripts, original radio firmware
bytes and the static userspace program/library/shared-data trees). The
userspace inventory is root-relative and includes file type, regular-file
mode and hash, and literal symlink targets without dereferencing an
extracted image into the host. Mutable APK state, UCI/credentials, logs
and /tmp are excluded. The full emitted FIT/initramfs/DTB proof remains
#272's responsibility. Pins are sealed using fixed filenames. Older pin
receipts without coldboot-userspace-manifest-v1 cannot authorize staging
or arming with this harness; extract fresh pins from the exact verified
root and retained artifact. Archived prior physical receipts remain
unchanged. No old FIT or boot environment needs modification. Status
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

Use the independently qualified UART-free NAND staging and one-shot
arming procedure below. The attempted TFTP route never delivered a
request and is not an alternative qualified loader. On the NAND route,
use the stage's exact original stock snapshot (`$OUT/stage/stock`) as
`$STOCK` throughout the entire observation, startup and restoration
chain; a separate snapshot is not the stage's baseline. Otherwise use
the original stock snapshot for the qualified boot route. Do not use
the stock production auto-probe/watchdog or ordinary warm reboot
workflow. When the verified RAM diagnostic is running but before the
one-shot startup, after the image's offline preflight completes:

The physical operator must remount /sys read-only before observing or
exposing the diagnostic driver (in the actual startup mount namespace).
All sysfs aliases must have read-only VFS and superblock options, with
exactly one complete, unshadowed sysfs at /sys and no debugfs or tracefs
mount anywhere. The observer also calls the exact image's shared mount
admission function. The observer
checks this before and after each observation, including traffic identity.
The shared image admission must enforce the same policy immediately
before the single exposure; observation does not authorize later
remounts. The observer itself makes no mount changes. Static userspace bytes are
checked in the full payload admission and again at the AP preflight,
pre-publication and trailing active-state boundaries. These checks bind
files, not proof of continuous process execution or physical DMA retirement. The exact live DT must also
carry the zero-length /chosen/wireless-redox,coldboot-diagnostic boolean.
Both sealed observations must bind the DT, read-only sysfs and disabled
Linux reboot policy; older receipts lacking those observations cannot
authorize diagnostic traffic.

```sh
scripts/physical-wireless/wave7-cold-boot.sh observe unexposed \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$STOCK" none "$OUT/unexposed"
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
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$STOCK" \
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
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$STOCK" \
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
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/pins" "$STOCK" "$OUT/start" "$OUT/running"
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

### First single-link AP preparation

#### Retained userspace configuration and startup requirements

The actual admitted fourth RAM root was reverified against #272's
independent 1010-entry package replay (inventory SHA256
`fe4989a575b79ce7c345ca39aad390ed1fddfaa31a7beb4a9adc6f54d9baff02`).
The unmodified retained ARM64 ucode modules, wireless schemas and
`wifi.ap.generate` produce the real BSS configuration. Run the independent
offline fixture before the first single-link encrypted trial:

```sh
scripts/physical-wireless/wave7-ap-userspace.sh "$VERIFIED_RAM_ROOT" "$OUT/ap-userspace"
```

This runs the exact target musl loader, ucode, schema, BSS generator and
wpad parser under QEMU in a network-isolated bubblewrap namespace with
read-only host files and private `/run`. The PHY/device header is an
explicit test fixture, not a synthesized live radio report. HT20 SAE,
HT20 SAE+CCMP and HE20 SAE+CCMP produce one BSS with SAE, CCMP, WPA2
RSN, required PMF, AES-128-CMAC group management and WMM. The exact
wpad binary accepts the generated BSS and reaches isolated nl80211
driver initialization, which fails as intended. No RF operation, AP
activation or native-driver success is inferred. Short passphrase,
64-digit raw PSK without SAE password, and missing password are rejected
by the real generator. Plain SAE and explicit SAE+CCMP have identical
HT20 output. All keys are synthetic; no production credential is used.

The retained `mac80211.sh` is a ucode script, not a shell driver. Its
normal setup calls `iw reg set`, antenna/distance/TX power and optional
fragmentation/RTS settings, and invokes `/usr/share/hostap/wdev.uc`
before hostapd. The latter uses actual nl80211 NEW_INTERFACE (or
SET_INTERFACE for a reusable fullmac netdev) and rtnetlink link-up,
not a fabricated interface. The setup script ignores several individual
`system()` failures; a successful wrapper exit cannot qualify RF or
netdev readiness. Require original physical owners and live AP proof.

Exact retained wpad (2026.08.07~831364bf, SHA256
`648fbde34f8fff8fbcccb619bfd09065856c433314ab9537ce815f3b2ea465a2`)
requires a host-MLME AP management socket even for HT20. Its
`driver_nl80211.c:3269–3313` registers auth, assoc, reassoc, disassoc,
deauth and probe requests with an empty frame match; then action
prefixes 04, 0501, 0503, 0504, 06, 08, 09, 0a, 11, 7e, 7f. The
retained build enables IEEE80211BE, so the EHT prefixes 250b, 2500,
2502 are also registered regardless of the requested HT20 configuration.
Registration failures abort AP setup. Finally it unconditionally sends
`NL80211_CMD_UNEXPECTED_FRAME` (cmd83, same management socket,
`driver_nl80211.c:3186–3199`); this too is fatal if rejected. At
frontend `dc8b3cbb`, the schema has cmd83 but no typed route or original
RX-event owner. This is a shared cfg80211 gap, not a Wave7-specific
workaround. Linux 6.18.64 `nl80211.c:15520–15535,19089–19094` requires
an admin AP/P2P_GO netdev (not necessarily up), one original socket
per interface (second EBUSY); `mlme.c:828–829` clears the registration
on socket close. Events unicast WIPHY, IFINDEX, source MAC and optional
link to that namespace/socket (`nl80211.c:20739–20817`), including
unexpected class-3 and four-address variants. Bind native socket and
interface incarnations, require actual RX classification, and preserve
original ownership. #355 and #360 notified to integrate through their
shared dispatch/MLME paths.

The real generator also emits a QoS map and beacon protection by
default. `ap_drv_ops.c:1214–1222` invokes SET_QOS_MAP only when the
driver advertises QoS mapping, and `wpa_auth_glue.c:67–68` disables
beacon protection when not advertised. Do not falsely advertise either
feature; the ordinary PMF IGTK and management delivery remain required.
`SET_BSS` after beacon setup is sent but its return ignored by wpad;
implement the actual BSS parameters, not a success-only shim. TX queue
parameter errors are logged and setup continues. The hostapd config
fixture does not bypass any mandatory command or supply RF permission.

Sealed evidence on Asus:
`admissions/wave7-ap-userspace-contract-20261213-c303/contract.sha256`
(source excerpts with exact hashes, root inventory verification,
fixture logs and input manifest).

#### Live preparation

After the exact successful non-powered running observation, select the
physical wiphy from its `wiphy=` records (never assume a phy number).
Request the approved country through the original native regulatory
frontend and verify the resulting self-managed radio report. For the
first ordinary non-DFS 20 MHz trial, run the read-only admission:

```sh
scripts/physical-wireless/wave7-cold-boot.sh ap-preflight \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$RUNNING" \
    "$PHY" "$FREQ_MHZ" "$COUNTRY" "$OUT/ap-preflight"
```

This binds the original sealed running identity, actual loaded module,
physical wiphy parent, AP interface mode, frequency, self-managed
regulatory country and the presence of hostapd and netifd. It preserves
the raw iw reports and makes no RF, UCI, network, mount, module or boot
changes. It rejects missing or ambiguous channels, reported disabled,
no-IR, radar or no-20-MHz restrictions, and foreign or global-only
country reports. The pinned `iw phy … info` output can omit per-channel
NO_20MHZ and NO_HE flags. The driver's firmware and regulatory policy
must independently admit the requested mode and channel. After startup,
GET_INTERFACE verifies the actual 20 MHz configuration.

The 13 Dec stock reference is channel 1 / 2412 MHz / 20 MHz, country PL
and reported channel power limit 20 dBm (actual stock AP 18 dBm).
Use this straightforward integrated-radio baseline only if the new
native wiphy independently advertises and admits it; the stock report
is not transferable RF authority. Retained fourth image has ordinary
OpenWrt `wpad-basic-mbedtls`, netifd, iw, hostapd-common and ucode
nl80211/rtnl/ubus extensions. Exact retained ARM64 iw reports version 6.17;
its wpad runs as hostapd v2.12 with the admitted musl loader and image
only library paths (version invocation exits 1 normally). Its
`/etc/config/wireless` is not present
in the offline root; runtime config must come from the normal UCI
path. The actual `mac80211.sh` netifd setup accepts explicit `phy`
selection and uses nl80211/rtnl to configure the original interface;
the audited setup scripts do not need writable sysfs. Preserve the seal.
Avoid automatic radio
selection and `wifi config` defaults that can enable additional BSSes.
The next admitted FIT must contain the independently qualified
OpenWrt netifd retention owners from [9f94355b97](https://github.com/codeandsolder/openwrt-acer-wave-7/commit/9f94355b977cc189b6ff6b962c31969613262b41).
The original fourth FIT intentionally fails this gate. The source
checkpoint prevents automatic teardown/retry/reset after one actual
cold-boot AP handler reservation; it does not establish physical DMA
retirement. A new userspace implementation must be independently
qualified before accepting different owner hashes.

Configure the AP with the exact sealed preflight, not a second hand-made
UCI path. The operator supplies a private 0400/0600 JSON file with exactly
`ssid` and `key` strings matching the existing Wyse SAE lab profile.
No credential file, credential hash, or raw UCI/hostapd status is copied
to the public receipt. The file is streamed over authenticated SSH stdin,
not placed in command arguments. The real target ucode UCI cursor creates
and reopens a private config, preserving quoted and UTF-8 SSIDs and
passphrases, rejecting control bytes, invalid length or extra fields.
The selected channel number comes from the admitted `iw` observation;
use the actual supported HT20 or HE20 mode (6 GHz requires HE20).

```sh
scripts/physical-wireless/wave7-cold-boot.sh ap-configure \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$RUNNING" \
    "$OUT/ap-preflight" "$HTMODE" "$PRIVATE_CREDENTIALS_JSON" "$OUT/ap-configure"
```

This validates the original running/preflight/hold seals, repeats the
live read-only AP preflight, verifies both exact retention owner file
hashes, requires an empty/absent wireless UCI config, no cached or
service-provided wireless configuration, no existing wireless netdevs
or pending network/wireless changes, and unchanged wired `br-lan`
management. It reserves `/tmp/wave7-coldboot-ap-configure` before
rendering; repeats the live boot, artifact, RF selection, country,
parent, index and management guards immediately before publication.
It publishes exactly one ordinary `wifi-device` and one `wifi-iface`,
`wave7-diag-ap0`, mode ap, network lan, SAE+CCMP and required PMF.
The diagnostic HE20 config disables BSS coloring and spatial reuse.
The generated wireless config is private and RAM-only, the network
package is unchanged, and private staging is removed on exit. Before
publication the one-shot private reservation records the original rendered
wireless and network file digests (0700 directory, 0600 seals). These
secret-derived digests never leave the target. Published bytes must match
those original inputs before the single reload; an input change retains
the attempt instead of launching another one. It makes
one `wifi reload` request (never `wifi up`, which also performs down/up),
and only reads status afterward. No retry or teardown follows a failure.
The attempt marker and original recovery hold remain even on timeout.

`observed-ap-configured` requires the original netifd attempt and up
status, hostapd ENABLED with actual nl80211 PHY/frequency/SSID/BSSID,
actual single-link 20 MHz native AP identity, unchanged original
physical parent, wiphy index, running artifact and wired management.
It is not association, RF, traffic or runtime-retirement acceptance.
Use the actual observed `mac=` for the stock peer, not the original
MLD address by assumption. A failed/incomplete receipt is retained
with the transport result; do not retry on that boot. The private
credentials file is managed separately by the operator.

Offline verification: `wave7-ap-config-test.sh VERIFIED_RAM_ROOT
OPENWRT_REPOSITORY OUT` uses the actual retained ARM64 UCI/ucode/jsonfilter
and exact qualified retention-owner hashes in isolated namespaces.
The generated AP explicitly sets `bss_load_update_period=0`; netifd passes
that value to the signed hostapd configuration, disabling unsupported survey
polling and its BSS Load advertisement.
The test accepts either the original runtime or a verified AP root.
For the latter it replays the earlier netifd owner from OpenWrt
`0742d38ae2` as a negative control. The transaction fixtures simulate
the hardware and service observations. The ordinary cold-boot self-test checks the original
sealed host transport and receipt chain. The static payload fixture `wave7-coldboot-payload-test.sh VERIFIED_RAM_ROOT
OUT` compares host and actual ARM64 BusyBox ash/find/sort/xargs/stat/
readlink/sha256sum output on the exact retained root. Seventeen mutation
and isolation cases pass, including original program/data/module bytes,
file modes, symlink identity and malformed/nonregular inventory, with
mutable UCI/runtime inputs excluded. The fourth root still matches the
original 1010-entry replay; fresh pins reproduce every original identity
except the intentionally extended payload digest. Evidence under
`admissions/wave7-userspace-payload-binding-20261213-a3ffbf1b/`.
The isolated ARM64 transaction fixture also rejects eleven independent
active configuration mutations (including a change during observation) and
reopens the unchanged original inputs after each negative. A changed
static payload also rejects pre-publication and the trailing active
observation. The outer
receipt fixture rejects missing or unmatched configuration-binding evidence,
including before peer preparation and after peer restoration. Full coldboot,
NAND and native proof self-tests, ShellCheck and target BusyBox syntax pass.
Evidence: `admissions/wave7-private-ap-config-binding-20261213-a3ffbf1b`.
These tests are not a live hardware acceptance.

The existing Wyse lab SAE profile UUID is recorded by the shared
`wyse-lab-peer.sh`, also used by `wave7-baseline.sh`. The diagnostic AP
must use the profile's matching SSID and SAE secret. The lab proof mode
below checks that the original peer is idle, creates a uniquely named
NetworkManager temporary clone, requires SAE/PMF and pins the BSSID;
it clears inherited channel/route/DNS restrictions, uses no default
route, disables IPv6, and checks the actual single-link BSSID/frequency.
In check mode the peer has no IP addresses; in run mode use a verified
unused test IPv4 address in 192.168.76.0/24 and Asus wired server
`enp4s0f4u2u4` / 192.168.76.2. Wired management (`eno1`) must retain its
original index and global addresses. The helper does not read secrets
or modify the saved profile. It deletes only the temporary clone by
UUID on completion, including failure; never disconnects a foreign
active connection. The receipt records the unique profile name and
preflight/preparation/restoration output. A failed cleanup makes the
outer proof unsuccessful (`peer-restoration-failed`), and the operator
must recover the peer under the lease before releasing it. The existing
generic measure.sh enforces the route, negotiated security and both
endpoint wireless byte counters. Do not copy secret-bearing UCI output to the
receipt. A firewall allowance, if needed, must use the existing bounded
lab procedure, not a global ruleset change. The read-only stock baseline
found Wyse wlp2s0 idle, eno1 wired at 10.1.0.221, existing SAE profile
with autoconnect=no, and iperf3 3.22 on both traffic endpoints. Evidence
`admissions/wave7-ap-preflight-20261213-f51b` on Asus includes actual
stock iw/regulatory reports and retained ARM64 BusyBox parser checks.

The diagnostic AP proof uses #402's existing original AP/traffic
identity logic and the shared negotiated-security, peer, route and
counter measurements. The original boot and sealed pins must match the
completed running observation; the diagnostic runtime observation is
repeated before and after the traffic. Acquire Wave7 and Wyse together
and invoke the entire measurement inside one hardware-run (unlike the
stock/boot observer commands above):

```sh
"$CAMPAIGN" hardware-run "$WORKER" "$LEASE" \
    scripts/physical-wireless/wave7-native-proof.sh coldboot-lab-run \
    "$OUT/traffic" "$LEASE" "$OUT/pins" "$OUT/running" \
    "$OUT/ap-preflight" "$OUT/ap-configure" none \
    "$AP_IF" "$STA_IF" "$BSSID" "$FREQ_MHZ" "$WIDTH_MHZ" SAE CCMP CCMP yes \
    "$STA_IP" "$SERVER_IF" "$SERVER_IP" 30 1 3 "$PORT"
```

All diagnostic proof modes require the exact original preflight and
successful AP configuration receipts in addition to the running-module
receipt. The same semantic validator used at configuration completion
reopens the archived receipts, verifies the original seals, hold, boot,
RF selection, actual replacement note/hash and both original radio
parents, and projects the complete configured AP identity. An expired
historical lease does not invalidate its evidence; the active measurement
still requires a current joint lease. The requested AP, BSSID, frequency,
20 MHz width and SAE/CCMP/CCMP/PMF must match that configuration.
Before peer setup and after measurement, the live active-state capture
must match the original ifindex, WDEV, address, wiphy, radio group,
artifact and wired port. It also checks the actual original netifd
reservation/up status (not held, pending or failed), hostapd ENABLED and
matching nl80211 identity, single-link channel, retained policy hashes
and current self-managed RF country/channel. A visible but retained
interface is not active. The live observation brackets the original private
wireless and network file bindings and rejects symlinks, missing/private-seal
mode mismatches, pending UCI changes, runtime wireless overrides and
service-provided configuration at both boundaries. This rejects a changed
SSID even when hostapd reports the changed SSID, and a changed key or bridge
even when all WDEV fields remain equal. The nonsecret `ap_config_binding=matched`
field is mandatory in configuration and both live measurement observations;
a matching bracket is not atomic proof of all intervening execution.
The proof stores both original receipt seals,
reports and canonical configured identity; they are checked again at
completion. `ap-configured-identity PINS RUNNING PREFLIGHT CONFIGURED`
provides the same offline configuration-chain check, without live or
traffic acceptance.

The `coldboot-lab-check/run` modes configure and restore only the stock
Wyse peer within this same proof. The preconfigured-peer
`coldboot-check/run` modes remain the generic proof interface for a
separately managed association (including a native peer), but require
the same original configured AP. The lab modes additionally require
`none` and `wlp2s0`.
They require issue #404 and both devices. A production lease cannot
emit a diagnostic proof, and a diagnostic lease cannot emit a production
proof. Use actual expected security and authorized channel/width, not
example values as RF permission. The stock peer argument `none` makes
no claim about the station driver. Every direction's actual iw AP sample
must match the original physical parent, ifindex, WDEV and wiphy.
Outer receipt directory starts with wave7-coldboot-run and status is
`diagnostic-measured` (or `diagnostic-checked` for coldboot-check).
No production `measured` or `native-verified` receipt is created by
this outer path. The signed HE20 protected association, bidirectional
traffic, and periodic group rekey are documented in [Wave 7 native AP
traffic on 2.4 GHz](wave7-native-20mhz.md). Those results remain diagnostic
evidence. The inner measurement alone cannot qualify #311 or #246.
Production recovery still requires a separate demonstration.

Restore by the independently witnessed whole-board cold power procedure,
not ordinary software reboot. Verify the original stock contents and
physical management/AP, with a boot ID different from both the original
stock and the diagnostic:

```sh
scripts/physical-wireless/wave7-cold-boot.sh restored \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$STOCK" "$OUT/unexposed" \
    "$RESTORE_POWER_EVIDENCE" "$OUT/restored"
# The qualified NAND route also requires restoration of the staging area:
scripts/physical-wireless/wave7-cold-boot.sh nand-cleanup \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stage" "$OUT/restored" "$OUT/cleanup"
```

This reuses the exact #400 stock restoration comparison inside the
`stock/` subreceipt. The outer `diagnostic-restored` receipt seals the
external restoration power evidence, both boot identities, original
stock and diagnostic receipt hashes and original active recovery hold.
It does not itself clear that hold. If no diagnostic boot was observed,
use `none` only for that missing observation; it is not evidence that
no DMA was exposed. Stock identity equality does not by itself prove
supply loss. For NAND staging, require `nand-restored`, the full original
partition hash and original raw boot environment as well as
`diagnostic-restored`. Restore the original stock SSH trust and verify
strict stock SSH again. Only then may the supervising operator release
the hold and lease, recording both restoration seals (for the NAND route):

```sh
"$CAMPAIGN" hardware-unhold "$WORKER" "$LEASE" \
    "Cold-power witness, stock and NAND restored: $OUT/restored/restoration.sha256 $OUT/cleanup/cleanup.sha256" Wave7
"$CAMPAIGN" hardware-release "$WORKER" "$LEASE"
```

A different independently qualified boot route without NAND staging has
no NAND cleanup receipt; its own recovery contract still applies.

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

A new independently witnessed stock return need not erase and rewrite
the unchanged FIT. Under the same hold, use the sealed restoration
receipt and original stage to arm the exact retained payload again:

```sh
scripts/physical-wireless/wave7-cold-boot.sh nand-arm \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$OUT/stage" "$OUT/rearm" "$OUT/restored"
```

This selects the restored stock boot, not the historical staging boot,
and binds the restoration seal into the new arm receipt. The unchanged
remote guard verifies the original raw boot environment, geometry,
health and full staged partition hash before writing only bootcmd.
The interrupted-arm readback accepts the same final restoration
argument; it never repeats the write. A subsequent diagnostic boot
requires a new independent cold-power witness after the new arm.

For a batch of cold-only development iterations, optionally append a
count (2..8) to `nand-stage`. Default is one diagnostic boot. The same
exact staged FIT is reused; U-Boot persists the next bounded counter
state before each diagnostic launch. Before the last launch it removes
the temporary counter and restores `bootcmd=bootipq`. A failed NAND
read, CRC, returned bootm, invalid counter or failed save cannot launch
a diagnostic from that failure path and takes the stock fallback.
The saved boot selection is verified during arm; the bounded command
is tested offline. The count-two path has also passed physical consecutive
diagnostic boots, including the final automatic return to stock (see
below). Larger counts remain offline-tested only. No diagnostic Linux
NAND write is needed.
The original hold and lease cover the entire batch, including inactive
intervals; maintain or reacquire the same issue's lease as appropriate.
Every exposed iteration requires a newly witnessed full cold power
cycle before the next insertion, a fresh unexposed observation and
exact replacement admission. For the second and later observations,
pass the immediately preceding unexposed receipt instead of `none`:

```sh
scripts/physical-wireless/wave7-cold-boot.sh observe unexposed \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$STOCK" "$PREVIOUS_UNEXPOSED" "$OUT/unexposed"
```

This binds the prior observation digest and rejects reuse of its boot
ID. Verify the actual persisted count on that exact diagnostic boot:

```sh
scripts/physical-wireless/wave7-cold-boot.sh nand-batch-state \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$STAGE" "$OUT/unexposed" \
    "$COMPLETED_BOOTS" "$OUT/batch-state"
```

`COMPLETED_BOOTS` is the operator's expected ordinal (first launch is
1). The command requires the complete sealed stage, original hold and
unexposed receipt and validates the captured boot before and after the
read. It compares all persisted variables against the exact stage plan
with the expected decremented count, or the complete original variable
set when the count reaches zero. The original verified geometry is used
because the diagnostic RAM image lacks the stock fw_env.config; no
live file creation or environment write is necessary. It verifies both
bootloader copies, bootconfig, NAND geometry, health, raw CRC and erased
half, and repeated live hashes. It emits `nand-batch-observed` and a
separate seal only on an exact match. An observation does not attest
power loss or authorize insertion or hold release. The offline verifier
`wave7-bootenv.sh batch-state RAW_ENV NAND_PLAN COMPLETED_BOOTS` also
works on retained captures; a final variable match is not a byte-for-byte
stock recovery receipt. No extra stock boot, cleanup or NAND erase is
required between iterations. After the last diagnostic launch the next cold cycle
returns to stock; unused diagnostic boots can be consumed without
insertion. Verify exact original raw environment, stock identity and
bounded NAND cleanup once when leaving the batch. Never clear a hold
between exposed diagnostic boots. Do not select more boots than the
operator can recover from; two is the physically qualified batch size.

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

### Retained-ABI development modules

Use the already admitted diagnostic RAM FIT to test an exact successor
module without rebuilding or mutating the image. The development-module
qualification script must produce `development-module` status after exact
Kbuild/modpost, the 2048-byte stack gate, module closure and original ABI
input verification. `development-pins PINS ADMISSION` additionally joins
that receipt to the retained FIT's original module, kernel config, flat
kernel and OpenWrt revision; it emits the replacement hash, linked note,
source revision, actual profile and qualification digest.

The operator-supervised development start reuses the original cold-boot
transaction and full unexposed observation. Under the existing #404 hold and lease, the development-start transaction
automatically transfers the admitted binary to the exact unexposed boot's
writable tmpfs at `/tmp/wave7-development/<module_sha256>.ko`. The transfer
checks the original kernel note, boot ID, preflight marker and absent radio
owners before and after the bounded raw stream. It publishes only a
length- and digest-verified regular file, refuses conflicting existing
bytes, and records the stage result in the start seal. Failed staging
never reaches insertion. It does not change `/lib/modules`, the FIT, or
the original module. The remote start independently rechecks the full
original payload and replacement digest immediately before one insertion.
The supplied timeout is applied separately to staging and observation;
allow sufficient time on the same lease for both plus an independent
read-only diagnostic capture if insertion fails. The external execution
budget must cover all three operations and receipt sealing. Use:

```sh
scripts/physical-wireless/wave7-cold-boot.sh development-pins "$PINS" "$MODULE_ADMISSION"
scripts/physical-wireless/wave7-cold-boot.sh development-start \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$PINS" "$STOCK" "$UNEXPOSED" \
    "$POWER_WITNESS" "$OBSERVATION_SECONDS" "$OUT" "$MODULE_ADMISSION"
```

The sealed receipt binds both artifact identities, one-shot attempt,
IRQ snapshots, live log and the actual loaded replacement build ID.
Powered profiles must report the explicit completed-experiment marker;
generic epoch retention or silence is not completion. An explicit
failure takes precedence. Even a completed powered experiment is not
physical producer exclusion, DMA retirement, or baseline native radio
discovery. A non-powered `coldboot` replacement may enter the same
running-observation and encrypted-traffic qualification as the embedded
module; powered-reo and powered-idle receipts cannot. For the coldboot
replacement, `observe running` validates the sealed successful start,
records its replacement pins in the running observation, and checks
the original FIT payload separately from the staged file digest and
actual loaded module note. `measurement-pins`, `measurement-chain`
and `wave7-native-proof.sh coldboot-check/coldboot-run` preserve both
identities. The archived chain compares the exact development pins
against the original one-shot start; the live AP proof rechecks staged
bytes and loaded note before and after the shared traffic measurement.
No alternate powered-module owner can satisfy this route. The persistent
recovery hold remains until verified cold stock restoration.

For faster driver iterations on an admitted AP RAM image, explicitly build
the `coldboot-ap` development profile:

```sh
scripts/wave7-development-module.sh coldboot-ap \
    "$OPENWRT" "$KERNEL" "$VERIFIED_COLD_BOOT_AP_RAM" "$ORIGINAL_MODULE" \
    "$CANDIDATE_COMMIT" "$NEW_MODULE_ADMISSION"
```

Use the exact OpenWrt and Kbuild trees and original installed module recorded
by the `verified-coldboot-ap-ram` package verifier. The builder checks the
admitted build ABI and the separately embedded RAM kernel config. It
selects the same RF digest from the original module and retained profile,
checks the package seal, and requires a distinct replacement build ID.
Kbuild uses eight jobs by default. Set `WAVE7_DEVELOPMENT_JOBS=1` for a
serial baseline or set another positive job count for the build host.

Use the existing `development-pins`, `development-start`, and `observe
running` commands with AP observation pins from `prepare --ap`. Startup
stages the exact ELF in tmpfs while the module owner is absent, takes the
original boot's one-shot reservation, and verifies the replacement build
note before invoking the retained country helper. Then use the existing
`ap-preflight`, `ap-configure`, and traffic proof against the original
integrated radio and RF profile. The receipts identify the replacement
and apply to that supervised development boot. Publish and qualify the
signed AP image separately for a release.

### Paired-suspend physical successor (2026-12-13)

The retained fourth diagnostic FIT (SHA256
`097507437b3636c5705ace81ab00cd4ba1904edd1b1727af4db301704a7919fe`)
was rearmed from an independently verified cold-restored stock boot.
The original staged partition matched in full before and after arm;
only the planned boot environment changed. The new operator-witnessed
cold diagnostic boot was `b5c6aa21-5971-4ec9-a7bb-2e2e055ce863`.
The automatic development transfer and exact loaded-note check passed
on the physical board for the powered-idle successor `307d43a4`
(module SHA256
`e9ca3ec0be6e7d6638115ff11cc93dcfed161ffde7c8bc9bd2f528fbd57cf62c`,
3270872 bytes). Exact retained ARM64 Kbuild/modpost, 61-module closure
and the final linked 2048-byte stack limit were admitted before exposure.

Both original radios reached Runtime (3707/3758 ms). Both terminal
suspend commands were published on the original CE routes and both
serial-14 ACKs were observed, with the first reobserved before software
park. DMAC gates held at 0x20, both PMAC words initially held at 0x1c00,
and both WSIB pause writes reached 0x80. The pre-OFF verification then
found member 1 PMAC at 0xc00 rather than 0x1c00. Member 0 PMAC/WSIB
still held. The exact source's sequential stop loop reaches member 1
only after the correlated member 0 WLAN OFF receipt succeeds. Member 1
lost its gate before its own OFF; the diagnostic returned Backend(EBUSY)
and retained the original epoch without paired OFF or aggregate idle.
There was no immediate pair-wide pre-first-OFF check, so the trace does
not establish that member 0 OFF caused the loss. This is direct evidence
that the paired suspend ACK and WSIB pause do not establish persistent
PMAC exclusion. The WSI recovery producer
remains the #354 investigation; do not retry insertion or reassert a
lost gate in this exposed epoch. No encrypted traffic claim follows
from these observations.

The harness correctly recorded stage success, a single insertion,
the actual replacement note, both IRQ snapshots, a failed start and
an independent same-boot diagnostic. Both original platform drivers
and wiphys remained present, with all three remote processors running.
The complete sealed trial is under the coordinator admission
`admissions/wave7-successor-physical-20261213-0744/trial.sha256` on Asus.
See [#404 physical report](https://github.com/codeandsolder/wireless-redox/issues/404#issuecomment-7668429979)
and [#354 handoff](https://github.com/codeandsolder/wireless-redox/issues/354#issuecomment-7668431574).

### Exact stock recovery of the paired-suspend trial

The operator subsequently cold-restored stock boot
`d391ad56-eccf-41d9-82af-19bac1fc083e`. The first early read-only
stock snapshot correctly rejected uncommitted bootfail; the normal
stock service subsequently committed bootfail=0 and both MLO AP links
became ready. Do not write bootfail manually to force admission.
The fresh complete stock snapshot matched the original baseline,
including kernel/root/config/module/firmware and both radio identities.
The original raw environment and the complete 265027584-byte acerdata
partition were verified after bounded staging-extent cleanup. Original
partition SHA256 `258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6`;
zero bad blocks and uncorrectable ECC errors, corrected_bits=90.
Original stock SSH trust was restored and strict same-boot management
rechecked after cleanup. All restoration and cleanup seals verified;
recovery hold and exclusive lease released at 07:57 UTC, 2026-12-13.
The sealed final recovery evidence is beside the trial at
`stock-recovery/recovery.sha256`. The staged FIT is no longer present.

### Paired MLO teardown and two-boot diagnostic batch

The fourth-ABI successor 8193241d0efc86b4fc21deb3ab06c0237c9a1b1d
adds the stock-derived paired MLO teardown before suspend and a pair-wide
held-gate preflight before the first WLAN OFF, with explicit per-member
OFF receipts. Exact linked module SHA256
`dd03d8ea2d660c364ece8d066f014c736a07351ec649873fa3a4160fd05f74b7`,
linked note SHA256
`02fc21d98ae83e21937637e06e254eeff01f079d15d300e964d2ed79b4412a48`.
The retained module contains 3513 recorded frames, maximum 2048 bytes.
The original fourth FIT and development-pins verify; a fresh leased
stock observation reproduces the complete prior stock identity and
boot d391ad56-eccf-41d9-82af-19bac1fc083e. The exact previous flash_erase
recovery binary is still available. Evidence under
`admissions/wave7-mlo-teardown-preflight-20261213-34f9/`. This is a new
powered diagnostic, not an AP-capable coldboot replacement.

On 13 December 2026 the exact staged FIT and complete NAND partition
were verified, and the count-two environment armed. The operator cold
cycled directly into `20edef75-bc30-4c79-9a58-f64772bfe716`; exact kernel,
FIT payload, read-only sysfs, offline remoteprocs and persisted counter=1
were verified before insertion. The exact linked successor was inserted
once, with independent same-boot diagnostic capture after EBUSY.
Both original MLO teardown serial-14 and suspend serial-15 ACKs were
correlated. Both members passed DMAC/PMAC/WSIB preflight at
162.836–163.132 s. Member 0 passed its individual gate recheck and WLAN
OFF returned its receipt at 163.429874 s; member 1 PMAC reopened from
0x1c00 to 0xc00 at 163.780503 s. Member 1 OFF was withheld (attempted
[true, false]); original epoch retained. The surviving member WSI
sample was status0=0, mask0=63, mask1=2, status1=0. The value 2 is a mask,
not a pending WSI event. Correlated teardown and suspend plus the
pair-wide gate precheck do not provide persistent physical exclusion.
This narrows the loss interval but does not prove its firmware cause.
Do not repeat the same diagnostic or reassert the lost gate.

The second operator cold cycle directly booted the same admitted FIT
at `3ef828cc-e38f-4ce1-9a5a-200c46b55bd7`, with no intervening stock
boot. The fresh unexposed receipt binds the previous observation.
The last launch restored all 22 original environment variables and
removed the temporary counter before entering Linux. The raw
APPSBLENV hash temporarily differed because U-Boot sorted the bootfail
entry into key order instead of leaving it last; both CRCs were valid,
all values, zero padding and the erased unused half were identical.
No distinct qualified successor was available, so this second boot
was left unexposed. The third operator cold cycle returned directly
to stock `55649545-9616-4c98-9be2-84e4c859fa86`. After the ordinary
stock boot-success commit, bootfail=0, both MLO AP links and original
stock identity verified. The exact original raw APPSBLENV SHA256
`72d3b3741cfc1b6fa9615f2806840a196acf108046cb202187b68ff862ec9641`
and original strict SSH trust were restored. Do not write bootfail
manually or treat sorted variable equality as final raw restoration.
Evidence is under the above admission: `batch-stage`, `batch-arm`,
`batch-first/start/diagnostic/diagnostic.sha256`,
`batch-second/second-boot.sha256`, and
`batch-restock/restored/restoration.sha256`. Bounded NAND cleanup verified the complete original erased partition
SHA256 `258d5a30be59639a2a3bf46ce538ede57d1c6b781ce62daed789ceda91384da6`,
zero bad blocks and uncorrectable ECC, corrected_bits=8. Original
strict SSH trust and same stock boot verified after cleanup. Final
`batch-restock/recovery.sha256` binds all restoration/cleanup seals.
The issue hold and exclusive lease were released.
