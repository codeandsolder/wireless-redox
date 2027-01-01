# Wave7 native physical smoke harness (#400)

## Contract

This is preparation for physical #362, not a substitute for it. #362
retains its #272 production package dependency and also waits for this
harness. #311 still requires physical #362 and the AP/TX/RX owners.
Only #362 may run the native physical lifecycle modes. The harness
never flashes, reboots, writes bootfail, or manufactures the image's
preinit/startup/watchdog receipts.

## Diagnostic AP group rekey

The private JSON input to `wave7-cold-boot.sh ap-configure` accepts the
required `ssid` and `key` fields, plus optional integer
`wpa_group_rekey` seconds from 30 through 86400. Omitting it preserves the
existing receipt format and hostapd timer defaults. Use `30` or `60` for
a controlled test. The ordinary `wifi reload` and netifd path applies the
UCI option. The harness checks the sealed configuration at setup and on
both sides of the traffic measurement. Observing a timer setting alone
does not prove a successful group key handshake. The credentials stay in
the private JSON input and never appear in receipts.

Use the actual published, #272-qualified native artifacts. Fetch both
repositories' origin/main and retain the real linked Kbuild ELF(s),
flat binary/binaries and DTBs until pin preparation finishes. The
existing OpenWrt extraction, FIT and image-root tools are authoritative.
No staged root or management-only probe can replace the emitted image.
The immutable production marker selects wireless_ath12k_native in
separate-wiphy mode. Initial RF capabilities and actual operation are
whatever the physical frontend truthfully implements.

## Preparation and physical sequence

From the wireless-redox checkout, using a dedicated receipt directory
outside Git and an exact published OpenWrt build tree:

~~~sh
scripts/physical-wireless/wave7-smoke.sh prepare nand \
    "$OPENWRT" "$KERNEL" "$NAND_SYSUPGRADE" none "$RECEIPTS/nand"
scripts/physical-wireless/wave7-smoke.sh prepare ram \
    "$OPENWRT" "$KERNEL" "$NAND_SYSUPGRADE" "$RAM_FIT" "$RECEIPTS/ram"
~~~

The NAND archive must be accepted by the shared actual emitted-image
extractor, and the RAM FIT must independently match the actual linked
kernel and attested NAND filesystem. The harness binds the entire
linked kernel ELF to the flat FIT kernel payload, including the actual
allocated .notes bytes at __start_notes..__stop_notes, and extracts
the actual installed module's .note.gnu.build-id. It pins the source
revisions, raw kernel FIT and SquashFS sizes/hashes, RF band and exact
payload manifest (current-release module files, both RF pin manifests,
native marker, all four boot owners, regulatory database and signature,
release files). It neither substitutes a second package solver nor
trusts a release string as a kernel identity.

Acquire Wave7 via the campaign scheduler. The script calls hardware-run
itself and requires the canonical lease, so do not wrap the script in
another hardware-run. Take the read-only stock snapshot before changing
any boot or persistent configuration:

~~~sh
"$CAMPAIGN" hardware-acquire "$WORKER" 30 "Native smoke and stock recovery" Wave7
scripts/physical-wireless/wave7-smoke.sh stock-snapshot \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$RECEIPTS/stock"
~~~

The snapshot checks the physical board, exact wired peer route and
learned bridge FDB port, committed NAND boot, original stock platform
bindings, stock remoteproc group and active AP. It records the actual
static kernel volume, SquashFS filesystem bytes, immutable release,
live wireless configuration, module closure and firmware digests and
stable AP/link identities. It excludes dynamic wdev/ifindex and traffic
counters. The stock kernel may have stripped build-ID notes; do not
interpret its zero-filled sysfs note as a valid build identity.

Only then use the already-qualified external OpenWrt boot/rollback
workflow. Before a NAND transition, the currently executing upgrader
must implement the published named-overlay/backup semantics; do not
rely on the destination image fixing its predecessor. Use the existing
converted separate-wiphy configuration. For the initial smoke cycle
all radio devices must be disabled and netifd must be idle. Ensure
independent wired management and a known-good stock return path. For
RAM boot use the qualified UART/TFTP path or previously qualified
vendor OTA mechanism, not an invented SSH-only RAM boot. Renew the
lease when necessary; keep the operation lock through physical
commands and release promptly when stock is restored.

After the native boot owner has completed its own checks:

~~~sh
scripts/physical-wireless/wave7-smoke.sh verify-native \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$RECEIPTS/nand" \
    "$RECEIPTS/stock" "$RECEIPTS/native"
~~~

The live runtime kernel must have the exact linked nonzero note;
NAND must also contain the exact static FIT and SquashFS payload.
The actual RAM boot must have no mounted NAND root/overlay. The
immutable and live file manifest must equal the attested image. Only
after matching the helper bytes does the harness invoke the shared
image guard and live firmware pin verification. Require the existing
boot-owner success receipts, a changed boot ID, both original
physical devices bound to the exact native module, both separate
wiphys, all three original remoteprocs running, and the exact
loaded module GNU build-ID note. The wired bridge FDB must still
locate the SSH peer on a live physical nonwireless port.

After the normal userspace owners have been stopped/quiesced (all
wifi-device sections disabled, no pending operation or interface,
DFS broker daemon closed), perform one paired lifecycle:

~~~sh
scripts/physical-wireless/wave7-smoke.sh cycle \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$RECEIPTS/nand" \
    "$RECEIPTS/native" "$RECEIPTS/cycle"
~~~

This requires the same verified boot and pins and at least five
minutes of remaining lease. The #355 driver pins executable module
text until retirement. Its first normal platform unbind retires
the complete group while both original devices remain available
to the physical fence. Confirm both UserPDs and the shared root
offline and no wiphys or interfaces before detaching the second
platform callback. Only then rmmod, require absent family and class
and both devices unbound, and use the exact image's one-shot startup
helper with a private temporary receipt to reload the entire group.
Require the same exact module note, both wiphys, firmware and wired
management. Never force unload, continue after incomplete retirement,
or retry a failed non-fallible removal. Use the established qualified
stock recovery path if any step fails; preserve the incomplete receipt.

After restoration, compare a fresh boot with the original snapshot:

~~~sh
scripts/physical-wireless/wave7-smoke.sh verify-restored \
    "$CAMPAIGN" "$WORKER" "$LEASE" "$RECEIPTS/stock" \
    "$RECEIPTS/restored"
"$CAMPAIGN" hardware-release "$WORKER" "$LEASE"
~~~

A successful restore requires a different boot ID, identical stock
kernel, actual immutable SquashFS filesystem, live module/firmware and
wireless configuration digests, original stable AP/link identity,
original stock platform owners and running remoteprocs, and wired
management. All receipt directories are new and mode-private. Failed
observations retain incomplete status. This harness does not claim
physical DMA isolation from a mock or from kernel/module names; #354
must already have supplied the physically qualified fence.

## 2026-12-10 implementation evidence

Live #272 was claimed by another worker; all five available tasks had
active owners. #400 was admitted as independent preparation in the
ordered campaign manifest, before blocked #362, without removing
any existing prerequisite. The #362 physical acceptance gate remains
blocked by the production package.

Two short read-only scheduler leases on actual Wave7 were released
after observing stock boot b916552d-0815-4b7b-b39b-0a49020f2117,
r0+39019-fd9d5b09c1-ap-dhcp-guard8, kernel 6.18.64, bootfail=0,
board acer,wave7. Both original platform nodes were bound to
ath12k_wifi7_ahb, root and both UserPDs running. The original AP
had 2412 MHz/EHT20 and 5975 MHz/EHT160 links, and the management
peer 192.168.76.2 routed via br-lan. The actual static UBI0 kernel
volume named kernel (4948456 bytes) hashed to
59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e.
The root block hash (whole device, including unused tail) was
dcbbadb14e0d975a300a377f523c401113786cbd06b3d0e873b79fe98484d6fc.
No device mutation.

The actual stock /sys/kernel/notes contained exactly 84 zero bytes:
4fea5e6a3ec5f5474a26d858bc77b6d7bd3ab864ea02d988683fdc648602b248.
The real prepared ARM64 Kbuild ELF has an allocated 84-byte .notes
section and a GNU SHA-1 build ID. OpenWrt Kernel/CopyImage historically
removes .notes; the native package worker was notified to preserve
it and reconcile the existing RAM flat-binary reproduction.
OpenWrt strip-kmod.sh likewise removes the module build ID unless
KEEP_BUILD_ID is set; require preservation for the production module.
These are exact runtime identity requirements, not extra optional RF
features. The actual Kbuild ELF note retained by the corrected
flat binary hashes to f739c65e83bf8ab5fd6b18d7681782e5bd039f9b7140ad1510c5622e991d93ea.
The real stripped variant is rejected. Initial local harness regression
and ShellCheck pass. Full native physical smoke remains #362.

Final offline checks use actual 6.18.64 ARM64 Kbuild vmlinux and
crypto/cmac.ko. The retained module note hash is
c45d067ef39fb0f6cbd5da0b26ce855b0985aa080d8753024c33943ee8f49648;
removing the actual module build ID is rejected as well. The receipt
seal covers the input manifest, pins, both notes, and emitted-image
attestation results. Native lifecycle evidence includes dmesg on exit.
The regression suite exercises changed/extra/symlinked payload files,
missing signature, ambiguous boot identities, zero build IDs, learned
bridge FDB port identity (including its high byte and ambiguous/local
records), and SquashFS bytes_used bounds. Actual target ARM64 BusyBox
ash and applets extracted from the retained 6 GHz stock image were
executed under QEMU: FDB port 258 and actual SquashFS bytes_used
10940024 both match the host observations and unsquashfs. This is
target userspace format evidence, not native hardware execution.
