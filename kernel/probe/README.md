# Native Kbuild integration probe

These diagnostic modules compile the five existing no_std crates as kernel
objects using the selected kernel's Rust flags and generated core metadata.
The shared wireless probe links the IEEE 802.11, MAC, cfg80211 and ath12k
crates; the independent MT7925 probe links the MT7925 core and shared
cfg80211 endpoint. Both use common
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
the repository. The C helpers use the effective <net/mac80211.h> and <net/cfg80211.h> headers;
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

The IEEE 802.11, MAC, ath12k and cfg80211 kernel objects and the independent
`ath12k_adapter_check.o` target compile with the target's strict Kbuild
flags, through the managed compiler cache. Use the same command above with
`ath12k_adapter_check.o` instead of `modules` for compile-only qualification.
No invocation-level lint overrides are needed. The ath12k and cfg80211
crates enforce `missing_docs` independently of Kbuild.

The composite `wireless_redox_probe.o` now links through the managed
compiler wrapper, including the module-entry procedural macro (the
`RUST_MODFILE` issue in sccache-deduplicated #608 is resolved). A complete
`Module.symvers`, final modpost and runtime qualification remain required.
Do not treat the successful composite link as a loadable module.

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
The diagnostic never invokes the hardware-facing adapter. Strict target
compilation passes; link and hardware qualification remain pending.

## CE IRQ and refill work

The compile-only modules `kernel/adapter/irq.rs` and
`kernel/adapter/refill.rs` connect the native generation-bound gates to
the target Linux IRQ/workqueue APIs. The IRQ set registers each distinct
physical line once with NO_AUTOEN and preallocates delayed work per pipe.
QCN6432 assigns six interrupt-driven CE pipes to five GIC MSI vectors:
CE0 and CE9 share a line and rearm it only after both owners complete.
IPQ5332 resolves the individual named direct IRQ resources. An IRQ-save raw spinlock serializes the small gate and queue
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

The physical IRQ allocation adapter resolves the exact MSI messages and
Linux IRQ assignments, retaining the allocation through HIF and NAPI
shutdown. Native QRTR and remoteproc adapters provide firmware transport
and a MultiPD firmware-stop barrier. The production platform must compose
these owners, join external callbacks and prove autonomous hardware DMA
quiescence before freeing resources. A firmware-stop barrier is not a
DMA fence. Strict target Kbuild checks the Rust adapters; host CI tests
the native state machines. Neither runs the device-facing code.

## Concrete CE/HIF and HTC startup

The serialized WLFW worker owns actual MSI acquisition, CE ring programming,
HIF startup and mandatory HTC connection/setup publication. The shared HIF
owner binds the original device, resources and peer group, preallocates all
11 CE rings (64,256 bytes), an 828-byte shared read-pointer table and packet
slots, and retains partial initialization for recovery. Ready ingress wakes
the same worker; the first one-second Ready timeout queues CE service using
the existing IRQ gate, and the second terminates startup. Connection
responses use exact publication-bound deadlines. A ring-full unpublished
command retains its mapping and reservation for bounded deferred retries.

The compile-only adapter explicitly instantiates the generic HIF/HTC/WLFW
worker graph and fenced HIF teardown with a diagnostic protocol/control type.
Retained function pointers force target code generation; no diagnostic
entry point invokes them. This is stronger than generic type checking but
not physical execution, production binding or full module-link qualification.

## Native WMI discovery and group datapath startup

The instantiated WLFW worker now drives primary WMI capability discovery,
coherent UMAC/LMAC/idle/REO allocations and initialization, group-wide
SPT/PPT publication, WMI INIT/Unified Ready, HTT version and shared peer
registry installation. A single physical inventory and publication gate
coordinate the group barriers. Each member retains the same HIF and
platform-resource owners; all partial DMA states survive into the existing
fenced recovery path. The same group also owns the WMI hardware-link routing index, actual
RXDMA refill/idle/link-return owners and shared packet pool, including
partial acquisition and bounded initial refill. Native HIF retains the device-local TX, REO, RX completion, reinjection
and monitor workers through startup and recovery. All members install
their workers and masked NAPI registrations, then publish the complete
LMAC command sequence before any member opens its NAPI gate. Initial
polls are queued while shared vectors stay masked. The upper-layer runtime
callback runs only after every member has enabled its NAPI set. Monitor
DMA ownership includes checked status TLVs, PPDU continuation/discard
boundaries and embedded capture-cookie retirement into the same original
pool. Capture payloads are synchronized and retained across polls until PPDU
completion; the sink receives bounded scatter-backed MPDUs with independent
MSDU status records, original decap formats and per-MPDU errors. Monitor
default-status filter is published during startup. The live HTC controller
exposes transactional full-capture, status-only and disable selections;
full capture requires an exact up monitor VDEV. Filter publication is not
a firmware acknowledgment or DMA fence. Ordered VDEV ingress drainage
and physical capture qualification remain separate work. The native sink receives a bounded radiotap prefix
and a scatter-backed MAC view for qualified raw or native-Wi-Fi captures.
Native reconstruction restores validated full MPDU-start header fields,
without copying bodies or manufacturing FCS. Native layout, FCS convention
and RSSI conversion are explicit radio-local policy. Unqualified or
irreversibly transformed output retains the original scatter capture with
a typed error.

The concrete radio runtime can bind an already registered/running radiotap
netdev to the exact published capture activation. The original controller
is the route authority; binding generations distinguish reactivation and
host rebind. Under RTNL acquire the netdev reference, close the exact
binding before stop/unregister, and unbind only once delivery leases drain.
PPDU snapshots are copy-only, so unfinished captures cannot pin an old
netdev. The worker stages private skbs while borrowing capture pages, then
publishes only after assembly releases those borrows. Radiotap and the
small MAC prefix are linear, payload spans retain page-pool references,
and excess fragments use page-backed frag-list children. No synthetic
Ethernet header or eth_type_trans is applied. Recovery joins NAPI before
draining the binding. Network delivery accounting is independent of
descriptor/cookie retirement and telemetry.

The monitor control owner drives a unique per-radio VDEV through CREATE,
common framing/NSS/RTS parameters, acknowledged START, UP, capture activation
and netdev binding. It observes authoritative transport state, retains every
pending DMA reservation, and returns a retry or exact response deadline rather
than waiting with RTNL or HIF locked. Close drains the binding and cancels
unpublished opening commands before the STOP/DOWN/status/DELETE sequence.
Acknowledged deletion still requires dependent drain before identifier reuse.
The shared Linux netdev ABI registers a receive-only radiotap endpoint
on the original wiphy. The native worker drives the original HIF under
RTNL; administrative stop closes delivery immediately and never waits on
firmware or joins work. HTC wake registration drives relevant command
and response transitions, and active capture does not poll. Exact
retirement requests go to the platform's dependent-drain owner. Recovery
closes and joins the monitor worker before HIF retirement, consumes the
original HIF-drained witness to discard pending session ownership, and
unregisters after group drain. Both shared netdev consumers are compiled
by the probe targets. The monitor-wiphy owner now registers the wiphy
and child together
from the original HIF, checks its MAC and channel inventory against
the selected PHY, and retains both through group recovery. The platform
supplies only independent board channel limits and EHT policy. The native
owner derives the complete HT/VHT/HE/EHT capability records from the exact
acknowledged firmware inventory, intersects the original channel tables,
and qualifies width and DFS-region restrictions. The native regulatory
wire codecs cover country selection, extended rule lists and bounded
scan-list batches; primary-WMI ingress delivers validated regulatory
events before and after Unified Ready. The boot retains the original rule
inventory, correlates published country transactions, and owns ordered
scan-list replacement/append publication with exact host and firmware
revisions. Linux snapshots intersect board and firmware limits; only
explicit user country requests issue INIT_COUNTRY. The deferred monitor
worker pauses the VDEV, completes the replacement list and qualifies the
requested contiguous channel before resuming. Other RF producers still
require their own admission/drain integration. CE publication is not a
firmware acknowledgment or physical RF fence.
In-place retuning accepts
an authorized START profile and NSS, keeps the original VDEV, revokes
host delivery immediately, and converges after the outstanding command
response. Channel changes stop/down/restart; NSS-only changes avoid a
restart. No VDEV-ID reuse or deletion barrier is needed for retuning.
The shared wiphy bridge validates the full chandef, including
secondary-channel regulatory limits. No channel is presumed on open;
regulatory changes revoke capture before revalidating the cached
geometry. Invalid geometry pauses the VDEV without retiring its
identity. Hardware channel and capture ingress qualification remain
separate.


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

The MT7925 diagnostic also instantiates the complete binding, including
the real command/RX/TX/status owners, shared association and deadline
worker, acknowledged key and multi-link BA control, local GTK leases,
checked TX staging and producer publication, firmware request,
IRQ registration, physical-fence retirement and the actual generic PCI
driver entry. Retained function pointers force code generation for
registration, probe and unbind, including the closed-probe and terminal
quarantine paths. The diagnostic does not register a driver, and its
callbacks are not a production MAC. The portable lifecycle failure matrix
runs in host CI. The MT7925 probe additionally instantiates the actual
Linux netdev registration/retirement, original skb queue, retry work,
RX activation lease and native single-packet TX adapter. The native
wiphy registration, exact Linux scan request owner, copied regulatory
snapshot and deferred MT7925 scan worker are also instantiated. The
worker retains the exact request and revision, installs the native BSS
observation route before command publication, wakes on the first terminal
event, and reports outside native locks. Both original RX rings feed the
bounded route; after firmware-side publication evidence the worker joins
finite RX and mailbox prefixes rather than waiting for unrelated traffic
to stop. Upper callbacks must still supply exact interface mapping and a
real firmware publication fence (not merely scan-done or cancel ACK). The MT7925 wiphy owner obtains the original boot profile
from the live PCI Port, retains the module in callback clones, and
intersects it with explicit qualified frontend limits. The native deferred
regulatory worker now instantiates the exact host-revision gate, latest
notification queue, snapshot resolver, offchannel drain and firmware
policy programming branches. Upper MLME/board policy and drain evidence,
frontend limits and TX policy remain diagnostic inputs. Production MLME, RX link routing, actual
event fences, off-channel RF arbitration, external cfg80211 ABI and
physical qualification remain.

Both MT7925 objects emit LLVM stack-size metadata. After building, inspect
the actual generated functions against the target's CONFIG_FRAME_WARN
(in bytes), for example:

```sh
kernel/probe/check-stack.sh 2048 "$PROBE_OUTPUT/mt7925_adapter_check.o"     "$PROBE_OUTPUT/wireless_mt7925.o"
```

This checks individual static frame sizes, not the cumulative worst-case
call chain, interrupts, or future concrete production MAC callbacks.

## Shared software crypto qualification

Both device-free diagnostic modules now run the native provider known answers at initialization: CCMP-128/256, GCMP-128/256, BIP CMAC/GMAC-128/256, RFC 6229 ARC4, and CRC32. They exercise detached tags, multiple scatter spans, page crossings, workspace exhaustion and corrupted authentication tags. The answers are reproducible using scripts/crypto-kat-vectors.sh (OpenSSL development oracle only). These diagnostics require the corresponding kernel crypto algorithms; a missing transform is an explicit failure, not a software fallback. Do not load either diagnostic on a production router for host compile qualification.

## Native generic-netlink registration

The standalone `wireless_genl_probe` target deliberately does not link the
legacy wireless C helpers. It registers one native `nl80211` family, not a
second family beside the existing cfg80211 implementation. It publishes only
a read-only diagnostic inventory of 96 synthetic wiphys in the initial netns;
it never touches a physical radio. Do not load it on the production router.

Apply `patches/0002-genl-native-dispatch.patch` to an isolated Linux 6.18.64
source tree before preparing it. The generic-netlink core retains permission
and header validation, and publishes the original policy graph through
CTRL_CMD_GETPOLICY; the opt-in native family validates its original attribute
stream in Rust rather than running the kernel attribute parser a second time.
The same generic patch adds cookie-checked unicast, a socket-cookie field
on the release notifier, and `genl_sender_cookie()` for the actual referenced
request sender. The core calls its original atomic socket-cookie generator,
including its preemption protection, even when CONFIG_SOCK_DIAG is absent.
The shim never looks up an untrusted port to obtain a sender identity and
never calls wireless-specific C code.

The C registration shim's operation and policy metadata are generated from
the same pinned patched OpenWrt 7.2-21 reference oracle as the Rust schema
(23 reachable policy tables). `crates/cfg80211/src/nl80211/generate-schema.sh --check` also checks
the kernel include; its custom validators call the real Rust validation
functions. Extended ACKs preserve the original family-parser errno, exact
diagnostic text (including absent messages and bounded dynamic formatting),
offending attribute offset and generated policy descriptor identity. The
adapter copies the text into kernel-owned extack storage and resolves the
descriptor without parsing the attribute stream again. The original C oracle
compares these fields for every request fixture.

The deployed reference is reproduced from the pinned backports archive and
34 exact OpenWrt patches, not an arbitrary prepared build tree. Prepare the
ten verified reference inputs once, then use them for schema and station
parity:

```sh
mkdir "$SCRATCH/openwrt-nl80211"
scripts/reference/prepare-openwrt-nl80211.sh --prepare "$ARCHIVE" \
    "$SCRATCH/openwrt-nl80211" --download
crates/cfg80211/src/nl80211/generate-schema.sh --check \
    "$SCRATCH/openwrt-nl80211" "$SCRATCH" "$CACHE_WRAPPER" cc
```

The optional local OpenWrt checkout in place of --download must supply
the same hash-verified patches. Both parity scripts verify every prepared
input before extracting C. Existing optional downstream commands remain
unsupported unless the original owner is qualified.

With the exact target compiler arguments described above:

```sh
make -C "$KERNEL_SOURCE" O="$KERNEL_OUTPUT" ARCH=arm64 \
    M="$REPO/kernel/probe" MO="$PROBE_OUTPUT" \
    WIRELESS_REDOX_GENL_PROBE=1 wireless_genl_probe.o
kernel/probe/check-stack.sh "$(sed -n 's/^CONFIG_FRAME_WARN=//p' "$KERNEL_OUTPUT/.config")" "$PROBE_OUTPUT/genl_probe_main.o" "$PROBE_OUTPUT/wireless_mac80211.o"
```

For final modpost, use `modules` instead of `wireless_genl_probe.o`, with
the complete patched kernel's Module.symvers. The optional Kbuild knobs
WIRELESS_REDOX_GENL_CRDA and WIRELESS_REDOX_GENL_TESTMODE select the
corresponding original reference operations (default off).

For isolated live ABI qualification, build a patched Rust-enabled x86_64
guest with CONFIG_MODULES, CONFIG_MODULE_UNLOAD, CONFIG_NET, CONFIG_NET_NS,
CONFIG_USER_NS, CONFIG_MULTIUSER, CONFIG_PROC_FS and initramfs/serial console
support, without cfg80211/mac80211. Build the standalone probe module for
that exact guest. Run (passing the managed C compiler wrapper and compiler
as separate arguments):

```sh
kernel/probe/genl-userspace.sh "$GUEST_BZIMAGE" "$PROBE_OUTPUT/wireless_genl_probe.ko" \
    "$GUEST_OUTPUT/usr/gen_init_cpio" "$SCRATCH" "$CACHE_WRAPPER" cc
```

The test checks family registration, original policy introspection, request
port/sequence identity, multicast, multipart and abandoned dumps, stale
unicast after port rebinding, privilege scopes and namespace isolation. It
also checks all-network-namespace regulatory multicast from a child namespace
while ordinary configuration multicast remains namespace-local.
The executable is restricted to PID 1 of the disposable guest. It uses no
host module load or physical devices.

Production composition must own a single Registered handler, keep namespace
references alive while their associated objects are published, and join its
workers before dropping the registration. Requests borrow the original
message only during the callback; the dump cursor owns independent state.
The publication gate closes and drains asynchronous sends before unregister,
and notifier unregister joins socket-close callbacks. The family and its
callback metadata are not reused within the module lifetime. Production
driver composition and full userspace ABI qualification remain separate.

## Qualification checkpoint (#197, 2026-12-06)

The prepared Wave 7 Linux 6.18.64 ARM64 configuration has
CONFIG_FRAME_WARN=2048. All three native diagnostic composites link with
the original managed OpenWrt GCC 14.4.0 / Rust 1.99.1 compiler arguments.
There are no undefined wide-arithmetic compiler helpers in the composites.
The current compiler-emitted frame maxima are 1552 bytes (37 functions,
native genl adapter), 1920 bytes (689 functions, MT7925 adapter), and
1072 bytes (244 functions, MT7925 core). This measures individual frames,
not full call-chain or interrupt stack bounds. The single-pass command
family dispatch avoids intermediate large operation values and reduced
the native genl maximum from 3264 to 1552 bytes.

Reproduce the target object and full module gates with the exact prepared
kernel build command, including the original managed compiler wrappers:

```sh
scripts/target-kbuild-qualification.sh object "$KERNEL_OUTPUT" "$SCRATCH" \
    "$TARGET_MAKE" -j4
scripts/target-kbuild-qualification.sh modules "$KERNEL_OUTPUT" "$SCRATCH" \
    "$TARGET_MAKE" -j4
```

The second command requires the complete patched target Module.symvers,
including the generic-netlink cookie export. It does not construct a
replacement symbol table or substitute a different kernel. Object-mode
success is not modpost success. Both modes use disposable output paths.
The managed preprocessing failure (sccache-deduplicated #802) is resolved.
The full pinned Wave7 target kernel now builds. Use the independent
standalone gate to qualify native genl without the legacy C wireless
diagnostic module dependencies:

```sh
scripts/target-kbuild-qualification.sh genl-modules "$KERNEL_OUTPUT" "$SCRATCH" \
    "$TARGET_MAKE" -j4
```

#267 passes standalone ARM64 modpost on the full kernel's genuine symbol
table, with CONFIG_SOCK_DIAG absent and CONFIG_FRAME_WARN=2048. The module
vermagic is `6.18.64 SMP mod_unload aarch64`; 37 measured frames have a
maximum of 1552 bytes. The original combined diagnostic gate still requires
legacy C cfg80211 exports for the hardware diagnostic probes. Production
composition is tracked separately (#264/#265/#266); the standalone result
does not claim full #1 acceptance.

The isolated patched Linux 6.18.64 x86-64 kernel and native probe module
build, pass modpost, boot and load. The live userspace harness passes
25,176 checks, including original policy introspection, extended ACKs,
multipart dumps, socket-cookie rebinding, privilege and namespace scopes,
and regulatory multicast. Original C differential testing matches 367,298
request fixtures, 80 notification payloads and 35,904 discovery cases.

### Real client wire qualification

The client harness runs actual trusted x86-64 iw, wpa_supplicant and
hostapd binaries with their resolved dynamic library dependencies in a
disposable QEMU/KVM guest. It uses no host module load, disks, network
devices or physical passthrough. The native mode additionally checks all
96 synthetic PHY names in order and one selected PHY, for 97 exact PHY
records. The remaining common scenarios use an empty network namespace
and the loopback interface; AP/station startup is expected to fail with
the original client exit status because no wireless device exists.

Prepare a single module-capable kernel image with the native patch and
cfg80211 available as a module, not built in. Create separate absolute
module filename lists in dependency load order: native probe only in
native mode, original cfg80211 and its required dependencies in reference
mode. Do not load both nl80211 implementations in one guest.

```sh
scripts/client-abi-parity.sh native "$GUEST_BZIMAGE" "$NATIVE_MODULE_LIST" \
    "$GUEST_OUTPUT/usr/gen_init_cpio" "$SCRATCH" "$IW" "$SUPPLICANT" \
    "$HOSTAPD" "$STRACE" - "$CACHE_WRAPPER" cc > native-console.log
scripts/client-abi-parity.sh reference "$GUEST_BZIMAGE" "$C_MODULE_LIST" \
    "$GUEST_OUTPUT/usr/gen_init_cpio" "$SCRATCH" "$IW" "$SUPPLICANT" \
    "$HOSTAPD" "$STRACE" - "$CACHE_WRAPPER" cc > reference-console.log
scripts/reference/check-client-abi.sh native native-console.log > native-wire.txt
scripts/reference/check-client-abi.sh reference reference-console.log > reference-wire.txt
cmp native-wire.txt reference-wire.txt
```

The checker verifies individual CLI exits and exact PHY identities. It
decodes strace raw I/O hex dumps independently of strace's symbolic
generic-netlink decoder, resolves the actual family ID through the control
family, correlates responses by socket/sequence, and compares request
flags, complete request and solicited response payloads, and terminal
ACK/DONE status. It excludes dynamic transport identities, MSG_PEEK
duplicates, asynchronous notifications and unrelated control-family
metadata. Use strace 7.3 or compatible raw-dump format; the checker rejects
incomplete dumps and unmatched requests. The live C probe independently
covers asynchronous multicast and control-policy metadata.

Recorded native result: iw 6.17, libnl 3.12, wpa_supplicant 2.12 and stock
hostapd 2.12 built with defconfig plus CONFIG_ELOOP_POLL=y (the minimal
guest lacks epoll), strace 7.3. All 12 native CLI invocations passed their
expected exit checks; the 18 correlated wireless exchanges match exactly
the same binaries running against already-loaded Linux 7.3.1 C cfg80211 in
a separate rootless host user/network namespace. The upstream hostapd
2.12 release archive SHA256 is
f43502561c28ba47ab77e18e1a973d07361c68cc8b14178e619bd5796b70eabd;
build with the managed C compiler. No client source patch is required.

The same-kernel C guest comparison (#247) now passes. Both isolated
guests use the identical freshly built Linux 6.18.64 image and client
binaries, with original cfg80211 loaded only in the reference guest.
The native guest passes all 12 expected CLI exits and 97 exact PHY
records; the six common traced scenarios produce 18 byte-identical
normalized wireless exchanges. The exact native module was also exercised
by the 25,176-check live protocol harness.

Late kernel printk previously interleaved with strace hex rows. Guest PID 1
now disables ordinary console printk before starting clients and emits the
kernel ring in a separately delimited section after all traces. A missing
or misplaced log section, incomplete hex row or unmatched request still
fails qualification. No kernel log or malformed exchange is treated as
successful client traffic. The previous cross-version host result is
supplementary only. Reproduction evidence (config, full symbol table and
kernel/client hashes, original console logs, normalized wires and exact
source revisions) is retained in the scoped qualification directory on
Asus, `same-kernel-client/final-cookie-qualification`.

Physical radio acceptance remains #246 (same firmware/config, association,
AP operation, throughput, latency, memory and recovery); full production
ARM64 module integration remains #1. The isolated fixture does not establish
either physical performance or production driver readiness.
