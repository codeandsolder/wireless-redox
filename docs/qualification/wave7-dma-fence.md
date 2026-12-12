# Wave7 DMA fence evidence (#354)
**2026-12-08 superseding result:** direct AP TCSR bridge access caused a
fatal external abort and reboot. The router recovered. Direct bridge and
PCIe MMIO transports and the raw opt-in have been removed; only the
existing GCC provider is used. Earlier raw-access design notes below
are historical, not instructions. See the latest physical receipt.

This is the investigation checkpoint, not a physical DMA-fence receipt.
Recovery must retain every DMA allocation and the associated device
epoch until both radio producers have been stopped and outstanding
transactions have drained. A remoteproc OFFLINE state, zero power
references, or an interrupt mask alone cannot authorize reclamation.

## Live topology, 2026-12-07

Run from Asus:

```sh
scripts/physical-wireless/wave7-fence-check.sh "$new_receipt_directory"
```

The read-only harness resolves each Wi-Fi device's actual DT phandle
against the corresponding remoteproc child and checks that every root
and child DT node has exactly one remoteproc instance. It records
controller ranges and register names, driver bindings, firmware boot
arguments, PCI/IOMMU inventories and reported clock state. It rejects
a reboot during collection and never reports a successful fence.

Receipt:
`/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-fence-354-20261207`.
Kernel 6.18.64, boot df1b10e3-c878-426e-9ead-e89e23f8ebaf.

- IPQ5332: c000000.wifi, phandle 0x36, remoteproc-pd1.
- QCN6432: soc@0:wifi, phandle 0x3a, remoteproc-pd2.
- Both use ath12k_wifi7_ahb; root and both children running.
- Root boot-args cells: 1, 4, 3, 1, 47, 2. Stock board configuration
  selects PCIe1 x2, GPIO47 PERST (active low).
- PCIe controller 0x18000000 is disabled in Linux DT; PARF named
  range 0x88000+0x3000, config 0x18100000, MHI 0x8b000.
  No Linux PCI device was enumerated. No active IOMMU group was observed.
- Linux clock consumer counts for the PCIe3x2 path are zero while
  hardware enable reports Y. This is a firmware-owned controller;
  the observed enable state is not a host-owned clock reference.

## Exact firmware evidence

Acer analysis directory:
`/home/jan/analysis/wave7-dma-fence-354-20261207/`.

The original NAND backup supplies QSEE AArch64 ELF (SHA256
`2d67ed3873ad692b6f0c51aefbc5bca2cca6c4bed0bd34b4e8351874e14968f8`)
and TME RISC-V ELF (SHA256
`f4cfbf232988d8f13656f02c667b875b106fab16fefbb18278a823773c2a9a71`).
Source archive:
`/home/jan/projects/acer-wave7-firmware/device-backup-2026-10-28/wave7-full-nand-2026-10-28.tar.zst`.
Paths raw-physical/mtd5_0:QSEE.bin and mtd9_0:TME.bin.

QSEE dispatch table file offset 0xc29ac maps SMCCC 0x02000206 to
0x4a65f1d0, then 0x4a65d5bc. PAS ID table 0x4a6c9f60 includes
root 0xd and children 0x112/0x212. The teardown result really is
propagated: 0x4a65d678 calls 0x4a65d6c8; 0x4a65d67c copies w0
to w20; 0x4a65d688 branches on nonzero; 0x4a65d6b4 returns w20
in w0. The earlier Ghidra-inferred void signature was incorrect.
The state-5 root teardown calls 0x4a65d088, including service 10
command 3 through the TME mailbox and a checked response. TME patch
references ROM code absent from the ELF; the response cannot yet
be equated with a complete DMA drain. See pas-shutdown-asm.txt and
pas-teardown-leaves.txt.

Root stock 067 Hexagon ELF:
`/home/jan/firmware/wave7/research/20261202-full-firmware-ghidra/root/q6-root-stock067.elf`,
SHA256 `151e420837a81d5edb6d60fe04ae8931c4c8e644f89cbdc51a15da64db2f29f9`.
See adjacent llvm-disassembly.txt.

Function 0xc0025b40 performs WCSS deinitialization:
master bridge request 0xa1945018 and acknowledgement 0xa194501c;
slave request 0xa1945020 and acknowledgement 0xa1945024. It writes
zero to the requests and checks zero acknowledgements, with bounded
loops and fatal timeout. MPM2 configuration/status at 0xa04ab008/
0xa04ab00c is sequenced with clock/reset operations. Requests are
subsequently written back to one. Function 0xc0025dd0 supplies
a separate initialization sequence including 0xa193d21c/220
and 0xa182509c (consistent with Linux GCC WCSSAON_ARES offset
0x2509c). Strings at file offsets 0xe5170, 0xe51a0 and 0xe51d0
identify the master/slave and MPM2 timeout checks.

The root ELF contains physical/virtual/length triples (three little-endian
u64 values), including 0x01900000 -> 0xa1900000, length 0x100000,
at file offsets 0xe9490, 0xe9840 and 0xe9bb8. The x2 PCIe PARF
tuple at 0xe9820 is 0x00088000 -> 0xa0088000, length 0x8000.
The other ports have PARF bases 0x80000 and 0xf0000 (offsets
0xe9470 and 0xe9b98). Thus AP physical WCSS master request/ack
are 0x01945018/1c, slave request/ack 0x01945020/24.

These same tuples were recovered in the actual November 23 crash
dump on Asus, `/home/jan/firmware/wave7/captures/q6-devcore/e9bc22fbb89929d0d471339365ed059a973bd8bd6d26338c304ef74040551c33.elf`.
The PT_LOAD starts at physical 0x4a900000, file offset 0x54.
The captured triples occupy 0x4aaa7470/7490, 0x4aaa7820/7840 and
0x4aaa7b98/7bb8. The crash dump corroborates the static mapping,
not the current bus state.

Callsite 0xc0025968 dispatches 0xc0025c80, which calls 0xc0025b40
and then 0xc0025dd0: this is a full WCSS reset/reinitialization
cycle, not established evidence of the PAS shutdown path. Neither
bridge-reset acknowledgement nor reset requests establish a held
interconnect halt or completion of all CE/DP DMA writes.

## PCIe drain mechanism

Upstream Linux commit
[4d88cb82a6d9fcd3815511fbf6df0fb77d9211da](https://github.com/torvalds/linux/commit/4d88cb82a6d9fcd3815511fbf6df0fb77d9211da)
implements Qualcomm root-port link-down recovery: poll PARF_STATUS
(+0x230) FLUSH_COMPLETED bit 8, then clear flush mode using
PARF_LTSSM (+0x1b0) bit 10 and wait for bit 11 to clear before
reset/reinitialization. This is substantially stronger evidence
than a PCI command register read or clock gate. It is not yet a
qualified contract for the Wave7 firmware-managed root port.

QSDK source c2ca06284375ae9af06de73ea309065cc1be6e7b configures
AXI_MSTR_WR_ADDR_HALT_V2 (+0x1a8) with an axi-halt-val threshold;
it is not a transaction-drained flag. The stock system_noc resource
is a rate-adapter setting, not a complete isolation proof.

## GCC reset observation

The read-only inventory additionally samples 17 named register words
through the existing GCC regmap debugfs provider; no direct MMIO mapping
or write. The target range is 0-3f024, stride four; the pinned kernel
regmap debugfs output has fixed 16-byte lines. Every returned label
and eight-digit hexadecimal value is checked before accepting it.
GPIO47 pinmux and level are recorded separately.

Receipt: `/home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-fence-354-20261207-gcc-v2`.
Same boot df1b10e3-c878-426e-9ead-e89e23f8ebaf. Live values:

| GCC offset | Value |
|---|---|
| 18000 / 18004 / 18008 | 00000000 |
| 2505c / 25060 | 00000001 |
| 25068 / 25074 | 00004221 / 00000001 |
| 25098 / 2509c | 00000000 |
| 2e0b0 / 2e0b4 | 00000001 |
| 28000 / 28054 / 28058 | 00000000 |
| 28038 / 28040 / 28048 | 00000001 / 00004221 / 00000001 |

The pinned target's `drivers/clk/qcom/reset.c` function
`qcom_reset_set_assert()` ignores the return values of
`regmap_update_bits()` and `regmap_read()` and returns zero.
It does not compare the readback with the request. The controller
ops have no status method. Consequently a successful reset API
call is not sufficient even to establish the corresponding request
bit. The C observation helper reads the existing GCC provider's
regmap, propagates errors, and only publishes complete observations.
The Rust adapter qualifies observations with the original two
UserPD boot identities and verifies the exact Wave7 shared root.
The reset decoder distinguishes branch enable bits from reset bits.
The CE register names alone do not prove which hardware initiators
they control. Neither the helper nor the decoder issues a fence.

## Integration and physical acceptance

Keep the existing group recovery order: stop software submissions,
mask/synchronize interrupt and work ownership, stop the remoteproc
children and root, establish the actual physical fence for each
member, then release the original DMA owners. No independent
second remoteproc shutdown or success-valued stand-in.

Under an explicit physical lease, use a firmware-mediated or otherwise
independently qualified controller owner; do not directly access the
AP-inaccessible bridge registers. Observe the stock
shutdown and restart sequence with wired management and restoration
receipts. Qualify a held endpoint/link isolation plus transaction
drain for the hybrid member, and a complete initiator/drain contract
for the integrated WCSS member. Prove fresh acknowledgement for
the actual device epoch; do not infer completion from a stale bit,
a timeout or the absence of observed traffic. A failed operation
must leave the buffers and resource ownership intact.

No firmware, controller, clock, GPIO or driver state was changed by
this investigation. No raw live MMIO access was attempted.

## 17:58 CET implementation checkpoint

The register observation component was compiled in the actual ARM64
6.18.64 Kbuild (prepared kernel in
`quality/qualification-20261205-genl/arm64`, ABI-matched compiler,
managed sccache). Both the Rust adapter and C helper emit AArch64
objects; the helper's GCC/provider references are exported in the
prepared kernel's genuine Module.symvers. The temporary Kbuild
and compile-only probe registrations are preserved as
`build/wr-native-20261207-b7e4/arm64-qualification/qualification.patch`;
they are not competing changes to the shared probe owned by #266.
The new reset decoder and observe function have stack frames of
16 and 144 bytes. The entire old-foundation adapter stack check
reports a pre-existing 2208-byte RX admission frame (2048-byte
limit); #357 owns that correction. Three host behavioral tests
pass, including actual captured running-board reset words.
Disposable object and source outputs removed.

The pinned OpenWrt kernel also has a shutdown retry defect:
`drivers/remoteproc/qcom_q6v5_mpd.c:wcss_pd_stop()` calls the
parent `rproc_shutdown()` even when child PAS shutdown fails.
`drivers/remoteproc/remoteproc_core.c:__rproc_shutdown()` restores
the child power count on that error. A retry can thus release the
parent reference a second time; with another child live, the root
could stop prematurely. Child shutdown and parent reference
retirement must be separately recorded across retries. The
packaging owner was notified on #272; no out-of-scope kernel
patch is included here.

## 18:02 CET TCSR provider

The live DT node `soc@0/syscon@1937000` is compatible with
`qcom,tcsr-ipq5332`, `syscon`; its actual reg is 0x01937000,
length 0x21000. The four WCSS bridge words are inside this range
at offsets 0xe018/1c/20/24. The exact DT-backed syscon read helper
uses the kernel provider and checks its resource extent. Rust exposes
this as a separate observation requiring the caller to establish
safe AP access in the current power state, not as an automatic
read during recovery. No TCSR MMIO read was executed on live hardware.

The extended inventory passed on the same live boot
(`wave7-fence-354-20261207-gcc-tcsr` under the physical qualification
directory). Both actual ARM64 objects recompiled; observe_bridge
has a 48-byte frame, with GCC observer and decoder still 144/16.
Both syscon/address-resource API references are exported in exact
Module.symvers. Compile-only registration patch and log retained,
scratch sources/objects removed.

## 20:52 CET PCIe evidence and independent capture module

Recovered the six archived commits on main 56d36bb. The stock root
ELF's controller array at 0xc00a7c68 references the port-1 descriptor
at 0xc00a78a0. Its region table at 0xc00a7800 maps DBI 0x18000000 and
PARF physical 0x88000 / virtual 0xa0088000. The initialization array
at 0xc008cd20 begins with the five words (1, 4, 0x1a8, 0x3f, 0x1e).
The interpreter at 0xc0011cb4–0xc0011cd8 implements opcode 4 as a
masked register write. Thus the low six bits of PARF+0x1a8 are an
address threshold initialized to 30, not a drain counter.
At 0xc0011d70 the firmware enables LTSSM (bit 8 of PARF+0x1b0);
0xc0011dc0–0xc0011dfc polls PARF+0x24 bit 30 during link training.

The archived Q6 crash dump on Asus,
`/home/jan/firmware/wave7/captures/q6-devcore/e9bc22fbb89929d0d471339365ed059a973bd8bd6d26338c304ef74040551c33.elf`,
contains the runtime controller table at VA 0xc0151558 (four
records, stride 0x7c). Only index 1 is populated: descriptor
0xc00a78a0, cached DBI+0x80 at +0x60/+0x64 = 0x30130008 and cached
PARF+0x1b0 at +0x74 = 0x111. The high half of the DBI word is the
PCIe Link Status (Gen3 x1, DLL active); this is a cached observation
from the actual boot, not a current shutdown sample. Firmware
0xc0011ac0 copies these register values into the fatal snapshot.
No actual flush-completion observation was recovered from the dump.

The Rust PCIe decoder treats link activity, transition, flush pending
and flush complete separately. The low-to-high completion edge must
be bracketed by matching original boot identities; stale high and
all-ones samples do not qualify. It does not establish uninterrupted
isolation or a WCSS drain. The C observer reserves the exact disabled
DT root-port resources, checks AHB/AUX/AXI branch state and reset state
before and after, validates the PCIe capability and rejects inconsistent
or absent reads. The firmware remains the controller owner; those
checks do not guarantee safe AP MMIO access across its transitions.

Live receipt `wave7-fence-354-20261207-pcie-clocks` adds GCC offsets
0x28030=1 and 0x28070=0x4221 on the unchanged live boot. Six host
behavioral tests pass. Actual ARM64 compilation succeeded, with stack
frames 16 bytes (reset decoder), 16 (epoch edge), 96 (PCIe observer),
80 (bridge observer), 144 (GCC observer). The previously documented
2208-byte unrelated RX admission frame remains outside this scope.

### Read-only capture preparation

The separate C qualification module shares the production observation
helper and header. It never binds or unbinds a radio, writes an MMIO
register, changes a clock, or invokes remoteproc/reset. Its debugfs
files are mode 0400. Only GCC is exposed; the historical raw opt-in
and its bridge/PCIe debugfs files have been removed.
Each read records a boottime-ns interval and complete raw register
snapshot. This is diagnostic C glue, not a replacement driver or a
DMA fence. Do not access AP-inaccessible raw register blocks.

Build using the actual target's prepared kernel wrapper:

```sh
scripts/physical-wireless/wave7-fence-capture.sh build gcc \
    "$new_build_dir" "$exact_kernel_make_wrapper" -j4
```

The dedicated recipe passed actual 6.18.64 AArch64 modpost using managed
sccache and the prepared native kernel. Its module vermagic is
`6.18.64 SMP mod_unload aarch64`; no external module dependencies.
The existing CONFIG_MODULE_STRIPPED=y removes MODULE_DESCRIPTION
and causes a modpost warning despite the source declaration.
This does not certify the currently running stock image ABI. The
Nov27 archive retains matching original Module.symvers checksum
deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b
in several copied build trees, but the live /sys/kernel/notes returns
zeros and the exact running image has not been matched.

Only the exclusive physical lease holder may deploy a capture module
after checking the running ABI, and should hold the common physical
test lock for the entire experiment. With the module already loaded,
the individual sample command copies the lease and records the same
boot at both ends; it does not acquire a second lock or change the
hardware configuration:

```sh
scripts/physical-wireless/wave7-fence-capture.sh sample \
    "$new_receipt_dir" "$lease_receipt" before-stop
```

Only GCC samples are supported. A sample is labelled
observation-not-fenced, never qualified. See the latest physical
receipt for actual capture and restoration results.

## 21:48 CET deployed-stock capture-module ABI preflight

The active stock kernel volume is static UBI ubi0_1, name kernel,
4,948,456 bytes. ubi0 attaches mtd21 (rootfs), and the boot command
line identifies /dev/ubiblock0_2 (ubi_rootfs). Its SHA256 is
59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e,
exactly the archived restore manifest at Acer
`/home/jan/build/wave7/stock-benchmark-20261201/restore-fd9d5b09c1/manifest.txt`.
The selected FIT configuration is config@mi04.1-c2, kernel-1,
LZMA; decompressed ARM64 Image is 17,639,432 bytes, SHA256
678c03c027840d166b0d902ceb950fc4a377830ae4d9d33b745fc3df934e72a7.
The running kernel remains 6.18.64, boot
df1b10e3-c878-426e-9ead-e89e23f8ebaf.

The surviving archived kernel build at Acer
`/home/jan/build/wave7/rebase-20261127/edma-tx-ownership-20261130/linked`
has the original Module.symvers digest
deb03395fd135a8bc0327ab85b73c9c7886a3a33fcb9fcaed51ac5530a20814b.
Of 39,170 common live/archived core symbol names, 39,140 address sets
are exactly equal; 39,142 have at least one matching address.
The remaining differences are concentrated in init/data; the surviving
vmlinux is NOT byte-identical to the deployed Image.
Do not use its data addresses as live register or symbol addresses.

The separate capture module built and passed modpost against this
archived stock tree, using the original real GCC 14.4 toolchain
`/home/jan/toolchains/wave7-openwrt-gcc-14.4.0-musl-1.2.6/bin/aarch64-openwrt-linux-musl-`
through /usr/local/libexec/sccache-client. The package staging wrapper
adds userspace headers and is unsuitable for this Kbuild. Use the actual
compiler with managed sccache, not a bypass. Module digest
d02f7575edf9e8661b9f4c7625816b8e67ad3251da97908ad4762e2969e13781.
The module has no external module dependencies. The stock ath12k_wifi7
file digest is 8d1ba9898861aa194c10f86e9f798effa846c5160ac216c1d0ab22431b3a9bf3.

Read-only preflight (run from Asus, with the candidate accessible locally):

```sh
scripts/physical-wireless/wave7-fence-capture.sh preflight \
    "$new_receipt_dir" "$candidate_ko" \
    59e930b46ec0d0d173c91be1951fe3efc61e6c3a11816556686ad57941920e4e \
    enp4s0f4u2u4 192.168.76.1
```

This checks active volume identity, expected FIT hash and byte count,
boot identity across all remote reads, AArch64 ET_REL, unversioned
module ABI, vermagic, struct module size/alignment (0x480/64),
init and exit absolute relocation offsets (0x138/0x460), and absence
of external module dependencies. A pinned-toolchain Rust verifier
extracts the selected inline FIT kernel and checks every strong
undefined module symbol for a unique in-image PREL32 export record
with empty namespace. Live kallsyms matches establish the runtime
base, not the archived vmlinux. All 31 imports passed at
0xffffffc080000000. The receipt is
`wave7-fence-354-20261207-stock-abi` in the physical qualification
directory. Temporary images and verifier binaries are not retained
by the preflight command.

This is strong module-shape/export qualification, not an actual
module load or a complete proof of every inlined kernel data layout.
No module was loaded, no raw MMIO read was issued, no radio changed.

### Integrated WCSS research boundary

PD1/PD2 stock firmware contains whal_wbm_control.c diagnostics
at lines 961, 973 and 988 including "wbm drain: %d, %d" and
five idle/status state values. PD1 descriptors are 0xb053ac10/20/30,
PD2 0xd05b9c30/40/50. The existing instruction-reference importer
did not recover their callsites, so these strings do not establish
a register address, a drain sequence or all DMA producer coverage.

IPQ6018 upstream qcom,halt-regs uses TCSR offsets 0x18000,
0x1b000 for Q6/WCSS halt req/ack/idle; the third offset 0xe000 is
the global configuration block, NOT another halt request/status.
IPQ5332 does not declare this property. Stock root firmware
0xc0003364..0xc0003384 performs a masked configuration write at
0xa1945008, further ruling out interpreting e008 as an idle counter.
No cross-SoC extrapolation is accepted as a fence. PCIe GPIO47 is
unclaimed by Linux pinmux and the disabled x2 controller does not
declare reset-gpios. Firmware ownership must be respected.

The live linker symbols also expose exact export table bounds:
normal 0xffffffc080dbe0a0..0xffffffc080dca1fc,
GPL 0xffffffc080dca1fc..0xffffffc080dd9fe8 (exclusive ends).
The verifier requires each discovered record to lie on a 12-byte
entry boundary within one of these actual tables and the candidate
to declare GPL. The strengthened preflight passed all 31 imports
again; three host tests cover missing/duplicate/namespaced records,
inconsistent runtime base and records outside the actual tables.

### Recovered checkpoint and invalid readback handling (2026-12-07)

Worker wr-native-20261207-6b8f29 recovered the previous a209154
checkpoint onto e62d06ac. The GCC and TCSR regmap observers now
reject all-ones control words with EIO while preserving underlying
provider errors. The Rust reset decoder represents absent words as
unknown, not asserted. A PCIe flush completion edge requires an
observed down/flush-pending sample followed by down/flush-complete;
a linked or no-flush sample does not establish that pending phase.
The observation is still not authorization to release DMA owners.

Seven reset/PCIe behavior tests passed with the pinned Rust compiler
through managed sccache. The read-only capture module rebuilt and
passed modpost against the prepared AArch64 native kernel on Asus.
The updated module has not been loaded or requalified against the
deployed stock ABI; the archived stock receipt applies to a209154.
Temporary test and module build files were removed.

The PD2 instruction extensions at d00803e4 and d00804c8 initially
looked like references near the WBM log descriptors. Resolving the
complete signed extended immediates identifies d05b9c70 and
d05b9c60 instead: adjacent DMAC PMAC0 flush failure/ack logs.
These do not establish WBM drain, and no WBM idle register is
inferred from them.

Composition with #355 requires a shared physical group fence owner
binding both original boot identities and holding isolation until
both members retire. The existing recovery::DeviceState StopDma
verifies the root offline before invoking Platform::fence_dma.
Per-member observations do not suffice to implement that method.
The exclusive Wave7 lease has been requested again on #354; the
physical fence remains outstanding.

The compile-only Rust integration probe was rebuilt from the recovered
branch in a temporary source copy with the prior qualification patch
(updated for the Option<bool> reset decode signature). Both the
ath12k_adapter_check.o and wave7_dma_fence_helper.o ARM64 Kbuild
targets compiled successfully via the existing managed compiler.

The sample harness now rejects missing, ambiguous, expired, future,
released or non-Wave7 lease receipts before SSH. It copies and
revalidates the lease before observation and checks that the original
receipt remains active and byte-identical afterwards. This validates
the recorded receipt, not the scope granted by the coordinator;
the operator must still hold the exclusive physical lease. The
focused capture test exercises admission,
transport failure and a lease revoked during observation without
touching the router. Run with an existing worker scratch directory:

```sh
scripts/physical-wireless/wave7-fence-capture-test.sh "$scratch"
```

## 2026-12-08 leased stock shutdown and negative AP-access qualification

Worker wr-native-20261207-6b8f29, recovered onto c7803ec. The
original stock ABI preflight (candidate SHA256
d02f7575edf9e8661b9f4c7625816b8e67ad3251da97908ad4762e2969e13781)
matched the running boot and archived kernel FIT again. Fresh verifier
compilation failed in managed sccache with a scratch-directory conflict;
the unchanged boot, module and FIT were compared against the previous
complete receipt instead. No compiler bypass was used.

With the original diagnostic module loaded in GCC-only mode under an
exclusive lease, three complete 19-word observations matched; each took
114–119 microseconds. The module unloaded without a reboot or taint
change (receipt wave7-fence-354-20261208-live-gcc).

A separately leased controlled idle lab AP cycle recorded 14,047 trace
events with zero overruns/drops, using a private trace instance. The
root and both UserPDs reached offline and both driver bindings and the
original MLO AP were restored. All five GCC samples, including the
offline group, were identical. Before the first child PAS shutdown:

| Device | DMA frees | Bytes freed | Streaming unmaps | Bytes unmapped |
| --- | ---: | ---: | ---: | ---: |
| c000000.wifi | 167 | 8568856 | 5627 | 19943192 |
| soc@0:wifi | 167 | 8568856 | 6654 | 24141796 |

A further 13 frees (65360 bytes) per member followed root PAS.
First child PAS timestamp 534570.347531; second 534570.612511;
root 534570.613419; q6 unprepare 534570.616328. The pinned stock
core cleanup path releases datapath allocations before hif power-down.
This proves ordering, not outstanding DMA or actual corruption.
The stock sequence cannot serve as evidence of a native held fence.
Receipt wave7-fence-354-20261208-stock-cycle/cycle.txt SHA256
89fbb5e65e2afcb8685ca3a039dcc93865c0244c5eaa32b11ef7414cde9c6eda.

A subsequent separate exclusive lease attempted one TCSR bridge read.
The assumption that the DT syscon range and existing regmap provider
implied AP access permission was wrong. The first read at physical
0x01945018 (syscon offset 0xe018) generated synchronous external abort
ESR 0x96000210 in regmap_mmio_read32le, from
wireless_redox_wave7_bridge_snapshot. Kernel panic triggered an
automatic reboot. No PCIe read, register write, or flash change occurred.
Original boot df1b10e3-c878-426e-9ead-e89e23f8ebaf changed to
7b734d66-6595-45fe-b7b6-aef8d9f2bcf1. Radio startup completed 49.148 s
after boot; both UserPDs, the root and original MLO AP recovered.
Wireless config SHA256 remained
aa28aa73291f2f7156f67e31b4afd3a545c22f3cd88c08974a16628d307eb183.
The panic evidence is in
wave7-fence-354-20261208-live-tcsr/reboot-evidence.txt under the
physical qualification directory. All physical leases were released.

Remove the raw AP transport, including the debugfs opt-in, FFI and
C implementation. Preserve the pure PARF decoder for externally
supplied observations only. Reject the obsolete module before deployment
and retire its ABI receipt. The cycle harness selects the actual wired
interface and binds SSH to its source address; automatic route selection
can pick the wrong Asus NIC on this subnet.

The physical fence remains unqualified. Firmware-side ownership and
a complete held isolation/drain contract are required for both members.
Do not infer success from PAS shutdown or GCC readback. No more direct
AP bridge or firmware-owned PCIe reads.

## 2026-12-08 firmware-owned shutdown contract investigation

The archived WBE 1.4-01734 images under
`/home/jan/firmware/wave7/vendor-radio/wbe1.4-01734/ath12k/` on Acer
are PD1 q6_fw1.b02 SHA256
e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c
and PD2 q6_fw2.b02 SHA256
5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1.
Instruction evidence is in the existing
`research/20261202-full-firmware-ghidra/metadata/wbe14-pd{1,2}-llvm-disassembly.txt`
and embedded descriptor/xref indexes. The addresses below identify
these archived binaries; they are not a live firmware hash receipt.

### WLAN OFF is not a checked DMA-drain acknowledgement

WLFW WLAN_MODE (0x22), Off=4, reaches handlers b03384a0/d035d758.
The log sites b033850c/d035d7c4 identify the request handler.
Off calls platform_deinit at b0338654 -> b03350c4 and
d035d90c -> d035a2b8, respectively. The response is initialized
before deinit, and the handlers subsequently set mode and send
the QMI response at b033860c/d035d8c4 without checking a separate
deinit result. Deinit emits the platform_deinit.c line 40 and 73
logs, calls cmnos_threads_delete (b03339b4/d0358bbc), then an
indirect cleanup callback through b053b8dc/d05a7e1c with argument
zero. The callback slots are zero in the file-backed images and
initialized at runtime. Other cleanup calls follow.

The archived Nov 16–23 q6-devcore dumps on Asus are WBE 1.3, not
1.4. They must not be interpreted using 1.4 data addresses. The
WBE 1.3 counterpart callsites b0321d58/d03479d0 load slots
b052621c/d0593604. The ELF physical mappings and captured
instruction bytes match the 1.3 disassembly. All eight archived
dumps resolve those slots to b030a1b0/d032d9ac. These routines
walk twelve CE context slots at stride 0xb0, invoke
b000fbbc/d000feb0, and clear the corresponding handles.
The string referenced from the PD1 deinit routine is explicitly
"ce_deinit:CE deinit sucess, CEid:%d". The equivalent WBE 1.4
walks are b031e590/d034121c, with the same CE deinit callees.
The 1.4 runtime callback registration has not been independently
observed; the equivalent functions are identified by their code.

Both WBE versions contain the same CE cleanup wrapper at
b000fb6c/d000fe60. For ring types requiring a halt, the wrapper
calls b00107e0/d0010b30, then proceeds without testing the return
value. PD1 halt polls return zero on acknowledgement or four on
timeout after a bounded retry; the wrapper proceeds with
interrupt/control cleanup and ring reset irrespective of that
return. The existence of a halt routine is not a contract that
WLAN OFF propagates a successful halt for all engines. CE alone
also cannot establish REO/WBM/PPE and PCIe posted-write drainage.
Do not infer safety from a successful generic QMI reply.

The pinned stock kernel ath12k_qmi_firmware_stop at qmi.c:4087
returns void and logs a warning on mode-send failure; its callers
cannot use that return as a DMA-fence gate. Earlier stock-cycle
trace proved frees before PAS, but did not prove that outstanding
DMA remained after WLAN OFF.

### Root firmware interfaces

In the archived stock067 root image, pcie_host dispatch c0012370
explicitly handles method 0x100 (init), 0x101 (read cached context),
0x102 (store context metadata at +8), and 0x103 (selector).
None is a held isolation/drain operation. Other calls fall back
to the generic QDI handler, so this is not an exhaustive exclusion
of all root services.

The WCSS dispatcher c0025748 uses table c008feb4 for class 1
methods 0..8. Method 0x105 calls c0025c80, which performs WCSS
deinit (c0025b40) then init (c0025dd0); it is a reset cycle, not
a held isolation barrier. Do not invoke unknown services to
infer a hardware fence.

The firmware also contains WLFW ATHDIAG read handling
(platform_athdiag.c; standard WLFW request 0x30 in QSDK headers),
including an explicit limited-security-area whitelist. This is
not evidence that the required WCSS bridge or PCIe state is
available to the host. No request was sent and no whitelist or
ownership boundary is to be bypassed.

The WBM drain / IDLE_STATUS descriptors remain present in both
1.4 images, but lack verified instruction xrefs; the nearby DMAC
flush diagnostics are distinct. A positively checked, held,
group-wide completion contract is still required. No live hardware
mutation or additional direct AP register access was performed
during this investigation.

### CE halt register and secure-stop boundary follow-up (2026-12-08)

Both archived WBE 1.3 and 1.4 firmware pairs contain the same CE halt
handshake. PD1 helper b00107e0 selects the source path at b0010844
through b0010888 (source base + engine*0x2000 + 0x58, writes
(old & 0x1b) | 4, polls bit 3) or destination path at b0010800
through b0010840 (destination base + engine*0x2000 + 0xb8,
writes (old & 0xe) | 1, polls bit 1). PD2 helper d0010b30 has
the matching destination path d0010b50..d0010b90 and source path
d0010b94..d0010bd8. Each returns zero on acknowledgement or four
after the ten-iteration bounded poll. The enclosing CE teardown
still discards that failure result.

The archived November 23 WBE 1.3 runtime core corroborates separate
bases: physical 0x4b433a74/78 contain 0xa0060000/0xa0061000, and
0x4baa1a8c/90 contain 0x1bb80000/0x1bb81000. Adjacent words at
0x4b433a7c and 0x4baa1a94 contain 0x00740000 and 0x1bb80000.
Relative to the common CE engine base the halt registers are
+0x58 and +0x10b8. This agrees with the existing native ring
geometry (integrated CopyEngine aperture, hybrid Device CE_BASE
0x01b80000, 0x2000 engine stride, destination +0x1000).
Firmware virtual addresses are not AP access permissions. This
is a candidate per-engine quiescence handshake while the radio
is powered, not a qualified AP write sequence or an interconnect
drain receipt. The host-configured rings do not cover every
firmware/partner-owned CE engine.

QSDK IPQ5332 reference checkout cebcb559b8e9f8bc92c1e442615ea039715fff9c:
ipq5332.dtsi declares tcsr_q6_block at 0x01945000, length 0xe000;
ipq5332-mi01.7.dts uses qcom,halt-regs with offsets 0xa000, 0x18,
0x0 for the MPD nodes. Offset 0x18 is exactly the AP address
0x01945018 that aborted on the previous leased Wave7 attempt.
The MPD driver qcom_q6v5_mpd.c does not consume these properties.
The separate qcom_q6v5_wcss.c generic halt helpers use req/ack/idle
offsets 0/4/8, return void, log failures, and clear the request.
The root firmware's bridge reset uses different polarity (write
zero/check zero). Neither the generic driver nor the DT property
establishes a checked held halt on this platform.

Archived QSEE SVC IO access is not a suitable alternative:
SMC dispatch records at file offsets 0xc2c34/0xc2c4c map
0x02000501/0x02000502 to 0x4a62dc84/0x4a62dc18. Both compare
the address to the six-entry table at 0x4a6b1640 (file 0xb6640):
0x0193d100, 0x0193d014, 0x0b188030, 0x0b198030, 0x0b1a8030,
0x0b1b8030. Neither bridge nor PCIe flush registers are admitted.
Read-only Ghidra export and independent AArch64 instruction checks:
Acer /home/jan/analysis/wave7-dma-fence-354-20261207/scm-io-handlers.txt.

Root WCSS QDI 0x106 is also not a fence: the dispatch table at
0xc008feb4 selects 0xc0025974, which calls 0xc0025e4c (single
return instruction) and returns zero. The root SMP2P path at
0xc000c444 instead calls 0xc0024934 and checks its result before
subsequent SMP2P operations. On its conditional request path,
0xc0024934 calls 0xc0024e1c with service/command 10/3, type 1,
timeout 3000000, and a 12-byte payload; if the transport succeeds
it propagates the response word at stack+0x10. The service and
command match the previously traced QSEE root PAS request. This
corroborates a checked TME-mediated stop path, but the relevant
TME ROM implementation and its actual DMA completion semantics
remain unestablished.

Integration boundary: a powered CE quiescence stage cannot simply
be added to the existing post-root-offline fence_dma callback.
Group recovery needs a separately sequenced powered stage if a
legitimate owner can establish and hold the necessary barriers,
followed by verified stop/drain completion. Do not treat either
individual CE acknowledgement or generic root-stop success as
a complete group receipt.

Two leased read-only wired identity probes were attempted at
192.168.76.1 (enp4s0f4u2u4, source 192.168.76.2). First SSH
negotiation offered only ssh-rsa; second used the existing pinned
RSA host-key entry, per-command algorithm selection, strict host
key checking and no host-key updates, and the server closed the
connection before execution. Both leases released; no target
mutation. No fresh boot identity or firmware hash was obtained.
Receipts in physical-qualification-20261206:
wave7-fence-354-20261208-firmware-identity and
wave7-fence-354-20261208-firmware-identity-pinned-rsa.

### Live-matched TME root shutdown implementation (2026-12-08)

The actual signed TMEL.WNS.1.1-00087-IPQ53xx patch image contains
a root shutdown replacement, not just mailbox forwarding into ROM.
The previous uncertainty about presence of a physical stop routine
in the patch is resolved. Its ROM dispatch slot numbering, coverage
of every producer and post-stop fabric completion are not.

Physical identity: exclusive leased wired vendor SSH alias `wave7`,
strict pinned host key, source 192.168.76.2 on enp4s0f4u2u4.
Boot 73fe4ba5-bd95-4df7-b3b0-a47070b1dc89, kernel 5.4.213,
Acer T7c vendor release 1.01.000067 (r6-43ef078dc), not the
6.18.64 test image. Both QSEE NAND slots (mtd5/mtd6) match the
archived QSEE SHA256 above; both TME slots (mtd9/mtd10) match
the archived TME SHA256 above. Boot identity bracketed reads.
This confirms installed secure firmware identity independently of
which redundant slot was selected; it is not a trace of a live
TME callback. No changes to router or boot selection. Receipts:
`wave7-fence-354-20261208-vendor-tme-identity` and
`wave7-fence-354-20261208-vendor-secure-slots` in physical-qualification-20261206.

RISC-V ELF load section at 0x30412230 (file 0x4230) contains
patch entry pointer 0x30413866 at VA 0x304129c4 (file 0x49c4);
adjacent 0x304129c0 points to matching start/authentication patch
0x304137a8. Ghidra export and independent LLVM instruction listing:
Acer /home/jan/analysis/wave7-dma-fence-354-20261207/
tme-pas-patch.txt and tme-disassembly.txt.

The root branch of 0x30413866 takes subsystem ID 0xd and
requires word 0x3208000c equal to 2 after ROM context checks.
At 0x30413916 it calls 0x30413272 and stores its result in the
response word at 0x3041391c. Root shutdown sequence:

1. Write 1 to 0x0194f000, poll 0x0194f004 bit0, at most 2000
   iterations with ROM delay(1000). Result 0 on ack, 5 on timeout.
2. Assert Q6 BCR 0x01818000 (GCC_WCSS_Q6_BCR, not WCSS_BCR).
3. Write zero to GCC offsets 0x25020, 0x250a0, 0x25018,
   0x25014, 0x2501c, 0x2500c and 0x25024. These are Q6 clock
   controls (TSCTR, TRIG, AHB_S, AHB, ATBM, AXIM, PCLKDBG).
4. Clear halt request, ROM delay(2000), clear Q6 BCR, return the
   original poll result. This reset/clock sequence occurs even
   on timeout. No AXI_IDLE_REG read or explicit hardware
   readback of the clock gates follows the writes.

The caller then invokes 0x30413346 (cleanup of tracked memory
region control records), and returns success status only if
the shutdown result was zero and final ROM context operation
succeeds. The patch function's own return value 1 is separate
from the actual output status. Child 0x12/0x63 branches clear
their tracked region control words, not this root halt sequence.
The matching root start path 0x304137a8 calls 0x30413158,
which pulses Q6 BCR, sets the same seven clock words plus
WCSS_ECAHB (0x25058), and then starts the Q6 through 0x304131ac.

QSDK IPQ5332 tcsr_q6_block base 0x01945000 + first halt-regs
offset 0xa000 is exactly the TME halt request, confirming that
this is the Q6 bus interface halt distinct from the WCSS
master/slave bridge reset pair at 0x01945018/20. The pinned
kernel GCC reset declarations identify the specific clock
controls. TME does not demonstrate a held WCSS/CE/PCIe fence:
it clears the Q6 halt and BCR, leaves WCSS_ECAHB untouched
at shutdown, does not explicitly stop the independent radio
engines or poll the endpoint/fabric flush. A successful root
PAS stop is stronger than previously understood, but it does
not by itself qualify safe reclamation of all DMA allocations.
The ROM dispatcher mapping service 10 command 3 to the patch
slot remains unavailable in the NAND ELF; do not claim that
we have a live trace of this specific callback.

The prior Linux 6.18.64 stock-cycle receipt sampled Q6 BCR
but not the seven Q6 clock controls. Its unchanged GCC samples
cannot contradict the newly decoded Q6 clock shutdown. Extend
the existing provider-backed capture with those seven words
and neighboring Q6_AXIS and WCSS_ECAHB, keeping raw values and
the diagnostic-only contract. No direct MMIO access added.
Seven focused Rust tests pass; ShellCheck -x passes; the updated
read-only module builds and modpost passes on the prepared ARM64
6.18.64 kernel via managed sccache. Existing toolchain STAGING_DIR
and stripped MODULE_DESCRIPTION warnings persist. Build scratch
removed; build log in worker build/tme-q6-observe/build.log.
Next physical observation requires the coordinator's restored
Linux 6.18.64 test image and renewed exact module ABI preflight.

### 2026-12-08 03:40 CET — restored image and live TME Q6 clock correlation

Under exclusive Wave7 lease, restored archived fd9d5b09c1 OTA
(SHA256 cd3d2ccd7dcde3a1a0b35003aaafefa53ffdb1bdff340a6b4e9421ddee2ffa88).
First two boots successfully initialized NAND, wired management and both
MLO links but the firstboot watchdog deliberately panicked because the
generic flash supervisor omitted the secondary-AP management attestation.
Vendor fallback returned normally. The second boot independently
confirmed the NAND overlay and radio predicates passed. Third attempt
used the actual immutable role gate, board MAC and live FIT verification,
key-authenticated wired SSH, reverse ping, DHCP-client/key-only/no-server
policy checks and boot-specific external management token. The original
watchdog committed bootfail=0 at 95.169727s. No keep marker or boot counter
was manually fabricated. Current boot 40cde256-8813-4fc2-b2ec-7eab2a17d11f
remained up after the 120s deadline. Restore evidence and exact scripts:
Asus physical-qualification-20261206/wave7-fence-354-20261208-restore-fd9d5b09c1.
The volatile token is boot-specific; a subsequent reboot needs fresh
attestation unless independently qualified persistent approval is present.

Fresh wired-bound stock ABI preflight passed against the actual 6.18.64
FIT, module b8d573002b3b0c42e1c7e20bc28523a0e7b3c57792a500caba12633edb8c5870,
20 strong imports and live export base ffffffc080000000. Receipt
wave7-fence-354-20261208-restored-abi. No archived vmlinux address assumption.

Exclusive stock unbind/rebind cycle receipt
wave7-fence-354-20261208-tme-q6-cycle/cycle.txt, SHA256
02563e5780ba752fcaaf7def4fb90c1cfee1a12426203eb0dfe24dd1dae54a2c.
Five samples, 28 GCC words each, same boot. Exactly the seven Q6
controls predicted by TME transitioned from 00000001 to disabled on
the first hybrid unbind (all three remoteprocs OFFLINE), remained
disabled after both bindings removed, then returned to 00000001 on
restore. Q6_AXIM, AHB, ATBM, TSCTR, PCLKDBG and TRIG read 80000000
(clock-off status); Q6_AHB_S read 00000000. Q6_AXIS and WCSS_ECAHB
stayed 00000001. All 19 previous GCC words unchanged, including CE,
WCSS bridge, PCIe and reset controls. This confirms live Q6 clock
shutdown matches the decoded TME sequence; no direct ROM callback,
held AXI halt or independent DMA drain is established.

12,995 trace events, zero drops/overruns. First child PAS call 137.165940s,
root PAS call 137.433416s, root unprepare 137.436320s. Before first child
PAS stop each radio freed 167 coherent allocations (8,568,856 bytes
each); IPQ5332 unmapped 5,686 streaming mappings (20,041,100 bytes)
and QCN6432 unmapped 5,694 (20,042,740 bytes). The stock freeing order
does not prove safe physical drain. Both bindings, all remoteprocs and
both original AP links restored with identical wireless config digest
aa28aa73291f2f7156f67e31b4afd3a545c22f3cd88c08974a16628d307eb183.
Capture module unloaded; bootfail remained zero, reverse ping passed.
No raw MMIO or speculative reset writes. Duplicate OTA and temporary
build objects removed. The physical group fence remains unqualified.

### 2026-12-08 04:09 CET — persistent approval and autonomous reboot

Supersedes the previous boot-attestation limitation. Under exclusive
Wave7 lease, verified the exact restored FIT and the first 10,895,360
bytes of the live root UBI volume (original SquashFS extent SHA256
7f1f7d0a3afe66024f9efba237b90935c87b20847853c1518d298015544996c6).
Prior exact-image qualification includes November 30 300s health soak
and successful 6 GHz bidirectional client load:
Asus firmware/wave7/trials/20261130-6g160-completion-tso-owner-ppe-rss/
harness-verification/reo-all-chained-f9c1a493b7/wrapper.log and the
restored client test in 20261130-6g160-ppe-rss/runs/native-20261130-213434.
December 1 stock-local-perf/session.log independently records restored
soak pass with the same revision and FIT. Current boot uptime 1717s,
original current-boot management token, immutable role/overlay, radio
health, no associated stations and wired reverse ping verified.
Invoked the existing wave7_secondary_ap_approve function; no override
of boot counter, watchdog or role policy. Exact revision
r0+39019-fd9d5b09c1-ap-dhcp-guard8 is now persistently approved against
manifest digest a121ed49d18a99b74493a304611bd853e7dfba512ea9ed9f2c493314f86bfeb6.
Approval file root:root 0600 digest
92b83c260469184dac134e87efc0ce72906a5d7a4ee21af7d1ba655ea5bf045c.

Explicit leased reboot without an attestor passed. New boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1, token absent throughout.
At 95.158616s original watchdog committed bootfail=0; observed past
130s with keep marker, valid persistent approval, both MLO links, three
running remoteprocs, original FIT/config digests and wired return ping.
No fresh external token required. Wave7 lease released.
Receipt wave7-fence-354-20261208-persistent-approval/{approval.txt,reboot.log}
in the usual Asus physical-qualification directory. This is a restored
lab-platform qualification, not evidence of physical DMA drain.

### 2026-12-08 04:35 CET — physical CE ownership boundary

The exact loaded stock ath12k core (SHA256
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30)
has ftrace arguments. The qualification observer retains the original
two platform devices and core module, verifies their driver data, HIF
read callbacks and fixed CE mapping geometry, and observes only the
exact core_stop callsites for QMI OFF and HIF stop. No independent MMIO
mapping. Actual live kernel FIT/export-table preflight is required.
The PREL32 verifier now resolves actual kernel export tables jointly
with visible live addresses; out-of-table byte lookalikes cannot cause
a false duplicate, and an exported data symbol absent from kallsyms is
checked through the real table rather than invented live evidence.

Two completed exclusive stock cycles: receipts
wave7-fence-354-20261208-stock-ce-cycle (cycle SHA256
24596735f0136e24ea51b951c0e8ac5454f17c8d2eee577205bdc56cc58601c7)
and wave7-fence-354-20261208-stock-ce-ring-cycle (SHA256
544afa3fba113151a2b84740bdaf9ba306d0ac7722f94153426fa1f2d712a778).
Both use boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1, with all original
bindings, remoteprocs and AP configuration restored. The first cycle
has 12,942 trace events, zero drops/overruns.

Every source/destination halt control on both chips is zero before
WLAN OFF. After the void stock QMI OFF function returns, source
controls on CE1/2/5/6/8/9 read 0x0c; destination controls on
CE0/3/4/6/8 read 0x03. Both samples have all 12 engines. This is
direct physical corroboration of the firmware halt request/ack bits.
The additional capture measures three SRNG MISC words (enable bit 6)
and base-MSB/geometry words per engine. CE7/10/11 have zero geometry
and disabled rings throughout. CE6/8 have all three rings disabled
after OFF, with both halt acknowledgements. CE0/3/4 retain enabled
host source rings and CE1/2/5/9 retain enabled host destination and
status rings, with their own halt controls still zero. Firmware OFF
has halted/disabled its own sides only, not the whole CE engine.
There is no proof of posted-write drainage from this observation.

Checkpoint 24e2ec28c730f0e69de21afb51367a1c82b297f4 includes the
expanded read-only observer. The #355 powered stage checkpoint
d09c1adbf7168fe50786a1d21c52cccb32a33fb1 adds a mandatory pre-stop
halt_powered_dma operation after all callback joins. A native powered
CE operation must retain the original mapping/epoch, explicitly halt
host-owned sides, reject any still-running target-owned side, and
must not construct the final group Quiesced proof. The actual native
WLFW worker does not yet invoke firmware_boot::prepare_stop; merely
closing/joining its callback worker is not WLAN OFF.

The subsequent optional reversible host-halt qualification module
compiled, but its hardware execution request was blocked before any
router operation. The unqualified changes and build objects were
discarded, the separate lease released, and the stock read-only
observer retained. No AP-side halt write has been physically qualified.

### Native powered CE stage (2026-12-08)

The 26 prior worker commits were recovered onto campaign base
acaec889eb65732a12aab7450361dfacabad9f8d. Native initialization and
observation now share CE register geometry, including all 12 engines.
The test fixture preserves the 48 engine samples from the two-chip
stock ring-cycle receipt above.

The firmware boot state machine issues a typed Off acknowledgement
only for the correlated successful WLAN OFF response. Recovery must
capture this before closing the QMI lane (which invalidates the boot
phase). PoweredCe::new(&Owner) retains the original resource owner;
PoweredCe::halt(&UserPd, Off) checks chip, instance, boot identity,
live remoteproc power and the original hybrid mapping. The caller must
serialize against firmware shutdown and join the existing producers.

The Rust halt session derives host-owned directions from the CE
profile and retains every required direction across retries. Nonhost
directions must be disabled and acknowledged or unconfigured. Requests
are bounded by ten polls with 1 ms polling waits. Readbacks require
both request and acknowledgement; stale acknowledgements, inaccessible
registers, resumed firmware and missing original directions are
rejected. Failed attempts retain all original ownership and requests.
The final inventory is checked again; this powered stage is not a
group DMA fence and does not construct a reclamation proof.

Qualification: 23 focused CE observation, CE hardware and firmware boot
tests pass; strict Clippy passes. The actual ARM64 adapter compile
probe with the original kernel configuration succeeds. The original
2336-byte inlined owner frame was replaced by a unit-result boundary;
the halt session frame is 1520 bytes, resource-owner wrapper 112 bytes,
PoweredCe::halt 32 bytes, observation reader 592 bytes and standalone
observation wrapper 1392 bytes. All are below the 2048-byte per-frame
budget (not a cumulative call-chain measurement).

Implementation checkpoint 67a8aa6c48bbb5b0120c4fa530652036e11b7777.
The host halt writes have not been physically qualified. No new
router mutation was attempted in this implementation pass. The
#355 owner must integrate the actual WLFW OFF acknowledgement and
powered halt stage; independent WBM/REO/TCL/interconnect drain and
held group isolation remain outstanding.

### Physical common UMAC shutdown observation

Extended the original exact-stock HIF observer with the 18 common
host datapath SRNGs plus the WBM idle link ring. Addresses derive from
the IPQ5332/QCN6432 stock HAL tables. The observer checks the original
AHB mapping extent and hybrid fixed windows before reading. Both
observer binaries passed live FIT/export ABI preflight; the exclusive
stock unbind/rebind cycle completed on boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1.

Receipt: wave7-fence-354-20261208-stock-umac-cycle; cycle SHA256
41feb41f15d0ce16275c05769506f2ff4dc22fefd37b878a1bc8bb29514321c5.
13,053 trace entries, zero drops/overruns. Original AP/config restored.

All 19 common UMAC rings on each chip retain SRNG_ENABLE across
firmware OFF, with all captured geometry/MISC/head/tail words
unchanged. The 18 ordinary ring cursor pairs are zero on this idle
AP cycle. Idle-link HP=fffe, TP=1d0 (integrated) / 2d0 (hybrid);
REO GEN_ENABLE=007bff0d, WBM idle-list control=00000010,
idle-list size=00020002 both unchanged. Firmware OFF does not
disable common UMAC rings. Equal HP/TP is not an interconnect drain
or an empty WBM internal list; the idle-link ring intentionally
contains published descriptors. No new register writes were used.

Native observation shares SRNG register geometry with initialization
and reads all 19 rings through the original powered mapping. The
physical capture fixture has 76 ring samples and associated controls.
23 focused tests and strict Clippy passed. Combined ARM64 adapter
compile passed with the UMAC observer wrapper at 1088 bytes and its
reader at 464 bytes (2048-byte per-frame limit). Checkpoint 62a919a.

The optional reversible host-CE write experiment compiled, but the
hardware preflight tool invocation was explicitly blocked before
execution. Its changes were reverted (5d00f52), and the lease released.
No physical write acknowledgement was obtained.

### Archived secondary deinit dispatch

In WBE1.4 PD1, platform_deinit's post-CE call at b033512c enters
b02567c0, which dispatches request 0x52e via object b04a1378.
The static constructor b0239034 installs vtable b044318c, whose
slot +8 contains b0259a64. Its 0x500-class dispatch selects the
subobject at +0x24 and b025ac18. The switch entry for 0x2e at
b044615c selects b025ad9c, then b025ae00 calls slot 0xb4 of
vtable b04439ac. That slot contains b023cd00, a single jumpr r31.
PD2 has the same route: d035a320 -> d027424c, object d0509778,
constructor d0256884, vtable d04a5ff4 +8 -> d02774c8,
subobject +0x24 -> d027867c, table d04a902c index 0x2e ->
d0278800, vtable d04a6814 +0xb4 -> d025a590 (jumpr r31).
Both conclusions use the actual archived binary table words and
instruction disassembly, not live dynamic object traces. Neither
static route supplies evidence of a WBM drain. Other deinit calls
and runtime vtable replacement remain to be resolved.

### Original remoteproc epoch and powered-operation serialization

Recovered 34 retained commits onto d957515e179536f3d682f6b20c74531c1649c53a
(checkpoint f86143243edbeb58ac6117866a15cf0727fd7c4f).
The existing before/after state snapshots were not a transition lock:
a Linux-recovered root or child could appear running on both reads.
The C handle now retains the original child and the exact root
remoteproc, root platform device and root implementation module.
Same-root checks compare the retained processor objects. Root binding
replacement is rejected, rather than following new driver data.

The synchronous paired operation holds the root binding lock and
child then root remoteproc mutexes, following the MPD child-to-root
power call order. It reads both power counts, states and crash counts
under those locks, rejects observed pending/running crash work before
and after the operation, and does not permit callbacks to reenter
remoteproc or wait for firmware/SSR work. Resource-owner access is
nested inside this operation, never the reverse. Rust captures the
crash-count baseline while both processors are offline, checks it
after startup and for every powered CE/UMAC operation, and rejects
even a running recovered processor. Closing root notification
scheduling no longer clears epoch invalidation, and shutdown events
received before notifier unregister completes still invalidate it.
The existing exclusive power-owner contract remains necessary.
Sudden physical failure and a crash-work race after the final check
are not excluded; this is not a hardware fence.

Validation: 25 focused tests passed (7 remoteproc power, 8 CE
observation/halt, 3 DP observation, 7 firmware boot); strict Clippy
passed; combined real ARM64 kernel adapter and C helper compile
passed. New CE/UMAC paired callback frames 1360/1104 bytes,
paired wrapper frames 496/400, outer wrappers 912/768; halt
session remains 1520 bytes. Per-frame budget 2048 bytes, not a
cumulative stack measurement. New work_busy, get_device, put_device,
try_module_get and module_put imports are in target Module.symvers.
No live native module qualification or new router mutation.

### WBM drain descriptor cross-version check

WBE1.4 PD1 WBM descriptors b0550df0/e00/e10 have aligned
pointer references b03fd058/5c/60 in the contiguous global dictionary
b03fc4dc..b0407a20 (11602 entries, indices 735..737).
PD2 d05cee20/30/40 similarly reference d0426f54/58/5c in
d04263cc..d0431dc4 (11903 entries, indices 738..740).
No exact executable references were resolved by scanning literal
addresses, packet-relative addresses or GP-relative offsets (GP
b0549000/d05b6000). These are dictionary entries, not a proven
executable drain path; indirect references remain possible.

The offline WBE1.6-01270 archive on Acer contains test-signed
IPQ5332/QCN6432 ELF32 images, not a qualified production update.
PD1 SHA256 9141d8648c4e550bae1ba6fb946a82af8cfb264e6d19649fe5e403875f0b46a8;
PD2 14bfca2732357aafe37d89cf9e059d34128c315be43f933582df490b49bea67e.
The generated descriptor inventories contain 8900/9501 entries.
WBM drain descriptors b04d5f30/40/50 and d0563f60/70/80
(lines 936/948/963) again have aligned dictionary-only references
b041991c/20/24 and d048f688/8c/90; no exact direct executable
absolute or PC-relative reference resolved. Unlike WBE1.4, platform
deinit b03289a0/d0357618 has direct post-thread-deletion calls:
PD1 b0312760, b01ded70, b0335330 (arg 0x100012),
b031ac04, b0100758, b0017c50; PD2 d033ec00, d01fd8f0,
d034b488 (arg 0x100012), d0363750, d0347744, d011f120,
d001bbe0. These are comparison candidates, not proven DMA drains.
The archived WBM descriptors do not establish that an executable
drain is called during firmware OFF.

### Live PAS response qualification (2026-12-08)

Separate direct coordinator/SSH/build/preflight calls succeeded, with
no sudo or nested argument-forwarding shell. The original boot remains
a0a58c7e-3367-47f1-b2ce-6817babc4ff1. Rebuilt stock observer SHA256
6655ffc859eba3c2e709952fa928f863c228e69f572a088bee410af2311049b7;
fresh GCC module SHA256 b8d573002b3b0c42e1c7e20bc28523a0e7b3c57792a500caba12633edb8c5870.
Both exact live FIT/export ABI preflights passed. The new private trace
filter captures original standard SIP PAS shutdown and auth/reset calls
and their responses, without initiating any extra secure calls.

Physical receipt wave7-fence-354-20261208-pas-cycle, cycle.txt SHA256
74d87f88eb458b80db2873343ab0fe39480f736f157210c1931b06d2f6c14d70.
12,998 trace events with zero drops/overruns. All six SMC calls
completed with ret=0, res_to_callee=0 and res0/res1/res2=0.

| Operation | PAS ID | Request boottime (s) | Completion boottime (s) |
| --- | --- | --- | --- |
| shutdown | 0x112 | 16207.516490 | 16207.516814 |
| shutdown | 0x212 | 16207.782570 | 16207.782886 |
| shutdown | 0xd | 16207.783496 | 16207.786403 |
| auth/reset | 0xd | 16208.940474 | 16209.011200 |
| auth/reset | 0x112 | 16209.024755 | 16209.025094 |
| auth/reset | 0x212 | 16209.355459 | 16209.355792 |

Original AP and all three remoteprocs restored in the same boot,
observer modules removed, lease released. This confirms actual
successful secure-monitor responses and group ordering; the previously
identified TME Q6-only stop does not establish a held peripheral fence.

The stock integrated-radio umacnoc_qdss/status endpoint was also read:
configured=1, active=0, start_requested=0, etr_ready=0,
etr_base=0x4cd00000, etr_size=1048576, etr_alloc_size=0,
proactive_mem_info=0, mem_req_seen=1, mem_req_before_config=0,
mem_req_invalid=0. The installed driver's qdss.c requires an accepted
ETR allocation for raw_etr. Current status therefore does not qualify
NoC tracing; no QDSS start/reload/clear was performed. No host CE
halt write was attempted in this pass.

### WBM state and inter-radio ownership (2026-12-08)

Reference: Qualcomm QCN9224 v2 public register layout, Android Google
modules wlan/qcom/wcn6740/wlan, android-gs-akita-android16,
[fw-api/hw/qcn9224/v2/wcss_seq_hwioreg_umac.h](https://android.googlesource.com/kernel/google-modules/wlan/qcom/wcn6740/wlan/+/refs/heads/android-gs-akita-android16/fw-api/hw/qcn9224/v2/wcss_seq_hwioreg_umac.h)
(SHA256 ca0077943d36278105e4b8e01a5ccc36fa07932f7abb91ce1d2af00a1e841ea4).
WBM base/ring geometry agrees with Wave7; v1 differs, and v2 TCL
geometry is not identical. WBE1.4 PD1 b007a248 and PD2 d00816fc
enable WBM with 0x7d; b007a7e8..b007a808 / d0081e20..d0081e44
toggle 0x1d. b007a498..b007a4f4 / d0081990..d00819e4
control link distribution at +0x20 bit4 and poll +0x50 bit4
clear. PD2 d00824b8/24c4 sets secondary release enable 2 or 4.
PD2 d0081f90/d00821f0 configure MLO output +0x28/+0x2c;
d008203c..2050 / d0082274..2284 select corresponding MLO ring
bases. PD1 b007a9d4..a9d8 / b007abe8..abec agree. These identify
specific controls, not a complete group drain sequence.

Both stock cycles used the original powered HIF mappings and existing
WLAN OFF instrumentation, without WBM writes. Both live ABI checks
passed and both original AP configurations were restored in the same
boot. Receipts:
- wave7-fence-354-20261208-wbm-status-cycle/cycle.txt:
  SHA256 0b08ee6bf3b8cf498c2de7eec0db29ade9e0a881c050ec83f6cd789c9abaab69,
  13033 trace events, zero drops/overruns.
- wave7-fence-354-20261208-wbm-mlo-cycle/cycle.txt:
  SHA256 8fc0d5ffb40fbf718768720faca41a836a970aad0a4d1f77181e2472539e056b,
  12925 trace events, zero drops/overruns.
  Fixture wave7-wbm-mlo-capture.txt preserves all 200 WBM words.

All observed WBM words were unchanged before/after OFF. Aggregate
idle status 0x174fff, idle sequence 0, parser 0x420, state machines
0/0/0. Under v2 definitions ALL_IN_IDLE (status bit15) and
WBM_IN_IDLE (sequence bit4) are clear; aggregate semantics remain
cross-chip candidates. General enable 0x7d, release enable 0x3e,
link enable 0x13. Secondary release enable/status 2 on IPQ5332,
4 on QCN6432; misc enable 0x2df/0x4df respectively.

| Producer | Consumer | Numeric descriptor address | Words | Producer pointer writeback | Consumer pointer writeback |
| --- | --- | --- | --- | --- | --- |
| IPQ5332 OUT1 | QCN6432 IN2 | 0x4e0bdf40 | 32768 | 0x4e0ddf80 | 0x4e0ddfc0 |
| QCN6432 OUT2 | IPQ5332 IN1 | 0x4e23df40 | 32768 | 0x4e25df80 | 0x4e25dfc0 |

All four configured rings had MISC=0x43 and head=tail=0; the
remaining four had zero geometry, MISC=0x80. The numeric shared
extents and separate writebacks persist across OFF. Address equality
does not independently establish translation or physical aliasing.
Both members must be retained for group recovery; zero cursors and
disabled enable bits cannot authorize reclamation. Native WBM
observation/correlation uses the original powered boot and retains
disabled-but-configured geometry; no drain witness is issued.

Validation: 19 focused CE/DP/SRNG/WBM tests (including four
new captured WBM tests), strict Clippy and ARM64 C/Rust probe
compile passed. New WBM readback stack frames: observation 496 B,
powered callback 784 B, lock wrapper 304 B, entry 560 B, scalar
reader 32 B. The temporary probe used a typed function reference to
the new entry; no production driver was loaded. Both Wave7 leases
released and original AP preserved.

### Physically qualified integrated host CE halt (2026-12-08)

Exact deployed ath12k.ko digest
0305f554c045bdb7df6caf0fd8e978744bc719617d4966b7caeb6c0bf9313d30.
Stock WLAN_MODE helper .text+0x2ec48 sends OFF at +0x2ecc0,
waits at +0x2ecd8, checks decoded QMI result at +0x2ece8.
The -ENETRESET branch +0x2ed40..0x2ed64 deliberately returns zero
without a response. The public stop wrapper at +0x32168 returns void.
Do not use wrapper return or the after-OFF callback as acknowledgement.

The live kernel lacks kprobes/fprobe/function-graph support.
Exact qmi_helpers.ko SHA256
4670105958f65fbe4fed38348dcf259cc66b04caa2d26a0608ddd190b8a57be8.
Use existing ftrace entry hooks to correlate the original stock OFF
send (+0x2ecc4 return into ath12k), qmi_helpers decode
(+0x1828 return), and complete (+0x183c return) for the same
QMI transaction, handle, destination, response ID 0x22 and success
TLV. Actual qmi_txn_init confirms size 0x68, id+8,
completion+0x30, decode result+0x50, response destination+0x60.
No arbitrary addresses or probe patching. The QMI module is pinned
through symbol_get while the observer is registered. Both stock
module digests, exact symbols and live ABI shape are checked.
Original group/driver lifetime serialization remains in force.

AHB HIF stop calls timer_delete_sync before CE cleanup
(.text+0x4c3e4 call, return +0x4c3e8). Hybrid HIF calls
ath12k_pcic_ce_irq_disable_sync and CE cleanup
(+0x45454 call, return +0x45458) but does NOT join its replenish
timer; core destruction deletes that timer later. Do not equate
hybrid cleanup entry with complete producer join. Only the AHB
lab experiment is enabled for writes. Require original successful
OFF, same shutdown task, original mapping, unchanged geometry,
disabled/acknowledged or unconfigured firmware CE directions.
Assert seven host requests via original HIF write32 and poll
concurrently (up to ten passes, 100 us spacing). No request is
cleared. Explicit observe/ahb-halt harness mode, active test requires
lease scope naming AHB host CE halt. No WBM/bridge/PCIe writes.
This is a stock physical qualification, not a production replacement.

Both trials used boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1;
observer SHA256 f6e5138bf5a648a089fb7ce5971d60e2a66522379d54bec008cef3c8aa358216.
Live ABI preflight wave7-fence-354-20261208-ce-ack-abi.
- Read-only wave7-fence-354-20261208-ce-ack-observe/cycle.txt:
  SHA256 eb5de2d3f39d79e5a6004d2393c5330fa61a67c4ae0896591380ce9779cc4bab;
  12940 trace events, zero drops/overruns. Both actual OFF responses
  accepted; host directions remain unhalted at cleanup.
- Active wave7-fence-354-20261208-ce-ack-ahb-halt/cycle.txt:
  SHA256 769bb3298b9ce6040c674e12748b28c69f2afab6cb6d0065c0740181d1cfc5a0;
  12938 trace events, zero drops/overruns. AHB txn 38, wire success
  after 3000333 ns, cleanup sample begins 236333 ns after ACK.
  42292 ns total inventory/write/first-poll readback. CE0/3/4
  source 0->0xc; CE1/2/5/9 destination 0->3; all original
  firmware ACKs retained; CE7/10/11 remain zero.
  Hybrid txn 52 successful; read-only geometry/controls unchanged.
Both normal stock unbind/rebind cycles restored original AP and
wireless configuration within 15 s, same boot, all remoteprocs running.
Lease released. This qualifies AHB host CE request/ack, not the
hybrid writes, WBM/REO/TCL drain, or held group interconnect fence.

### Combined physical host CE halt (2026-12-08)

The hybrid stock HIF omits synchronous RX replenish timer retirement.
The exact stock timer is at ab+0x2098, with original callback
.text+0x415a8 (verified against timer initialization and core-free
callsites). The explicit both-halt experiment closes this original
timer with timer_shutdown_sync in process context after AP shutdown,
under the original device lock; verifies null callback and no pending
timer, and requires complete original unbind/reprobe during recovery.
No timer or halt write is performed in observe mode.

Observer SHA256 85bd9cc798daaaf3f074eaea56762a58b5659f338191b20513e7b403ab9fc7b9;
ABI receipt wave7-fence-354-20261208-ce-both-abi.
Physical receipt wave7-fence-354-20261208-ce-both-halt/cycle.txt,
SHA256 e442e74d224123673c758a6728fd24125eca31193ce230d835b90b824875d9a7.
Both original OFF transactions verified from actual successful wire
responses and decoded completion. AHB txn 38, ack after 2967958 ns;
host inventory/write/ack elapsed 42291 ns. Hybrid txn 52, ack after
2884625 ns; original replenish timer closed, host elapsed 149166 ns.
Both chips CE0/3/4 source 0->0xc and CE1/2/5/9 destination 0->3;
all complementary firmware acknowledgements preserved, CE7/10/11
remain unconfigured. All fourteen host directions acknowledged.
12901 trace entries, no drops/overruns. Original AP/config restored
in 14.2 s, same boot; config SHA256 unchanged. Lease released.
This qualifies both powered CE halt handshakes, not a held group DMA
fence: stock teardown still frees one member before OFF on its peer,
and WBM/REO/TCL/interconnect drain is not established by CE ACKs.

### Retained coherent group CE barrier (2026-12-08)

The source-level stock experiment replays the original compiler commands
and verifies stripped-debug core.o, qmi.o and ahb.o hashes against the
archived driver. The replacement preserves module ABI and 132 export
names. The opt-in group path retains coherent allocations on both chips
through both successful OFF responses and producer joins, including the
original hybrid replenish timer. A first attempt missed the experimental
path because QCN6432 uses ATH12K_BUS_HYBRID; that receipt is not a
qualification. The guard was corrected and the original AP restored.

Read-only retained-group receipt wave7-fence-354-20261208-group-retention-v2/cycle.txt:
SHA256 7099e1c10db1389f38b5e68080ade2be8cd28cf8dd44964204733f71acb8c87b.
11646 trace events; no drops; zero coherent frees before retirement.
Five streaming completion unmaps per radio precede the barrier.
Both original OFF replies decode successfully (result length 7).

Active retained-group receipt wave7-fence-354-20261208-group-halt/cycle.txt:
SHA256 1d5fed6dce542af9e0f87fa1b7022b94e63c9cb04893a4b0d8e79203b792e007.
Candidate SHA256 f3f923819d9a9dcdd3d6c015d090632c717b2689a9eceab5bba9b5afb50b0db1.
Boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1. OFF replies at
32482093371779/32482097075571 ns, producer joins at
32482099211696/32482106260446 ns, retained barrier at 32482112551821 ns.
All fourteen host CE directions acknowledged on the first poll in
306125 ns. CE barrier at 32482124870071 ns, coherent retirement begins
at 32482663582571 ns. 11645 events, no drops or overruns; zero coherent
frees before retirement, four streaming completion unmaps per radio
before retirement. After retirement, 180 coherent frees and 5624
streaming unmaps per radio. This does not claim that streaming
completions were all retained. Same boot and original two-link AP
configuration restored (config hash aa28aa73291f2f7156f67e31b4afd3a545c22f3cd88c08974a16628d307eb183).

Both WBM MLO pairs remained enabled (MISC 0x43), zero cursors, same
32768-word extents at 0x4e0bdf40 and 0x4e23df40. General enable 0x7d,
idle status 0x174fff and idle-sequence 0 remained unchanged after CE
halt. Therefore neither the retained coherent barrier nor all CE
acknowledgements establish WBM/REO/TCL or interconnect drain.

Native powered group operation now serializes both original child
remoteprocs and their shared root, checks both original epochs and OFF
witnesses, halts both sets and rechecks both acknowledgements after peer
operations. The platform recovery owner must call this group operation
after both producer joins. It is not a whole-group DMA fence.

### Firmware RXDMA/REO gating evidence (2026-12-09)

Archived WBE1.4 PD2 d008197c..d00819e8 and PD1 b007a498..b007a4f8
check RXDMA0 link ring geometry (WBM+0xb78 bits 8..23), toggle
WBM+0x20 bit4 and on disable poll WBM+0x50 bit4 clear. PD2
d008186c..d0081930 and PD1 b007a394..b007a44c check RXDMA0
release ring geometry (+0x560), toggle WBM+0x14 bit5 and poll
+0x34 bit5 clear; additional firmware context/semaphore handling is
present. These are individual RXDMA gates, not aggregate WBM idle.
PD2 d007bb08..d007bb98 and PD1 b0074b88..b0074c08 conditionally
clear REO+0x0 bits 9..11 based on RXDMA2REO0 geometry (+0x9c),
then invoke SRNG control. The underlying routines d00872a0 and
b007fa00 clear MISC bit6 and poll bit7 SET (up to 200 2-us waits).
The subsequent REO status poll waits for bit2 CLEAR; importantly
its offset differs, 0xa3a0ac on PD2 (d007bb70), 0xa3a0a4 on PD1
(b0074be0). The generic QCN9224-v2 name for +0x20ac is not a
sufficient basis for transplanting this control. The WBM general
enable helper clears only mask 0x1d. No complete WBM/REO/TCL drain
or interconnect completion is established by these routines.

### Retained local host TCL source stop (2026-12-09)

Stock source-level group probe mode 3 first establishes both OFF responses,
producer joins and the fourteen-direction CE barrier, then preflights the
four host TCL source rings of each radio using original HIF mappings.
It preserves base low/high, ID, writeback low/high and both cursors;
clears only MISC bit6 and waits for bit7 set on all eight rings.
No firmware-owned rings, bridge or raw PCIe registers are written.

Receipt wave7-fence-354-20261209-group-tcl/cycle.txt, SHA256
88511f72efb522752473c0fd88f909d7395399718435e75e7919e2243708d1d2.
Candidate SHA256 51afda3ab74e3a07ed33c09a8dd3acd141979607d034bbedebfac729cf8cb830.
All eight TCL MISC values 0xc2 -> 0x82, first poll successful, zero
cursors and unchanged geometry/writeback. CE first-poll elapsed
305417 ns. The recorded TCL elapsed includes serial printk output and
is not hardware acknowledgement latency. 11648 trace events, zero drops
or overruns; no early coherent frees, five streaming completion unmaps
per radio before retirement, 180 coherent frees per radio after.
Original AP, configuration and boot restored. Lease released.
WBM idle status remains 0x174fff and idle-sequence remains zero on both
radios. This is local host source stop, not an entire TCL block drain.

The native local stop derives immutable geometry and writeback from the
original initialized ring plans, retains the pre-join cursor baseline
across retries, preflights both sets before the first write, and rechecks
both CE and TCL sets after peer operations while holding the powered
group serialization. A failed preflight cannot authorize a partial
write through TclStop. Unavailable reads, changed geometry/epoch/cursor,
lost enable write, non-idle or timeout retain owners. No stop API
produces a DMA-release witness. CE and SRNG share powered register I/O.
Integration: derive and retain TclStop from the existing Initialized
inventory (hardware.umac before bind_origin or UmacInventory::initialized
after it), call PoweredCe::halt_group then halt_tcl_group with both
original UserPds, after both producer joins. Incomplete initialization
must not fabricate a witness.

Receipt validation now checks both original successful OFF replies,
independent producer joins, mode-specific halt acknowledgement ordering,
trace completeness and coherent free ordering, original AP and config
restoration. It accepts both prior successful receipts and rejects
missing acknowledgement, early free, trace loss, wrong mode, original
failed experiment path, duplicate member and changed configuration.

Native validation: 36 focused tests (CE observation 10, DP observation 3,
firmware boot 7, remoteproc power 8, TCL stop 4, WBM observation 4)
and strict Clippy passed. ARM64 kernel adapter compile passed after
managed sccache generation-change retry; no cache bypass. Stack frames:
TCL group entry 176 bytes, group callback 160, remoteproc with_group
112, mapping prepare 96 and mapping verify 80. Build log and stack
receipt retained beside physical group-tcl cycle. Temporary build
trees removed.

### Exact installed WBE1.4 root and user-PD identity (2026-12-09)

Under a separate read-only Wave7 lease, boot
a0a58c7e-3367-47f1-b2ce-6817babc4ff1 was bracketed around hashes of
the firmware files named by the three running remoteprocs. All twelve
root split files (b00..b09, b11, mdt) and the two user-PD full b02
ELFs match Acer's vendor-radio/wbe1.4-01734 archive exactly.
Root mdt SHA256 368b3a1bd7b4a9977dd8b82e8d26a3885688afa535d6d31650ad077f5da5c3f1;
PD1 e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c;
PD2 5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1.
The root is not the earlier stock067 root. Receipt
wave7-fence-354-20261209-installed-firmware/live.txt SHA256
11c8d2b4859a85e6b0f5cbfd12392b829ff17749f6668c99d63709f433eb2b0a;
archive.txt and root-disassembly.txt accompany it. No configuration
or register writes, lease released.

Reassembled PT_LOAD file ranges from the exact split files (each
size checked against original MDT, entry translated to virtual).
Analysis-only ELF SHA256
f37fd67532cd5fa9af942bbe237d234815502b6d4d85a8b5f2d1569a8d548a22.
The WCSS dispatcher c0025b38 uses the actual ten-entry table at
c009103c: methods 0x105 -> c0025d58 -> c0026080 -> c0025f40
and 0x106 -> c0025d64 -> c002624c. The latter is a single
jumpr r31; dispatcher returns zero. The former asserts bridge
request zero, polls both acknowledgements zero, performs the
MPM/reset sequence, then sets both requests to one at c002606c
and reinitializes clocks and WCSS. It is not held isolation.
The deployed root also has the checked SMP2P shutdown path:
c000c448 -> c0024d24, with service 10 command 3 at c0024d98,
12-byte payload and 3000000 timeout, calls c002520c and returns
transport or response status. No independent interconnect drain
found in this path. These exact-root findings supersede the
address-specific stock067 analysis above; its conclusions about
reset/re-enable and the no-op method remain corroborated.

### All common UMAC host sources (2026-12-09)

Supersedes the narrower native TCL-only API: retain
Initialized::host_source_stop() -> HostSourceStop, then call
PoweredCe::halt_host_sources_group after both actual OFF replies,
producer joins and the paired CE halt. All seven common host source
rings per member are included: TCL0..3, REO reinject, REO command,
WBM link release. The other ring types are not eligible. Both original
inventories are checked before writes, and both CE and source groups
are rechecked after the peer operations.

Physical stock group mode sources, candidate SHA256
0bdd9b8ed6726b48b99fd30a234ccd3fa765db154ff1fae4c9e9a5b41cc356fb.
Receipt wave7-fence-354-20261209-group-host-sources/cycle.txt SHA256
7d6581af47b8d5bc9143a70292045be29e4c8600c4e8a68a396a809117fc2548.
All fourteen source rings reported MISC 0xc2 -> 0x82 on first poll,
with zero cursors and unchanged original address, size, ID and
writeback geometry. CE elapsed 304250 ns. Source elapsed includes
serial logging, not hardware latency. 11646 trace events complete,
zero dropped or overwritten; four streaming completion unmaps per
member before retirement, zero coherent frees before retirement,
180 coherent frees per member after retirement. Original boot, AP
and configuration restored. Lease released. WBM aggregate idle
status remains 0x174fff and idle-sequence remains zero.

Native 36 focused tests and strict Clippy passed. ARM64 compile-only
adapter check passed using the managed compiler wrapper. Stack:
group entry 176 bytes, callback 160, remoteproc with_group 112,
mapping halt 128, prepare/verify 96 each. Integration probe initially
needed explicit typed references for the reexported interfaces to
satisfy unused-import denial; the retry passed.

### TCL aggregate halt evidence (exact WBE1.4 PD2)

Separate from the physically qualified local ring MISC stop,
d0087d04..d0087d30 performs a read/modify/write at 0xa44020,
toggling mask 0x778 according to its argument. Individual request
bits 3, 4, 5 and corresponding acknowledgements 11, 12, 13
are corroborated by d008795c..d0087a08. The aggregate routine
d0087dc8..d0087e74 checks additional source geometries, polls
bit19 and checks acknowledgement mask 0x77800. Its alternate
heuristic fallback is not sufficient for a strict fence.
The public QCN9224 v2 CONS_RING_CMN_CTRL_REG fields agree with
this PD2 interpretation (request bits 3..10, ACK shift 8,
TCL_IDLE bit19). Mask 0x778 excludes bit7 (SW2TCL5).
Do not assume the same mask or layout for PD1 without evidence.
No new TCL block-control write was performed. Full fence still
requires firmware-owned producers, WBM/REO/RXDMA and interconnect
retirement rather than just local host source stops.

### Paired aggregate TCL halt (2026-12-09)

The IPQ5332 WBE1.4 routine b00803d0..b00803f8 accesses virtual
0xe5a44020 (the device TCL+0x20 control) and toggles mask 0x378.
The corresponding strict idle path b008048c..b0080520 polls
bit19 and checks 0x37800. QCN6432 uses 0x778 and 0x77800 as above.
The exact signed firmware tables at b04578e0 and d04bad88 contain
the same six request values 8,10,20,40,100,200 (hex), corresponding
ACKs shifted eight, and per-ring fallback heuristics. The hybrid
aggregate also includes bit10. The alternate firmware fallback is
not used: require the actual full request and ACK masks and idle.

Native dp_hw::tcl_halt::Session retains boot, chip and prior verified
request state across retries. Both local source and CE stages must
remain held. PoweredCe::halt_tcl_group preflights both original
members, issues both requests, waits and verifies both original
local stages and aggregate stops under group power serialization.
No request is released by this API and no DMA release witness is
created. Eight focused tests (four new and four local-source
regressions), strict Clippy and ARM64 compile-only passed.

Physical stock group mode tcl-block, candidate SHA256
203473b41fd1806f2f2b3ba4b985902ec543bc6f9633a0286bb94bd993fb5ae2.
Receipt wave7-fence-354-20261209-group-tcl-block/cycle.txt SHA256
d23312872c4619a84bbfa73aae985b112b09f3305182e25340d8244a5956e35e.
After both actual OFF replies, joins, CE and all fourteen local
host source stops, the IPQ5332 control 03780004 -> 037b7b7c,
QCN6432 0b780004 -> 0b7f7f7c. Both first-poll full requests,
ACKs and bit19 set; original local source geometry and readbacks
unchanged, both CE sets rechecked. All 11649 trace events complete,
zero drops/overruns, no early coherent frees, five early streaming
completion unmaps per member and 180 coherent frees per member
after retirement. Original boot, AP, configuration restored; lease
released. The measured elapsed includes printk and is not hardware
acknowledgement latency. WBM still reports 0x174fff, idle-sequence
zero and enabled inter-radio rings. No whole-group fence claimed.

### Exact RXDMA gating order and WBM MLO enable evidence

In both WBE1.4 user-PDs, the same receive gating wrapper branches
on enable/disable. On disable PD1 b006f078 -> b006f0b4 calls
b007a498 (WBM+0x20 bit4, geometry +0xb78, poll +0x50 bit4 clear),
then b006f1d0 -> b007a394 (WBM+0x14 bit5, geometry +0x560,
poll +0x34 bit5 clear), then b0074b88 (REO+0x0 mask 0xe00,
conditional local SRNG stop, poll chip-specific status bit2 clear).
PD2 d0075be8 -> d0075c24 calls d008197c, d0075d40 ->
d008186c, d007bb08 in exactly the same order. Enable follows the
reverse order. Firmware's REO local SRNG helper uses a retained
runtime ring object (object+0x38, requires object+0x30 zero) rather
than all REO rings. The observed gate order is stronger evidence
than standalone register writes; does not yet establish all
RXDMA/REO source retirement or REO cache writeback.

Exact WBE1.4 PD2 setup d0081fbc..d0081fc4 and d008221c..d0082224
sets WBM+0x30 bits9/10 for the two MLO outputs; d00824b8..d00824c4
sets WBM+0x18 bit1/2 for inputs. PD1 corresponding setup
b007a960..b007a968 and b007ab94..b007ab9c has same output gates.
Physical readbacks show the original paired numeric descriptor
extents still enabled after the aggregate TCL stage. This proves
MLO enable mapping, not a drain order or safe retirement of peer
storage. Next qualify the actual RXDMA gate sequence and remaining
WBM/REO paths; do not treat inactive cursor equality as full drain.

### Physical RXDMA0 receive gate qualification (2026-12-09)

The original runtime REO ring object is resolved: PD1
b0062328..b0062338 loads b051627c (second allocation from
b00612c0..b00612cc), calls b00745a0, which initializes the
local consumer's pointer to 0xe5a38098 if present. Its local
MISC register is +0x10. The PD2 equivalent b00745a0 is
d007b478 (exact instruction listing at d007b4a8..
d007b4c0, which chooses device+0xa38098). Firmware's local
stop b007fa8c..b007fab4 clears enable bit6 and waits bit7.
The exact group gate order is as documented above.

Physical post-TCL original inventory capture
wave7-fence-354-20261209-group-rx-observe/cycle.txt SHA256
fdb911f3fa5f6b5e2dfad2de7f63fa57a16d9b020674ed2e46982429f6f59e59.
Both members have all three firmware-owned rings configured:
WBM2RXDMA0_LINK at 0xa34b74, destination-style HP writeback
at 0xa34b88 (not +0x1c), 128 words, stride 2, HP 0x70
TP 0: 56 of 64 descriptors queued; MISC 0x004000c3.
RXDMA0_RELEASE at 0xa3455c, TP writeback 0xa34578,
512 words, stride 8, empty, MISC 0xc3. RXDMA2REO0 at
0xa38098, TP writeback 0xa380b4, 8192 words, stride 8,
empty, MISC 0xc3. Firmware-owned numeric DMA addresses
are not host allocations and are not independently freed.
Capture had 11647 complete trace events and original AP restored.

Native dp_hw::rx_gate::Session retains all three geometries,
validates both cursors even for nonempty rings, retains verified
cleared control bits and original REO local disable across retries.
PoweredCe::halt_receive_group requires original CE, local-source and
aggregate TCL barriers; preflights both members, advances one
gate at a time across both members, rechecks previous and current
stages. This gate stop is not a full receive subsystem or DMA fence.

Physical mode rx-gates candidate SHA256
b455e00e4852529993e9ebf617e23e2ab64ab68049c42b4f3fde1819533bcdf4.
Receipt wave7-fence-354-20261209-group-rx-gates/cycle.txt SHA256
bb87480198fa080b2565063c23da3e5b64e7d34de1de8528f22a26bb05fccbfb.
After both actual OFF replies, callback joins, CE, local source and
aggregate TCL barriers, both chips reached:

- Link gate 0x13 -> 0x03, status zero, retained HP 0x70 TP 0.
- Release gate 0x3e -> 0x1e, status zero, retained empty ring.
- REO receive gate 0x007bff0d -> 0x007bf10d, MISC 0xc3 -> 0x83,
  PD1 status zero and PD2 status 0x10 (bit2 clear on both).
  All six per-member polls returned on first sample; each stage
  rechecked both earlier held gates, and final CE/source/TCL states
  were rechecked. All original geometry retained. No ring pointers reset.
- 11649 complete trace events, zero drops/overruns and zero early
  coherent frees; early streaming unmaps 4 integrated, 5 hybrid,
  180 coherent frees per member after the normal stock retirement.
  Original boot, AP and config restored; lease released.

WBM aggregate still 0x174fff, idle-sequence 0, inter-radio rings
remain enabled. Public QCN9224-v2 WBM MISC_RING_STATUS does not
map MLO output status bits9/10 to output enable bits9/10: those
status bits describe SW4/error release rings. Do not equate masks.
14 focused tests including captured original inventory, per-stage peer
recheck regression, and strict
Clippy passed.

### Post-RXDMA MLO progress capture (2026-12-10)

Recovered archived checkpoint 2c25781 on campaign base fa26e1c5
(merge 29e8ad01). A stock-group observer with only additional read
registers reproduced the original core/qmi/ahb object hashes and
unchanged module exports/dependencies. Candidate SHA256
75bbca95ed11ac09c56c2a0785ceddcca1a4743ea64028fbba160dbf7d3729bb.
The standalone observer preflight expects module init/exit relocations
and no dependencies, which are not applicable to this stock core:
the original and candidate this_module section contents match
(SHA256 4a846c686d820d3c0c16047c282b6cc1d156aaf4dc58348ebe1aed0a4dcd7d2e).
Only the three previously qualified added kernel imports remain,
and all three are present in live kallsyms. Active FIT matched.

Physical receipt wave7-fence-354-20261210-mlo-progress/cycle.txt SHA256
afbcaf15934198e63787ab8b3ddd0affe5e37af446560164351c9e4a4fd2ab73.
Both actual OFF/join, CE/source/TCL and RXDMA gates passed;
11648 complete trace events, no early coherent frees, four early
streaming unmaps and 180 subsequent coherent frees per member.
Original boot a0a58c7e-3367-47f1-b2ce-6817babc4ff1, AP and wireless
configuration restored, lease released.

Every configured MLO endpoint has 32768 words, entry stride 8,
status 0x7ff80000 (zero valid words, one entry reserved), head/tail
zero, MISC 0x43 (enabled, local idle clear), MLO state/config
0x000a0417. Both unconfigured endpoints per member have all
geometry/status/control zero and MISC 0x80. Producer FIFO detail
registers +0x1f0/+0x200 are zero on both members. Input status
+0x38 is 2 on IPQ5332, 4 on QCN6432; aggregate +0x5c remains
0x174fff even though both FIFO counts are zero. Do not equate FIFO
occupancy with the aggregate idle bit. Posted-write control +0xc
reads zero, parser control +0x74 is 4, parser status +0x78 is
0x420. Cache current-link address registers +0x60..+0x6c all
return 0xdeadc0de; these are not valid cache addresses and are not
evidence of cache writeback. No new DMA-control writes were made.

### MLO output-local-first stop: negative physical result (2026-12-10)

Exact source 6d59ee37, candidate SHA256
3441cc9d3b346c26093d06de01d46dcda34bc308d5987974215551204e714234.
Receipt wave7-fence-354-20261210-mlo-halt/cycle.txt SHA256
ab214b28440fe3d0b4e385bedeecd514e9cb2043f9d22654a8f0296b0b20df49.
Both output gates at WBM+0x30 cleared in first poll with peer inputs
held enabled, zero FIFO occupancy, unchanged ring geometry and cursors.
Clearing both local output SRNG enable bits did not assert idle: MISC
0x43 -> 0x03 on both configured outputs, including after 80 polls.
Inputs remained 0x43; input busy stayed 2/4, aggregate idle 0x174fff,
idle sequence zero. The verifier correctly rejected the full MLO
barrier. The original boot, original stock module parameters, all
three running remoteprocs and original two-link AP were independently
rechecked; lease released. This disproves output-local-idle before
peer input closure as a valid unconditional dependency.

### MLO gates-first stop: second negative physical result (2026-12-10)

Exact source bec3ce7a, candidate SHA256
b56b6333928f9d3bc3f547b2f8eec4ab3889c15d5a261b21bdc51869d5987034.
Receipt wave7-fence-354-20261210-mlo-gates-first/cycle.txt SHA256
9dcf260483b92b80aa448970876dadd021e1c575c771e52d4f04c944bb6d74c2.
Output admission closed on both chips at poll zero. Input gates
then cleared to zero but input busy remained 2/4 for 80 polls.
All configured endpoints remained enabled (MISC 0x43), with
zero valid words and zero FIFO occupancy. Aggregate idle unchanged.
Original AP restored in the original boot, lease released.
Thus input busy clearance cannot be required before local disable.

### All-local MLO stop: third negative physical result (2026-12-10)

Exact source 3daf6bfa, candidate SHA256
7081075fade95f372d24e9fe4082a61eb70527fe91cde5ee65ec823a6c16c341.
Receipt wave7-fence-354-20261210-mlo-all-local/cycle.txt SHA256
5f62d0f5b700bcd882196f38ffa16ecc99930947cf8143b6be86e909d72cd4cf.
Both gate stages acknowledged at first poll, then all four local
enable bits cleared. All configured MISC words changed to 0x03,
never 0x83, and input busy remained 2/4 after 80 polls.
FIFO and ring occupancy remained empty with unchanged geometry.
Aggregate status 0x174fff and idle sequence 0 persisted.
All three experiments restored the original AP in the original
boot; the last was independently rechecked over wired SSH with
original module parameters and all three remoteprocs running.
No MLO local-idle witness is available from these enable controls.

### Firmware WBM general disable: fourth negative physical result (2026-12-10)

Exact source a769acc9, candidate SHA256
96851450020959516b215d512b026dde18cf4d66de3a3bf93b63c6931b12cee1.
Receipt wave7-fence-354-20261210-wbm-general/cycle.txt SHA256
3e1c1e3d353d504642c084113ae137e63ebdd0041e7fb2f72f43844b4b89598d.
Both MLO gate stages and all local enable clears acknowledged at
first poll (request readback, not idle). With residual release,
MSDU, link and misc status zero and parser 0x420, both exact
firmware general-disable masks cleared WBM+0x0 from 0x7d to
0x60. The final idle poll still timed out: input busy 2/4,
MISC 0x03 on all configured endpoints, aggregate 0x174fff,
idle sequence zero, parser 0x420. AP/config restored; lease released.
No new cache or fabric control writes. This disproves the firmware
general gate as a sufficient MLO idle acknowledgement.

ARM64 target compile: initial GroupProgress return through the
remoteproc lock callback was 2304 B; caller-owned output alone
reduced to 2128 B. Separating correlation (1344 B) from callback
(832 B) passed the 2048 B gate for the changed functions. Entry
176 B, mapping 528 B, read 544 B. Full scratch probe also exposed
pre-existing UL OFDMA frames 2272/3152/2112 B and RX admit_packets
2208 B; notified #355 owner (issuecomment-7576447931).
Native physical fixture for all-local-disabled/busy has eight
passing focused tests; the local stop indication remains false.

### Original peer pointer-fetch and doorbell route inventory (2026-12-10)

Exact deployed WBE1.4 PD2 d00868f4..d00869c4 configures MLO
threshold/state +0x74 (clears 0x8180 from the configured word),
doorbell +0x7c/+0x80 (sets bit4 in the high address), pointer
read +0x84/+0x88. PD2 d007dcdc..d007de0c also initializes
doorbell targets on several engines without necessarily enabling
the descriptor rings. QCN9224-v2 HWIO corroborates the register
roles; do not infer a 32-bit MMIO address from the low word alone.

Two physical stock cycles used source d05a3cf0, candidate SHA256
f7f97dfe700812bfe28dadc39d3b8e1047534d5155f64e9f25d08d7c8b08ce55.
Receipts:
- wave7-fence-354-20261210-mlo-peer-route/cycle.txt SHA256
  4b92948c256471658f5ad445d56541fc32e120a9fc8a40d908102a3eb1d23620:
  11649 complete events, no early coherent frees, 4/5 early
  streaming unmaps and 180 subsequent coherent frees per member.
  Prior RX gates passed.
- wave7-fence-354-20261210-mlo-peer-route-disabled/cycle.txt SHA256
  065d79531800c60ad722816947c06bb99cc275c7257f95ce7667f1511e72268e:
  repeated the proven MLO gate/local-disable sequence and exact
  WBM general-disable. Stage 4 idle still timed out.

Both cycles restored the original AP/config and boot, both leases released.
The second capture adds the missing original address state after
disable; all route addresses exactly match the first capture.

| Member / endpoint | Doorbell address | Pointer read address |
| --- | --- | --- |
| c000000.wifi IN1 | 0x1000aa1044 | 0x4e25df80 |
| c000000.wifi OUT1 | 0x1000aa1040 | 0x4e0ddfc0 |
| soc@0:wifi IN2 | 0x1000aa105c | 0x4e0ddf80 |
| soc@0:wifi OUT2 | 0x1000aa1058 | 0x4e25dfc0 |
| soc@0:wifi unconfigured IN1 and OUT1 | 0x1000a99114 | 0 |

All four configured pointer-read words name the opposite endpoint's
original pointer writeback, not a local descriptor-ring cursor.
The two unconfigured endpoints with nonzero doorbells must remain
part of the retained firmware address inventory. The other two
unconfigured endpoints have zero routes. No route was dereferenced
or modified. Input prefetch timer mode 3, status zero on all inputs;
release-parser FIFO detail 0x200 (occupancy low6 zero) and MSDU-parser
FIFO detail zero on both members. These are passive observations.

Native GroupProgress validates numeric pointer-read/writeback
correspondence and retains even unconfigured doorbell routes;
malformed address widths/alignment and unpaired pointer reads
reject correlation. WBM readback now rejects 0xdeadc0de uniformly,
including raw SRNG words. The new retained admission::Session
checks paired topology, empty queues, original epoch, address and
cursor geometry before writes and after each individual clear.
It closes both output gate sets before both input gate sets, then
the four configured local requests, preserving all other register
bits and all addresses. Repeated calls recheck confirmed clears;
uncertain writes are retried on the same retained owner. The kernel
adapter requires prior paired CE, source, TCL and RX gate barriers
and rechecks them afterwards under the original group power locks.
This is request closure, not idle or DMA retirement. Fourteen
focused WBM tests passed, including captured routes, failure
at each of eight physical clear operations, ignored write, peer
re-enable, changed dormant route and nonempty peer.

Exact WBE1.4 PD2 d02b43fc reads pdev, reason, trigger_umac_reset,
and standby fields at +4/+8/+0xc/+0x10. The normal stock sender
uses the 12-byte command with reason zero and does not await the
MLO teardown complete event. Firmware d02b432c schedules reset
reason 5 via d0168db0 when reset requested and prerequisites hold;
d028fb3c sends completion via d02b4394 after the asynchronous
recovery callback. This is not a held reset/bridge isolation
protocol. Do not equate teardown completion with a DMA fence.

### Paired common UMAC idle controller (2026-12-10)

QCN9224-v2 public UMCMN register descriptions expose a distinct hardware
idle sequencer, at common base 0xa40000: +0xcc normal SW_IDLE_REQ bit0,
+0xd0 request overrides, +0xd4 FSM enable/force-idle, +0xd8 actual idle
signals (MXI/REO/TCL/WBM/TQM = bits4..0), +0xe0 response overrides.
Neither force-idle nor a software override is an acceptable witness.
PD2 d0066db4..d0066e1c exact firmware accesses corroborate the common
base. REO+0x64 is MODULE_STRESS_CONTROL in the candidate header, not
an idle request: exact PD2 d01b10a8/d016877c and PD1 b014da08 write
this debug/stress word. PD2 d0066e98 writes WBM parser control 4,
disabling cache2, and d0066ea4 writes release age timeout 0x20.
Neither write is a cache flush.

Physical read-only candidate 459375d2 SHA256
d0503965996e0a8ff002a1d7fea5487af4e3b58639882c479686dd346788dafc.
Receipt wave7-fence-354-20261210-umac-idle-observe/cycle.txt SHA256
2b3da51c19656af18965c0a8c4ed3bbef6f9b13357073e3de1ab64cdb99c972a.
Both powered members report identical words before MLO closure and
after the WBM general-disable attempt:

| Register | Value | Candidate interpretation |
| --- | --- | --- |
| 0xa40014 | 0x5c | RTL version |
| 0xa400cc | 0x7de | Normal idle request clear, all block-idle masks clear |
| 0xa400d0 | 0 | No request overrides |
| 0xa400d4 | 1 | FSM enabled, force idle clear |
| 0xa400d8 | 0x14 | MXI and TCL idle; WBM, REO and TQM not idle |
| 0xa400e0 | 0 | No response overrides |
| 0xa400f4 | 8 | Idle length |
| 0xa40100 | 1 | NoC monitor |
| 0xa3804c | 3 | Both idle-request flush options enabled |
| 0xa38064 | 0 | Stress/hang disabled |
| 0xa38d74 | 0x008609ff | REO cache configuration, not occupancy; both posted-flush options set |
| 0xa38d78 | 0 | Cache reset and nonposted-line-flush override clear |

All 11650 trace events captured; the known stage-4 local idle timeout
still prevents the full MLO receipt verifier from passing. Original AP,
configuration and boot restored. Lease released. The separate normal
UMAC idle request is a plausible real sequencer; test it with WBM
general enable intact, not by forcing its acknowledgement.

ARM64 compile of native peer-route/admission implementation passed
after retrying a tool timeout; LLVM stack report for the new code:
Session::check 1840 B, close 176 B, pair validation 528 B,
correlation wrapper 1664 B, observation callback 1072 B,
Progress::read 672 B, mapping 688 B, group admission callback 144 B,
entry 176 B. All changed frames within 2048 B. The pre-existing
unrelated four larger frames still present; see prior report to #355.
14 focused WBM tests and strict Clippy pass.

### Reversible normal UMAC idle request: negative result (2026-12-10)

Exact candidate source ede886fe, SHA256
d8dd6bee7d19171dfe71848afb19b3a37f8fecf3964d6d77da2d38884e7af0df.
Receipt wave7-fence-354-20261210-umac-idle-request/cycle.txt SHA256
b47c41b2cb3fc8782dc43db3f62ad7fae4c6de80acd9f86de54e41084e0e8fee.
New mlo-idle probe mode requires explicit normal-idle/request restoration
scope in the hardware lease. After both genuine OFF/join, CE, source,
TCL, RX and all three MLO admission stages, preserve WBM general 0x7d.
Verify both exact RTL 0x5c, common ctrl 0x7de, FSM 1, overrides 0,
REO flush config 3. Assert only the normal request bit0 on both members.
No block masks, force-idle, cache reset, fake ACK, TCSR or root bridge
writes. For 2000 polls the paired request readback held 0x7df;
both idle signals remained 0x14, WBM aggregate 0x174fff, sequence 0,
REO cache configuration 0x008609ff. MLO geometry remained original.
The physical experiment ran about 344 ms including MMIO reads.
Original request 0x7de restored on both chips and rechecked;
original stock AP, configuration and boot restored. Lease released.
Dedicated negative-result receipt verifier passed: 11650 complete
events, no early coherent frees, 5/4 early streaming unmaps and
180 subsequent coherent frees per member. No full idle or fence.

Conclusion: neither ring request closure nor missing global idle
request is the sole blocker. Even with the real common sequencer
requested and WBM general enable intact, WBM, REO and TQM remain
non-idle. Do not iterate the prior gate permutations or claim the
normal request is an idle ACK. Next inspect common RING_NOT_EMPTY_STATUS
(0xa400dc: WBM release, TQM command, REO command, TCL command bits4..1)
and targeted residual firmware-owned TQM/REO/WBM ring occupancy/state
machine registers, especially link-distributor rings and MLO peer
TQM rings; distinguish queued free descriptors from work. Exact
firmware-specific role and actual readbacks must precede further
write experiments.

### Residual peer rings and free-descriptor inventory (2026-12-10)

Two further normal-idle qualification cycles retained the same three
WBM admission stages, normal idle request and reversible stock
retirement. No additional device writes were introduced. The first
read-only residual inventory (d531e574, module SHA256
07316d6ad82d3df787555d53c82e54e5fe433b2acbcf215869ef6d598ef44877,
receipt wave7-fence-354-20261210-residual-inventory/cycle.txt SHA256
80c21d2f0a14d0a0b9d930049d04acd3d62bf0c70a483c6f94775cfbb1afd5e8)
exposed a chip-specific TQM MLO layout difference. Do not decode PD2
TQM peer words using PD1 addresses.

Exact PD1 firmware b0079584/b00795f0 uses TQM MLO ingress bases
0xe5a3c504/0xe5a3c594. Exact PD2 d00808ac/d0080920 and
d008036c/d0080348 use IN1/IN2 0xa3c508/0xa3c598 and OUT1/OUT2
0xa3c628/0xa3c6b8 (four-byte shift). PD2 doorbell programming
d007ddb4/d007ddc0, d007ddcc/d007ddd8, d007dd24/d007dd30,
d007dd3c/d007dd48 corroborates the shift. Other common TQM
rings retain the observed identical layout.

Corrected candidate source 9b634528, module SHA256
5bb96c71a9008319826b930b8d9709e52c4d8cfbc2e7e608ae04b4d458e8de05.
Receipt wave7-fence-354-20261210-residual-corrected/cycle.txt SHA256
f64d70c541f208305c66bf66e7a3090c2e6cc344c35dc3bd65ebebcdc93b6d3a.
11653 complete events, no early coherent frees, six early streaming
unmaps and 180 subsequent coherent frees on each member.
Both receipts verified and restored stock AP and original boot;
both leases released.

During the real held request on both chips, common 0xa400dc = 0,
candidate TQM SM-state words 0xa3c458..0xa3c464 = 0,
REO word at 0xa3a058 = 0 (SM_ALL_IDLE on IPQ5332 only; QCN6432 uses 0xa3a060, see exact-header correction below). No positive
interpretation of those candidate state words is asserted.
Common actual idle signals remain 0x14, so command-ring nonempty
indications alone do not account for the sequencer failure.
TQM control 1 and PAUSE_CONTROL 7 indicate normal enable bits
per QCN9224-v2 definitions, not a held TQM pause.

The corrected physical peer-ring inventory:

| Member / endpoint | Descriptor base | Words / stride | Writeback | Doorbell | Pointer fetch |
| --- | --- | --- | --- | --- | --- |
| PD1 TQM IN1 | 0x4e233dc0 | 10240 / 2 | 0x4e23de40 | 0x1000aa103c | 0x4e23de00 |
| PD1 TQM OUT1 | 0x4e0b3dc0 | 10240 / 2 | 0x4e0bde00 | 0x1000aa1038 | 0x4e0bde40 |
| PD2 TQM IN2 | 0x4e0b3dc0 | 10240 / 2 | 0x4e0bde40 | 0x1000aa1054 | 0x4e0bde00 |
| PD2 TQM OUT2 | 0x4e233dc0 | 10240 / 2 | 0x4e23de00 | 0x1000aa1050 | 0x4e23de40 |
| PD1 REO IN1 | 0x4e25e0c0 | 16384 / 8 | 0x4e26e140 | 0x1000aa1034 | 0x4e26e100 |
| PD2 REO IN2 | 0x4e0de0c0 | 16384 / 8 | 0x4e0ee140 | 0x1000aa104c | 0x4e0ee100 |

All six configured rings have MISC 0x43, zero valid words and
zero cursor samples; all TQM descriptor extents and cross-linked
writebacks correlate. REO MLO ingress peer producer is RXDMA,
not the opposite REO ingress; no false REO-to-REO pair.
PD2 unconfigured TQM IN1/OUT1 and REO IN1 have nonzero
doorbell 0x1000a99114 and zero pointer fetch. Native inventory
retains these. PD1/PD2 TQM common link consumer rings retain
96/224 valid 2-word free-link descriptors; WBM link-distributor
producer rings retain 120/248 valid descriptors at the same
respective extents. REO link consumer retains 40 descriptors
on each; WBM corresponding producers retain 56 each. These
are free-link inventory rather than evidence of queued packet
work. The WBM idle link list is also populated. Do not drain
or erase these pools simply to get zero valid words.

Common native peer geometry and route correlation now shared
by WBM and TQM; chip-specific TQM reader and local REO input
reader use the same unavailable-register rejection and geometry
checks. Paired TQM inventory and local REO input inventory
are readable under the original powered owner transitions.
The corrected stock receipt is the new native test fixture.
All 16 focused tests pass, including original retained WBM
admission retry behavior. Next qualify closure of the residual
TQM and REO ingress paths, with actual remote RXDMA producer
geometry and exact aggregate controls, before attempting
interconnect isolation. A request/idle state or pool occupancy
must never be treated as a retirement witness.

ARM64 real adapter compilation passed with the TQM group and REO
input calls retained in the compile-only probe. New/changed largest
frame 1760 B (WBM admission check, reduced from 1840 B), TQM group
callback 1376 B, WBM progress read 736 B, TQM read/map 560 B,
shared topology correlation 512 B, REO reader 416 B and powered
REO entry 480 B. Existing unrelated stack-limit exceptions remain
as previously reported to #355; these results qualify only the
changed DMA-fence paths.

### RXDMA MLO host-access negative qualification (2026-12-10)

Exact WBE1.4 PD1 b0074774/b007478c and PD2 d007b6a8/d007b6b8 select RXDMA MLO producer register bases 0x9427f8 and 0x942888. PD1 uses the DSP alias 0xe5000000. PD2 d0067a18..d0067a6c pairs producer engine 0x94286c with REO ingress engine 0xa38184 (ring ID 3), and 0x9428fc with 0xa38214 (ring ID 4), for pointer-fetch interval configuration. Generic MLO programming d00868f4..d00869c4 writes engine +0x74, doorbell +0x7c/+0x80 and pointer +0x84/+0x88.

Experimental candidate ba9b4087 (module SHA256 9a4a194b79d2e322757183cfddddb47716751bf10f014253899eee753c7da959) attempted a host HIF read of 0x9427f8 after the previous mode-8 gate sequence. The first read caused synchronous external abort ESR 0x96000210 in ath12k_ahb_read32+0x2c/0x58, called by wave7_group_rxdma_mlo_observe+0x88/0x138. No RXDMA register value was obtained. The router rebooted. This does not constitute a DMA fence or evidence of DMA inactivity. The experimental host access has been reverted. Do not retry LMAC host MMIO in this state or assume that a valid DSP register offset is a host-accessible address.

Receipt: /home/jan/build/wireless-redox/quality/physical-qualification-20261206/wave7-fence-354-20261210-rxdma-mlo (Asus). pstore.txt SHA256 ad06e46f0e95e2b435546f57778b18602603ed441805f197df86ec25d115a0e1. Boot changed from a0a58c7e-3367-47f1-b2ce-6817babc4ff1 to b916552d-0815-4b7b-b39b-0a49020f2117. Restored stock wifi7 module and AP on both bands; original config hash aa28aa73291f2f7156f67e31b4afd3a545c22f3cd88c08974a16628d307eb183 unchanged, three remoteprocs running, stock driver bound, candidate absent. Status stock-ap-restored-after-reboot-not-fenced. Hardware lease released.

### TQM prefetch-block qualification and host route enforcement (2026-12-10)

Exact WBE1.4 PD1 b014d270 and PD2 d0167fec assert TQM control
0xa3c000 bit 3 before bounded prefetch/state-machine polling. PD1
b008067c and PD2 d00880c4 inspect the prefetch counts (bits 16..23)
in ordinary ingress rings and both TQM MLO ingress rings. The latter
registers are at 0xa3c548/0xa3c5d8 on PD1, +4 on PD2. The broader
firmware branch also checks TQM state-machine words; the narrower
branch checks the low twenty bits of 0xa3c460. These are firmware
operations, not necessarily writable from the host.

Mode 9 (tqm-idle) adds a separate lease-qualified reversible
experiment after the existing CE, host sources, aggregate TCL,
RXDMA0 gates and three WBM MLO admission stages. It attempts to
assert only bit 3 on both members, with exact readback, and only
requests ordinary UMAC idle while both prefetch blocks remain held.
It restores the original TQM controls before stock retirement.
No LMAC host access, reset, override or forced idle is involved.

Candidate source 73e60b33, SHA256
3b0d1fbc8909da57d5efe72872d7b772473935d15c32eeba1a790a0204d41055:
the paired request was rejected (stable=0, drained=0, restored=1,
poll=0). AP and boot were restored; this initial receipt lacked
individual write readbacks, so its qualification remained incomplete.
Receipt wave7-fence-354-20261210-tqm-idle/cycle.txt SHA256
0b8f62ffaaf0e1fca6cf60eda84ace6fdc7eb7c9931e13a24ef35bdd1d01bc60.

Diagnostic candidate source 49c3cb9c, SHA256
e41bc8cab4acc8ec499243c45bf9cc5236ee8b34e88c7f46debc58ba1805dcf8:
IPQ5332 accepted 0x1 -> 0x9; QCN6432 returned 0x1 to the same
request. The pair therefore never held the prefetch block. No
subsequent UMAC idle request or TQM drain poll occurred. Both controls
were restored to 0x1 and independently reobserved. Original AP,
configuration, and boot b916552d-0815-4b7b-b39b-0a49020f2117 restored.
Receipt wave7-fence-354-20261210-tqm-diagnostic/cycle.txt SHA256
65334a9fd7486587a51a84ddb5374e39e4b2f2e3a571d4d6262b3be5766818a8:
11,651 complete events, both OFF/join acknowledgements, no early
coherent frees, 4/5 early streaming unmaps and 180 subsequent
coherent frees per member. Both hardware leases released.

Receipt verifier accepts this specific negative result only with
exact requested/observed controls, unique members, original and
restored controls, no subsequent idle/drain assertion and complete
prior barrier/retirement/trace evidence. Six mutations of the real
receipt (accepted instead of refused, failed restoration, invented
drain, duplicate member, fake idle, truncated trace) rejected.
Earlier corrected mode-8 receipt still passes. No paired TQM gate,
no interconnect fence, no retirement witness.

Native direct register routing now distinguishes the host-owned CE
resource and common UMAC window from the separate firmware-granted
CMEM aperture. Like the fixed hybrid mapping, direct MMIO rejects
firmware-owned register addresses outside those qualified routes,
even when the mapped resource is large enough. This rejects both
observed RXDMA producer bases before reaching the MMIO operation.
The existing QMI-granted CMEM route checks its extent separately;
no arbitrary direct register route is added.

Both deployed firmware images contain platform_athdiag.c read
handlers (PD1 b0335608, PD2 d035a860), including the standard
WLFW 0x30 request schema corroborated by ath10k qmi_wlfw_v01.
They use runtime address translation and a runtime-initialized
whitelist; static analysis does not yet establish the permitted
live LMAC register-access contract. A read-only service inventory
confirmed the stock AP remained on the restored boot; the router
does not have qrtr-lookup or a QMI diagnostic client installed.
No diagnostic register request, firmware change, or whitelist
bypass was attempted. Firmware-side LMAC producer observation
and a genuine paired admission/drain mechanism remain required.

Native MMIO tests: 7/7 passed, strict Clippy and formatting passed. Actual ARM64 Kbuild compiled wireless_ath12k.o and ath12k_adapter_check.o successfully using the prepared 6.18.64 kernel and managed cache. Compiler receipt: wave7-fence-354-20261210-tqm-diagnostic/compiler/host-route-arm64.log.

### Standard firmware diagnostic access and RXDMA producer geometry (2026-12-10)

Supersedes the previous uncertainty about read access to LMAC.
The stock WLFW service accepts normal type-zero four-byte
ATHDIAG_READ (message 0x30) on both radios. The lab-only QRTR client
uses fresh local sockets, exact discovered service instances, and
correlated request/response transactions. IPQ5332 instance 0x201
(node 7 port 4) and QCN6432 instance 0x6101 (node 7 port 5) both
returned TQM CONTROL 0xa3c000 = 1. RXDMA producer base 0x9427f8
returned 0x4e0de0c0 on IPQ and zero on QCN. No direct LMAC host
MMIO, firmware changes or diagnostic writes were performed.

The complete paired sample on the same live boot establishes:

* IPQ RXDMA OUT1 (0x9427f8) -> QCN REO IN2 (0xa381a0):
  descriptor base 0x4e0de0c0, 16384 words, stride 8,
  producer/consumer writebacks 0x4e0ee100/0x4e0ee140.
* QCN RXDMA OUT2 (0x942888) -> IPQ REO IN1 (0xa38110):
  descriptor base 0x4e25e0c0, 16384 words, stride 8,
  producer/consumer writebacks 0x4e26e100/0x4e26e140.
* Both paired endpoints have reciprocal pointer-read/writeback
  addresses, occupancy 0x3ff80000, MISC 0x43 and engine 0xa0415.
  Unconfigured QCN producer and ingress retain dormant doorbell
  0x1000a99114. Candidate cursor 0x943098 returns deadc0de;
  remaining candidate cursor zeroes do not prove their identity.

Receipts: wave7-fence-354-20261210-qrtr-peers, final per-member
SHA256 aec83860b29aeec2a3a6d276fe7389899c807afbefe4976ff377ec9701f9978d
and 41c47d7e09166eada54df7e989238c222e0c332a300a52816b5af62085edd5f6.
Candidate SHA256 b23f7aba6889e6c6ce3f772534532ab3190f359be77032708051e128d9e04a4b.
Same boot b916552d-0815-4b7b-b39b-0a49020f2117, original AP and
configuration preserved, all three remoteprocs running.

Native diagnostic codec checks the common aligned 24-bit address
domain (PD1 truncates upper address bits), exact TLV shape, explicit
firmware rejection and inaccessible register sentinels. RXDMA
producer geometry is typed separately from cursor-bearing rings;
correlation reuses the common peer route/extent checks and original
boot identities without manufacturing local cursor values. Tests
use the real two-member register capture. Six new tests and sixteen
existing WBM/REO tests passed; strict Clippy passed.

This demonstrates powered firmware-side register observation, not
DMA idleness. Post-OFF diagnostic availability, TQM admission
control through firmware and the actual interconnect fence remain
unqualified.

The actual ARM64 Kbuild compiled wireless_ath12k.o and
ath12k_adapter_check.o successfully (prepared 6.18.64 kernel,
managed cache). Log: wave7-fence-354-20261210-qrtr-peers/compiler/native-arm64.log.

### Firmware diagnostic after retained host gates

Mode 10 (fw-observe) uses the original stock WLFW session, after
both OFF/join acknowledgements, CE and UMAC source halts, TCL
aggregate halt, RXDMA0 gates and all three WBM MLO admission
stages. It makes no firmware diagnostic write and no ordinary
UMAC idle request. The first read, IPQ TQM CONTROL 0xa3c000,
timed out (-110 after 3000 ms). No register value was supplied,
and the remaining reads were not issued. The experiment does not
establish whether OFF, host CE join or a later gate prevents
diagnostic completion.

Candidate 131d0326aea91efc69568a286ce94cf6bb7a83d554ae3e90f6467a559b9c70ab
from source 40cd7a5a; receipt wave7-fence-354-20261210-fw-observe/cycle.txt
SHA256 e9d581d87f0a4d20c92f67b15d4e43686b248cf7355961e21e00117d7df90a43.
Verifier: 11649 complete events, no early coherent frees,
4 early streaming unmaps and 180 subsequent coherent frees per member.
Original AP, configuration and boot restored. All three remoteprocs
running after restoration. Hardware lease released. This is a
qualified negative observation, not a DMA fence.

Mode 11 initial early observation (source 2eb59033, candidate
308b78b9a0462506f44e5137b3900c9ab813d2a520e42ca8ffb5f666c823253d)
issued TQM CONTROL reads on both original handles after paired
OFF/join but before any additional host halt/gate writes. Both
returned -110 and no value. Receipt
wave7-fence-354-20261210-fw-early/cycle.txt SHA256
8fea0d94a1e536eeab28060f2fa81c501b97e881acdcc8b257464794404e4494.
11645 complete events, no early coherent frees, 4/5 early streaming
unmaps, 180 coherent frees per member. AP and original boot restored.
This rules out later halt requests as necessary for the observed
timeout, but does not yet isolate OFF versus CE join or validate
the stock-session reader before OFF.

### OFF acknowledgement is the diagnostic cutoff

The controlled mode-11 repeat (source 0663274e, candidate
182ef182cc08fd7d51a232efe4275b7545fa28f63febafd65be0246bf45207f9)
used the same original QMI handle and request on each member before
OFF, immediately after its own successful OFF and after both joins.
Both pre-OFF reads returned TQM CONTROL = 1, result 0. Both
immediate post-OFF reads and both post-join reads timed out (-110);
no additional host halt/gate writes were issued. In particular IPQ
timed out while QCN was still able to return its pre-OFF sample.
The loss is associated with each individual OFF transition, not a
broken diagnostic codec, group-wide join or a later host gate.
Do not design an admission sequence that depends on successful
WLFW diagnostics after OFF without a newly qualified transport.

Receipt wave7-fence-354-20261210-fw-phases/cycle.txt SHA256
6972f41490d5d30f03bcd41137193e4e9eee46e31aa17d761ba13dd0c0257f03.
11675 complete events, no early coherent frees, 4/35 early
streaming unmaps (IPQ/QCN), 180 coherent frees per member. The
delayed OFF/join experiment is not a streaming-DMA fence.
Stock AP, configuration and original boot restored, all three
remoteprocs running. Lease released. The next qualification must
establish a pre-OFF admission sequence and check its persistence
across OFF, or establish an independent powered isolation path.
No firmware diagnostic writes have been issued.

### Reversible pre-OFF firmware TQM prefetch control

Mode 12 (fw-tqm) after MAC unregister and before each member's
OFF exercises standard ATHDIAG_WRITE (0x31, type 0, counted
4-byte data in TLV 3), via the original live WLFW handle.
Both members returned original 1; same-value write/read succeeded;
write 9/read 9 succeeded and independent host HIF read returned 9;
restore 1/read 1 succeeded. All six transaction statuses per member
were zero. No post-OFF diagnostic write. This resolves the prior
QCN6432 host-write refusal via the normal firmware-side control path,
but does not demonstrate simultaneous hold or survival of OFF.

Source 3964c2b7, candidate SHA256
a9d92e6abd93beeaa30abc6ee8937dbfcc5ac91f5640c0c97667ae71d5344e9b.
Receipt wave7-fence-354-20261210-fw-tqm/cycle.txt SHA256
5169f4f69d3f243416d593a18d5785cb09cfb1f47c838754081d975c11cd0fd3.
11646 complete events, no early coherent frees, 5 early streaming
unmaps and 180 subsequent coherent frees/member; original AP, config
and boot restored; lease released.

Mode 13 (fw-tqm-hold) asserted both firmware-side controls before
either OFF. Both firmware write/read pairs succeeded, then both
host samples returned CONTROL 9, OR of all six prefetch words 8
(no count bits 16..23), four state words zero. The same values
persisted immediately after each original OFF and after both CE
joins. Both OFF acknowledgements arrived normally. No explicit
post-OFF diagnostic or HIF writes were needed. The ordinary stock
retirement and rebind restored the AP/config on the original boot.

Source 0dead400, candidate
5a53ebe668a1eddd8cf0ae34df2c8ef5a65891d2a895b16428e9400eae88d362.
Receipt wave7-fence-354-20261210-fw-tqm-hold/cycle.txt SHA256
8251d3c44e9ad011631bdc3803078811e86b0bcf08416a64a5934633b1032440.
11647 events, zero early coherent frees, 5/6 streaming unmaps and
180 subsequent coherent frees/member. Lease released. The paired
TQM prefetch block and sampled drain predicate survive OFF and CE
join; they do not prove all UMAC or interconnect traffic is idle.

Mode 14 (fw-tqm-idle) retained that paired prefetch gate through
OFF/join, both host CE halts, all 14 host source halts, aggregate
TCL, RXDMA0 gates and three WBM MLO admission stages. Both TQM
controls were independently read as 9 before and after the
ordinary UMAC idle request, and the control remained 9 during
the poll. The same six prefetch counts and four state words
indicated drain at all five sampled stages. The UMAC request
remained 0x7df, but signal 0x14, WBM 0x174fff, idle sequence 0,
REO cache 0x8609ff on both members at 2000 polls. Nonempty mask 0,
all four TQM state words 0, REO idle word 0. Request restored.
Thus TQM is no longer the missing condition for the observed
UMAC idle signal. Remaining WBM/REO/RXDMA and interconnect
conditions still require independent qualification.

Source d182cc5e, candidate
caa632dde2d15422cf01f25a06c14fe487b4ebc1573b221f96b855c9df85b4e9.
Receipt wave7-fence-354-20261210-fw-tqm-idle/cycle.txt SHA256
f959fa800d1d025654ef591f52c9899111abdbf5ba119c668a503d00e5fa49e9.
11651 complete events, no early coherent frees, 5 streaming unmaps
and 180 subsequent coherent frees/member; stock AP, original boot
and configuration restored. Lease released. No DMA fence.

### Firmware RXDMA/REO MLO local enable qualification

WBE1.4 PD1 b00619cc/b0061b30 and PD2 d0067a74/d0067ba8
poll MISC SM1/SM2 (bits 8..13) and MLO SM3 (bits 7..8)
before changing local MISC enable bit 6. The four physical
ring MISC offsets are 0x942808/0x942898 (RXDMA outputs)
and 0xa38120/0xa381b0 (REO inputs). Use WLFW while alive,
not host LMAC MMIO.

Mode 15 retained the paired TQM gate, sampled all eight RXDMA/REO
endpoints, correlated the two configured peer links, and disabled
both producers before both consumers. The four configured MISC
words changed from 0x43 to 0x03; all four write/readback pairs
succeeded. Both engines on each link remained at 0xa0415,
occupancy 0x3ff80000, and descriptor/route/writeback geometry
unchanged. Consumer-first restoration returned all four MISC
words to 0x43, also with four successful write/readback pairs.
Inactive ring controls remained 0x80. The configured rings'
local idle bit 7 did not assert. This is enable readback and
sampled state-machine/occupancy evidence, not full idle.

Source 21065926, candidate SHA256
36e659279dea783b22ffdaca78ecfeca77b53290505389e568fab338fa935a8a.
Receipt wave7-fence-354-20261210-fw-rxmlo/cycle.txt SHA256
63bcb730963e2be5b124a3c2a4ba31add908c4931f696826ba9d3762937f04b8.
11663 complete events, no early coherent frees, 14/13 streaming
unmaps and 180 subsequent coherent frees/member; original stock
AP/config/boot restored and lease released. No post-OFF access
to RXDMA is qualified; never infer its state from REO alone.

Mode 16 held the four configured local enable clears rather
than restoring them before OFF. Both firmware-owned RXDMA
producers and REO consumers read 0x03 before either OFF.
The independently accessible host REO registers retained 0x03
(configured) and 0x80 (inactive), identical numeric geometry,
zero valid words and zero sampled state-machine fields immediately
after each OFF and after both CE joins. RXDMA has no qualified
post-OFF diagnostic path; do not infer its continued hold from
these REO samples.

Source 2a1ef4ef, candidate SHA256
3f14ef6e9ea6f61f81a1a1e849dd14587c32be756adec4b1591eb860d97421c9.
Receipt wave7-fence-354-20261210-fw-rxmlo-hold/cycle.txt SHA256
a02fd04662c4f9c6c2773de3d7a10bfe4c404b99d16f4141d57401dc946f4888.
11657 events, no early coherent frees, 10/11 early streaming
unmaps and 180 subsequent coherent frees/member; stock AP,
config and original boot restored. Lease released.

Mode 17 retained the paired TQM and pre-OFF RXDMA/REO gates,
then independently rechecked the REO inputs after OFF, CE joins,
host source/TCL/RXDMA0/WBM MLO admission gates, and throughout
the ordinary UMAC idle request. Both REO local enables stayed
clear and TQM prefetch gates stayed set. Nevertheless UMAC
signal remained 0x14 (request 0x7df), WBM 0x174fff, idle
sequence 0, REO cache configuration 0x8609ff, nonempty mask 0,
all four TQM state words 0 and REO idle word 0. Request restored
after 2000 polls. Clearing these REO admission bits did not
resolve aggregate idle. RXDMA post-OFF persistence and fabric
isolation are still unproven.

Source 25bef481, candidate SHA256
270b2381ec31a07a9c7a209f40101902140f5f62f1e3870b575c5685f7defd1b.
Receipt wave7-fence-354-20261210-fw-rxmlo-idle/cycle.txt SHA256
8678ee02efa15b8ef5f87a73650b129d0d1b85940a2f9a62ac46c99615f34942.
11662 events, no early coherent frees, 10/11 early streaming
unmaps and 180 subsequent coherent frees/member; stock AP,
configuration and original boot restored. Lease released.

Native admission retains the original paired WLFW identities and
all eight endpoint geometries. Source-first closure emits at
most one pending operation and requires fresh, matching readback
before advancing. Independent post-OFF REO observation is limited
to the qualified UMAC mapping. Neither this admission session
nor any local register sample creates a DMA fence witness.

### TQM peer local admission qualification

The exact PD1 b0061b30/b0061bfc..b0061c1c and PD2
d0067ba8 helpers operate on TQM MLO ring MISC bit 6.
PD2 tables at d04b89b0/d04b89c0 from q6_fw2.b02 contain
OUT1/2 0xa3c638/0xa3c6c8 and IN1/2 0xa3c518/0xa3c5a8.
PD1 uses the corresponding four-byte-lower offsets. Both
check MISC bits 8..13 and engine +0x64 bits 7..8.

Mode 18 used live WLFW diagnostics for both TQM producers
then both consumers, and independent UMAC readback for all
eight endpoints after each OFF and both joins. Configured
MISC changed 0x43 to 0x03 and remained 0x03, inactive 0x80,
geometry and reciprocal writebacks unchanged. All valid
words zero, engine 0xa0415, available 10238 words and stride 2
for the configured 10240-word rings. Local idle bit remained
clear. TQM prefetch control remained 9.
Source 72bfbc77, candidate SHA256
a1d522556f037537b8632f18bbcd61cfb564feaa3d8776519263de75bf5c3c07.
Receipt wave7-fence-354-20261210-fw-tqmmlo-hold/cycle.txt SHA256
8202df31200abf5a92305ca62f1707f901dbaa67249a5151987324637149c045.
11659 events, zero early coherent frees, 11/12 early streaming
unmaps, 180 subsequent coherent frees/member.

Mode 19 combined all eight configured RXDMA/REO and TQM peer
local disables, the TQM prefetch gate, host CE and all-source
halts, TCL aggregate and RXDMA0 gates, WBM MLO admission stages
and the ordinary UMAC idle request. Both accessible peer
families stayed held through OFF, joins and idle request.
Nevertheless UMAC signal remained 0x14, WBM aggregate
0x174fff, idle sequence 0, REO cache configuration 0x8609ff,
nonempty mask 0, TQM SM words 0 and REO idle word 0.
Source 6d2d764e, candidate SHA256
4381eb856b4134a62ff64bff1568f973aa371b379b222325eb9780119d99c3c0.
Receipt wave7-fence-354-20261210-fw-peer-idle/cycle.txt SHA256
9303e6b6cac918551d03426a00093da7bfc24508b9d6ffbbd4c505d4d58489ad.
11674 events, zero early coherent frees, 16/17 early streaming
unmaps, 180 subsequent coherent frees/member. Both cycles
restored stock AP/config/original boot; leases released.

Native peer admission now uses one session for both families,
with per-chip ring geometry and typed original diagnostic
writes. The running boot lane rejects the other chip's TQM
layout. Host readback cannot sample RXDMA output registers.

Mode 20 held the same admission controls and issued the ordinary WBM
MSDU parser cache-1 flush through the powered host mapping, preserving
cache-2 disable and all original descriptor addresses. The control
at 0xa34074 changed 4 to 5 on each member; the status at 0xa34078
changed 0x420 to 0xc20 on the first paired completion sample. Both
original controls and status returned to 4 and 0x420 after the trial.
The completion bit was therefore a real, reversible request-associated
acknowledgement, not a pre-existing idle level.

With the requests held, the ordinary UMAC idle request still exhausted
2000 polls at signal 0x14, WBM status 0x174fff, idle sequence zero and
REO cache configuration 0x8609ff on both members. No aggregate fence
follows from parser completion. Source 894dcd89, candidate SHA256
af05921fff94e6554d4c3b5751f53a2603c56688d663c88f12e060ee074456d0.
Receipt wave7-fence-354-20261210-fw-parser-flush/cycle.txt SHA256
139db7ec215a312830e8496f81af2ee794dbf0b3f95ae5bd53033f145caf0f18.
11674 complete events, no early coherent frees, 16/17 early streaming
unmaps, 180 subsequent coherent frees/member. Stock AP restored and
lease released. The native parser observer represents the qualified
control/status states separately from WBM aggregate idle; it does not
introduce a production flush write as a substitute for missing drainage.

The remaining investigation must establish the other TQM/WBM/REO
aggregate-idle prerequisites and independent interconnect isolation;
RXDMA producer state across OFF remains unavailable through host MMIO.

### Entire REO cache command qualification (mode 21)

The stock Wi-Fi 7 HAL encoder accepts NEED_STATUS and FLUSH_ALL,
encoding TLV tag 283, body length 36, command number 1, bit 16
of the command header and bit 14 of flush info0. The whole-cache
command uses no queue address. The mode 21 experiment submits this
command before both firmware OFF operations, after the peer gates
and REO retirement producers have stopped. It retains the original
pending slot and observes only new status-ring entries, without
advancing the hardware tail. Both command rings originally had
head 0, and both status rings head/tail 0.

Both radios produced exactly the same 48-byte descriptor (first five
words 0x9236, 0, 0x10001, 0, 0x4000; remaining words zero).
Both returned a new tag-287 completion, length 104, uniform header
0x08000001 (execution status 2, Failed, command 1), flush info0
zero. Both block-info reads at 0xa38d48 remained zero. Thus transport
and correlation worked but entire-cache invalidation did not.
The captured status prefix tests the native decoder and pending-slot
ownership without pretending the reserved payload tail was captured.
No cache-block or allocation-retirement witness is created.

REO configuration at 0xa38d74 remained 0x8609ff; 0xa38d78 and
0xa3a040/4c/58/5c/60/64 remained zero across OFF and CE joins.
0xa3a038 was 0x8018 and 0x12038 respectively. Ordinary WBM parser
cache-1 flush still completed, but aggregate UMAC idle exhausted
2000 polls at 0x14 (WBM 0x174fff, idle sequence zero).
Source 5349308b, candidate SHA256
eeb993c73829856e774b9ad8177343b66d456392aa642ae65572d4eb9f962ab9.
Receipt wave7-fence-354-20261210-fw-reo-flush/cycle.txt SHA256
6dcc9c676bef37fe8e72f5bb0d33e47c55d1b17d79a0af27b3bca61d1f340556.
11682 complete events, no early coherent frees, 19/22 early streaming
unmaps, 180 later coherent frees/member. Stock AP and original boot
restored and lease released.

For comparison only, the older Qualcomm QCA6490 generated
reo_flush_cache.h specifies whole-cache flush implicitly blocks the
cache until an unblock-cache command; the other flags are ignored.
Do not assume bit 13 is required or infer Wave7 support from that
older layout. The subsequently recovered exact QSDK13 headers confirm
this block/unblock contract and correct the declared command length
to 40 bytes (see below). The physical reason for execution failure
remains unconfirmed.
The 0xa38d74 register is configuration, not a count of pending cache
entries. The next investigation should resolve exact aggregate
idle-request progression, REO command prerequisites and remaining WBM
admission/credit dependencies before introducing another write.

### Common idle sequencer transition capture (mode 22)

Mode 22 retains the known mode 20 write sequence. The new
observations are read-only: common R1 +0x2004 (main state and
busy), +0x2008 (raw interface status), +0x200c (raw error), and
the existing common signal/nonempty, WBM status/sequence and
REO state words. These offsets are candidates from QCN9224-v2
HWIO; their semantics on the two Wave7 members remain to be
qualified. The interface word is not decoded as an acknowledgement.
The bounded per-member history preserves the first eight distinct
samples, counts all sampled changes, and records the final held
and restored states separately. Samples are sequential, not atomic,
and the held sample log timestamp is emission time, not the
individual MMIO poll timestamp. This should distinguish a stalled
common request sequencer from a downstream missing idle response.

Candidate source 545397a2, SHA256
5f46ce33408993cccf0c011fa39eb074fb5ff4dbe32a31ac66ae906c6958302b.
Stock core/qmi/ahb stripped object reproduction and module ABI checks
passed with the managed sccache. The candidate was exercised under
lease SgHNYOH8 after the concurrent workers released Wave7. Receipt:
wave7-fence-354-20261210-fw-sequencer/cycle.txt, SHA256
fb1d7f615ef0c7abcbaea48da8bd925de5102b887131209eb2ff94599771a339.

Both members produced identical samples:

| Phase | FSM | Interface | Error | Idle signal |
|---|---|---|---|---|
| Before | 0x00 | 0x00030000 | 0 | 0x14 |
| Held, first and last polls | 0x11 | 0x0063000f | 0 | 0x14 |
| Immediately restored | 0x11 | 0x0003000f | 0 | 0x14 |

Each member had exactly one distinct sampled held state through 2000
polls; nonempty, WBM sequence, REO state and error stayed zero,
WBM status remained 0x174fff. The normal request reaches and changes
the common FSM; no later transition was sampled. The raw interface
changes with the request, but the per-bit handshake meanings and
first-stage exit predicate are not established. The immediately
restored sample is not evidence that the FSM eventually resets.
Parser cache-1 flush completed and was restored on both members.
The verified receipt has 11675 complete events, no early coherent
frees, early streaming unmaps 16/18 (c000000.wifi/soc@0:wifi),
and 180 later coherent frees per member. Original AP/config and boot
restored; lease released. A missing multiline flag in the receipt
verifier caused its initial rejection; correcting the flag verified
the unchanged capture. This is a negative idle result, not a fence.
Next investigate the state-1 exit predicate and interface handshake,
rather than repeating the same request or cache-flush sequence.

Native IdleObservation brackets the observed status words with
the original controller configuration; distinguishes held normal
request, missing block signals, and aggregate idle indication.
Reads are bound to the original pair of powered owners and fixed
window verification. The physical mode 21 fixture records the
restored and held states separately, so the held replay is a
reconstruction using the existing poll's invariant checks.
It rejects unavailable registers, changed request or overrides;
positive aggregate observations are not DMA retirement authority.
Native datapath observation tests 4/4, strict Clippy and ARM64
Kbuild passed. Largest new reported stack frame: 512 bytes
(group callback); mapping observation 176 bytes, group entry
128 bytes. Temporary build tree and stock candidate removed;
build and stack logs retained.

Prior-art QCN9000 generated reo_flush_cache_status.h identifies
execution status 2/3 as failures with invalid remaining status
fields. Thus mode 21's zero flush info and duration should not be
interpreted as meaningful cache-controller results; the matching
failure status is the finding.

### Independent REO/TQM request (mode 23) and TQM cache (mode 24)

Candidate source 7d08ce89, SHA256
24cb1940805462a60a7cd7b33270cc8e49fd5280e5835ee18c843cf638b967c0.
The exact stock object reproduction/ABI checks passed. Both experiments
ran on original boot b916552d-0815-4b7b-b39b-0a49020f2117; stock AP and
configuration restored, lease s7WTNsLb released.

Mode 23: actual request mux 0xa400d0 held 0x199 on both radios, ordinary
request 0x7de, original FSM control 1 and response override 0. While
the common FSM remained zero, raw interface 0x00030000 -> 0x00030608
-> 0x00030000; TQM/REO idle bits stayed absent (signal 0x14) through
2000 polls. WBM retained 0x174fff and sequence 0; REO aggregate sample
zero on both exact chip-specific offsets (see correction below). TQM idle sequence log changed on both radios (IPQ5332 0xa3e0a0,
QCN6432 0xa3e0a8; the 8-byte layout shift is corroborated by the
0x71d1e1a1 reset pattern and exact firmware cache-buffer accesses).
The normal sequencer after mux restoration again stalled at 0x11.
Thus independent downstream requests reach the interface, but do
not establish downstream idle; do not infer an exact missing
handshake bit from the raw interface word.
Receipt wave7-fence-354-20261210-fw-block-request/cycle.txt SHA256
76a7d5db2b4f5e096b29538fa0bfb38c8ea7f7f9d9bbbd3a30f7308992eb3fae:
11674 complete events, 16/17 early streaming unmaps and 180 later
coherent frees/member; no early coherent frees.

Mode 24: both exact installed firmware images contain an entire-cache
command writing value 3 to TQM 0xa3e038 (PD1 b0080638 and PD2
d0088008). Candidate completion layout from public QCN9224-v2:
0xa3e044 DONE bit 0, error bits 9:10, busy bit 11 and count bits
12:21; the command address was corroborated at the time. The exact
QSDK13 QCA5332/QCN6432 headers subsequently confirm the completion
layout. The two firmware prefetch buffer selectors/data differ by 8
bytes (PD1 0xa3e04c/50; PD2 0xa3e054/58). Cache-buffer selectors/data
are PD1 0xa3e054/58 and PD2 0xa3e05c/60. The historical alternate
0xa3e04c word is not a completion register on either chip.

| Member | Original cfg/status/alternate/empty | Immediate cfg/status | After attempted restore cfg/status/alternate |
|---|---|---|---|
| IPQ5332 | 0/1/0/0x985a | 3/1 | 0/1/1 |
| QCN6432 | 0/1/0/0x120e8 | 0/1 | 2/1/0 |

No fresh completion observed. The QCN6432 immediate command readback
did not show bit 1, so mode 24 stopped before polling; later restore
readback changed to 2. A delayed or self-clearing request cannot be
excluded; do not repeat this host-side trial as if synchronous.
Control restoration failed, unlike subsequent stock AP reprobe.
Receipt wave7-fence-354-20261210-fw-tqm-cache/cycle.txt SHA256
befbb6bde444b7c18297edff6f282e90658108533bdb2290fa5d6d6c0bd4ea52.
Updated verifier independently checks all trace/stock restoration
conditions, reports 11675 events, 16/17 early streaming unmaps and
180 later coherent frees/member, and returns failure for the
experimental restoration mismatch. Original status remains incomplete;
do not relabel as a successful experiment.

Native IdleSequencer observation 046ca092 (mode 22 fixture),
4 focused tests and strict Clippy passed; ARM64 adapter built,
largest new frame 608 B (group callback), mapping 208 B. Recovered
expired worker cache observer in bcf4ed99 on current main;
8 focused tests passed, strict Clippy passed after doc formatting.
Cache observer brackets configuration/status reads and
binds comparisons to the original chip/boot. It is not a cache
or fabric drain witness.

Mode 25 (20063c44) takes a distinct approach: before either OFF,
use the original WLFW transaction lane after both TQM/RXDMA/REO
peer gates have closed. Compare both firmware and independent
host views of the four cache words; issue exact value 3 only
after both baseline views agree and candidate status is ready.
Sample immediately and through bounded polling even if command
selection reads zero, restore configuration via original WLFW
lane, independently compare restoration and post-join host
state. No post-OFF cache writes, host halt sequence or aggregate
request. The mode is diagnostic only; completion layout remains
a candidate. This isolates firmware ownership/asynchrony rather
than repeating a failed post-OFF host write.

Mode 25 physical result, original boot b916552d-0815-4b7b-b39b-0a49020f2117,
lease zZbnm1aa. Candidate source 20063c44, SHA256
50ba0ffe3b89f16c7d27e272ec12a0773bf134b38ec0aba9e3a3604186f095e9.
Original firmware/host reads agreed exactly on both members. Both
original WLFW ATHDIAG_WRITE(0xa3e038, 3) transactions returned success;
both independent immediate and final host samples read configuration
2, candidate status 1, alternate 0, unchanged empty count. No new
candidate completion seen through 2000 polls. The request bit clears
before the first host sample; the selection remains visible. This
could reflect fast completion before the QMI response or another
unqualified status behavior; no fresh completion is established.
Both zero restores returned success, both firmware and independent
host reads matched the complete original four-word sample, and
post-OFF/join host observations were identical. The firmware-owned
write/restore path is qualified, unlike post-OFF host MMIO mode 24.
Receipt wave7-fence-354-20261210-fw-cache-lane/cycle.txt SHA256
1ce2d373f69a5243242ec30da60fb01bb7e81e8e7c12adc3b12dc3a5d940bf47:
11677 complete events, no early coherent frees, 20/21 early streaming
unmaps, 180 later coherent frees/member; stock AP/config/boot restored.
No aggregate request followed this diagnostic. Wave7 lease released.
Next capture host MMIO concurrently with the original WLFW transaction
to resolve the short-lived command/status transition, or identify
the exact completion semantics from the firmware; do not treat
selected config or a stale DONE bit as a drain witness.

Native paired cache observer ARM64 Kbuild passed: largest new frame
384 bytes (group callback), mapping and group entry 128 B each.

### In-flight cache observation and original MLO teardown event

Mode 26 (9068d6e5, cb995052, 88c2e2d9) retains mode 25's original
WLFW lane and independent restoration checks. An online-CPU worker
samples the host cache config/status pair before, during and after
the write, with 100 ms bounded execution, 64 run-length encoded
states, sample counts, timestamps and maximum observed read/gap
durations. Join the worker before restoration or retirement.
Sequential register reads are not atomic; coverage and an in-window
candidate status change are diagnostic only. Failure to see a change
does not exclude a shorter transient. Synthetic histories based on
the actual mode 25 receipt exercised positive/negative status
observations and rejection of incorrect sample counts. The first
mode 26 candidate reproduced the archived stock objects and passed
the exact import/export/metadata checks after explicitly qualifying
__cond_resched and nr_cpu_ids against archived Module.symvers.
Candidate SHA256
1abd50e4fd1be5c75fd6f260388fe4ff8cb851e5019128e5983f69fe28c1ec2d.

Offline exact WBE1.4-01734 firmware analysis: the WAL unit-test
dispatcher (wal_soc_debug_prot.c line 642) selector 0x30 reaches
PD1 b010877c..b0108788 via table b0431b5c slot b0431c1c, and
PD2 d0123c18..d0123c28 via table d0492a94 slot d0492b54.
Both paths write 3 to TQM 0xa3e038 and return without polling.
This is corroboration of the debug command, not of a shutdown
completion contract. Separate UMAC recovery code exists (PD2
d016b33c, HTT message 0x22 with setup prerequisite), but its
host/firmware recovery handshake is not yet qualified.

The exact stock ath12k_mac_mlo_teardown path submits an asynchronous
WMI MLO teardown (reason 0, SSR); the stock completion event handler
parses the TLV but ignores pdev/status and the caller does not wait.
PD2 d02b43fc dispatches the reason, with reason 0 calling d0125bc0
and d0125c80; the separate conditional reset trigger at d02b432c
must not be inferred from the three-word stock command.
PD2 d02b4394 emits event 0x48003 with TLV 0x03cd0008,
pdev and status. Firmware logs refer to teardown completion after
UMAC reset. This does not establish isolation of any DMA fabric.

Mode 27 (9303642e, 7e48d8cf) instruments the original per-pdev WMI
submit/event handlers and retains the original group mutex. It
requires successful submissions and one successful, well-formed
completion for each original pdev before experimental TQM/peer
gates and the normal UMAC idle request; otherwise skips those
experimental writes and proceeds only with the original stock
retirement/reprobe. It has a bounded 300 x 10 ms observation wait.
The event has no transaction cookie; original group ownership and
the single submission window are necessary, not proof of firmware
incarnation or of DMA drain. The verifier accepts a synthetic
complete history on the mode 22 receipt, rejects a claimed success
with a missing event, and accepts diagnostic negative histories
with missing or duplicate events on the original retention receipt.
No synthetic trace is physical evidence. The archived WMI object
reproduced SHA256
949cdccc78976adfe8cc3e8a39e010efab012d57ce8cf438167ee5bd9c0892d5;
initial zero-fuzz patch application needed an additional trailing
context line, now corrected.

Combined modes 26/27 candidate at 7e48d8cf reproduced all four
stock objects and passed zero-fuzz patching, compile/link, exact
import/export and metadata checks. SHA256
9847ea8ac2c4616b070cc9a72347c1aaf70d59a33f6a0a4d325c4f5e8e67e29e.
Staged on Asus at issue-campaign-20261205/build/
wr-fence-20261210-1344/candidate-teardown.ko. Removed superseded
candidate and disposable build tree; retained replay logs/digests.
Wave7 was leased to other workers during this qualification window;
neither new mode has a physical receipt yet.

Mode 27 physical result: original boot b916552d-0815-4b7b-b39b-0a49020f2117,
lease BnvVmySu, combined candidate SHA above. Both original WMI
pdev 1 submissions returned 0, each observed exactly one status 0
completion, with event-minus-submission times 196375 ns (IPQ5332)
and 229750 ns (QCN6432); both matched before OFF. Wait poll 1,
no invalid events. Both original TQM and peer gates remained held;
both normal UMAC sequencers again reached 0x11/0x0063000f without
further transition through 2000 polls. The request restored, but
aggregate idle did not assert. Lack of WMI teardown completion is
therefore not the sole cause of the observed stall.
Receipt wave7-fence-354-20261210-fw-teardown/cycle.txt SHA256
0dd2bc75f854b0c275240dc15fff4120fb25ef50cbf0bb36846cb0e17da3e078:
11674 complete events, no early coherent frees, 17 streaming
unmaps and 180 later coherent frees per member. AP and original
stock module restored on the same boot.

Mode 26 physical result: same original boot and lease BnvVmySu,
same combined candidate. Concurrent full-interval histories on
both chips captured 0/1 -> 3/1 -> 2/1 (configuration/status).
IPQ5332 2442 samples, 3 runs, max gap 9958 ns, max read 29459 ns;
QCN6432 521 samples, 3 runs, max gap 1792 ns, max read 21542 ns.
Exactly one sampled pair with request asserted per chip; no
overflow or invalid samples. Status stayed 1 across all sampled
pairs, including asserted request. No fresh candidate completion
in the concurrent or subsequent 2000-poll history. Self-clearing
request is established; shorter unobserved status transients or
wrong candidate status layout are not excluded. Both original
configurations restored, firmware and host views agreed.
Receipt wave7-fence-354-20261210-fw-cache-trace/cycle.txt SHA256
5519bb5dc9e4ff27c7b31238abee2f78bc674c78e8923adc68f09be1eb8a6ece:
11679 complete events, no early coherent frees, 21/22 streaming
unmaps, 180 later coherent frees per member. Both physical cycles
restored stock AP and exact module on the original boot, lease
released. Do not repeat the same cache command or teardown wait as
a proposed fix; identify the actual recovery handshake or independent
fabric isolation path next.

### Exact WBE1.4 UMAC recovery mailbox and notification routes (2026-12-10)

Mode 27 establishes that the original paired WMI MLO teardown
completions are not a sufficient reset/idle barrier. Both installed user
PDs also contain a separate firmware-owned UMAC recovery protocol.
The firmware images are the exact previously qualified SHA256s, not the
stock067 substitutes. PD2 addresses below refer to the installed QCN6432
image; matching code exists in the installed PD1 IPQ5332 image.

* HTT setup message 0x21 is 20 bytes (five little-endian words):
  message type, target-to-host notification MSI data, shared-memory size
  12, DMA address low, DMA address high. At d016b220..d016b30c the
  setup handler checks low16 of word zero and exact size, copies the
  whole 20-byte structure into context +0x96c, extracts the 64-bit
  address into +0x988, allocates a local 12-byte buffer at +0x990 and
  sets +0x964 (setup completed). It refuses a second setup. The PD1
  equivalent ends at b0150594. The MSI interpretation is corroborated by
  wal_tx_dbg.c:9454 (d01ad0c0/d01ad0f0) and PD1 b0192000/b0192030,
  explicitly naming t2h_msi_data at context +0x970.
* Mailbox layout is three little-endian words: 0xdeadbeef, T2H request,
  H2T acknowledgement. d0167970 and d01679bc download/upload the
  entire 12-byte mailbox via firmware DMA; PD1 counterparts
  b014cc00/b014cc48. d0167b68..d0167c08 checks magic and no outstanding
  low-three-bit recovery request or acknowledgement before setting a
  request and publishing it. d0167a14..d0167aec waits for the matching
  H2T mask and cleared T2H, clears that ACK itself, checks the remaining
  stage bits, and uploads. The host must finish its actual operation,
  publish H2T before clearing T2H, and preserve the original allocation.
  The polling path is not a fence or an atomic coherent-memory snapshot.
* d0167cb0 distinguishes the explicit timeout assertions DO_PRE_RESET
  (1), DO_POST_RESET_START (2), DO_POST_RESET_COMPLETE (4). The
  matching public QSDK HTT header and dp_umac_reset implementation
  establish notifications 8 (UMAC hang initiation) and 16 (mode-1
  recovery initiation). Neither is a stage acknowledgement. Consume
  the original initiation and send HTT 0x22 to both members, with
  bit 8 identifying the initiating member and bit 9 identifying UMAC
  hang rather than mode-1 recovery. Do not silently clear or
  acknowledge combined/unknown requests or send arbitrary host triggers.
* QCN6432 notification d0168d54 loads setup data and jumps to
  d001308c. That helper writes 1 << (data+1) to bus-base + 0x828 +
  12*data, data << 5 to +0x100058 and data+1 to +0x3e08188.
  The matching host driver dp_umac_reset.c and wlan_cfg.h explicitly
  select dedicated IPC on both chips, not spare ordinary MSI vectors.
  Setup data is 7 for QCN6432 and 451 for IPQ5332. The stock device
  tree (acer-wave7-firmware/device-backup-2026-10-28/live.dts)
  independently names umac_reset at GIC SPI 410 and 419 respectively.
  QCN6432 slot1 requires the dedicated PCIe1 MSI W1C at 0x18000884,
  mask 0x100, as in the vendor IRQ handler. This is separate from
  ordinary CE/DP MSI allocation. Native DT/IRQ resource wiring belongs
  to #272/#355; do not change the in-flight coldboot FIT.
* IPQ5332 b014dfb8 calls b0017bb4 with literal 12 rather than reading
  setup data. Its assertion at b04341f0 names
  smp2p_send_ipc_spare_int(SMEM_SPARE_IPC1) == SMP2P_STATUS_SUCCESS
  (wal_umac_recovery_htt_hal.c at b0434248). The wrapper invokes QDI
  method 0x109 on the handle opened by b0017938..b001797c with
  /dev/smp2p (b040cfa2). Exact installed WBE root reconstructed with
  MDT SHA256 368b3a1bd7b4a9977dd8b82e8d26a3885688afa535d6d31650ad077f5da5c3f1
  and ELF SHA256 f37fd67532cd5fa9af942bbe237d234815502b6d4d85a8b5f2d1569a8d548a22.
  Registration c0024398..c00243ac names /dev/smp2p at c0091020 and
  object c00aa0c4 with invoke c00243c0. Open method 2 constructs a
  child with invoke c00244d8 (c0024420), which dispatches class 1
  through c0090ff8 (c0024504..c0024534). Method 0x109 selects slot
  9 c0024774, calls c00241f4 with destination 12, and returns zero.
  The helper compares the local processor ID and destination route,
  then calls IPCC c005ed10. The legacy/modern send paths c005ede0
  and c005ead0 converge on actual MMIO store c005ef24.
  The previous c009103c table belongs to the adjacent TME object,
  not the opened SMP2P handle; the earlier suspected ABI mismatch
  is withdrawn. The DAL descriptor at c00a91bc -> c009019c provides
  device table c0090a78, row 12 /dev/core/mproc/smp2p, property
  offset 0x770. interrupt_info type 0x12, index 13 resolves through
  the eight-byte structure descriptor at c00901b0 to c008e2a8.
  Its destination/CID/signal tuples are (0,8,2), (11,17,0),
  (12,8,1), (13,8,3), then terminator 0xffff. Runtime init
  c0023f00..c0024008 copies these to c0154fd0. Thus the original
  destination 12 has a configured CID8/signal1 interrupt-send route.
  Protocol 0 attaches at c0024154; its configuration c00af988
  has legacy dispatch enabled (bytes 12/13 = 1, byte 14 = 0),
  CID8 legacy flag at c00af8f8+8*8+4 = 1. The legacy descriptor
  c00af8e8 points to c00af7c8, CID8 entry c00af848 points to
  register descriptor c00af7b8 and four signal descriptors
  c00af6f8. Signal 1 at c00af708 supplies mask 4 and the raw
  register base/offset 0x0d180000 + 0x8000. The send routine
  c005ee30..c005ee44 resolves the initialized register and writes
  that mask. This establishes the concrete legacy interrupt send
  rather than just a generic IPCC path; runtime address translation
  and physical delivery are not inferred from the static table.
  This corroborates the dedicated platform IRQ, not a physical
  delivery trace. Reproducible evidence on Acer at
  /home/jan/analysis/wave7-dma-fence-354-20261210-umac/:
  decode-root-ipc.py, root-ipc-dal.txt, root-ipc-dispatch-qualified.txt.
  Earlier dispatcher.txt/root-109.txt followed the wrong object;
  retain only as historical evidence.
* Actual QCN6432 pre-reset dispatcher d0167e90 uses table d0494fa0,
  called in order 0..9 at d016823c. Stage 5 sets TCL mask 0x778 at
  0xa44020 and calls d0087dc8; stage 6 sets TQM bit 3 at 0xa3c000
  and calls d00880c4. Both have explicit success assertions. Stage 9
  calls d0167cb0(1). The post-reset dispatcher d0168474 uses table
  d04950d8: stage 15 requests mask 2, stages 16..27 reinitialize
  hardware including REO and TCL, stage 28 requests mask 4. Thus a
  completed recovery restarts device producers; it is not a terminal
  group-wide DMA fence. The three callbacks must have real host
  quiesce/reinitialization semantics rather than unconditional ACK.

Native implementation in htt::umac_recovery encodes the setup and
initialized mailbox, binds observations to the original boot and
coherent extent, and describes only an exact pending stage's ordered
ACK/clear writes. NotificationRoute is derived from the actual chip,
never a caller-supplied spare MSI number; mailbox allocation is
eight-byte aligned and 12 bytes. Native HTC Transport requires WMI
service 340 and matching chip identity, reserves setup through the
existing CE publication lane, records setup only at publication,
retains identity after fault, refuses duplicates and blocks raw
0x21/0x22. Successful CE publication alone is not firmware acceptance.

The native paired recovery owner consumes the exact initiating
notification, publishes typed 0x22 starts through the original
CE owners with monotonically increasing group serial, and waits
for both members' matching stage before either host operation.
It advances asynchronous operations without repeating completed
work and writes neither acknowledgement until both host operations
are done and both observations have been revalidated. It waits for
both firmware final acknowledgements to be consumed before permitting
another recovery. Mixed stages, wrong identity, uncertain writes,
publication or callback errors permanently fault that instance.
Transport rejects replayed starts and records a serial only at CE
doorbell. The callback contract requires actual host pre-reset
quiescence, post-reset-start ring/descriptor reconstruction and
post-reset-complete service restoration. No unconditional ACK,
new polling-only path or synthetic terminal fence is introduced.

Sources: public Qualcomm QSDK 13.0.0.6 firmware API
d6cea55b254ce1d500d7c44b569825b5af2ec6fe (htt.h:10320–10672,
wmi_services.h:593) and host-cmn
4bc763707049adeb4d0161900b86e88cc48af033
(dp_umac_reset.c:60–90,485–549,677–804; wlan_cfg.h:127–128;
hif_exec.c:1384 onward; dp_mlo.c:1442–1620;
dp_main.c:12770–13182). Exact selected sources retained under
Acer /home/jan/firmware/wave7/research/20261210-dbr-sounding/.
The firmware API, host source, device tree and deployed split-image
disassembly independently agree on the route and stage protocol.

Wave7 was actively held by #404's UART-free coldboot negative trial
during this work; no conflicting physical access attempted.
Physical IRQ delivery, actual host reset callbacks and an independent
held terminal DMA fence remain distinct qualification requirements.

### Exact Wave7 REO descriptor and idle-register correction (2026-12-10)

Recovered generated QCA5332 and QCN6432 hardware definitions from
QSDK13 firmware-api d6cea55b254ce1d500d7c44b569825b5af2ec6fe,
hw/qca5332 and hw/qcn6432. The selected original headers, including
reo_flush_cache.h, reo_unblock_cache.h, both corresponding status
headers, reo_get_queue_stats*, reo_update_rx_reo_queue*, tlv_hdr.h
and wcss_seq_hwioreg_umac.h, are retained under Acer
/home/jan/firmware/wave7/research/20261210-dbr-sounding/.
The UMAC HWIO header SHA256 values are respectively
96ec5272953b9a4ee5fcf57f95e6cccb3cfaaf06b2dc5543cd0467e3f308aaac
and e5a88b8c10efe4ef77d1150cf0c7ad66ebcbc8bc1a954b7004e69f92e70265cd.
Matching host-cmn 4bc763707049adeb4d0161900b86e88cc48af033,
hal_be_reo.c:365-375, declares the entire struct size in the TLV.

Both variants use 8-byte TLV headers, 40-byte REO command bodies
(including the trailing 32-bit TLV64 padding) and 104-byte status
bodies for the supported families. Ring strides remain 48/112.
The native queue update and flush lengths were previously 36;
the native encoder now uses 40 for all supported commands, and
the status-ring decoder requires the exact 104-byte body.
Mode 21's actual command 0x9236 now differs from the correct
0xa236 only in its declared length. The archived failure remains
a failure, not proof that the short length caused it. No successful
physical flush has been recorded.

Both exact generated flush headers specify that FLUSH_ENTIRE_CACHE
(bit 14) leaves the whole cache blocked until explicit unblock;
the other flags are ignored. Native tag 284 (0xa238 with 40-byte
body) encodes whole-cache unblock_type=1. Status tag 288 must
match the original published slot and boot; success must also
carry subtype 1 and no error. REO_R0_QUEUE_DESC_BLOCK_INFO at
0xa38d48 has valid mask 0x1f, bit 4 whole-cache blocked, low
four bits address-resource valid mask. Both mode 21 samples were
zero. Native readback distinguishes these indications and verifies
the same boot and unchanged address resources when comparing
a fresh block or restoration.

Exact per-chip diagnostics, device-relative addresses:

| Register | IPQ5332 | QCN6432 |
|---|---:|---:|
| REO SM_ALL_IDLE | 0xa3a058 | 0xa3a060 |
| REO idle-state words | 0xa3a0a0/a4 | 0xa3a0a8/ac |
| TQM misc debug control | 0xa3e05c | 0xa3e064 |
| TQM CCMN_IDLE | 0xa3e074 | 0xa3e07c |
| TQM idle sequence log | 0xa3e0a0 | 0xa3e0a8 |

The mode 23 receipt provides all of these words before, during and
after the mux request. Both REO SM_ALL_IDLE words were zero:
internal state machines and idle sequence were not idle although
entrance rings reported empty (bit 2 clear). QCN6432 0xa3a058 is
the owner-check address low word, not an idle indication.
The two REO state-word pairs remained [0x40000000,0] and [0,0x10].
TQM CCMN_IDLE stayed 0xfefef3ff; the respective sequence logs moved
0x71d1e1a1 -> 0x71d1f346 -> 0x71d10848 and
0x71d1e1a1 -> 0x71d16d3c -> 0x71d1ba8e.
WBM 0x174fff establishes all application logic idle (bit 14) but
not all producer rings (bit 12), consumer rings (bit 13), or
aggregate idle (bit 15). Its idle sequence word remained zero.
The physical fixture preserves 168 sequential register samples
from the actual mode 23 receipt; no atomicity is inferred.
Native BlockIdleObservation binds this decoding to the original
chip/boot and brackets the common controller configuration.

Both exact TQM generated headers identify 0xa3e038 as flush
configuration, 0xa3e044 as flush status (DONE bit 0, error 9:10,
BUSY 11, count 12:21) and 0xa3e030 as empty-line counters. The
historical alternate 0xa3e04c is the IPQ prefetch-buffer selector
or QCN owner-check address high. It is removed from the native
cache-status observation, not treated as a second completion.
The mode 24/25/26 findings of no fresh completion are unchanged.

Controlled physical retest requirements, not a passed result:
stop admission and retain all original DMA/IRQ/firmware owners,
serialize both original command and status rings, snapshot the
block-information words and verify whole-cache blocks initially
clear. Publish exact 0xa236 once per member with a distinct
pending slot owner. Require the exact tag-287 104-byte matching
success and observe bit 4 set with low four bits unchanged.
For every successfully blocked member, publish 0xa238 through
the same retained ring, match tag 288 and subtype 1, and verify
the original block-information word restored. Never convert a
timeout, stale status, wrong subtype, partial pair or ambiguous
MMIO readback to retirement authority. If restoration is uncertain,
retain owners and use independently qualified physical reset.
The earlier stock teardown would release coherent allocations
after a failed restore; it is not an adequate positive-path
rollback for a newly successful whole-cache block. The test
must be integrated with a retained recovery owner, not simply
repeat mode 21 with a changed TLV word.

No physical replay attempted while #404 owns the Wave7 staging
and restoration lease. The native command/status and readback
primitives are ready for a retained-owner integration; the
physical retest and terminal group isolation remain unqualified.

Final scoped qualification: 36 REO/datapath/TQM/idle tests and
two peer-admission physical-capture regressions pass; strict
all-target Clippy passes. ARM64 wireless_ath12k.o and
ath12k_adapter_check.o compile. Peer-admission constructor
previously 2416 B now 48 B, validation 1632 B; no other stack
exception added on campaign base. Explicit temporary codegen
witnesses include wave7_dma_fence and the three powered group
observers: largest new frame 656 B (block-idle group callback),
mapping 208 B, REO block mapping 64 B, TQM cache mapping 112 B,
all three group entry frames 128 B. Four unrelated pre-existing
RX/UL OFDMA frames remain over 2048 B on the scoped base.
The combined #355 branch independently splits the same peer
constructor and has its own complete stack qualification.
Merge-tree against a6bb3d11 identified three integration
conflicts (peer/admission.rs redundant stack split, reo.rs
statistics/retirement versus unblock status, group observer
exports). Exact resolution guidance handed off in
https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7594105571.
The original-ring cache-retirement owner on that branch is
permanently closing; the reversible diagnostic requires an
explicit retained-owner unblock transition, not reopening the
terminal retirement lane.

### Asynchronous recovery handoff and firmware timing (2026-12-10)

Scoped commits 713c7f5b and 48d72a47 implement retained partial start
publication, unstable mailbox deferral, completed-member retention,
serial-bound stage permits and monotonic phase deadlines. CE owner
and recovery suites pass 105 + 15 tests. Strict Clippy's follow-up
reports three test-only assert_is_empty violations (umac_recovery.rs
434, 523, 535); the tuple conversion warning was fixed. #355 claimed
these paths during this work and received the commits and remaining
lint findings; do not create competing PairOps implementations.

Exact deployed WBE1.4 q6_fw1.b02 and q6_fw2.b02 ELF32 PT_LOAD #5
contain the little-endian u16 default c8 00 (200) at b0464868 and
d04cd1f0 respectively. PD1 b014d008 / PD2 d0167d7c read these
values and b014d00c / d0167d80 loop while elapsed <= threshold.
PD2 d0167d70 computes elapsed r20, d0167e2c passes it to the
log descriptor d05de3f0, whose embedded format specifies
handshake_delta_ms (PD1 equivalent descriptor b055f750).
Thus the firmware default is 200 ms, not seconds; runtime override
has not been excluded. Host deadlines must leave margin below this,
and account for publication, notification and scheduling latency.
The paired phase budget begins before the first publication/ACK,
not after both members have replied. Timing evidence handed off:
https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7595649200.

Vendor QSDK host dp_main.c 12770-13170 establishes the restore order:
mask interrupts, stop TX/REO admission, join service_rings_running;
post-reset deinitialize rings and idle list, wait 2 ms, rebuild link
list, initialize SRNGs, reuse RX descriptors, reconcile REO commands
and TX descriptor ownership, restore peer TIDs; only then resume
REO/TX/interrupts. The vendor also zeroes link descriptors before
reset; do not copy this before establishing producer exclusion.
Native DatapathStorage transfers original allocations into Radio,
Pools, OriginOwners and IdleBanks; dp_hw::Initialized preserves
original parameters but srng_hw::Plan::initialize alone is not a
runtime restore operation. It would zero descriptors and writeback
words without reconciling software cursors, outstanding cookies,
link claims, REO commands and peer state. Recovery must operate on
the actual retained owners under paired post-reset authority,
retain allocation identity and claim serials, reconcile packet
ownership, then rebuild and rebase hardware/software rings before
readmission. IdleBanks owns both actual coherent allocations and
rx_link::Pool states; no replacement bank or new ownership namespace
is appropriate. Firmware restart is not terminal isolation.

#404 independently restored the exact stock image and cleared its
hardware hold. Its native initial boot exposed a separate optional
firmware manifest request fallback (60-second probe timeout), which
#355/#272 are addressing. No physical session was performed here:
the existing stock teardown hook cannot safely unwind a successful
whole-cache block with uncertain unblock. Native retained-ring
integration and physical terminal isolation are still required.

### Retained same-boot UMAC ring reconstruction (2026-12-10)

QSDK host-cmn 4bc763707049adeb4d0161900b86e88cc48af033
`hal_srng.c:2125` invokes reset disable, `hal_generic_api.h:181-200`
excludes firmware-owned LMAC, disables MISC and saves/clears source
prefetch, and :257-265 / :452-457 check local idle. `dp_main.c:12947-12963`
requires the all-ring disable, 2 ms settling interval, and reconstruction.
Matching generated QCA5332 and QCN6432 UMAC maps confirm source prefetch
+0x40 from ring base (WBM release 0x37c, idle 0xd3c; REO command 0x2a8,
reinject 0x320; TCL 0x910/0x988/0xa00/0xa78). Source copies retained at
Acer `/home/jan/firmware/wave7/research/20261210-dbr-sounding/host-cmn/`.
SHA256 hal_generic_api.h 402e6fc3268b5e427965bf7295055c7e939f387b96e3d48df74e62207aa2fd3c,
hal_srng.c e7faaf5618b819db37b1b5bec6bef086bc77439cffd541013defaba74de4b2db.

3229e5f8 and d12075b3 implement boot-bound original `Ring` reconstruction,
source prefetch preservation and timed original HAL I/O, verified geometry,
zero cursors and original remote pointer. Recovery metadata allocated at
initial UMAC binding. Kernel Pointer/DescriptorWords/ReadPointers use
retained powered mapping/allocations, not a replacement ring. Native
IdleBanks rebuild only device-owned slots, preserving host-held bytes,
claims, original cookies and monotonic serial. The original source and
destination cursor rebase only on first verified restore for that serial;
`AlreadyRestored` deliberately does not reset subsequently advanced cursors.
121 focused tests pass and library + srng_restore strict Clippy passes.

The paired PostResetStart owner must join both services, disable every
original host-managed UMAC ring including both idle rings, collect maximum
returned earliest restore time, reconcile existing packets/cookies/REO
status ownership, then reconstruct and restore common configuration/TIDs
before readmission. No CE/LMAC reset from this contract, no synthetic
Quiesced or terminal DMA release authority. No hardware session this turn.
Handoff: https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7596887173.

Explicit temporary ARM64 entrypoints instantiate both physical cursor
backends and IdleBanks; measured recovery frames at most 368 B, wrappers
32–48 B. The enlarged idle-bank startup constructor initially reached
2176 B. Construct the preallocated boxed owner in a separate frame,
without moving the aggregate through the caller: caller 64 B, helper
1968 B. The scoped adapter retains only the pre-existing 2208 B RX
admission exception; combined #355 already addresses it. No witness
entrypoints are committed. The physical recovery remains unqualified.

### Retained peer/TID restoration (2026-12-10)

QSDK host-cmn 4bc763707049adeb4d0161900b86e88cc48af033:
`dp_main.c:13117-13142` sequences RX repopulation and TX/REO owner
reconciliation before `dp_reset_tid_q_setup` and firmware ACK.
`dp_rx_tid.c:860-879` walks mapped original peers, skipping non-QoS;
`hal_be_generic_api.c:839-925` changes the original coherent descriptor
in place. Matching QCA5332/QCN6432 generated `rx_reo_queue.h` masks:
base word 3 clears 0x807fffff (SVLD/SSN/current index/PN valid), words
4..10, 12 and 14..23 zero, words 11 and 13 clear 0xff, word 24 clears
0xf. Three active small-layout extensions clear words 2..31. Headers,
negotiated BA configuration, counters and inactive 1K capacity remain
untouched. The current native layout supports up to 256 entries; an
unexpected layout/window is rejected before modification.

`fad3651b` / `766eee47` / `6536e65b` on
`integration/wave7-tid-recovery-20261210` implement this against the
combined #355 branch. `Arena::restore_next` is bound to the exact pair,
serial and retained peer generation. Every attached queue validates its
original host reference and actual coherent lookup entry (40-bit address
and TID); detached or uninstalled descriptors are not rewritten. A
bounded step restores one QoS TID and advances the cursor, retaining and
faulting the allocation on an uncertain DMA write. The original host key
and authenticated replay floor remain independent of the reset hardware
PN state. Pre-reset BA statistics become Drained and a new observation
epoch is allocated without changing the BA agreement or reviving a
faulted queue. The kernel uses retained coherent words with DMA barriers
and deadline checks. No replacement peer/ring allocation or normal
command submission is needed. The #355 host-stage owner must invoke the
original upper peer inventory to completion on both members before ACK.

40 focused tests passed, including original lookup-word corruption,
repeated serials, partial failure, detached queues and BA epoch handling.
Strict Clippy passed. Actual ARM64 kernel Kbuild with a temporary forced
`Owner::restore_reo_for_recovery` entrypoint succeeded: adapter 1987
frames, max 2016 B; portable driver 910 frames, max 1952 B. New restore
frames: upper wrapper 48 B, peer serialization 256 B, arena cursor 432 B,
queue restore 144 B, lookup wrapper 96 B. No frame exceeds 2048 B.
Initial build timed out under concurrent compilation; the longer retry
completed. Temporary witness patch and logs: Asus coordinator
`admissions/wave7-tid-recovery-20261210/`. The probe is not part of the
committed patch. Handoff: https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7600388251.

No physical session was performed. Original hardware LUT register
retention, integrated stage completion on actual firmware, and independent
terminal DMA isolation still require physical evidence; coherent lookup
verification is not terminal isolation authority.

### Paired retained global UMAC configuration (2026-12-10)

QSDK host-cmn 4bc763707049adeb4d0161900b86e88cc48af033,
`dp_main.c:12947-13142`, reconstructs rings and peer/TID descriptors but
contains no host global lookup or REO programming in this recovery
sequence. The native paired owner therefore verifies rather than
speculatively rewrites the original global configuration. Both
QCA5332/QCN6432 generated `wcss_seq_hwioreg_umac.h` definitions agree:
REO lookup base registers +0x74/+0x78 contain the original DMA address
shifted right eight; control +0x7c masks enable/clear/GXI swap (0x1c0),
max peer +0x88 masks 0x1fff (2047). Bracket base/limit reads with control.
Cookie base/config REO +0x6c/0x70 and WBM +0x40/0x44 retain the original
CMEM base and defined masks 0x1fffff/0x7ffff. WBM indication +0x90
requires 0xb and conversion +0x94 requires 0x15e (global enable and
native release rings 0,1,2,3,5). REO aging enable 0xc, fragment/BAR
fields 0xff<<17 at +0xb9c, four aging timers +0xb28..0xb34 and
hash routes +0xc/+0x10 are checked against the same settings used at
boot. Unrelated firmware-controlled bits are not configuration.

Commits 76949a98 and 133b20f4, branch
`integration/wave7-lut-recovery-20261210`, introduce mandatory
`Operations::verify_retained` once per paired serial, after both
peer restorations and both firmware PostResetComplete requests, before
either completion operation. Both original UMAC and lookup owners must
validate within the original powered group and drained producer pause;
foreign setup/stage/boot, unavailable MMIO, mismatches and timeouts fault
the entire sequence before either service reopens or either final ACK.
No register write or replacement DMA allocation is performed by the
verification operation. The original cookie directory contents and
packet reconstruction remain #243's responsibility. The new check
is not an independent terminal DMA isolation receipt.

Final hosted regression at 133b20f4: 165/165 (ce_owner 124,
reo_descriptor 4, reo_peer 10, srng_restore 7, umac_host 4,
umac_recovery 16). Actual ARM64 Kbuild passed: adapter 2046 frames,
max 2016 B; portable ath12k 963 frames, max 1952 B. New paired
verification 128 B, powered callback 448 B, common setting verifier
256 B, UMAC adapter 176 B, lookup adapter 240 B. The temporary
TID entrypoint witness (required because the combined baseline has no
concrete caller yet) was restored after compilation. Final logs and
witness: coordinator `admissions/wave7-lut-recovery-20261210/`.

### Reversible paired whole-REO-cache diagnostic (2026-12-11)

The original mode-21 physical trial issued the short, invalid 36-byte
flush body (`0x9236`) and received a failing tag-287 response. The vendor
QCA5332/QCN6432 generated layouts instead require a 40-byte body with
8-byte TLV header (`0xa236`). Successful entire-cache flush with bit 14
asserted holds the whole cache. `REO_R0_QUEUE_DESC_BLOCK_INFO` at
`0x00a38d48` reports the whole-cache hold in bit 4 and the four separate
address-resource holds in bits 0–3. The corresponding whole-cache
unblock is `0xa238`, subtype 1, with exact successful tag-288 status
(body 104 bytes, subtype detail 2). A flush completion by itself proves
neither a physical hold nor restoration.

Commits 2ee77cc9, 7c28e5de and 304596b6 on
`integration/wave7-cache-unblock-20261211` retain the original joined
command/status namespace. Prepare both members by consuming every old
source descriptor and correlating every outstanding old status, keeping
all original owners retained. Only then take both original clear-cache
physical baselines. This eliminates late old commands changing the
address-block bitmap while the new probe runs. Publish each flush once,
correlate its original boot/slot/status, require a fresh exact whole-cache
hold with unchanged address-resource bits, then publish the whole-cache
unblock once and correlate its own exact subtype/status. Completion also
requires the original unblocked physical word. A successful flush on
one member gets its own restore opportunity even if the other member's
flush fails or times out; a failed pair never becomes a successful pair.
No ordinary command admission or original DMA ownership is released.
Preparation, flush and restoration each use a retained absolute deadline;
the kernel supplies a five-second budget per phase, consistent with the
existing REO command retirement timeout. Restore gets a fresh budget
after both flush outcomes are known, not a refreshed budget per poll.

The actual adapter uses the original joined HIF/NAPI and shared producer
pause, and reads the original fixed UMAC MMIO mapping under the original
powered group. Polling is bounded and sleeping occurs outside firmware
transition locks. The diagnostic is exposed on the existing
`PoweredStops` owner after transferring both original host-source plans,
so later OFF cannot bypass an incomplete or failed cache probe by
constructing another cursor. Successful restoration is reobserved before
OFF. This is diagnostic plumbing, not an ordinary runtime recovery
operation, a terminal DMA fence, or a new firmware qualification.

Physical retest with the corrected length and explicit unblock is still
required. No physical session was performed here; the current #404/#272
cold-boot image and hardware ownership were not changed.

First focused hosted regression (2ee77cc9): 43/43 passed. The exact
304596b6 ARM64 production-composition object compiled successfully;
module 1579 stack frames (max 2032 B), ath12k 963 (max 1952 B),
cfg80211 253 (max 1456 B), mac80211 448 (max 1744 B), ieee80211 73
(max 544 B); all 3316 frames within 2048 B. New paired cursor 640 B,
restore group callback 624 B, diagnostic owner 448 B, prepare owner
208 B, flush/unblock command adapters 336/272 B. Initial Kbuild mixed
revisions because the source edit preceded completion of the previous
metadata build; removing this worker's stale ath12k objects and rebuilding
with managed sccache resolved it. Logs: coordinator
`admissions/wave7-cache-unblock-20261211/`, `kbuild-exact.log`,
`kbuild-exact-revision.txt`, `*-exact.stack`.

### Original REO revalidation and consistent idle evidence (2026-12-11)

The corrected paired probe now keeps the original lane closed even
after successful unblock. Commit 5154a71b requires the actual original
source consumer to reach the published tail, with no staged entry,
before reporting restoration, within the original restore deadline.
Commit c50cda38 adds a separate write-free revalidation API:
drain the original joined status snapshot, sample the same boot's
block register, refresh the original source cursor and compare the
retained exact receipts for both members under the powered group lock.
Both members are checked even if one fails. A late status, backwards
cursor, changed block word, lost powered epoch or foreign receipt
invalidates the original success; historical receipts are retained
for diagnosis. A later matching sample cannot repair that authority.
Revalidation cannot publish a flush or unblock. Before OFF, incomplete
or failed cache preparation/probing/revalidation bars further gate
operations. No quiescence proof follows from cache restoration.

Exact QSDK13 QCA5332 and QCN6432 generated UMAC headers on Acer:
`/home/jan/firmware/wave7/research/20261210-dbr-sounding/{qca5332,qcn6432}/wcss_seq_hwioreg_umac.h`.
SHA256 respectively
`96ec5272953b9a4ee5fcf57f95e6cccb3cfaaf06b2dc5543cd0467e3f308aaac`
and `e5a88b8c10efe4ef77d1150cf0c7ad66ebcbc8bc1a954b7004e69f92e70265cd`.
Compact extracted definitions in
`/home/jan/firmware/wave7/research/20261211-umac-idle-contract/exact-generated-registers.txt`
(SHA256 `af9391dd8ca51ff94597651ccf06f9c1711ad4a4bf63883c06cad909aa9c1752`).
Both define WBM idle status +0x5c mask 0x17ffff and sequence +0x70
mask 0x3f. Producer, consumer, application and aggregate idle are
independently reported in bits 12, 13, 14 and 15; sequence bit 4 is
WBM_IN_IDLE, bit 5 WBM_RELEASE_RING_NOT_EMPTY. The actual capture
0x174fff/0 has application idle but not producer, consumer, aggregate
or idle-sequence completion. Commit bf7b4dc8 removes the old false-positive
(two-bit test) and uses one checked decoder for both standalone WBM and
common UMAC observations. Reserved bits, any missing group indication,
missing sequence completion or a nonempty release ring reject idle.
The regression replays both chips' physical captures and mutates each
independent indicator, rather than fabricating a positive state from
the aggregate bit alone. e8b22cf4 factors the behavioral assertions.

The same exact generated headers define common UMAC sequencer +0x2004
state bits 0..3, busy bit 4, interface +0x2008 mask 0xffffff (no individual
interface bit names) and error +0x200c mask 0x7df (low five error bits,
software error-data bits 6..10). These confirm the existing observation
layout; they do not establish transition state meanings or fabric
isolation. Do not assign new meanings to raw mode-22/23 interface words.

Commit 2d001464 retains the raw cache-specific completion word and
original uniform result independently of the normalized outcome, using
the same status-detail union as queue statistics instead of enlarging
every status with a separate cache record. Both exact generated
reo_flush_cache_status.h variants identify error_detected bit 0,
block_error_details bits 1..2 (only valid on error), controller error
bits 16..17 (1 HW interface busy, 2 line locked, 3 at least one line
still locked on cache flush), flush count bits 18..25. The unblock
detail is error_detected bit 0 and subtype bit 1. A uniform success
cannot override these errors. The native joined polling path records
the retained correlated diagnostic status, original boot, published
slot and deadline, and monotonic observation time even on hardware
failure, distinct from old queued command completions. A failure is
not converted into successful cache restoration.

The next physical trial needs a separately admitted cold-only native
image, after the current #404 native boot baseline. Use the existing
`PoweredStops::probe_reo` on the original joined paired devices only
after actual runtime readiness on both chips and complete producer
closure and callback join. Store one retained cursor in the original
backend; do not invoke the ordinary DMA retirement transition or create
a new owner after failure. The #355 platform lifecycle/entry integration
must keep the cold-only recovery barrier parked at HaltPoweredDma,
with no StopFirmware, drain, release, successor, or Quiesced proof.
The original third FIT and its baseline campaign are unchanged.
Handoff: https://github.com/codeandsolder/wireless-redox/issues/355#issuecomment-7605466480.

Final qualification: 82/82 focused regressions on 2d001464
(dp_observation 5, wbm_observation 18, reo 16, reo_peer 10, reo_wire 10,
srng_restore 7, umac_recovery 16). Strict Clippy initially identified
only an exhaustive command-kind match lint; corrected at 4e158055,
which passes strict Clippy for the same library and test targets.
The linked ARM64 native production object was rebuilt from exact
4e158055 with pinned kernel/toolchain and managed sccache. Stack audit
passes all 3331 frames (module 1593 max 2032 B, ath12k 964 max 1952 B,
mac80211 448 max 1744 B, cfg80211 253 max 1456 B, ieee80211 73 max
544 B). Logs, source revisions, object digests and qualification
receipts retained under Asus campaign worker-build/wr-dma-fence-resume-20261211-0110.
No physical acceptance or fabric fence is implied.

### 2026-12-11 — separate native powered REO diagnostic lifecycle

Base c3912090, branch integration/wave7-powered-diagnostic-20261211.
7ff0f690 adds the actual original-owner diagnostic route. 747bada8
binds admission to the exact complete boot inventory. The ordinary
coldboot image must never execute this route.

Build with WIRELESS_REDOX_COLD_BOOT=1 and
WIRELESS_REDOX_POWERED_DIAGNOSTIC=1 to produce
wireless_ath12k_powered_diagnostic.ko (no ordinary OF autoload).
The immutable /chosen marker wireless-redox,powered-diagnostic is
required in addition to wireless-redox,coldboot-diagnostic and the
original no-unload/no-watchdog/no-kexec/no-dynamic-OF/panic=0 policy.
Ordinary coldboot rejects the powered marker; the new flag without
coldboot is a Kbuild error. These are identity gates, not a physical
reset or fabric witness.

The original BootProgress records the actual runtime-ready callback
from each original device. Only the process-context group worker can
select a deliberate diagnostic after successful startup handoff and
complete readiness. It closes the existing admission gate. An original
fault or terminal unbind revokes the diagnostic intent; a foreign
notification cannot. The original software park closes admission,
masks interrupts, joins the upper producer workers, joins each original
device callback and finally the shared callback inventory. Afterward
the worker rechecks drained admission and the still-selected intent,
then obtains DiagnosticAdmission with the original inventory.
OwnedRecovery::diagnose_parked checks complete startup, exact inventory,
permanent cold-only retention and the parked HaltPoweredDma phase,
then consumes its one-shot attempt before invoking the original
backend. Success and failure both leave the phase unchanged. No
StopFirmware, drain, release, Quiesced or successor can follow.

The backend borrows the actual PoweredMember pair via split and
Pair::new. One heap-owned PoweredStops is retained in the original
IPQ5332 backend, with both original source stop plans and the pre-OFF
cursor. Calls probe_reo, including original peer hold, exact original
cache flush/unblock and write-free pair revalidation. Emits full
CacheRestore receipts only on actual paired success. Failure consumes
the diagnostic and retains the original owners for physical cold
power removal, not a new cursor or a retry. The ordinary retained
software-park message precedes this diagnostic; the separate physical
harness must await its explicit terminal outcome and exact paired
receipt, never interpret ordinary park as diagnostic success.

Qualification: initial 7ff0f690 52 focused tests (host_source_stop,
platform_group, platform_lifecycle, reo) passed; final 747bada8
32 lifecycle/topology tests passed, including incomplete startup,
foreign receipt, failed software join, revoked intent, one-shot
failure/success and absence of physical retirement. Actual linked
retained 0713 ARM64 module initially had a 2432-byte inlined diagnostic
frame. da6dd31a changes PoweredStops::new to return a directly
initialized KBox and separates the backend call. Rebuilt actual
wireless_ath12k_powered_diagnostic.ko PASS, SHA256
36112c466e8249c6690081998091efc13902a3ba3c6c1da2074b682c602c182a.
3214 stack frames max 2032 B: module 1475, ath12k 965, mac80211 448,
cfg80211 253, ieee80211 73. Diagnostic admission 208 B, backend
1248 B, retained cursor construction 288 B. Original kernel ABI hashes
unchanged. Retained ABI is compile-only (mod_unload vermagic); the
actual distinct diagnostic kernel/image must satisfy the immutable
admission policy. Modpost only warns about the stack-audit metadata.
The full strict gate on this historical combined base stops at three
pre-existing handwritten allow(dead_code) fixture suppressions; 107
old reasonless must_use attributes remain. Do not equate this with a
strict publication pass. Reconcile this scoped delta onto the actual
successful baseline and #354's published owners, and run final strict
gates there. No physical diagnostic action before #404 baseline and a
separate #272 admission/lease. No changes to the fourth monitor FIT.

Receipts: worker-build/wr-wave7-reconcile-20261211-0201/powered-*
on Asus. #354 handoff comment 7607698759.

### 2026-12-11 — exact powered diagnostic receipt transport

The combined printk array exceeded the actual record cap. The separate
integration/wave7-powered-receipt-20261211 branch implements bounded
per-member logs and a read-only boot-bound raw kmsg collector/verifier.
Actual native 9f306ef5 and original-ring test 3f7aae4e passed. See
[powered diagnostic receipt contract](wave7-powered-reo-receipt.md)
for exact code revisions, commands, results and the remaining physical
image prerequisites. No changes to the current baseline.

### Successor held-block observation

The independently prepared `integration/wave7-idle-block-evidence-20261211`
branch adds bounded read-only REO/TQM/WBM snapshots during the
original powered ordinary idle request. It retains the actual
first and latest eligible paired-poll block observations and exact
deadline cutoff; failure takes the original restore path. The
matching offline receipt checker rejects missing scheduled
observations, foreign identity/configuration, malformed registers
and contradictory outcomes. See
[the powered receipt contract](wave7-powered-reo-receipt.md#successor-block-evidence-experiment-not-the-armed-fourth-trial)
for the qualified register layout and stock comparison. The armed
fourth diagnostic 7976e7bc and its exact matching verifier are not
changed by this work.

### 2026-12-11 — address-bearing whole-cache experiment after physical MLO success

The exact cda9f06a native physical run on boot 362512f0 accepted both
reciprocal MLO setup commands and both READY publications, reached
Runtime, and passed the previous RXDMA/REO paired admission. Both
whole-cache commands then returned uniform execution Failed. This is
consistent with stock mode 21: changing the TLV body from 36 to 40
bytes was necessary for the QSDK layout but did not solve execution.
QCA5332/QCN6432 generated reo_flush_cache_status.h explicitly says
all status fields are invalid on common result 2 or 3. Do not assign
meaning to the zero execution time, timestamp or cache-specific word.
Original capture: admissions/wave7-powered-mlo-physical-trial-20261211-1628.

QSDK host-cmn 4bc763707049adeb4d0161900b86e88cc48af033,
dp_be.c:4434-4457 (retained Acer umac-packet-recovery-20261210/dp_be.c),
flushes per-TID queues before requesting the whole-cache flush, and
supplies the original TID0 coherent queue address in addr_lo/addr_hi.
Both exact generated flush headers say other fields are ignored when
FLUSH_ENTIRE_CACHE is set. Nevertheless the only observed failing
physical commands so far supplied zero. Test the address distinction
without also adding queue-flush commands or changing admission order.

On the retained fourth diagnostic source only, ec9f070e/e4b2e0dd
prepare one actual initialized, aligned, coherent TID0 descriptor
per original physical member using the existing REO layout and DMA
allocator. These are command-only descriptors, not installed into the
peer LUT or RX route. Both private allocations and the original probe
cursor are prepared before arming either; storage is retained in the
original cold-only owner, including after any error. The address is
bound to the original joined command lane and cannot change on reentry.
Whole-cache opcode, length, flags, original status correlation and
block/unblock revalidation stay unchanged. No repeated command, reset,
normal frontend reopening or DMA reclamation on failure. Native
logs include exact submitted descriptor bytes plus the two original
REO configuration/control/block/debug/error snapshots before and after
failure, using original powered mappings and no debug writes.

This is a controlled diagnostic hypothesis, not a confirmed workaround.
The zero-address codec path remains for the real stock/corrected
failure replay. If an addressed flush still fails, investigate per-TID
preconditions and firmware cache/idle sequencing; do not infer a
hardware fence or blindly alter cache control bits. Do not propagate
this extra diagnostic allocation to the normal production retirement
path before physical evidence and its explicit release contract.

### 2026-12-12 — all host completion rings held, firmware general-gate experiment

Physical source 7e7dea15, fresh diagnostic boot eedc4b29, module
009e52ce..., loaded note 61ce5f4c...: the addressed cache flush and
unblock succeeded on both members with new coherent queue addresses
0x458f9000/0x44a48000, both block words restored. All 22 original
destination rings passed stop and revalidation. 1057 paired polls,
2 s, aggregate idle NotIndicated; the raw sequencer/status words
are identical to the preceding source-only trial. Evidence
admissions/wave7-destination-idle-physical-trial-20261211-1754/
terminal.sha256; physical documentation 0fa27bf8. This excludes
enabled host completion rings as the sole missing prerequisite.

Exact WBE1.4 PD2 dispatcher jump table d0494fa0 (little-endian
10 entries in PT_LOAD#4 at file offset 0x497fa0), stages 7/8
d0167fbc/d016801c pass argument zero to d0081e20/d0086854.
The former reads 0xa34000 and clears mask 0x1d while preserving
every other bit; the latter clears REO 0xa38000 bit zero.
PD1 pre-reset dispatcher b014d11c table b0434068 uses the
corresponding stage targets b014d244/b014d2a0 and helpers
b007a7e8/b007f03c, at firmware mapped addresses
0xe5a34000/0xe5a38000. Both exact generated UMAC headers
agree on the field meanings: WBM buffer-list producer,
link-list producer and consumer, release function; REO
global enable. This is not a cache reset or override of
idle response signals. Earlier stock WBM general-disable
0x7d->0x60 alone timed out, before the successful addressed
cache and full native completion-stop sequence. Earlier
REO peer-enable clears were not a clear of REO global enable.

The diagnostic-only candidate 7ad3568a reproduces these two
firmware masks on the original physical pair after successful
cache restoration, OFF, CE/TCL/RX, peer admission, parser,
and all 18 host ring holds/member. It snapshots both exact
general-enable words, requires WBM 0x7d and REO bit0 enabled,
applies both WBM clears before either REO clear, preserves all
other bits, verifies the full pair before and after every
write and permanently faults the cursor on uncertainty. The
ordinary idle baseline retains the exact WBM word (0x7d or
0x60), and the native trial rechecks both full general words
before and after every request step. No general-enable restore
reopens a producer, no repeated uncertain writes, no release
authority. The only reversible write is the ordinary idle request.
The firmware itself performs additional recovery stages and
does not establish terminal fabric isolation via this sequence;
the diagnostic is a controlled hypothesis, not a production
fence. Production branch unchanged.

74 hosted tests pass (general_stop 4, host_source_stop 6,
idle_trial 18, reo 17, reo_wire 11, wbm_observation 18).


### 2026-12-12 — PDEV suspend before HIF closure

The dormant doorbell correction (688173b1) physically passed all
20 peer operations and cache restoration. DMAC stage zero held on
both members. PMAC bit12 initially held on both, then the original
PD1 register changed from 0x1c00 to 0xc00 before the WSIB baseline.
The terminal receipt is
`admissions/wave7-dormant-doorbell-physical-trial-20261212/terminal.sha256`.
Do not retry or hide the lost gate.

The exact WSI interrupt handler b006a594/d0070c3c tests bit1 of
0xb68350/0xb68354, increments the firmware counter at gp+0xb50/0xb68,
and calls b0076f80/d007e0ec, followed by the HWMLO recovery functions
that clear PMAC bit12 and restore registered endpoint doorbells.
The handler supplies an event-tracer payload (type/subtype encoding
at b006a63c..b006a664/d0070ce8..d0070d10), containing original status
and counter at payload offsets 8/12. The earlier 24-byte description
conflated a preceding copy with the actual tracer call. The call
passes length 0x28 and type 3. Tracer b0321f58/d0344bec first checks
both per-event and group filter bits, atomically increments the
producer sequence, masks by capacity-1, and selects a 0x30-byte slot.
It stores the two event header words at +0/+4 and copies up to
0x28 bytes at +8 (status/counter at slot +0x10/+0x14). A conditional
threshold can signal the tracer consumer. Host delivery of this
ring is not established.

The HTC suspension branch itself calls b0322148/d0344ddc, which
changes the event-tracer suspend state (PD1 descriptor b057aa10,
evt_tracer.c:1180, "suspend_en:%d, module %d, evt_trace_in_suspend %d").
Thus even a known event-tracer delivery path would not justify
interpreting the absence of an event as absence of recovery.
A zero sampled raw interrupt register also cannot exclude a
completed recovery.

The exact deployed PDEV1 WMI suspend path b0277454..b02774c8 /
d0298688..d02986fc records option1 in the firmware PDEV/WAL context,
calls b01022bc/d011d4c4 with reason1 and request1, then passes
suspend=true and disable-interrupt=true to the HTC suspension
function b0320b60/d03437f4. The WAL path is conditional:
PD1 b0102300..b0102314 / PD2 d011d504..d011d51c skip the
suspension work if the existing WAL state word +0xbc already has
bit 0 set, or if the queried condition is not 1 and PDEV state
+0x184 is zero. When taken, the path sets bit 0, dispatches
mask 0x04000000, then invokes registered per-radio operations.
The exact dispatcher passes local PDEV context, request 1, reason 1,
and nonzero fourth argument (PD1 2, PD2 1 with additional 2).
There is no direct check of WAL completion at the HTC ACK branch.
This is different from the earlier QMI WLAN OFF and direct gate
manipulations. The HTC function
conditionally emits control message 6 through b03203dc/d0343070
when its transport pending conditions allow. The four-byte message
has no transaction ID. An ACK alone does not establish that the WAL
work, WSI interrupt handler, or device fabric is quiescent.

Source fcd87a46 implements WMI 0x11001, TLV 0x73, PDEV1,
option1, with exact original boot/endpoint admission and CE
publication. Both preparations precede publication; both ACKs must
arrive on original HTC control receive routes. The ordinary group
gate remains closed: only the terminal transaction receives, with
ordinary service payloads discarded. Shared producer closure and
join precede this step, then the original close/mask/join and
powered diagnostics proceed. NACK, timeout, wakeup, duplicate or
premature ACK, and fault consume the diagnostic; no DMA ownership
is released or restart authorized. No new firmware execution
mechanism or register writes were added by this experiment.

185 focused tests passed (including 126 CE owner and 24 lifecycle
tests); the first strict lint failed only on a documentation
paragraph, corrected in 1d95ed31. The exact runtime candidate is
f38af86c, which includes the documentation correction and the
WMI codec visibility fix. The later 9ad8c371 adds the independent
CE publication/completion/control-RX regression only. All 186
focused tests (185 earlier plus this one) and strict lint pass. The final lint and ARM64 build were interrupted by a
concurrent sccache generation update and resumed using the managed
launcher. Qualification paths:
`admissions/pdev-suspend-transport-20261212`,
`admissions/wave7-paired-pdev-suspend-20261212`.
The original receipt harness is preserved; the new copy recognizes
live suspend preparation failure as a terminal diagnostic result.
The next physical trial must distinguish ACK receipt, original
WLFW accessibility, peer/gate stability, and the actual aggregate
idle outcome. Keep the existing parked boot until the new candidate
is admitted and the one-shot cold boot is armed.
