# Wave7 DMA fence evidence (#354)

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

These are firmware virtual addresses, not established AP physical
mappings. Bridge-reset acknowledgement does not establish a held
interconnect halt or completion of all CE/DP DMA writes. The call
path from PAS shutdown to this particular WCSS deinit sequence
also remains unverified.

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

## Integration and physical acceptance

Keep the existing group recovery order: stop software submissions,
mask/synchronize interrupt and work ownership, stop the remoteproc
children and root, establish the actual physical fence for each
member, then release the original DMA owners. No independent
second remoteproc shutdown or success-valued stand-in.

Under the explicit physical lease requested on #354, first establish
safe AP access to the relevant controller/bridge status registers,
including actual power and clock prerequisites. Observe the stock
shutdown and restart sequence with wired management and restoration
receipts. Qualify a held endpoint/link isolation plus transaction
drain for the hybrid member, and a complete initiator/drain contract
for the integrated WCSS member. Prove fresh acknowledgement for
the actual device epoch; do not infer completion from a stale bit,
a timeout or the absence of observed traffic. A failed operation
must leave the buffers and resource ownership intact.

No firmware, controller, clock, GPIO or driver state was changed by
this investigation. No raw live MMIO access was attempted.
