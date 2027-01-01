# Wave7 secure fabric isolation and cold-reset contract (#403)

Status: independent offline reconstruction, with prior physical identity and
clock receipts and a matching captured root core. No production DMA fence
or full-board cold-reset witness is established by this analysis. The
runtime fence in #354 remains open. The signed HE20 AP has since
completed protected association, bidirectional traffic, and periodic group
rekey under the diagnostic cold-boot flow. See [Wave 7 native AP traffic on
2.4 GHz](wave7-native-20mhz.md) for the measurements and stock return receipt.

The [13 and 23 December retained DMA evidence](wave7-retained-umac.md)
adds physical paired OFF/local-stop and retained PAS results, then one
off-air, same-boot paired UMAC reset. Aggregate idle did not indicate
completion, and no independent fabric drainage or terminal release was
qualified. The later operator-confirmed cold stock return is a diagnostic
restoration receipt, not a complete independent reset-domain guarantee.

## Conclusions for implementation

| Operation | Established behavior | Missing for release of DMA ownership |
| --- | --- | --- |
| QSEE PAS root shutdown, TME root patch | Q6 halt request/acknowledgement, Q6-only reset and clock disable; actual clock transitions on stock cycle | Independent radio engines, PCIe posted writes and WCSS fabric drain |
| Root WCSS QDI 0x105 | Master/slave bridge reset acknowledgement and reinitialization | Held isolation; requests are re-enabled |
| Root PCIe fatal callback, WBE1.4 | Save state, conditional link recovery, re-enable and retrain; actual matching core | No qualified root flush completion or held link-down state |
| PSCI SYSTEM_RESET/OFF | Secure reset-policy branch or terminal PS_HOLD-like write | Physical reset/power-domain extent, companion reset and fabric ordering before next DDR use |
| External complete board power loss | Can destroy all previous hardware execution state if independently demonstrated | Not yet observed with both radios, DDR and alternative power sources accounted for |

Keep the powered producer/admission and idle work in #354. A firmware stop
acknowledgement is not a substitute for fresh engine/fabric completion. A
sample after a reinitialization is not an isolation acknowledgement. Use a
separate diagnostic lifecycle for #404; neither an ordinary reboot nor a
successful PSCI request can certify that lifecycle's terminal ownership.

## Evidence identity

- Exact installed WBE1.4-01734 root MDT SHA256
  `368b3a1bd7b4a9977dd8b82e8d26a3885688afa535d6d31650ad077f5da5c3f1`;
  installed file identity recorded in the #354
  `wave7-fence-354-20261209-installed-firmware/live.txt` receipt
  (SHA256 `11c8d2b4859a85e6b0f5cbfd12392b829ff17749f6668c99d63709f433eb2b0a`).
  Reconstructed analysis ELF SHA256
  `f37fd67532cd5fa9af942bbe237d234815502b6d4d85a8b5f2d1569a8d548a22`.
  Do not substitute the stock067 root for this image.
- Both installed redundant QSEE slots matched
  `2d67ed3873ad692b6f0c51aefbc5bca2cca6c4bed0bd34b4e8351874e14968f8`
  and both TME slots matched
  `f4cfbf232988d8f13656f02c667b875b106fab16fefbb18278a823773c2a9a71`
  in the December 8 vendor secure-slot receipt (#354). These are NAND
  partition hashes, not guessed firmware release identifiers.
- Actual December 10 root core SHA256
  `1de0430e852076e98a96281814356682b2742f532fdfccc403e738250c5b9249`.
  Its physical load contains the exact 0x8e0-byte firmware code slice
  at root VA c0011af4..c00123d4, SHA256
  `0f246b8ab8c67504ba3716730388b4f37cff617e18eea4d7df395197dd51068b`.
  This binds the decoded record layout to the captured firmware; it does not
  transform the core into a live trace.

## Existing secure shutdown chain

The Linux remoteproc PAS stop routes through QSEE SMC 0x02000206:
dispatch table file offset 0xc29ac, veneer 0x4a65f1d0, implementation
0x4a65d5bc, root/child IDs 0xd, 0x112 and 0x212. Root state-5 teardown
0x4a65d088 sends TME service 10 command 3. QSEE propagates the actual
checked result. TME ROM dispatch slot mapping is still unavailable.

The signed TME NAND patch contains the candidate root shutdown handler
0x30413866 (pointer at 0x304129c4), calling 0x30413272 and publishing the
result. It writes 1 to 0x0194f000, polls 0x0194f004 bit 0 (bounded 2000
iterations with ROM delay(1000)), asserts Q6 BCR 0x01818000, disables
seven Q6 GCC clocks, clears halt, delays and releases BCR. The subsequent
tracked memory-control cleanup is separate. This does not retain the halt
request, and it does not read the AXI idle register, stop all CE/UMAC
engines or poll PCIe/WCSS fabric flush. It is not a proof of the runtime ROM
dispatch path.

The #354 physical receipt
`wave7-fence-354-20261208-tme-q6-cycle/cycle.txt` (SHA256
`02563e5780ba752fcaaf7def4fb90c1cfee1a12426203eb0dfe24dd1dae54a2c`)
independently corroborates the seven Q6 clock transitions, while
Q6_AXIS, WCSS_ECAHB and the sampled WCSS/PCIe/CE controls remained on or
unchanged. This is stronger evidence of Q6 stop than the PAS response
alone; it still excludes neither remaining DMA nor outstanding writes.

Exact WBE1.4 root WCSS QDI dispatcher c0025b38, table c009103c:
method 0x105 calls c0025d58 -> c0026080 -> c0025f40. The sequence clears
the WCSS master/slave bridge reset requests, polls both acknowledgements
zero, then sets the requests one again (c002606c) and reinitializes.
Method 0x106 is a no-op (c002624c). SMP2P shutdown sends the checked
service-10 command-3 transaction; the root implementation is not an
independent held fence.

AP read of 0x01945018 previously caused a fatal external abort and reboot.
The installed QSEE IO handlers 0x4a62dc84/0x4a62dc18 allow exactly the six
32-bit addresses in table 0x4a6b1640; bridge/PCIe registers are not included.
Do not attempt direct AP bridge accesses or invent a secure-call ABI.

## WBE1.4 PCIe controller and fatal recovery

The actual root's pcie_host dispatcher c00127fc uses the jump table
c008fdac (six selectors, not the four in stock067):

| Method | Dispatch | Operation |
| --- | --- | --- |
| 0x100 | c0012828 | initialize via c0010f40 |
| 0x101 | c0012878 | base lookup via c0011254 |
| 0x102 | c0012890 | metadata store via c0011284 |
| 0x103 | c001289c | board byte lookup via c00111b0 |
| 0x104 | c00128b8 | board byte lookup via c00115fc; selector record +5, recovery policy |
| 0x105 | c00128d4 | board byte lookup via c0011100 |

None of these six identified methods implements a held isolation-and-drain
operation. This does not assert that every other firmware service has been
exhausted.

Port 1 descriptor c00a98e8 points to region table c00a9848 with 32-byte
entries. The physical / root virtual / extent triples are:

| Region | Physical | Root VA | Extent |
| --- | --- | --- | --- |
| DBI and aperture | 0x18000000 | 0x18000000 | 0x04000000 |
| Root PARF | 0x00088000 | 0xa0088000 | 0x00008000 |
| TCSR | 0x01900000 | 0xa1900000 | 0x00100000 |
| Other | 0x088e5000 | 0x00000000 | 0x00002000 |

The selected port-1 initialization variant (descriptor +0x38, table
c008ddd0) has 21 records, terminating with opcode 8. Region 1, offset
0x1a8 uses masked update 0x3f <- 0x1e; the stock DTS also specifies
axi-halt-val 0x1e. This is a configuration threshold, not a drain
acknowledgement. Region 0, offset 4 sets memory-space and bus-master
enable bits 1 and 2. The table contains neither an offset-0x230
root flush poll nor an offset-0x1b0 flush-mode clear.

New WBE1.4 fatal callback c0011d90 (registration c0012194..c00121a4)
iterates three port records, base c0153c38, stride 0xc8. It samples DBI
+0x80 and root PARF +0x1b0 and checks PARF +0x24 bit 30. On link loss
it calls c0011af4 to save register blocks; conditional recovery calls
c0011e30, reinitializes the board GPIO/clock/register tables, sets LTSSM
bit 8 (c0011e94..c0011eac), waits for link up and restores windows.
After successful recovery c0011c18 captures 18 remote aperture registers.

**Address-space distinction:** c0011d78..c0011d84 reads aperture
+0x3e08230 and saves record +0xbc. The physical address on port 1 is
0x1be08230, NOT root PARF +0x230 (physical 0x00088230). Do not use this
endpoint snapshot as a root posted-write flush witness. The root
PARF+0x230 bit-8 flush completion and LTSSM bit-10/11 handling in
upstream Linux commit 4d88cb82a6d9fcd3815511fbf6df0fb77d9211da are a
useful reference, but not proof that the actual WBE1.4 callback performs
that sequence. The callback actively brings the link back up.

### Captured record

In the December 10 core, port 1 VA c0153d00 (physical 4ab53d00) has
descriptor c00a98e8, cached DBI+0x80 at +0x60 and +0x64 both 30130008
(Gen3 x1, data link active in the cached observations), root PARF+0x1b0
at +0x74 = 00000111. Snapshot pointer +0x6c and remote status +0xbc are
zero. Port 0 and 2 records are empty. This capture has no demonstrated
link-loss/flush receipt, and the zero fields are not proof of no DMA.

## Linux reboot and exact QSEE PSCI implementation

Prepared target Linux 6.18.64 config has ARM_PSCI_FW and QCOM_WDT;
GPIO/restart/MSM/QCOM_PON/regulator/syscon reset drivers are disabled.
In drivers/firmware/psci/psci.c, priority-129 restart handler selects
PSCI SYSTEM_RESET2 only for warm/soft reboot modes and if supported;
otherwise SYSTEM_RESET. Power-off calls SYSTEM_OFF. Watchdog restart
sets a 128 ms bite and waits 150 ms, not a completion predicate.
The archived stock DT uses arm,psci-1.0 and SMC.

Exact QSEE dispatch, identified by addresses:
0x4a6755c4 validates the function ID, then indexes the byte table at
0x4a6b90e8 relative to 0x4a675614. Function 8 (SYSTEM_OFF) selects
0x4a675660 -> 0x4a675c58; function 9 (SYSTEM_RESET) selects
0x4a675668 -> 0x4a675c80. Function 0x12 (SYSTEM_RESET2) selects
the unsupported return at 0x4a675628. Its feature check likewise
selects the error return. Therefore requesting Linux cold reboot is
not evidence that a different whole-board reset transaction was selected.

SYSTEM_OFF 0x4a675c58 writes 0x00600030 to 0x01814000, calls
0x4a606a6c, then 0x4a68c00c (write zero to 0x004ab000), then loops.
SYSTEM_RESET is policy-dependent:

- 0x4a675c94 calls 0x4a6631e4, which writes 0x00100005 to
  0x0b110004, zero to 0x0b1d1108/0x0b1d110c and 0x0b11000c.
- 0x4a675dd0 is a veneer to SRAM 0x08603414, reading bit 11 of
  0x0193d100; reset code changes that flag or the recorded reason.
  0x4a62f590 is a reset-reason writer to IMEM 0x086007a4, not a
  hardware fence. The QSEE control flow also depends on runtime
  policy state and the TCSR bit-6/7 flags.
- At 0x4a675d10 the policy byte can select the path that writes
  0x00600030 to 0x01814000, then either calls 0x4a68c00c to
  drop 0x004ab000 or sets TCSR bit 7 and enters the SRAM reset
  routine via 0x4a662cb0 -> 0x0860345c -> 0x08603488.
- The latter writes 2 to 0x01815008, 0x00020100 to 0x01814000,
  conditionally waits (bounded) for 0x01938008 bit 2, then calls
  0x0860342c. That helper updates 0x02010000 (clear bits 9/10,
  set bit 0) and waits for bit 31. It then reads and writes zero
  to 0x004ab000, executes DSB SY and loops. No assertion is made
  here about undocumented reset/status bits or which domains the
  bit-31 acknowledgement covers.
- Another branch masks fields of 0x01814000, writes 0x40 to
  0x0193d100 and enters the SYSTEM_OFF handler.

The 0x004ab000 terminal register is consistent with Qualcomm PS_HOLD
power/reset control; corroborating IPQ6018 DTS describes the same
physical range for restart/poweroff, not proof of IPQ5332 board wiring.
The reset-policy and acknowledgement semantics are not yet independently
qualified against an IPQ5332 register specification and live trace.
Neither CPU cache barriers nor the terminal write establish QCN6432
PERST assertion, supply loss, or completion of all posted fabric writes.

The actual stock Wave7 DTS defines PCIe port 1 at 0x18000000 with
active-low perst-gpio GPIO47, disabled as a Linux PCIe controller.
The prepared target board DTS confirms root boot-args
<0x01 0x04 0x03 0x01 0x2f 0x02> and identifies QCN6432 as UserPD2.
The root firmware is the normal owner of that port. No qualified
Linux-accessible companion rail control or independent board reset
coverage is established by these DT descriptions.

## Practical qualification

For runtime fence #354, independently establish powered producer stops,
then fresh held isolation and completion on the actual owner of both
fabric sides. Capture the root PARF flush/status and LTSSM through a
qualified owner if one is recovered; an endpoint diagnostic register,
clock-disable observation or a static code path is not a replacement.
No unsupported AP raw access or speculative SCM operation is needed to
reach this conclusion.

For #404 initial diagnostic boot, coordinate the existing platform and
packaging owners. Verify board power loss independently (including the
companion and DDR supply domains, no alternative backfeed, sufficient
discharge), or obtain an equally strong hardware reset-domain contract.
Capture the power/reset sequence before the next image starts using RAM.
A UART banner, new boot ID, outage duration, PSU command response or
ordinary Linux reboot is insufficient alone. If using a physical cold
power cycle, the operator/hardware instrumentation is the independent
witness; do not generate one from a software-only success receipt.
Until such a witness, retain the native owners and do not enter a new
kernel on the assumption that warm reboot will stop the old DMA.

## Reproduction

Run the offline decoder (uses uv, no build outputs):

    scripts/reference/wave7-fabric-contract.sh root /path/to/q6_fw0.mdt
    scripts/reference/wave7-fabric-contract.sh qsee /path/to/qsee-nand.bin
    scripts/reference/wave7-fabric-contract.sh core /path/to/root-core.elf

Root mode requires the exact adjacent .bNN split files and verifies the
complete reconstructed ELF. Core mode binds the observed code slice
before decoding records. QSEE mode verifies the full NAND hash before
resolving dispatch and veneers. All modes only read files and report
observations; none produces a fence witness.

Original evidence is retained on Acer in
/home/jan/analysis/wave7-root-pcie-354-20261210/ and
/home/jan/analysis/wave7-dma-fence-354-20261207/; the core and its decoded
record are on Asus, in /home/jan/firmware/wave7/captures/q6-devcore/ and
/home/jan/analysis/wave7-root-pcie-354-20261210/. The #354 physical
receipts are under its existing qualification directory. The firmware and
core binaries are deliberately not committed to Git.

All three decoder modes passed on the actual inputs on Acer (root and QSEE)
and Asus (core), 2026-12-10 13:14 Warsaw. ShellCheck and diff whitespace
checks passed; all three modes rejected an empty input.
