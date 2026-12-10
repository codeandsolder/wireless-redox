# PPE direct switching: native integration checkpoint

## Ownership implemented

The PPE instance owns one dedicated original cookie pool, the caller-allocated
VP inventory and its original hardware backend. The backend names the exact
conversion layout and pool index and acquires completions from the dedicated
PPE WBM release ring only. A mismatched boot/range or occupied/reset-retired
pool is rejected without consuming inputs. Clean restart preserves allocation
serials; WLAN reset drainage retires the pool. Terminal claim transfers a
non-cloneable cleanup owner; the port remains reserved until the host cleanup
receipt is joined. Global hardware fencing likewise does not release pending
packet owners. See commits 57d6fd72 and 7ec4659e, and the ten focused tests.

## Original EDMA owner

Read-only disassembly of Wave 7 stock 0.6.7 modules (Acer stock rootfs
`Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/`):

* qca-nss-dp.ko SHA-256 84208acd9cd39710cc0797bd1713b1f58ed02514652093f53616412b6c1ecb3e.
* qca-nss-ppe-ds.ko SHA-256 a5af50a69bed780568cb37f19dbc8274da81e3a38a09301c3de9b933024c30b0.
* qca-nss-ppe-vp.ko SHA-256 1a56f4400aba52b86158fb844c6fe95b319de069a4c6ae3898dd0e6eae8a8e78.

The DS wrapper obtains `nss_dp_ppeds_get_ops` from qca-nss-dp.
The wrapper at 0x1070 calls 0x1f60, returning the relocated .data ops
table at 0x708. Its slot offsets and function addresses are:

| Slot | Function | Address |
| --- | --- | --- |
| 0x00 | alloc | 0xc8e0 |
| 0x04 | register | 0xcbfc |
| 0x08 | start | 0xc60c |
| 0x0c | refill | 0xdda0 |
| 0x10 | stop | 0xd770 |
| 0x14 | free | 0xcac0 |
| 0x18 | get_ppe_queues | 0xc15c |
| 0x1c | set_rx_cons | 0xc43c |
| 0x20 | set_tx_prod | 0xc348 |
| 0x24 | get_tx_cons | 0xc0d4 |
| 0x28 | get_rx_prod | 0xc0a4 |
| 0x2c | get_rxfill_cons | 0xc100 |
| 0x30 | set_rxfill_prod | 0xc130 |
| 0x34 | enable_rx_reap_intr | 0xc05c |
| 0x38 | service_status_update | 0xdb24 |

Registration allocates two additional DMA rings (calls 0xcccc/0xcd28),
requests three IRQs (0xce04/0xce9c/0xcf30), installs NAPI paths
(0xce40/0xcedc/0xcf6c), and maps PPE queues (0xd544).
The DS wrapper cancels its polling timer before invoking EDMA stop
(0xc98/0xde0 before 0xcac/0xe2c).

Stock EDMA stop 0xd770..0xda80 closes TXDESC enable at relative
0x1010 + id*0x1000 and reads back; clears RXDESC enable at 0x39018,
sets disable request bit 0 at 0x39020, polls 0x39024 nonzero;
clears RXFILL enable at 0x2901c, sets disable request bit 0 at
0x29020, polls 0x29024 nonzero. RX and refill interrupt masks at
0x99004 and 0x31004 respectively are cleared, with conditional
synchronize_irq/napi_disable calls. All listed registers are relative
to the EDMA register base and ring index stride; native ppe_regs.h
places EDMA at 0xb00000 relative to qcom_ppe regmap. Stock's polling
and delay sequence is evidence of its shutdown procedure, not proof
of a complete fabric fence. Native implementation must use bounded,
configurable waits and join all relevant callback/IRQ/NAPI paths.
A WLAN-only shutdown or one register acknowledgement cannot authorize
release of shared allocations.

## Native integration boundary

OpenWrt commit b19209b5b216a538c148bc3f1275dd8ae27f6334 adds
`edma_ds.c/.h` and resource admission, via patches 0503 and 0504.
Verified in the package worker's pinned tree 229c913dd9. The Wave 7
DTS describes two `qcom,ppeds-map` nodes:
`<1 1 1 1 32 8>, <2 2 2 2 40 8>` (RXFILL, TXCMPL, RXDESC,
TXDESC, first queue, count). Native EDMA validates disjoint rings,
queues and named level-high IRQs (rxfill, txcmpl, rxdesc). TXDESC has
no dedicated IRQ. Resources are intentionally inactive; the native
owner does not export a consumer registration/start/stop interface.
These tuples do not qualify assignment of a specific node to either
physical WLAN device, or WLAN direct-switch MSI routing.

The next cross-repository implementation must extend the existing
native EDMA owner, not create a second register or DMA owner:

1. Provide exclusive node leases and original EDMA DMA device access;
   validate physical WLAN identity, firmware and interrupt routing.
2. Register and retain both shared DMA mappings plus EDMA-owned refill
   and completion resources; report original initial indices. Implement
   ordered producer/consumer exchange, refill and completion callbacks.
3. Close ingress and steering, stop both engines, join interrupts,
   deferred callbacks and packet cleanup; retain partial initialization
   on uncertainty. Qualify actual fabric exclusion and reset behavior.
4. Allocate/release VP and search resources with Linux bridge, VLAN,
   firewall, controlled-port and crypto admission. Route transitions
   must coordinate peer migration and ordinary-path recovery.

The WLAN group layout also requires a dedicated PPE TX cookie range
*before* immutable PPT/SPT publication. Current cookie_hw.rs reserves
four ordinary TX pools (64 pages each by default, 32 in low-memory
mode); group RX ranges follow the maximum TX prefix. spt.rs prepares
the immutable group, and packets.rs allocates those four TCL pools.
Do not reuse an ordinary TCL pool or append a new range after INIT.
This change needs coordinated group-layout and frontend ownership
with the active baseline workers. No physical forwarding was enabled
or hardware state changed by this checkpoint.
