# QCN6432 PPE direct switching: software ownership and wire contract

Issue #331 implements the independent software resource/descriptor portion of
#243. Production admission, the physical PPE/NSS backend and hardware
qualification remain the parent issue. No PPE forwarding is enabled by this
module.

## Qualified wire and resource contracts

The two direct-switch data rings have eight-byte entries, not the normal
40-bit WLAN buffer-address descriptor. Each requires matching, non-aliasing
DMA allocations in the WLAN and PPE address domains, with the entire extent
below 4 GiB. The WBM TX release ring uses the existing 32-byte layout.
All words are little endian.

| Descriptor | Word 0 | Word 1 |
| --- | --- | --- |
| REO to PPE | 32-bit buffer DMA address | Length 15:0, offset 23:16, pool 28:24, preheader 29, TSO 30, continuation 31 |
| PPE to TCL | 32-bit buffer DMA address | Length 13:0, L4/L3 checksum 14/15, reserved 23:16, port 27:24, QDISC 28, multicast 29, continuation 30, valid toggle 31 |

The stock registration supplies two shared ring bases and descriptor counts
and returns initial TCL producer and REO consumer descriptor indices.
Validate indices against the actual non-power-of-two-capable SRNG geometry
before translating them to word offsets. Descriptor consumption is not
packet completion. The backend must use the existing DMA ordering primitives
and serialize callback access with lifecycle operations.

The local TCL virtual-port table has 32 slots and the AST override search
table has eight. A VP word is external VP 7:0, selectors 9:8 and 15:10,
VDEV 23:16, search index 26:24, flags 29:27, reserved 31:30.
Selectors and flags retain their recovered wire widths rather than asserting
unqualified policy meanings. Search allocation is exclusive.

Peer routing command 0x601f, fixed TLV 0x3ea/28, contains the link MAC as
two words (high word zero extended), mode, service code, priority-valid
selector, source info and VDEV. Mode 0 disables direct switching. The
stock default-routing caller uses enabled mode 1 without RX flow tagging
and 2 with tagging. Do not generalize these mode meanings to other callers
without evidence. Encoding does not authorize submission.

## Native ownership

The owner scopes all VPs to WLAN boot, nonrepeating direct-switch instance,
and VP allocation serial. Clean resource exhaustion preserves ordinary
forwarding. Ambiguous registration, allocation, installation, disable,
release or stop faults close admission and retain ownership until a
physical fence covering both engines and deferred callbacks. A port's
local and external identifiers cannot be recycled until its drain is
confirmed and all lent TX owners retire.

TX uses the original DMA owner and shared cookie pool/directory rather
than an additional packet registry. The exact same DMA extent must be
visible to both engines, without aliasing ring memory. Publication
precedes returning the address and cookie to PPE. Only the qualified
terminal WBM path claims the owner; internal-error notifications do not
transfer it. Slot reuse requires the hardware/backend to exclude late
duplicate completions once a cookie has been recycled; no software
generation can be recovered from such a reused wire cookie. Recovery
drains the pool only after a WLAN boot-specific quiescence proof and the
PPE fence. The backend retains partially registered resources until
both producers are fenced.

## Independent evidence

* Pinned OpenWrt backports-7.2.tar.zst, SHA-256
  6ec76a4cb0988b5382b2fc5053610a56ada90b8ef6a5a4f2807cd433badb9454.
  Qualcomm ath12k/wifi7/hal_desc.h, sections 790–845, 1640–1745 and
  2645–2695: descriptor declarations and masks. hal_qcn9274.c provides
  the corresponding ring roles. These are layout evidence, not proof
  of QCN6432 platform register or interrupt routing compatibility.
* Acer Wave 7 stock 0.6.7 qca_ol.ko, SHA-256
  4e2f8a9cdd6732a01528083a1db7956be555764706551be9c8d5dd78ba00298a.
  Table extents: 0xebbf0 (32), 0xeada4 (8). VP write:
  hal_tx_set_ppe_vp_entry_6432 at 0xeb27c, register relative
  0xa44194 + 4*index. REO PPE destination configuration at 0xf0040;
  halt/status paths at 0xf0164, 0xf0aec, 0xf0d00, 0xf0f14.
  These offsets are research provenance, not permission to program
  MMIO through an unqualified backend.
* Stock wifi_3_0.ko, SHA-256
  0e91547a5b42bfc54f9a822c33345a95e6a48e71a6dcefc0b68f1713fa29a18a.
  VP packing at 0xd3f38; search allocation 0xd5b84–0xd5c64;
  AST mapping 0xd4964. Registration 0xd6a40; TCL producer callback
  0xd3fd8, TCL consumer read 0xd4120, REO consumer write 0xd4148,
  REO producer read 0xd41ac. Start 0xd6768, stop 0xd6684,
  recovery 0xd554c, attach/detach 0xd5718/0xd5f44.
  TX allocation callback 0xd4d14; completion 0xcda1c, release-source
  branch 0xcde08–0xcde48 accepts TQM and firmware. Route encoder
  0x16d58, default-routing caller 0xc87d8 (service code 12 and
  RX flow-tag selection).
* Stock qca-nss-ppe-ds.ko SHA-256
  a5af50a69bed780568cb37f19dbc8274da81e3a38a09301c3de9b933024c30b0
  and qca-nss-ppe-vp.ko SHA-256
  1a56f4400aba52b86158fb844c6fe95b319de069a4c6ae3898dd0e6eae8a8e78
  identify the stock cooperating modules.
* Inputs available under Acer's stock rootfs
  /home/jan/projects/acer-wave7-firmware/Acer_Predator_T7c/rootfs-067/lib/modules/5.4.213/
  and pinned OpenWrt archive under
  /home/jan/projects/acer-wave7-openwrt-current/dl/.

The independent golden vectors derive from the C header masks and stock
instruction packing, not a second invocation of the Rust encoder.
Focused tests cover malformed descriptors and DMA bounds, ring geometry,
registration pointers, exact VP and WMI bytes, exhaustion, injected
backend failures, stale identities, terminal ownership and dual fencing.

## Remaining physical qualification (#243)

A platform adapter must establish actual dual-device DMA mappings,
program qualified SRNG/VP/search register fields, implement ordered
producer/consumer callbacks and completion polling, and demonstrate
both-device fences on partial initialization, detach and restart.
Linux bridge/VLAN/firewall, controlled-port and crypto admission must
remain authoritative. Qualify per-flow migration and ordinary-path
recovery before advertising PPE support. No hardware parity or
production forwarding claim follows from software tests.
