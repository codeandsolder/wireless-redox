# wireless-redox

Native Rust Linux wireless stack. Initial hardware: Acer Wave 7
(IPQ5332 and hybrid QCN6432); target Linux 6.18 with OpenWrt wireless
backports 7.2 as source and ABI reference.

The final ownership boundary is **generic netlink and the Linux networking,
memory and device core**, not the existing C mac80211/ath12k interface.
We intend to replace cfg80211/nl80211, mac80211 and ath12k together without
permanent C compatibility layers. External Linux userspace ABI remains
compatible. Generic kernel abstractions belong upstream where practical.

Current implementation: allocation-free no_std IEEE 802.11 fixed headers,
address roles, sequence numbers, information elements, channel mapping,
QoS and Block Ack action/BAR codecs; owned MAC receive reorder windows,
including split A-MSDUs, BAR advancement, timeouts and firmware filtering;
receive Block Ack negotiation and inactivity timers; fully validated borrowed
MSDU/A-MSDU and mesh control decoding, interface/address admission, and
Ethernet decapsulation; native Qualcomm HTC framing, endpoint and credit
ownership, WMI TLV framing and service capability maps; HTT version negotiation,
checked ring setup and peer mapping events; native SRNG cursor ownership,
REO pending status slots and allocation retirement with actual REO descriptors;
WBM terminal completion decoding, checked cookie conversion and batched TX owner
transfer; checked TCL, scatter/gather and TSO descriptor construction.
The [Wave 7 cold-boot AP](docs/qualification/wave7-native-20mhz.md)
has carried encrypted TCP in both directions on the integrated 2.4 GHz
radio. This is an opt-in diagnostic configuration. Production lifecycle
and performance qualification remain in progress.

The x86-64 Wyse target pairs a MediaTek MT7925 PCIe station with the
Wave AP. The native module supports passive scanning without an installation
record. The experimental [stock client profile](docs/qualification/wyse-board-policy.md#stock-client-profile)
selects userspace SAE on one primary per binding. Channel 1 uses HE20.
Channel 36 has separate HE20 and HE80 profiles. Each power table is
specific to the installed card, firmware, channel and bandwidth.

See [architecture](docs/architecture.md) and [reference](docs/reference.md).
Host tests use Cargo. Target modules use the kernel's Kbuild and exact
Rust toolchain. All protocol crates must compile without std or external
dependencies where practical. Do not copy packet data to cross subsystem APIs.

GPL-2.0-only.
