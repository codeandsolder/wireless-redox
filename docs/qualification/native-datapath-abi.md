# Native datapath ABI boundary (#395)

The SPT, page-pool, RX skb, monitor delivery, NAPI, streaming TX and GSO
helpers in kernel/probe/probe_helper.c are the shared production ABI.
They do not require legacy cfg80211 or mac80211. The sole legacy layout
diagnostic (sizeof(struct ieee80211_tx_info), skb control buffer size)
belongs to kernel/probe/wiphy_helper.c, which is already linked only by
the legacy diagnostic probe. No actual datapath functions were copied
or changed.

The original helper path remains usable in both Kbuild contexts without
source duplication. The concrete production composite must include
probe_helper.o, directly compiling this same source as it does the
other original ABI helpers. The #355 worker owns both Kbuilds and has
been notified; #272 owns actual OpenWrt package qualification.

Actual Asus qualification: the original ARM64 target kernel 6.18.64
has CONFIG_RUST=y, CONFIG_PAGE_POOL=y, and no CONFIG_CFG80211 or
CONFIG_MAC80211. Both C objects compile against its exact Kbuild.
The native datapath object defines 28 wireless_redox ABI functions,
including all 19 missing imports in the actual #272 package modpost
receipt. All of its 34 undefined imports are exported by the target
Module.symvers; none require a legacy wireless module. The legacy
wiphy object defines wireless_redox_probe_layout and the native object
does not. This establishes the source and symbol boundary, not a
complete native module entry, physical fence or on-air qualification.
