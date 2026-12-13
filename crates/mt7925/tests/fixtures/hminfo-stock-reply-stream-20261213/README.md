# Original Wyse stock diagnostic response stream, 2026-12-13

Original unmodified BPF ring-buffer export. 48 fixed queries (six rounds
of test 0, hminfo 0, hminfo 1 0/1/2, hminfo 2/3/4), 144 records in
original chronological order, 58,944 bytes. Stock kernel
7.4.0-rc1-2-cachyos-rc, WM 20260813113118, unchanged boot and wired
management; all captured kernel BTF and firmware hashes checked.
The three capture sites are independent: successful return from
mt7925_mcu_fill_message (original encoded skb and wait_seq), entry to
mt7925_mcu_rx_event (all EID 7, no parser-command filter), and entry to
mt7925_mcu_parse_response (actual command 0x2000e and expected seq).
The driver is unmodified. No association or AP changes, three-second
pre-window and six-second post-window; no extra captured EID7, zero
invalid/read/output errors across all sites. All 15 sequence values
observed, three wraps. TX-fill return is not a DMA doorbell timestamp.

Each record is a little-endian u32 extent followed by u64 monotonic
nanoseconds, u32 kind (0=ingress, 1=parser, 2=TX fill return), u32
sequence from original caller (zero at ingress), u32 packet extent,
u32 reserved zero, and exact original packet bytes. TX 384 bytes;
RX/parser 380 bytes. Original wire bytes and capture metadata retained.
No RF traffic/metric ownership or general physical producer exclusion
inferred. The runtime HMLO estimators can retain values after disconnect.

Evidence/reproduction on Asus:
 /home/jan/analysis/mt7925-ftm-20261207/cnm-followup/hminfo-reply-stream-20261213-77049f2b
