# Wave7 boot-bound HTC/WMI advertisement receipts

## Purpose

Record accepted original HTC/WMI startup deliveries during physical native
bring-up. The second cold boot reached the root and both UserPDs but
reported a first HTC request timeout without recording the preceding
accepted Ready/Connect transitions. This instrumentation is independent of
the QRTR waitqueue and IPQ5332 CE interrupt-gate corrections.

## Collection

Preserve the complete kernel log for the physical run, including the OS
boot ID, driver revision, image and firmware hashes from the smoke harness.
Use the existing ordered HTC delivery worker; no second receiver, cursor,
transport lock acquisition or synthetic completion is introduced.

The ordered delivery worker writes a boot-local non-repeating serial for
each accepted startup event. Every `WR_BOOT1` line starts with its record
kind followed by the decimal device, generation and event serial.

| Kind | Remaining fields |
| --- | --- |
| `ready` | none (accepted HTC Ready, not WMI Ready) |
| `connected` | endpoint, service ID |
| `wmi` | endpoint, WMI ID, original upper header byte, message length |
| `bitmap` | record ordinal, TLV tag, service base, value length, byte offset, `bytes=[...]` |
| `end` | number of bitmap records in this WMI event (including zero) |
| `error` | evidence fault; reject capture |

All identity and count fields are decimal. Bitmap bytes are lowercase
two-digit hex in chunks of at most 64 bytes. An empty value has one
explicit empty chunk. Other devices may interleave lines, but all records
for one device/generation retain their original order. Serial allocation
starts at one (HTC Ready); the WMI header, all chunks and end marker share
one serial. This detects a lost whole event before a later witness, and a
lost whole bitmap even when later event serials are contiguous.

## Offline replay

Use the single complete kernel log captured for one sealed OS boot, not
concatenated dmesg and logread copies. Run the existing native crate's
hosted example through the managed compiler configuration:

```sh
cargo run --locked -p wireless-ath12k --example boot_advertisement_replay -- /path/to/kernel.log
```

The example requires the first HTC Ready, consecutive serials, original
primary WMI binding, valid event order, exact TLV count and contiguous
canonical chunk extents. It verifies every witnessed metadata field against
the original shared decoder, which alone interprets the service bits.
It rejects duplicate chunks (including empty ones), lost records, mixed
identities, out-of-order discovery, unsealed final events and evidence errors.

The output separates the service set at accepted Unified Ready from
advertisements received later in the same epoch. A complete prefix that
ends before Unified Ready is marked incomplete, never an initialized
radio. The parser cannot prove external source authenticity, the presence
of a wholly absent device, or absence of events beyond the last seal.
Compare every expected device/boot generation against the physical smoke
receipts; bind the input to the original OS boot, driver and firmware
hashes. The kernel receipt attests accepted delivery, not all original
non-bitmap TLVs or hardware state. No missing or incomplete capture can
prove firmware capability absence.

## Interpretation

The capability decoder and witness visitor share the same record selection
and validation. Original bytes outside interpreted prefixes are retained,
but must not be interpreted as capability bits.

- Base SERVICE_READY: first ARRAY_U32 (tag 16), first 128 value bytes;
  service n occupies bit n%4 of little-endian word n/4. The other bits
  in each word and subsequent arrays are not base service advertisements.
  Calibration service 122 is word 30 bit 2.
- SERVICE_AVAILABLE fixed segment: tag 559, first four bytes are the
  little-endian service offset, next four words contain 128 contiguous
  bits. For offset 128, service 162 is word 1 bit 2 and service 249 is
  word 3 bit 25 (zero-based word indices exclude the offset).
- SERVICE_AVAILABLE ARRAY_U32 extension: service offset 256; complete
  little-endian words, 32 service bits per word. Bits beyond the supported
  domain do not enter the driver's normalized map.

Service advertisements are accumulated transactionally by the decoder.
The visitor can expose early records before rejecting a malformed later
record; its diagnostic use here is restricted to already accepted events.
In particular, #408 (calibration), #423 (spatial reuse), and #311 (physical
baseline) still need actual boot-bound physical evidence.

## Integration

Initial witness implementation was prepared against d51cc1e6, then
incorporated into production-diagnostics f2cc4f2e. The sequenced receipt
and offline replay follow-up uses that exact base. It remains independent
of the already scheduled corrected third cold-boot image; do not invalidate
or restart that build merely to add observability.
