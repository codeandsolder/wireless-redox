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

- `Wave7 HTC ready`: accepted HTC Ready, not WMI Ready.
- `Wave7 HTC connected`: accepted Connect response, with endpoint and
  service ID.
- `Wave7 WMI startup`: accepted startup delivery, endpoint, WMI ID, original
  upper header byte and message length.
- `Wave7 WMI bitmap`: complete original capability TLV value in chunks
  of up to 64 bytes. Fields include device/generation, endpoint, event ID,
  record ordinal, TLV tag, service base, value length and byte offset.
  The empty-value case is explicitly logged.

Reassemble each record in increasing byte-offset order and require exactly
the advertised length, with no gaps, overlap, repeated offsets or inconsistent
metadata. Associate records with the immediately preceding matching startup
event on the same device/generation and endpoint. Separate OS boots and
firmware epochs. The driver reports received advertisements, not confirmation
that an advertised command is implemented or a hardware operation applied.
A missing log or incomplete capture is not proof of absence.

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

This delta is prepared against d51cc1e6, independently of the already
scheduled corrected third cold-boot image. Reconcile it into the next
appropriate integration revision; do not invalidate or restart that
image build merely to add observability.
