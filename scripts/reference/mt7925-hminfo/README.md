# Stock Wyse HMLO reference qualification

This is the exact reference probe and capture harness used for the 40
physical replies committed in the two hminfo-stock fixture directories.
It is deliberately external to the native Rust driver. No firmware RF
configuration or arbitrary diagnostic text is exposed.

The source is pinned to Wyse stock 7.4.0-rc1-2-cachyos-rc, BTF digests
in btf-sha256.txt, and the exact installed uncompressed MT7925 firmware
hashes checked by the runners. The independent stock kernel reference
source revision is CachyOS/linux d2ae21da42b61f8e31c6e66205b23881ec2340bd.
The original reference header subset is retained on Asus at
/home/jan/analysis/mt7925-ftm-20261207/reference-kernel.
The module verifies live layout using independent BTF-derived static
assertions. The BPF capture records the original expected transaction
sequence passed to the stock parser and the entire raw packet.

Copy this directory into an appropriate scratch directory on Asus.
Copy the pinned reference-kernel header subset next to module/, then
extract matching Wyse build headers into kernel-headers/ (omit vmlinux,
vmlinux.h and rust). Do not build in the source checkout.

```sh
make -C "$PWD/kernel-headers" M="$PWD/module" LLVM=1 CC='/usr/local/libexec/sccache-client clang' modules
/usr/local/libexec/sccache-client clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I/usr/include/x86_64-linux-gnu -c hminfo.bpf.c -o hminfo.bpf.o
/usr/local/libexec/sccache-client clang -O2 -Wall -Wextra -Werror -c capture.c -o capture.o
```

All hardware invocations must be within the campaign hardware-run
command with the appropriate active exclusive hardware lease: Wyse
for idle, both Wyse and Wave7 for association. The AP must already be
stock and operational, and Wyse management must remain wired. The
runner checks these preconditions on the client and restores its
temporary profile, addresses, routes and probe state. It does not
modify the AP. The associated script requires the existing lab
Wave7-MLO-Lab profile with no default routes. Use the existing
coordinator command to acquire and release leases, and run these
commands as its leased payloads:

```sh
./run.sh 0 1 2 3 4 5 6 7
./run-associated.sh mlo
./run-associated.sh single
```

Each runner emits the actual evidence directory. Split the raw capture
with uv run --no-project python split_capture.py TRIAL (idle) or
TRIAL/before and TRIAL/after (associated). This preserves the raw record
and separately extracts a length-prefixed original packet and expected
sequence. The Rust example hminfo_probe validates each returned format.
Do not infer traffic quality or producer retirement from these fields.

The exact original qualification receipts are in the qualification
directory described in docs/qualification/features/215-mt7925-live.md.
After retaining receipts, remove regenerable build outputs.
