// SPDX-License-Identifier: GPL-2.0-only
// Raw PCIe RX witness; no read beyond the original handler extent.
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define MAX_PACKET 16383
struct packet {
    __u32 len;
    __u32 cpu;
    __u64 host_ns;
    __u8 data[MAX_PACKET];
};
// Same collector ABI as the original HMLO ring-buffer witness.
struct counters {
    __u64 seen, emitted, payload_bytes, invalid, read_errors, output_errors;
};
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct packet);
} scratch SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct counters);
} counts SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} packets SEC(".maps");

SEC("kprobe/mt7925_rx_check")
int capture(struct pt_regs *ctx)
{
    __u32 zero = 0, header = 0;
    struct counters *c = bpf_map_lookup_elem(&counts, &zero);
    struct packet *p = bpf_map_lookup_elem(&scratch, &zero);
    if (!c || !p)
        return 0;
    void *data = (void *)PT_REGS_PARM2(ctx);
    __u32 len = (__u32)PT_REGS_PARM3(ctx);
    if (!data || len < sizeof(header)) {
        c->invalid++;
        return 0;
    }
    if (bpf_probe_read_kernel(&header, sizeof(header), data)) {
        c->read_errors++;
        return 0;
    }
    __u32 kind = header >> 27;
    if ((kind != 0 && kind != 6) ||
        ((header >> 16) & 0x380f) == 0x3801)
        return 0;
    c->seen++;
    if (len < 8 || len > MAX_PACKET) {
        c->invalid++;
        return 0;
    }
    p->len = len;
    p->cpu = bpf_get_smp_processor_id();
    p->host_ns = bpf_ktime_get_ns();
    if (bpf_probe_read_kernel(p->data, len, data)) {
        c->read_errors++;
        return 0;
    }
    if (bpf_ringbuf_output(&packets, p, 16 + (len & MAX_PACKET), 0)) {
        c->output_errors++;
        return 0;
    }
    c->emitted++;
    c->payload_bytes += len;
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
