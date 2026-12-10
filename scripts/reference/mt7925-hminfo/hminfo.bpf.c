// Capture raw chip-config responses before stock mt7925 parser strips the RX header.
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_PACKET 4095
struct sk_buff {
    unsigned int len;
    unsigned int data_len;
    unsigned char *data;
} __attribute__((preserve_access_index));
struct packet {
    __u32 len;
    __u32 expected_seq;
    __u8 data[MAX_PACKET];
};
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
SEC("kprobe/mt7925_mcu_parse_response")
int capture(struct pt_regs *ctx)
{
    __u32 zero = 0;
    struct counters *c = bpf_map_lookup_elem(&counts, &zero);
    struct packet *p = bpf_map_lookup_elem(&scratch, &zero);
    if (!c || !p)
        return 0;
    if ((__u32)PT_REGS_PARM2(ctx) != 0x2000e)
        return 0;
    struct sk_buff *skb = (void *)PT_REGS_PARM3(ctx);
    if (!skb)
        return 0;
    c->seen++;
    __u32 len = 0, nonlin = 0;
    unsigned char *data = 0;
    if (bpf_core_read(&len, sizeof(len), &skb->len) ||
        bpf_core_read(&nonlin, sizeof(nonlin), &skb->data_len) ||
        bpf_core_read(&data, sizeof(data), &skb->data)) {
        c->read_errors++;
        return 0;
    }
    if (len == 0 || len > MAX_PACKET || nonlin || !data) {
        c->invalid++;
        return 0;
    }
    p->len = len;
    p->expected_seq = (__u32)PT_REGS_PARM4(ctx);
    if (bpf_probe_read_kernel(p->data, len, data)) {
        c->read_errors++;
        return 0;
    }
    if (bpf_ringbuf_output(&packets, p, sizeof(p->len) + sizeof(p->expected_seq) + (len & MAX_PACKET), 0)) {
        c->output_errors++;
        return 0;
    }
    c->emitted++;
    c->payload_bytes += len;
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
