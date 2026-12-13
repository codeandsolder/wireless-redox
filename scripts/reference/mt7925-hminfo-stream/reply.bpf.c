// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#define MAX_PACKET 4095
#define CHIP_CONFIG 0x2000e
struct sk_buff {
    unsigned int len;
    unsigned int data_len;
    unsigned char *data;
} __attribute__((preserve_access_index));
struct packet {
    __u64 ns;
    __u32 kind, seq, len, reserved;
    __u8 data[MAX_PACKET];
};
struct stats {
    __u64 seen, emitted, payload_bytes, invalid, read_errors, output_errors;
};
struct fill {
    struct sk_buff *skb;
    int *seq;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, struct fill);
} fills SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct packet);
} scratch SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 3);
    __type(key, __u32);
    __type(value, struct stats);
} counts SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024);
} packets SEC(".maps");

static __always_inline int record(struct sk_buff *skb, __u32 kind,
                                  __u32 seq, int eid_filter)
{
    __u32 zero=0, len=0, nonlin=0;
    unsigned char *data=0;
    __u8 eid=0;
    struct stats *c=bpf_map_lookup_elem(&counts,&kind);
    struct packet *p=bpf_map_lookup_elem(&scratch,&zero);
    if (!c || !p) return 0;
    if (!skb || bpf_core_read(&len,sizeof(len),&skb->len) ||
        bpf_core_read(&nonlin,sizeof(nonlin),&skb->data_len) ||
        bpf_core_read(&data,sizeof(data),&skb->data)) {
        c->read_errors++; return 0;
    }
    if (eid_filter) {
        if (!data || len<44 || len<nonlin || len-nonlin<44) {
            c->invalid++; return 0;
        }
        if (bpf_probe_read_kernel(&eid,1,data+36)) {
            c->read_errors++; return 0;
        }
        if (eid!=7) return 0;
    }
    c->seen++;
    if (!data || !len || len>MAX_PACKET || nonlin) {
        c->invalid++; return 0;
    }
    p->ns=bpf_ktime_get_ns(); p->kind=kind; p->seq=seq;
    p->len=len; p->reserved=0;
    // Keep an explicit verifier-visible bound after clang's range
    // optimization. The prior check rejects any oversized input.
    __u32 copy_len=len;
    asm volatile("" : "+r"(copy_len));
    copy_len &= MAX_PACKET;
    if (bpf_probe_read_kernel(p->data,copy_len,data)) {
        c->read_errors++; return 0;
    }
    if (bpf_ringbuf_output(&packets,p,24+copy_len,0)) {
        c->output_errors++; return 0;
    }
    c->emitted++; c->payload_bytes+=len;
    return 0;
}
SEC("kprobe/mt7925_mcu_rx_event")
int ingress(struct pt_regs *ctx) {
    return record((void *)PT_REGS_PARM2(ctx),0,0,1);
}
SEC("kprobe/mt7925_mcu_parse_response")
int parser(struct pt_regs *ctx) {
    if ((__u32)PT_REGS_PARM2(ctx)!=CHIP_CONFIG) return 0;
    return record((void *)PT_REGS_PARM3(ctx),1,(__u32)PT_REGS_PARM4(ctx),0);
}
SEC("kprobe/mt7925_mcu_fill_message")
int begin_fill(struct pt_regs *ctx) {
    if ((__u32)PT_REGS_PARM3(ctx)!=CHIP_CONFIG) return 0;
    __u64 key=bpf_get_current_pid_tgid();
    struct fill f={(void *)PT_REGS_PARM2(ctx),(void *)PT_REGS_PARM4(ctx)};
    __u32 kind=2;
    struct stats *c=bpf_map_lookup_elem(&counts,&kind);
    if (bpf_map_update_elem(&fills,&key,&f,BPF_NOEXIST) && c)
        c->output_errors++;
    return 0;
}
SEC("kretprobe/mt7925_mcu_fill_message")
int end_fill(struct pt_regs *ctx) {
    __u64 key=bpf_get_current_pid_tgid();
    struct fill *f=bpf_map_lookup_elem(&fills,&key);
    if (!f) return 0;
    struct fill saved=*f;
    bpf_map_delete_elem(&fills,&key);
    __u32 kind=2, seq=0;
    struct stats *c=bpf_map_lookup_elem(&counts,&kind);
    if (PT_REGS_RC(ctx) || !saved.seq ||
        bpf_probe_read_kernel(&seq,sizeof(seq),saved.seq)) {
        if(c) c->read_errors++;
        return 0;
    }
    return record(saved.skb,2,seq,0);
}
char LICENSE[] SEC("license")="GPL";
