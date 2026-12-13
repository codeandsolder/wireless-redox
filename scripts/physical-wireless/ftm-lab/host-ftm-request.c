// SPDX-License-Identifier: GPL-2.0-only
/* Stock nl80211 public-action positive/negative control, dedicated lab BSSID only. */
#include <errno.h>
#include <inttypes.h>
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/attr.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <netlink/netlink.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const uint8_t peer[6] = {0x08,0x5b,0xd6,0x35,0x2e,0x2e};
static const uint8_t local[6] = {0x28,0x2e,0x89,0xbb,0xb9,0x8a};
/* Exact successful captured request body: ap-test-AlUSZd/air.pcap. */
static const uint8_t body[] = {4,32,1,206,9,0,0xb0,0x64,0x8e,0x27,0x44,0x24,0,0};
struct observed {
    uint64_t cookie, status_cookie;
    bool reply, status, ack, netlink_ack;
    int error;
};
static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (uint64_t)ts.tv_sec * 1000000000 + (uint64_t)ts.tv_nsec;
}
static int got_ack(struct nl_msg *msg, void *arg)
{
    (void)msg;
    ((struct observed *)arg)->netlink_ack = true;
    return NL_OK;
}
static int got_error(struct sockaddr_nl *addr, struct nlmsgerr *err, void *arg)
{
    (void)addr;
    ((struct observed *)arg)->error = err->error;
    return NL_STOP;
}
static int got_message(struct nl_msg *msg, void *arg)
{
    struct observed *o = arg;
    struct genlmsghdr *g = nlmsg_data(nlmsg_hdr(msg));
    struct nlattr *attrs[NL80211_ATTR_MAX + 1];
    if (nla_parse(attrs, NL80211_ATTR_MAX, genlmsg_attrdata(g,0),
                  genlmsg_attrlen(g,0), NULL) < 0 ||
        !attrs[NL80211_ATTR_COOKIE] || nla_len(attrs[NL80211_ATTR_COOKIE]) != 8)
        return NL_SKIP;
    uint64_t cookie = nla_get_u64(attrs[NL80211_ATTR_COOKIE]);
    if (g->cmd == NL80211_CMD_FRAME) {
        o->cookie = cookie;
        o->reply = true;
    } else if (g->cmd == NL80211_CMD_FRAME_TX_STATUS && attrs[NL80211_ATTR_FRAME]) {
        const uint8_t *f = nla_data(attrs[NL80211_ATTR_FRAME]);
        if (nla_len(attrs[NL80211_ATTR_FRAME]) != 24 + sizeof(body) ||
            memcmp(f + 4, peer, 6) || memcmp(f + 10, local, 6) ||
            memcmp(f + 16, peer, 6) || memcmp(f + 24, body, sizeof(body)))
            return NL_SKIP;
        o->status_cookie = cookie;
        o->status = true;
        o->ack = !!attrs[NL80211_ATTR_ACK];
    }
    return NL_OK;
}
int main(void)
{
    unsigned int ifindex = if_nametoindex("wlp2s0");
    struct ifreq ifr = {.ifr_name = "wlp2s0"};
    int fd = socket(AF_INET, SOCK_DGRAM, 0), rc = 1;
    struct nl_sock *sk = NULL;
    struct nl_msg *msg = NULL;
    struct observed o = {0};
    uint8_t frame[24 + sizeof(body)] = {0xd0,0};
    if (!ifindex || fd < 0 || ioctl(fd,SIOCGIFHWADDR,&ifr) ||
        memcmp(ifr.ifr_hwaddr.sa_data,local,6)) {
        fprintf(stderr,"original associated lab interface/MAC not present\n");
        goto out;
    }
    memcpy(frame+4,peer,6); memcpy(frame+10,local,6); memcpy(frame+16,peer,6);
    memcpy(frame+24,body,sizeof(body));
    sk = nl_socket_alloc();
    if (!sk || genl_connect(sk) < 0) goto out;
    int family = genl_ctrl_resolve(sk,"nl80211");
    if (family < 0) goto out;
    nl_socket_disable_seq_check(sk);
    nl_socket_modify_cb(sk, NL_CB_VALID, NL_CB_CUSTOM, got_message, &o);
    nl_socket_modify_cb(sk, NL_CB_ACK, NL_CB_CUSTOM, got_ack, &o);
    nl_socket_modify_err_cb(sk, NL_CB_CUSTOM, got_error, &o);
    if (nl_socket_set_nonblocking(sk) < 0) goto out;
    msg = nlmsg_alloc();
    if (!msg || !genlmsg_put(msg,NL_AUTO_PORT,NL_AUTO_SEQ,family,0,
                             NLM_F_REQUEST|NLM_F_ACK,NL80211_CMD_FRAME,0) ||
        nla_put_u32(msg,NL80211_ATTR_IFINDEX,ifindex) < 0 ||
        nla_put_u32(msg,NL80211_ATTR_WIPHY_FREQ,2437) < 0 ||
        nla_put_u32(msg,NL80211_ATTR_DURATION,100) < 0 ||
        nla_put(msg,NL80211_ATTR_FRAME,sizeof(frame),frame) < 0) goto out;
    uint64_t start = now_ns();
    printf("host_send_ns=%" PRIu64 "\n",start); fflush(stdout);
    int sent = nl_send_auto(sk,msg);
    if (sent < 0) { fprintf(stderr,"nl_send_auto: %s\n",nl_geterror(sent)); goto out; }
    struct pollfd pollfd = {.fd=nl_socket_get_fd(sk),.events=POLLIN};
    while (!o.error && now_ns()-start < 2000000000 &&
           !(o.reply && o.status && o.status_cookie==o.cookie && o.netlink_ack)) {
        int n=poll(&pollfd,1,50);
        if(n<0 && errno!=EINTR) break;
        if(n>0) nl_recvmsgs_default(sk);
    }
    printf("host_done_ns=%" PRIu64 " reply=%d netlink_ack=%d cookie=%" PRIu64
           " tx_status=%d status_cookie=%" PRIu64 " ack=%d error=%d\n",
           now_ns(),o.reply,o.netlink_ack,o.cookie,o.status,o.status_cookie,o.ack,o.error);
    rc = o.reply && o.netlink_ack && o.status && o.status_cookie == o.cookie && o.ack && !o.error ? 0 : 2;
out:
    if(msg) nlmsg_free(msg);
    if(sk) nl_socket_free(sk);
    if(fd>=0) close(fd);
    return rc;
}
