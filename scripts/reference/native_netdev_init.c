// SPDX-License-Identifier: GPL-2.0-only
/* Actual native Rust production endpoint via unmodified iw/ip in an isolated
 * guest. No real RF hardware or network interface is passed to the guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <linux/genetlink.h>
#include <linux/nl80211.h>
#include <linux/rtnetlink.h>
#include <stdint.h>
#include <sys/time.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void finish(bool ok)
{
    printf("NATIVE NETDEV CLIENT %s\n", ok ? "PASS" : "FAIL");
    fflush(NULL);
    sync();
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}

static void require(bool test, const char *what)
{
    if (!test) {
        fprintf(stderr, "FAILED %s errno=%d\n", what, errno);
        finish(false);
    }
}

static bool command(char *const args[], bool success, const char *expected, const char *absent)
{
    int fd[2];
    if (pipe(fd)) return false;
    pid_t pid = fork();
    if (pid < 0) return false;
    if (!pid) {
        char *const env[] = {"PATH=/usr/bin", "LC_ALL=C", "LD_LIBRARY_PATH=/usr/lib", NULL};
        close(fd[0]);
        if (dup2(fd[1], STDOUT_FILENO) < 0 || dup2(fd[1], STDERR_FILENO) < 0) _exit(125);
        close(fd[1]);
        char path[64];
        if (snprintf(path, sizeof(path), "/usr/bin/%s", args[0]) >= (int)sizeof(path)) _exit(125);
        execve(path, args, env);
        _exit(127);
    }
    close(fd[1]);
    char output[32768];
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd[0], output + used, sizeof(output) - used - 1);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        used += (size_t)n;
        if (used == sizeof(output)-1) break;
    }
    close(fd[0]);
    output[used] = 0;
    int status;
    pid_t r;
    do { r = waitpid(pid, &status, 0); } while (r < 0 && errno == EINTR);
    printf("CLIENT");
    for (size_t i = 0; args[i]; i++) printf(" %s", args[i]);
    printf("\n%s\n", output);
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) != 125 && WEXITSTATUS(status) != 127 &&
           ((WEXITSTATUS(status) == 0) == success) &&
           (!expected || strstr(output, expected)) && (!absent || !strstr(output, absent));
}

static void contents(const char *path, const char *expected)
{
    char buf[1024];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    require(fd >= 0, path);
    ssize_t n = read(fd, buf, sizeof(buf));
    require(n >= 0 && (size_t)n == strlen(expected) && !memcmp(buf, expected, (size_t)n), path);
    require(!close(fd), "close sysfs");
}

static void absent(const char *path)
{
    struct stat st;
    require(lstat(path, &st) < 0 && errno == ENOENT, path);
}

static void same(const char *a, const char *b)
{
    struct stat left, right;
    require(!stat(a, &left) && !stat(b, &right) && left.st_dev == right.st_dev && left.st_ino == right.st_ino, a);
}

static struct ifreq named(const char *name)
{
    struct ifreq r = {0};
    snprintf(r.ifr_name, sizeof(r.ifr_name), "%s", name);
    return r;
}

static void check_address_confirmation(const char *name)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    require(fd >= 0, "address socket");
    struct ifreq req = named(name);
    require(!ioctl(fd, SIOCGIFHWADDR, &req), "read original address");
    struct sockaddr original = req.ifr_hwaddr;
    require(!ioctl(fd, SIOCSIFHWADDR, &req), "hostapd confirms original BSSID");
    req.ifr_hwaddr.sa_data[5] ^= 3;
    require(ioctl(fd, SIOCSIFHWADDR, &req) == -1 && errno == EOPNOTSUPP, "refuse changed BSSID");
    require(!ioctl(fd, SIOCGIFHWADDR, &req) &&
            !memcmp(original.sa_data, req.ifr_hwaddr.sa_data, 6), "preserve original BSSID");
    require(!close(fd), "close address socket");
}

static void check_tx_idle(const char *name)
{
    char path[128];
    const char *fields[] = {"tx_packets", "tx_bytes", "tx_dropped"};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        snprintf(path, sizeof(path), "/sys/class/net/%s/statistics/%s", name, fields[i]);
        contents(path, "0\n");
    }
}

static void check_flags(const char *name, bool up)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    require(fd >= 0, "flags socket");
    struct ifreq r = named(name);
    require(!ioctl(fd, SIOCGIFFLAGS, &r), "get flags");
    require(!!(r.ifr_flags & IFF_UP) == up, "admin flags");
    require(!(r.ifr_flags & IFF_RUNNING), "carrier remains down");
    require(!close(fd), "close flags socket");
}

/* Independent kernel multicast subscribers. No assumed family/group IDs. */
struct packet {
    _Alignas(struct nlmsghdr) unsigned char data[8192];
    int length;
};

static const struct nlattr *next_attr(const void **data, size_t *len)
{
    if (!*len) return NULL;
    require(*len >= NLA_HDRLEN, "attribute header");
    const struct nlattr *a = *data;
    require(a->nla_len >= NLA_HDRLEN && a->nla_len <= *len &&
            (size_t)NLA_ALIGN(a->nla_len) <= *len, "attribute bounds");
    *data = (const unsigned char *)*data + NLA_ALIGN(a->nla_len);
    *len -= NLA_ALIGN(a->nla_len);
    return a;
}

static const void *value(const struct nlattr *a)
{
    require(a != NULL, "attribute present");
    return (const unsigned char *)a + NLA_HDRLEN;
}

static const struct nlattr *find_attr(const void *data, size_t len, unsigned int type)
{
    const struct nlattr *a;
    while ((a = next_attr(&data, &len)))
        if ((a->nla_type & NLA_TYPE_MASK) == type) return a;
    return NULL;
}

static const struct nlattr *nested(const struct nlattr *a, unsigned int type)
{
    const void *data = value(a);
    return find_attr(data, a->nla_len - NLA_HDRLEN, type);
}

static const struct nlattr *genl_attr(const struct nlmsghdr *h, unsigned int type)
{
    require(h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN, "generic header");
    return find_attr((const unsigned char *)NLMSG_DATA(h) + GENL_HDRLEN,
                     h->nlmsg_len - NLMSG_HDRLEN - GENL_HDRLEN, type);
}

static uint64_t number(const struct nlattr *a, size_t width)
{
    require(a && a->nla_len == NLA_HDRLEN + width, "numeric attribute size");
    if (width == sizeof(uint16_t)) {
        uint16_t n;
        memcpy(&n, value(a), sizeof(n));
        return n;
    }
    if (width == sizeof(uint32_t)) {
        uint32_t n;
        memcpy(&n, value(a), sizeof(n));
        return n;
    }
    require(width == sizeof(uint64_t), "numeric width");
    uint64_t n;
    memcpy(&n, value(a), sizeof(n));
    return n;
}

static bool text_is(const struct nlattr *a, const char *name)
{
    return a && a->nla_len == NLA_HDRLEN + strlen(name) + 1 &&
           !memcmp(value(a), name, strlen(name) + 1);
}

static int listen_netlink(int protocol, uint32_t groups)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    require(fd >= 0, "netlink socket");
    struct sockaddr_nl local = {.nl_family = AF_NETLINK, .nl_groups = groups};
    require(!bind(fd, (struct sockaddr *)&local, sizeof(local)), "netlink bind");
    struct timeval timeout = {.tv_sec = 2};
    require(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), "netlink timeout");
    return fd;
}

static void receive(int fd, struct packet *p)
{
    struct sockaddr_nl source = {0};
    socklen_t len = sizeof(source);
    ssize_t n = recvfrom(fd, p->data, sizeof(p->data), 0, (struct sockaddr *)&source, &len);
    require(n > 0 && n < (ssize_t)sizeof(p->data) && len == sizeof(source) &&
            source.nl_family == AF_NETLINK && !source.nl_pid, "receive kernel netlink");
    p->length = (int)n;
}

static uint16_t subscribe_config(int fd)
{
    struct {
        struct nlmsghdr h;
        struct genlmsghdr g;
        struct nlattr a;
        char family[8];
    } request = {
        .h = {.nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN + NLA_HDRLEN + 8,
              .nlmsg_type = GENL_ID_CTRL, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1},
        .g = {.cmd = CTRL_CMD_GETFAMILY, .version = 1},
        .a = {.nla_type = CTRL_ATTR_FAMILY_NAME, .nla_len = NLA_HDRLEN + 8},
        .family = "nl80211",
    };
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    require(sendto(fd, &request, request.h.nlmsg_len, 0,
                   (struct sockaddr *)&kernel, sizeof(kernel)) == (ssize_t)request.h.nlmsg_len,
            "resolve nl80211");
    struct packet p;
    receive(fd, &p);
    struct nlmsghdr *h = (void *)p.data;
    require(NLMSG_OK(h, (unsigned int)p.length) && h->nlmsg_type == GENL_ID_CTRL &&
            h->nlmsg_seq == 1, "controller reply");
    require(text_is(genl_attr(h, CTRL_ATTR_FAMILY_NAME), "nl80211"), "family identity");
    uint16_t family = (uint16_t)number(genl_attr(h, CTRL_ATTR_FAMILY_ID), sizeof(uint16_t));
    const struct nlattr *groups = genl_attr(h, CTRL_ATTR_MCAST_GROUPS);
    const void *data = value(groups);
    size_t len = groups->nla_len - NLA_HDRLEN;
    const struct nlattr *group;
    while ((group = next_attr(&data, &len))) {
        if (!text_is(nested(group, CTRL_ATTR_MCAST_GRP_NAME), "config")) continue;
        uint32_t id = (uint32_t)number(nested(group, CTRL_ATTR_MCAST_GRP_ID), sizeof(uint32_t));
        require(id && !setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &id, sizeof(id)),
                "subscribe nl80211 config");
        return family;
    }
    require(false, "config multicast group");
    return 0;
}

static uint64_t config_event(int fd, uint16_t family, uint8_t cmd, unsigned int index, const char *name)
{
    struct packet p;
    receive(fd, &p);
    struct nlmsghdr *h = (void *)p.data;
    require(NLMSG_OK(h, (unsigned int)p.length) && h->nlmsg_type == family &&
            h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN, "config event header");
    require(((struct genlmsghdr *)NLMSG_DATA(h))->cmd == cmd, "config event command");
    require(number(genl_attr(h, NL80211_ATTR_IFINDEX), sizeof(uint32_t)) == index &&
            text_is(genl_attr(h, NL80211_ATTR_IFNAME), name), "config event actual ifindex/name");
    uint64_t id = number(genl_attr(h, NL80211_ATTR_WDEV), sizeof(uint64_t));
    require(id != 0, "config event wdev");
    printf("NL80211 event %u ifindex=%u wdev=%llu name=%s\n", cmd, index,
           (unsigned long long)id, name);
    return id;
}

static void wiphy_event(int fd, uint16_t family, uint32_t index, const char *name)
{
    struct packet p;
    receive(fd, &p);
    struct nlmsghdr *h = (void *)p.data;
    require(NLMSG_OK(h, (unsigned int)p.length) && h->nlmsg_type == family && h->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN, "wiphy event header");
    require(((struct genlmsghdr *)NLMSG_DATA(h))->cmd == NL80211_CMD_NEW_WIPHY, "wiphy event command");
    require(number(genl_attr(h, NL80211_ATTR_WIPHY), sizeof(uint32_t)) == index && text_is(genl_attr(h, NL80211_ATTR_WIPHY_NAME), name), "wiphy event identity");
    printf("NL80211 wiphy rename index=%u name=%s\n", index, name);
}

static void link_event(int fd, unsigned int type, unsigned int index, const char *name)
{
    /* Admin and rename events can precede deletion; match exact identity. */
    for (unsigned int attempt = 0; attempt < 32; attempt++) {
        struct packet p;
        receive(fd, &p);
        int remaining = p.length;
        for (struct nlmsghdr *h = (void *)p.data; remaining >= 0 && NLMSG_OK(h, (unsigned int)remaining);
             h = NLMSG_NEXT(h, remaining)) {
            if (h->nlmsg_type != type || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg)))
                continue;
            struct ifinfomsg *info = NLMSG_DATA(h);
            if ((unsigned int)info->ifi_index != index) continue;
            const struct nlattr *a = find_attr(IFLA_RTA(info), IFLA_PAYLOAD(h), IFLA_IFNAME);
            if (!text_is(a, name)) continue;
            printf("RTNL event %u ifindex=%u name=%s\n", type, index, name);
            return;
        }
    }
    require(false, "matching RTNL event");
}

static void no_config_event(int fd)
{
    unsigned char data[256];
    require(recv(fd, data, sizeof(data), MSG_DONTWAIT) < 0 && errno == EAGAIN,
            "no spurious config event");
}

static void immutable_namespace(unsigned int index)
{
    int p[2];
    require(!pipe(p), "namespace pipe");
    pid_t pid = fork();
    require(pid >= 0, "namespace fork");
    if (!pid) {
        close(p[0]);
        if (unshare(CLONE_NEWNET | CLONE_NEWNS) || mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) || umount2("/sys", MNT_DETACH) || mount("sysfs", "/sys", "sysfs", 0, NULL)) _exit(1);
        bool ok = !if_nametoindex("redox-renamed") &&
            command((char *const[]){"iw","dev",NULL}, true, NULL, "redox-renamed") &&
            command((char *const[]){"iw","phy",NULL}, true, NULL, "Wiphy") &&
            access("/sys/class/ieee80211/radio-test", F_OK) < 0 &&
            access("/sys/class/ieee80211/phy1", F_OK) < 0;
        unsigned char ready = (unsigned char)ok;
        if (write(p[1], &ready, 1) != 1) _exit(2);
        for (;;) pause();
    }
    close(p[1]);
    unsigned char ready = 0;
    require(read(p[0], &ready, 1) == 1 && ready == 1, "foreign netns visibility");
    close(p[0]);
    char target[32];
    snprintf(target, sizeof(target), "%d", pid);
    require(command((char *const[]){"ip","link","set","dev","redox-renamed","netns",target,NULL},
                    false, "The interface netns is immutable", NULL), "direct netns move");
    require(if_nametoindex("redox-renamed") == index, "retained index");
    require(!kill(pid, SIGTERM), "terminate namespace child");
    require(waitpid(pid, NULL, 0) == pid, "join namespace child");
}

int main(void)
{
    if (getpid() != 1) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    require(!mount("proc", "/proc", "proc", 0, NULL), "mount proc");
    require(!mount("sysfs", "/sys", "sysfs", 0, NULL), "mount sys");
    int fd = open("/production.ko", O_RDONLY | O_CLOEXEC);
    require(fd >= 0 && !syscall(SYS_finit_module, fd, "", 0) && !close(fd), "load module");
    require(command((char *const[]){"iw","phy",NULL}, true, "Wiphy redox-native0", NULL), "phy");
    require(command((char *const[]){"iw","dev",NULL}, true, NULL, "wdev"), "empty inventory");

    contents("/sys/class/ieee80211/redox-native0/index", "0\n");
    contents("/sys/class/ieee80211/redox-native0/name", "redox-native0\n");
    contents("/sys/class/ieee80211/redox-native0/macaddress", "02:00:00:00:00:01\n");
    contents("/sys/class/ieee80211/redox-native0/address_mask", "00:00:00:00:00:0f\n");
    contents("/sys/class/ieee80211/redox-native0/addresses", "02:00:00:00:00:01\n02:00:00:00:00:02\n");
    contents("/sys/class/ieee80211/phy1/index", "1\n");
    contents("/sys/class/ieee80211/phy1/addresses", "02:00:00:00:01:01\n");
    same("/sys/class/ieee80211/redox-native0/device", "/sys/class/ieee80211/phy1/device");
    same("/sys/class/ieee80211/redox-native0/device/ieee80211/phy1", "/sys/class/ieee80211/phy1");
    int events = listen_netlink(NETLINK_GENERIC, 0);
    uint16_t family = subscribe_config(events);
    int links = listen_netlink(NETLINK_ROUTE, RTMGRP_LINK);

    require(command((char *const[]){"iw","phy#0","set","name","phy1",NULL}, false, "Invalid argument", NULL), "reserved phy name");
    require(command((char *const[]){"iw","phy#1","set","name","redox-native0",NULL}, false, "Invalid argument", NULL), "existing phy name");
    require(command((char *const[]){"iw","phy#0","set","name","redox-native0",NULL}, true, NULL, NULL), "no-op rename");
    no_config_event(events);

    /* Collision with an existing non-wireless netdev must cancel the
     * exact hidden reservation without publishing an ifindex. */
    require(command((char *const[]){"iw","phy#0","interface","add","lo","type","managed",NULL},
                    false, "File exists", NULL), "collision rollback");
    require(command((char *const[]){"iw","dev",NULL}, true, NULL, "wdev"), "no phantom wdev");
    no_config_event(events);

    require(command((char *const[]){"iw","phy#0","interface","add","redox%d","type","managed",NULL},
                    true, NULL, NULL), "create with Linux name allocation");
    unsigned int index = if_nametoindex("redox0");
    require(index > 1, "actual ifindex");
    uint64_t wdev = config_event(events, family, NL80211_CMD_NEW_INTERFACE, index, "redox0");
    link_event(links, RTM_NEWLINK, index, "redox0");
    char index_line[64];
    snprintf(index_line, sizeof(index_line), "ifindex %u", index);
    require(command((char *const[]){"iw","dev","redox0","info",NULL}, true, index_line, NULL), "actual ifindex reply");
    require(command((char *const[]){"iw","dev",NULL}, true, "Interface redox0", NULL), "actual allocated name");
    require(command((char *const[]){"ip","link","show","dev","redox0",NULL}, true, "link/ether 02:00:00:00:00:01", NULL), "actual MAC");
    same("/sys/class/net/redox0/phy80211", "/sys/class/ieee80211/redox-native0");
    same("/sys/class/ieee80211/redox-native0/device/net/redox0", "/sys/class/net/redox0");
    require(command((char *const[]){"iw","phy#0","set","name","radio-test",NULL}, true, NULL, NULL), "physical rename");
    wiphy_event(events, family, 0, "radio-test");
    absent("/sys/class/ieee80211/redox-native0");
    contents("/sys/class/ieee80211/radio-test/name", "radio-test\n");
    contents("/sys/class/ieee80211/radio-test/index", "0\n");
    same("/sys/class/net/redox0/phy80211", "/sys/class/ieee80211/radio-test");
    require(command((char *const[]){"iw","phy",NULL}, true, "Wiphy radio-test", "redox-native0"), "renamed dump");
    no_config_event(events);
    check_flags("redox0", false);
    check_tx_idle("redox0");
    check_address_confirmation("redox0");
    require(command((char *const[]){"ip","link","set","dev","redox0","address","02:00:00:00:00:01",NULL},
                    true, NULL, NULL), "confirm original address over RTNL");
    no_config_event(events);
    require(command((char *const[]){"ip","link","set","dev","redox0","up",NULL}, true, NULL, NULL), "first admin up");
    check_flags("redox0", true);
    check_tx_idle("redox0");
    require(command((char *const[]){"ip","link","set","dev","redox0","down",NULL}, true, NULL, NULL), "first admin down");
    check_flags("redox0", false);
    check_tx_idle("redox0");

    require(command((char *const[]){"ip","link","set","dev","redox0","name","redox-renamed",NULL},
                    true, NULL, NULL), "rename");
    require(!if_nametoindex("redox0") && if_nametoindex("redox-renamed") == index, "rename retains index");
    require(command((char *const[]){"iw","dev","redox-renamed","info",NULL}, true, index_line, "Interface redox0"), "renamed nl80211 reply");
    require(command((char *const[]){"iw","dev",NULL}, true, "Interface redox-renamed", "Interface redox0"), "renamed dump");
    require(command((char *const[]){"ip","link","set","dev","redox-renamed","address","02:00:00:00:00:02",NULL},
                    false, "Operation not supported", NULL), "unqualified MAC change");
    contents("/sys/class/net/redox-renamed/address", "02:00:00:00:00:01\n");
    immutable_namespace(index);

    require(command((char *const[]){"ip","link","set","dev","redox-renamed","up",NULL}, true, NULL, NULL), "second admin up");
    check_flags("redox-renamed", true);
    check_tx_idle("redox-renamed");
    /* Delete while up, requiring real Linux ndo_stop and original drain. */
    require(command((char *const[]){"iw","dev","redox-renamed","del",NULL}, true, NULL, NULL), "delete running endpoint");
    require(!if_nametoindex("redox-renamed"), "original Linux registration retired");
    require(config_event(events, family, NL80211_CMD_DEL_INTERFACE, index, "redox-renamed") == wdev,
            "delete original wdev");
    link_event(links, RTM_DELLINK, index, "redox-renamed");
    require(command((char *const[]){"iw","dev",NULL}, true, NULL, "wdev"), "native registry drained");
    require(command((char *const[]){"iw","phy#0","interface","add","redox0","type","managed",NULL},
                    true, NULL, NULL), "reuse name after retirement");
    require(command((char *const[]){"ip","link","set","dev","redox0","up",NULL}, true, NULL, NULL), "replacement up");
    check_flags("redox0", true);
    check_tx_idle("redox0");
    index = if_nametoindex("redox0");
    require(index > 1, "replacement ifindex");
    uint64_t replacement = config_event(events, family, NL80211_CMD_NEW_INTERFACE, index, "redox0");
    require(replacement != wdev, "replacement wdev incarnation");
    link_event(links, RTM_NEWLINK, index, "redox0");
    /* Test module-owned teardown of a remaining actual live endpoint. */
    require(!syscall(SYS_delete_module, "wireless_native_netdev_test", O_NONBLOCK), "unload");
    require(!if_nametoindex("redox0"), "module teardown removed endpoint");
    require(config_event(events, family, NL80211_CMD_DEL_INTERFACE, index, "redox0") == replacement,
            "unload deletes replacement wdev");
    link_event(links, RTM_DELLINK, index, "redox0");
    absent("/sys/class/ieee80211");
    absent("/sys/devices/redox-test-parent");
    absent("/sys/class/net/redox0");
    require(!close(events) && !close(links), "close subscribers");
    finish(true);
}
