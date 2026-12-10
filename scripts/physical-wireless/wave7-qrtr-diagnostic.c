// SPDX-License-Identifier: GPL-2.0-only
/* Lab-only, read-only WLFW diagnostic transport qualification.
 * No general-purpose register access or firmware mutation. One fresh
 * local QRTR socket, one exact service and bounded correlated reads.
 */
#define _GNU_SOURCE
#include <endian.h>
#include <errno.h>
#include <linux/qrtr.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define WLFW_SERVICE 0x45u
#define WLFW_DIAG_READ 0x30u

static void fail(const char *message)
{
    fprintf(stderr, "%s\n", message);
    exit(EXIT_FAILURE);
}

static void sysfail(const char *message)
{
    perror(message);
    exit(EXIT_FAILURE);
}

static uint16_t le16(const uint8_t *p)
{
    return (uint16_t)p[0] | (uint16_t)p[1] << 8;
}

static uint32_t le32(const uint8_t *p)
{
    return (uint32_t)le16(p) | (uint32_t)le16(p + 2) << 16;
}

static int64_t millis(void)
{
    struct timespec ts;

    if (clock_gettime(CLOCK_MONOTONIC, &ts))
        sysfail("clock_gettime");
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void send_exact(int fd, const struct sockaddr_qrtr *to,
                       const void *buf, size_t len)
{
    ssize_t n = sendto(fd, buf, len, 0, (const struct sockaddr *)to,
                       sizeof(*to));

    if (n < 0)
        sysfail("sendto");
    if ((size_t)n != len)
        fail("short QRTR send");
}

static size_t receive(int fd, struct sockaddr_qrtr *from, uint8_t *buf,
                      size_t cap, int64_t deadline)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };

    for (;;) {
        int64_t remaining = deadline - millis();
        int rc;
        socklen_t len = sizeof(*from);
        ssize_t n;

        if (remaining <= 0)
            fail("QRTR deadline expired");
        rc = poll(&pfd, 1, (int)remaining);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0)
            sysfail("poll");
        if (!rc)
            fail("QRTR deadline expired");
        if (pfd.revents != POLLIN)
            fail("QRTR socket invalidated");
        n = recvfrom(fd, buf, cap, MSG_TRUNC | MSG_DONTWAIT,
                     (struct sockaddr *)from, &len);
        if (n < 0 && (errno == EINTR || errno == EAGAIN))
            continue;
        if (n < 0)
            sysfail("recvfrom");
        if (len != sizeof(*from) || from->sq_family != AF_QIPCRTR ||
            (size_t)n > cap)
            fail("invalid QRTR datagram");
        return (size_t)n;
    }
}

static bool same(const struct sockaddr_qrtr *a, const struct sockaddr_qrtr *b)
{
    return a->sq_node == b->sq_node && a->sq_port == b->sq_port;
}

static struct sockaddr_qrtr discover(int fd, uint32_t instance,
                                     const struct sockaddr_qrtr *ns)
{
    uint32_t lookup[5] = {
        htole32(QRTR_TYPE_NEW_LOOKUP), htole32(WLFW_SERVICE),
        htole32(instance), 0, 0
    };
    struct sockaddr_qrtr endpoint = { .sq_family = AF_QIPCRTR };
    bool found = false;
    int64_t deadline = millis() + 3000;

    send_exact(fd, ns, lookup, sizeof(lookup));
    for (;;) {
        uint8_t buf[20];
        struct sockaddr_qrtr from;
        size_t n = receive(fd, &from, buf, sizeof(buf), deadline);
        uint32_t command, service, packed, node, port;

        if (!same(&from, ns) || n != sizeof(buf))
            fail("unexpected discovery datagram");
        command = le32(buf);
        service = le32(buf + 4);
        packed = le32(buf + 8);
        node = le32(buf + 12);
        port = le32(buf + 16);
        if (command == QRTR_TYPE_NEW_SERVER && !service && !packed &&
            !node && !port) {
            if (!found)
                fail("exact WLFW instance not present");
            return endpoint;
        }
        if (command != QRTR_TYPE_NEW_SERVER || service != WLFW_SERVICE ||
            packed != instance || node == QRTR_NODE_BCAST ||
            !port || port >= QRTR_PORT_CTRL)
            fail("unexpected WLFW service announcement");
        if (found && (endpoint.sq_node != node || endpoint.sq_port != port))
            fail("ambiguous WLFW instance");
        endpoint.sq_node = node;
        endpoint.sq_port = port;
        found = true;
    }
}

static void diagnostic(int fd, const struct sockaddr_qrtr *endpoint,
                       uint32_t offset, uint16_t transaction)
{
    /* Standard four-byte ATHDIAG_READ, mem_type=0. Only fixed,
     * firmware-confirmed register selections are admitted by main.
     */
    const uint8_t request[] = {
        0, (uint8_t)transaction, (uint8_t)(transaction >> 8), WLFW_DIAG_READ, 0, 21, 0,
        1, 4, 0, (uint8_t)offset, (uint8_t)(offset >> 8),
        (uint8_t)(offset >> 16), (uint8_t)(offset >> 24),
        2, 4, 0, 0, 0, 0, 0,
        3, 4, 0, 4, 0, 0, 0
    };
    uint8_t buf[64];
    struct sockaddr_qrtr from;
    size_t n, pos;
    bool result_seen = false, data_seen = false;
    uint16_t result = 0, error = 0;
    uint32_t data = 0;

    send_exact(fd, endpoint, request, sizeof(request));
    n = receive(fd, &from, buf, sizeof(buf), millis() + 3000);
    if (!same(&from, endpoint) || n < 7 || buf[0] != 2 ||
        le16(buf + 1) != transaction || le16(buf + 3) != WLFW_DIAG_READ ||
        le16(buf + 5) != n - 7)
        fail("uncorrelated or malformed diagnostic response");
    for (pos = 7; pos < n;) {
        uint8_t tag;
        uint16_t size;

        if (n - pos < 3)
            fail("truncated response TLV");
        tag = buf[pos];
        size = le16(buf + pos + 1);
        pos += 3;
        if (size > n - pos)
            fail("truncated response value");
        if (tag == 2) {
            if (result_seen || size != 4)
                fail("invalid result TLV");
            result = le16(buf + pos);
            error = le16(buf + pos + 2);
            result_seen = true;
        } else if (tag == 0x10) {
            if (data_seen || size != 6 || le16(buf + pos) != 4)
                fail("invalid diagnostic data TLV");
            data = le32(buf + pos + 2);
            data_seen = true;
        } else if (tag < 0x10) {
            fail("unknown mandatory response TLV");
        }
        pos += size;
    }
    if (!result_seen)
        fail("missing firmware result");
    printf("diag offset=%08x type=0 result=%u error=%u data=%s",
           offset, result, error, data_seen ? "present" : "absent");
    if (data_seen)
        printf(" value=%08x", data);
    puts("");
    if (result || error || !data_seen || data == UINT32_MAX || data == 0xdeadc0de)
        fail("diagnostic access not qualified");
}

/* Both producer and ingress descriptor geometry, route words and local
 * cursor candidates. Every address is a register, not a dereferenced
 * DMA/doorbell target. RXDMA cursor positions remain to be established
 * from the firmware's local and peer programming.
 */
static void peer_inventory(int fd, const struct sockaddr_qrtr *endpoint)
{
    static const uint32_t bases[] = {0x9427f8, 0x942888, 0xa38110, 0xa381a0};
    static const uint32_t fields[] = {0, 4, 8, 0xc, 0x10,
                                      0x74, 0x7c, 0x80, 0x84, 0x88};
    static const uint32_t cursors[] = {
        0x943080, 0x943084, 0x943088, 0x94308c,
        0x943090, 0x943094,
        0xa3b008, 0xa3b00c, 0xa3b010, 0xa3b014,
    };
    uint16_t txn = 1;

    for (size_t i = 0; i < sizeof(bases) / sizeof(*bases); i++) {
        for (size_t j = 0; j < sizeof(fields) / sizeof(*fields); j++)
            diagnostic(fd, endpoint, bases[i] + fields[j], txn++);
        uint32_t wb = bases[i] + (i < 2 ? 0x14 : 0x1c);
        diagnostic(fd, endpoint, wb, txn++);
        diagnostic(fd, endpoint, wb + 4, txn++);
    }
    for (size_t i = 0; i < sizeof(cursors) / sizeof(*cursors); i++)
        diagnostic(fd, endpoint, cursors[i], txn++);
}

int main(int argc, char **argv)
{
    struct sockaddr_qrtr local, ns, endpoint;
    socklen_t len = sizeof(local);
    uint32_t instance;
    int fd;

    if (argc != 3 || (strcmp(argv[2], "lookup") && strcmp(argv[2], "tqm-read") &&
                      strcmp(argv[2], "rxdma-base") && strcmp(argv[2], "peer-inventory")))
        fail("usage: wave7-qrtr-diagnostic ipq5332|qcn6432 lookup|tqm-read|rxdma-base|peer-inventory");
    if (!strcmp(argv[1], "ipq5332"))
        instance = 0x201;
    else if (!strcmp(argv[1], "qcn6432"))
        instance = 0x6101;
    else
        fail("unknown physical radio");
    fd = socket(AF_QIPCRTR, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        sysfail("socket");
    if (getsockname(fd, (struct sockaddr *)&local, &len) ||
        len != sizeof(local) || local.sq_family != AF_QIPCRTR ||
        local.sq_node == QRTR_NODE_BCAST)
        fail("invalid local QRTR node");
    ns = local;
    ns.sq_port = QRTR_PORT_CTRL;
    endpoint = discover(fd, instance, &ns);
    printf("WLFW instance=%08x node=%u port=%u\n", instance,
           endpoint.sq_node, endpoint.sq_port);
    fflush(stdout);
    if (!strcmp(argv[2], "tqm-read"))
        diagnostic(fd, &endpoint, 0xa3c000, 1);
    else if (!strcmp(argv[2], "rxdma-base"))
        diagnostic(fd, &endpoint, 0x9427f8, 1);
    else if (!strcmp(argv[2], "peer-inventory"))
        peer_inventory(fd, &endpoint);
    if (close(fd))
        sysfail("close");
    return EXIT_SUCCESS;
}
