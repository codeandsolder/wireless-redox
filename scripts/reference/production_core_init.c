// SPDX-License-Identifier: GPL-2.0-only
/* Exercise mutable production registration with unmodified iw in a guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void finish(bool ok)
{
    printf("PRODUCTION CORE %s\n", ok ? "PASS" : "FAIL");
    fflush(NULL);
    sync();
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}

static bool iw_result(char *const args[], const char *expected, const char *absent, bool success)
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
        execve("/usr/bin/iw", args, env);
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
    printf("IW %s %s\n%s\n", args[1], args[2] ? args[2] : "", output);
    return r == pid && WIFEXITED(status) && (WEXITSTATUS(status) == 0) == success &&
           (!expected || strstr(output, expected)) && (!absent || !strstr(output, absent));
}

static bool iw(char *const args[], const char *expected, const char *absent)
{
    return iw_result(args,expected,absent,true);
}

static bool field(const char *msg, size_t bytes, const char *wanted)
{
    for (size_t off = 0; off < bytes;) {
        size_t len = strnlen(msg + off, bytes - off);
        if (len == bytes - off) return false;
        if (!strcmp(msg + off, wanted)) return true;
        off += len + 1;
    }
    return false;
}

/* Every ieee80211 event must belong to the exact published owner, in
 * order. In particular a cancelled private projection must emit none.
 * A null action checks that the queue contains no extra class events.
 */
static bool phy_event(int fd, const char *action, const char *name)
{
    char buf[16384];
    for (int i = 0; i < 64; ++i) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        int ready = poll(&p, 1, action ? 10000 : 250);
        if (!ready) return action == NULL;
        if (ready != 1) return false;
        struct sockaddr_nl src = {0};
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, (void *)&src, &slen);
        if (n <= 0 || src.nl_pid != 0) return false;
        if (!field(buf,(size_t)n,"SUBSYSTEM=ieee80211")) continue;
        printf("PHY UEVENT %.*s\n", (int)n, buf);
        char path[128];
        if (!action || !name) return false;
        int len = snprintf(path,sizeof(path),"DEVPATH=/devices/redox-test-parent/ieee80211/%s",name);
        return len > 0 && (size_t)len < sizeof(path) &&
            field(buf,(size_t)n,action) && field(buf,(size_t)n,path);
    }
    return false;
}

int main(void)
{
    if (getpid() != 1) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (mount("sysfs","/sys","sysfs",0,NULL) ||
        mount("proc","/proc","proc",0,NULL)) {
        perror("mount");
        finish(false);
    }
    int event = socket(AF_NETLINK,SOCK_DGRAM|SOCK_CLOEXEC,NETLINK_KOBJECT_UEVENT);
    struct sockaddr_nl addr = {.nl_family=AF_NETLINK,.nl_groups=1};
    if (event < 0 || bind(event,(void *)&addr,sizeof(addr))) {
        perror("uevent bind");
        finish(false);
    }
    pid_t loader = fork();
    if (loader < 0) finish(false);
    if (!loader) {
        int fd = open("/production.ko", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || syscall(SYS_finit_module, fd, "publication_delay_ms=2000", 0) ||
            close(fd)) {
            perror("load production module");
            _exit(1);
        }
        _exit(0);
    }
    bool ok = phy_event(event,"ACTION=add","redox-prod0") &&
        iw((char *const[]){"iw","phy","redox-prod0","info",NULL},
           "Wiphy redox-prod0", "redox-unpublished");
    printf("WIPHY ADD VISIBLE=%d\n",ok);
    int status;
    if (waitpid(loader,&status,0) != loader || !WIFEXITED(status) ||
        WEXITSTATUS(status)) finish(false);
    ok &= phy_event(event,"ACTION=add","redox-discovery");
    ok &= iw((char *const[]){"iw","phy","redox-discovery","info",NULL},
             "MHz [1] (disabled)", "* managed");
    ok &= iw_result((char *const[]){"iw","phy","redox-discovery","interface","add","discovery-test","type","managed",NULL},
                    "Operation not supported", NULL, false);
    ok &= iw((char *const[]){"iw","dev",NULL},"Interface lo","discovery-test");
    ok &= iw((char *const[]){"iw","phy",NULL}, "Wiphy redox-prod0", "redox-unpublished");
    ok &= iw((char *const[]){"iw","phy",NULL}, "Frequency Range: 5955 MHz - 7115 MHz", NULL);
    ok &= iw((char *const[]){"iw","phy",NULL}, "Available Antennas: TX 0x5 RX 0xf", NULL);
    ok &= iw((char *const[]){"iw","dev",NULL}, "Interface lo", "P2P-device");
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country PL:", NULL);
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country 00:", NULL);
    ok &= iw((char *const[]){"iw","reg","set","JP",NULL}, NULL, NULL);
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country JP:", "country 00:");
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country PL:", NULL);
    ok &= !iw((char *const[]){"iw","reg","set","ZZ",NULL}, NULL, NULL);
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country JP:", "country ZZ:");
    ok &= iw((char *const[]){"iw","reg","set","00",NULL}, NULL, NULL);
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country 00:", "country JP:");
    ok &= iw((char *const[]){"iw","dev","lo","station","dump",NULL}, "Station 02:00:00:00:00:22", NULL);
    ok &= iw((char *const[]){"iw","dev","lo","station","get","02:00:00:00:00:21",NULL}, "4294967297", NULL);
    ok &= iw((char *const[]){"iw","phy#0","interface","add","p2p-test","type","__p2pdev",NULL}, NULL, NULL);
    ok &= iw((char *const[]){"iw","dev",NULL}, "wdev 0x2", NULL);
    ok &= iw((char *const[]){"iw","wdev","0x2","del",NULL}, NULL, NULL);
    ok &= iw((char *const[]){"iw","dev",NULL}, "Interface lo", "P2P-device");
    if (syscall(SYS_delete_module,"wireless_production_test",O_NONBLOCK)) {
        perror("unload production module");
        ok = false;
    }
    ok &= phy_event(event,"ACTION=remove","redox-discovery");
    ok &= phy_event(event,"ACTION=remove","redox-prod0");
    ok &= phy_event(event,NULL,NULL);
    close(event);
    finish(ok);
}
