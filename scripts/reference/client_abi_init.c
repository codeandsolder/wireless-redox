// SPDX-License-Identifier: GPL-2.0-only
/* Actual client executables in a diskless PID-1-only qualification guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/klog.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

/* Linux syslog(2) action numbers, not a printk loglevel change in the host. */
enum {
    KLOG_READ_ALL = 3,
    KLOG_CONSOLE_OFF = 6,
    KLOG_SIZE_BUFFER = 10,
};

static bool console_muted;

/* Print the kernel ring only after all complete client/trace sections.
 * Otherwise asynchronous printk can split a strace hex row mid-byte. */
static bool kernel_log(void)
{
    int size = klogctl(KLOG_SIZE_BUFFER, NULL, 0);
    if (size <= 0) return false;
    char *buffer = malloc((size_t)size);
    if (!buffer) return false;
    int n = klogctl(KLOG_READ_ALL, buffer, size);
    bool ok = n >= 0;
    if (ok) {
        printf("KERNEL LOG BEGIN\n");
        ok = fwrite(buffer, 1, (size_t)n, stdout) == (size_t)n;
        printf("\nKERNEL LOG END\n");
    }
    free(buffer);
    return ok;
}

static void finish(bool ok)
{
    if (console_muted && !kernel_log()) {
        perror("read guest kernel log");
        ok = false;
    }
    printf("CLIENT PROBE %s\n", ok ? "PASS" : "FAIL");
    fflush(NULL);
    sync();
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}

static void die(const char *msg)
{
    perror(msg);
    finish(false);
}

static int wait_for(pid_t child)
{
    int status;
    pid_t result;
    do { result = waitpid(child, &status, 0); } while (result < 0 && errno == EINTR);
    if (result != child) die("waitpid");
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

static void modules(void)
{
    FILE *list = fopen("/modules/list", "r");
    if (!list) die("module list");
    char path[128];
    while (fgets(path, sizeof(path), list)) {
        char *end = strchr(path, '\n');
        if (!end || end == path) die("invalid module path");
        *end = 0;
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) die("open module");
        if (syscall(SYS_finit_module, fd, "", 0)) die("load module");
        if (close(fd)) die("close module");
    }
    if (ferror(list) || fclose(list)) die("read module list");
}

static void trace_file(const char *path, const char *name)
{
    FILE *file = fopen(path, "r");
    if (!file) die("open client trace");
    printf("TRACE BEGIN %s\n", name);
    char buffer[8192];
    size_t n;
    while ((n = fread(buffer, 1, sizeof(buffer), file)) != 0)
        if (fwrite(buffer, 1, n, stdout) != n) die("write trace");
    if (ferror(file) || fclose(file)) die("read trace");
    printf("TRACE END %s\n", name);
}

static int run(const char *name, char *const argv[], bool traced)
{
    printf("CLIENT BEGIN %s\n", name);
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) die("fork");
    if (pid == 0) {
        char *const env[] = {"PATH=/usr/bin", "LC_ALL=C", "LD_LIBRARY_PATH=/usr/lib", NULL};
        if (traced) {
            /* strace performs the observation; the client binary is unchanged. */
            char *args[32] = {"/usr/bin/strace", "-f", "-qq", "-e",
                "trace=socket,close,sendmsg,recvmsg,sendto,recvfrom", "-s", "256",
                "-e", "read=all", "-e", "write=all",
                "-o", "/tmp/client.trace"};
            size_t n = 13;
            for (size_t i = 0; argv[i]; ++i) {
                if (n + 1 >= sizeof(args) / sizeof(args[0])) _exit(125);
                args[n++] = argv[i];
            }
            args[n] = NULL;
            execve(args[0], args, env);
        } else {
            execve(argv[0], argv, env);
        }
        _exit(127);
    }
    int rc = wait_for(pid);
    printf("CLIENT END %s %d\n", name, rc);
    if (traced) {
        trace_file("/tmp/client.trace", name);
        if (unlink("/tmp/client.trace")) die("unlink trace");
    }
    return rc;
}

static bool empty_namespace(void)
{
    if (unshare(CLONE_NEWNET)) die("unshare network");
    bool ok = true;
    ok &= run("empty-phy", (char *const[]){"/usr/bin/iw", "phy", NULL}, true) == 0;
    ok &= run("empty-dev", (char *const[]){"/usr/bin/iw", "dev", NULL}, true) == 0;
    ok &= run("loopback-info", (char *const[]){"/usr/bin/iw", "dev", "lo", "info", NULL}, true) == 237;
    ok &= run("missing-phy", (char *const[]){"/usr/bin/iw", "phy#999", "info", NULL}, true) == 0;
    ok &= run("supplicant", (char *const[]){"/usr/bin/wpa_supplicant", "-dd",
        "-Dnl80211", "-ilo", "-c", "/etc/supplicant.conf", NULL}, true) == 255;
    ok &= run("hostapd", (char *const[]){"/usr/bin/hostapd", "-dd", "/etc/hostapd.conf", NULL}, true) == 1;
    return ok;
}

int main(void)
{
    if (getpid() != 1) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (mount("proc", "/proc", "proc", 0, NULL)) die("mount proc");
    if (mount("sysfs", "/sys", "sysfs", 0, NULL)) die("mount sysfs");
    FILE *mode = fopen("/mode", "r");
    if (!mode) die("open mode");
    char value[32];
    if (!fgets(value, sizeof(value), mode) || fclose(mode)) die("read mode");
    const bool native = !strcmp(value, "native\n");
    if (!native && strcmp(value, "reference\n")) die("invalid mode");
    if (klogctl(KLOG_CONSOLE_OFF, NULL, 0)) die("disable guest console printk");
    console_muted = true;
    printf("CLIENT MODE %s", value);
    modules();
    bool ok = run("iw-version", (char *const[]){"/usr/bin/iw", "--version", NULL}, false) == 0;
    ok &= run("supplicant-version", (char *const[]){"/usr/bin/wpa_supplicant", "-v", NULL}, false) == 0;
    ok &= run("hostapd-version", (char *const[]){"/usr/bin/hostapd", "-v", NULL}, false) == 1;
    if (native) {
        ok &= run("fixture-phy", (char *const[]){"/usr/bin/iw", "phy", NULL}, false) == 0;
        ok &= run("fixture-selected", (char *const[]){"/usr/bin/iw", "phy#7", "info", NULL}, false) == 0;
        ok &= run("fixture-dev", (char *const[]){"/usr/bin/iw", "dev", NULL}, false) == 0;
    }
    pid_t child = fork();
    if (child < 0) die("fork namespace");
    if (!child) _exit(empty_namespace() ? 0 : 1);
    ok &= wait_for(child) == 0;
    finish(ok);
}
