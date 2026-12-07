// SPDX-License-Identifier: GPL-2.0-only
/* Exercise mutable production registration with unmodified iw in a guest. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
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

static bool iw(char *const args[], const char *expected, const char *absent)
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
    return r == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
           (!expected || strstr(output, expected)) && (!absent || !strstr(output, absent));
}

int main(void)
{
    if (getpid() != 1) return 1;
    setvbuf(stdout, NULL, _IOLBF, 0);
    int fd = open("/production.ko", O_RDONLY | O_CLOEXEC);
    if (fd < 0 || syscall(SYS_finit_module, fd, "", 0) || close(fd)) {
        perror("load production module");
        finish(false);
    }
    bool ok = iw((char *const[]){"iw","phy",NULL}, "Wiphy redox-prod0", NULL);
    ok &= iw((char *const[]){"iw","phy",NULL}, "Frequency Range: 5955 MHz - 7115 MHz", NULL);
    ok &= iw((char *const[]){"iw","phy",NULL}, "Available Antennas: TX 0x5 RX 0xf", NULL);
    ok &= iw((char *const[]){"iw","dev",NULL}, "Interface lo", "P2P-device");
    ok &= iw((char *const[]){"iw","reg","get",NULL}, "country PL:", NULL);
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
    finish(ok);
}
