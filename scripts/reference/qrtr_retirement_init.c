// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <unistd.h>

static bool load(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return false;
    }
    int result = (int)syscall(SYS_finit_module, fd, "", 0);
    if (result) perror(path);
    close(fd);
    return result == 0;
}

static bool unload(const char *name)
{
    int result = (int)syscall(SYS_delete_module, name, O_NONBLOCK);
    if (result) perror(name);
    return result == 0;
}

int main(void)
{
    if (getpid() != 1) return 1;
    bool ok = load("/qrtr.ko") &&
              load("/test.ko") &&
              unload("wireless_qrtr_retirement_test") &&
              unload("qrtr");
    printf("QRTR RETIREMENT GUEST %s\n", ok ? "PASS" : "FAIL");
    fflush(NULL);
    sync();
    reboot(RB_AUTOBOOT);
    for (;;) pause();
}
