// SPDX-License-Identifier: GPL-2.0-only
/* Isolated PID1: exercise the exact signed native loader in a real kernel. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <unistd.h>

static int load(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    int result = syscall(SYS_finit_module, fd, "", 0);
    int status = result < 0 ? -errno : 0;
    close(fd);
    return status;
}

static int unload(void)
{
    if (syscall(SYS_delete_module, "wireless_regdb_test", O_NONBLOCK) < 0)
        return -errno;
    return 0;
}

static void stop(bool pass)
{
    puts(pass ? "NATIVE SIGNED REGDB PASS" : "NATIVE SIGNED REGDB FAIL");
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);
    _exit(pass ? EXIT_SUCCESS : EXIT_FAILURE);
}

static void expect(const char *name, int status, int expected)
{
    printf("REGDB %s: %d\n", name, status);
    if (status != expected)
        stop(false);
}

static void reject_signature(const char *name)
{
    int status = load("/regdb.ko");
    printf("REGDB %s: %d\n", name, status);
    if (status != -EKEYREJECTED && status != -ENOKEY && status != -EBADMSG)
        stop(false);
}

static void move(const char *from, const char *to)
{
    if (rename(from, to) < 0) {
        perror("rename");
        stop(false);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    expect("sha256 dependency", load("/sha256.ko"), 0);
    expect("firmware dependency", load("/firmware_class.ko"), 0);
    expect("authentic pair", load("/regdb.ko"), 0);
    expect("unload", unload(), 0);

    /* Valid v20 structure, one EIRP byte altered: only authenticity fails. */
    move("/lib/firmware/regulatory.db", "/lib/firmware/good.db");
    move("/lib/firmware/tampered.db", "/lib/firmware/regulatory.db");
    reject_signature("altered database");
    move("/lib/firmware/good.db", "/lib/firmware/regulatory.db");

    move("/lib/firmware/regulatory.db.p7s", "/lib/firmware/good.p7s");
    expect("missing signature", load("/regdb.ko"), -ENOENT);
    move("/lib/firmware/tampered.p7s", "/lib/firmware/regulatory.db.p7s");
    reject_signature("altered signature");
    move("/lib/firmware/untrusted.p7s", "/lib/firmware/regulatory.db.p7s");
    reject_signature("unrelated signer");
    move("/lib/firmware/good.p7s", "/lib/firmware/regulatory.db.p7s");

    expect("restored authentic pair", load("/regdb.ko"), 0);
    expect("final unload", unload(), 0);
    stop(true);
}
