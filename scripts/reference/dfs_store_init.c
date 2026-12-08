// SPDX-License-Identifier: GPL-2.0-only
/* Isolated native kernel/daemon exercise; no physical RF device. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void fail(const char *where)
{
	perror(where);
	reboot(RB_AUTOBOOT);
	_exit(1);
}

static void load(void)
{
	int fd = open("/dfs.ko", O_RDONLY);
	if (fd < 0 || syscall(SYS_finit_module, fd, "", 0))
		fail("finit_module");
	close(fd);
}

static void roundtrip(void)
{
	pid_t child = fork();
	if (child < 0)
		fail("fork");
	if (!child) {
		execl("/dfs-store", "wireless-dfs-store", "serve", "/etc/wireless-redox-dfs",
		      "/dev/wireless-redox-dfs", (char *)NULL);
		_exit(127);
	}
	int fd = -1;
	for (unsigned i = 0; i < 100; ++i) {
		fd = open("/dev/wireless-redox-dfs-test", O_RDONLY);
		if (fd >= 0)
			break;
		if (errno != ENODEV)
			fail("test device");
		usleep(20000);
	}
	if (fd < 0)
		fail("daemon not connected");
	close(fd);
	/* VFS module ownership must retain the module during the live fd. */
	if (!syscall(SYS_delete_module, "wireless_dfs_store_test", O_NONBLOCK) ||
	    (errno != EWOULDBLOCK && errno != EBUSY)) {
		errno = EINVAL;
		fail("module unloaded with live daemon");
	}
	if (kill(child, SIGTERM) || waitpid(child, NULL, 0) < 0)
		fail("stop daemon");
	if (syscall(SYS_delete_module, "wireless_dfs_store_test", O_NONBLOCK))
		fail("unload");
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL))
		fail("devtmpfs");
	load();
	roundtrip();
	load();
	roundtrip();
	puts("DFS STORE KERNEL RELOAD PASS");
	reboot(RB_AUTOBOOT);
	return 0;
}
