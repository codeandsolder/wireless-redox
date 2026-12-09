// SPDX-License-Identifier: GPL-2.0-only
/* Isolated native kernel/daemon exercise; no physical RF device. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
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

static void concurrent(pid_t daemon, int fd)
{
	int status;
	pid_t children[2];
	if (kill(daemon, SIGSTOP) || waitpid(daemon, &status, WUNTRACED) != daemon ||
		!WIFSTOPPED(status))
		fail("pause daemon");
	for (unsigned i = 0; i < 2; ++i) {
		children[i] = fork();
		if (children[i] < 0)
			fail("fork concurrent radio");
		if (!children[i]) {
			if (ioctl(fd, 5 + i, 0) < 0) {
				perror("concurrent recovery");
				_exit(1);
			}
			_exit(0);
		}
	}
	/* Both requests must wait for service, not fail with EBUSY. */
	usleep(250000);
	for (unsigned i = 0; i < 2; ++i)
		if (waitpid(children[i], &status, WNOHANG) != 0) {
			errno = EINVAL;
			fail("concurrent radio returned before daemon resumed");
		}
	if (kill(daemon, SIGCONT))
		fail("resume daemon");
	for (unsigned i = 0; i < 2; ++i)
		if (waitpid(children[i], &status, 0) != children[i] ||
			!WIFEXITED(status) || WEXITSTATUS(status)) {
			errno = EINVAL;
			fail("concurrent recovery failed");
		}
	puts("DFS STORE SERIALIZED RECOVERY PASS");
}

static void roundtrip(const char *mode)
{
	pid_t child = fork();
	if (child < 0)
		fail("fork");
	if (!child) {
		execl("/dfs-store", "wireless-dfs-store", "serve", "/persistent/wireless-redox-dfs",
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
	if (!strcmp(mode, "crash")) {
		if (ioctl(fd, 7, 0) < 0)
			fail("seed crash exposure");
		puts("DFS STORE POWER CUT READY");
		/* The host kills the VM without a guest unmount or sync. */
		for (;;)
			pause();
	}
	if (!strcmp(mode, "verify-crash") && ioctl(fd, 8, 0) < 0)
		fail("verify crash exposure");
	concurrent(child, fd);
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

int main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	const char *mode = argc > 1 ? argv[1] : "clean";
	if (strcmp(mode, "clean") && strcmp(mode, "crash") && strcmp(mode, "verify-crash")) {
		errno = EINVAL;
		fail("boot mode");
	}
	if (mount("devtmpfs", "/dev", "devtmpfs", 0, NULL))
		fail("devtmpfs");
	if (mount("/dev/vda", "/persistent", "ext4", MS_NODEV | MS_NOSUID, NULL))
		fail("persistent ext4");
	load();
	roundtrip(mode);
	load();
	roundtrip(mode);
	puts("DFS STORE KERNEL RELOAD PASS");
	if (umount("/persistent"))
		fail("unmount persistent journal");
	puts("DFS STORE PERSISTENT BOOT PASS");
	reboot(RB_AUTOBOOT);
	return 0;
}
