// SPDX-License-Identifier: GPL-2.0-only
/* Only Linux file registration and module ownership; all state is Rust. */
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>

extern int wireless_redox_dfs_open(void);
extern void wireless_redox_dfs_release(void);
extern ssize_t wireless_redox_dfs_read(char __user *buffer, size_t count);
extern ssize_t wireless_redox_dfs_write(const char __user *buffer, size_t count);

static int dfs_open(struct inode *inode, struct file *file)
{
	return wireless_redox_dfs_open();
}

static int dfs_release(struct inode *inode, struct file *file)
{
	wireless_redox_dfs_release();
	return 0;
}

static ssize_t dfs_read(struct file *file, char __user *buffer, size_t count,
			loff_t *offset)
{
	return wireless_redox_dfs_read(buffer, count);
}

static ssize_t dfs_write(struct file *file, const char __user *buffer,
			 size_t count, loff_t *offset)
{
	return wireless_redox_dfs_write(buffer, count);
}

static const struct file_operations dfs_fops = {
	.owner = THIS_MODULE,
	.open = dfs_open,
	.release = dfs_release,
	.read = dfs_read,
	.write = dfs_write,
};

static struct miscdevice dfs_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "wireless-redox-dfs",
	.fops = &dfs_fops,
	.mode = 0600,
};

#ifdef WIRELESS_REDOX_DFS_STORE_TEST
extern int wireless_redox_dfs_test(void);
extern int wireless_redox_dfs_test_concurrent(unsigned int index);

static int dfs_test_open(struct inode *inode, struct file *file)
{
	return wireless_redox_dfs_test();
}

static long dfs_test_ioctl(struct file *file, unsigned int command, unsigned long arg)
{
	return wireless_redox_dfs_test_concurrent(command);
}

static const struct file_operations dfs_test_fops = {
	.owner = THIS_MODULE,
	.open = dfs_test_open,
	.unlocked_ioctl = dfs_test_ioctl,
};

static struct miscdevice dfs_test_device = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "wireless-redox-dfs-test",
	.fops = &dfs_test_fops,
	.mode = 0600,
};
#endif

int wireless_redox_dfs_register(void);
void wireless_redox_dfs_unregister(void);

int wireless_redox_dfs_register(void)
{
	int ret = misc_register(&dfs_device);

#ifdef WIRELESS_REDOX_DFS_STORE_TEST
	if (!ret) {
		ret = misc_register(&dfs_test_device);
		if (ret)
			misc_deregister(&dfs_device);
	}
#endif
	return ret;
}

void wireless_redox_dfs_unregister(void)
{
#ifdef WIRELESS_REDOX_DFS_STORE_TEST
	misc_deregister(&dfs_test_device);
#endif
	misc_deregister(&dfs_device);
}
