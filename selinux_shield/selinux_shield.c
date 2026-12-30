// SPDX-License-Identifier: GPL-2.0
/*
 * selinux_shield.ko - runtime equivalent of selinux_MAF_fork's core
 * "/sys/fs/selinux/access" probe mitigation for KernelSU 4.14.141 (cannon),
 * packaged as a loadable module so the boot image does NOT need rebuilding.
 *
 * Hooks sel_write_access / sel_write_context with kprobes (no kernel text
 * patching, CFI-safe, rmmod-able).  When userspace tries to fingerprint the
 * root-patched SELinux policy by querying a root domain (u:r:su:s0,
 * u:r:ksu:s0, magisk, kernelsu), the query context is rewritten in place to a
 * benign domain so the access decision reflects clean policy and leaks no
 * root footprint.  Ordinary system queries pass through untouched.
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/kprobes.h>
#include <linux/ptrace.h>
#include <asm/ptrace.h>
#include <linux/string.h>

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("cannon-uapi7");
MODULE_DESCRIPTION("SELinux access probe shield (kprobe, no boot rebuild)");

static int enable = 1;
module_param(enable, int, 0644);
MODULE_PARM_DESC(enable, "enable selinuxfs probe shielding (default 1)");

static int debug_log;
module_param(debug_log, int, 0644);
MODULE_PARM_DESC(debug_log, "log rewritten probes (default 0)");

#define BENIGN_CTX "u:r:priv_app:s0"
/* selinuxfs simple-transaction buffer capacity */
#define TXN_LIMIT 4096

static bool is_root_ctx(const char *s)
{
	return strstr(s, ":su:s0")   || strstr(s, ":ksu:s0")  ||
	       strstr(s, "magisk")   || strstr(s, "kernelsu") ||
	       strstr(s, "u:r:su")   || strstr(s, "u:r:ksu");
}

/*
 * sel_write_access(struct file *file, char *buf, size_t size)
 *   arm64: x0=file, x1=buf (kernel simple-transaction buffer, NUL-terminated),
 *          x2=size
 * buf format: "<scon> <tcon> <tclass>"
 */
static int shield_access_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* arm64: x0=file, x1=buf, x2=size */
	char *buf = (char *)regs->regs[1];
	size_t size = (size_t)regs->regs[2];
	char *sp1, *sp2;
	char c1, c2, rep[160];
	bool hit;

	if (!enable || !buf || size < 8 || size >= TXN_LIMIT)
		return 0;
	/* kernel simple-transaction buffer is NUL-terminated at buf[size] */
	buf[size] = '\0';

	sp1 = memchr(buf, ' ', size);
	if (!sp1)
		return 0;
	sp2 = memchr(sp1 + 1, ' ', size - (sp1 + 1 - buf));
	if (!sp2)
		return 0;

	c1 = *sp1;
	c2 = *sp2;
	*sp1 = '\0';
	*sp2 = '\0';
	hit = is_root_ctx(buf) || is_root_ctx(sp1 + 1);
	if (hit) {
		/* keep the original tclass tail verbatim */
		snprintf(rep, sizeof(rep), "%s %s %s", BENIGN_CTX, BENIGN_CTX, sp2 + 1);
		strncpy(buf, rep, TXN_LIMIT - 1);
		buf[TXN_LIMIT - 1] = '\0';
		if (debug_log)
			pr_info("selinux_shield: rewrote access probe (class %s)\n", sp2 + 1);
	} else {
		*sp1 = c1;
		*sp2 = c2;
	}
	return 0;
}

/*
 * sel_write_context(struct file *file, char *buf, size_t size)
 * buf format: "<context>"
 */
static int shield_context_pre(struct kprobe *p, struct pt_regs *regs)
{
	/* arm64: x0=file, x1=buf, x2=size */
	char *buf = (char *)regs->regs[1];
	size_t size = (size_t)regs->regs[2];

	if (!enable || !buf || size < 4 || size > 4096)
		return 0;
	if (!memchr(buf, '\0', size))
		return 0;
	if (!is_root_ctx(buf))
		return 0;

	strncpy(buf, BENIGN_CTX, size - 1);
	buf[size - 1] = '\0';
	if (debug_log)
		pr_info("selinux_shield: rewrote context probe\n");
	return 0;
}

static struct kprobe kp_access = {
	.symbol_name = "sel_write_access",
	.pre_handler = shield_access_pre,
};

static struct kprobe kp_context = {
	.symbol_name = "sel_write_context",
	.pre_handler = shield_context_pre,
};

static int __init shield_init(void)
{
	int ret;

	ret = register_kprobe(&kp_access);
	if (ret < 0) {
		pr_err("selinux_shield: register sel_write_access failed: %d\n", ret);
		return ret;
	}
	ret = register_kprobe(&kp_context);
	if (ret < 0)
		pr_warn("selinux_shield: register sel_write_context failed: %d (access still active)\n", ret);

	pr_info("selinux_shield: loaded (access@%px context@%px, enable=%d)\n",
		kp_access.addr, kp_context.addr, enable);
	return 0;
}

static void __exit shield_exit(void)
{
	unregister_kprobe(&kp_context);
	unregister_kprobe(&kp_access);
	pr_info("selinux_shield: unloaded\n");
}

module_init(shield_init);
module_exit(shield_exit);
