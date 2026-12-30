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
 * benign domain using the kernel's own parse format, so the access decision
 * reflects clean policy and leaks no root footprint.  Ordinary system queries
 * pass through untouched.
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
/* selinuxfs simple-transaction buffer capacity (SIMPLE_TRANSACTION_LIMIT) */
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
 * Kernel parses buf with: sscanf(buf, "%s %s %hu", scon, tcon, &tclass)
 * We mirror that exact parse so our rewrite never drifts from the kernel's.
 */
static int shield_access_pre(struct kprobe *p, struct pt_regs *regs)
{
	char *buf = (char *)regs->regs[1];
	char scon[256], tcon[256], rep[160];
	u16 tclass;

	if (!enable || !buf)
		return 0;
	if (strnlen(buf, TXN_LIMIT) >= TXN_LIMIT)
		return 0;
	if (sscanf(buf, "%255s %255s %hu", scon, tcon, &tclass) != 3)
		return 0;
	if (!is_root_ctx(scon) && !is_root_ctx(tcon))
		return 0;

	snprintf(rep, sizeof(rep), "%s %s %hu", BENIGN_CTX, BENIGN_CTX, tclass);
	strncpy(buf, rep, TXN_LIMIT - 1);
	buf[TXN_LIMIT - 1] = '\0';
	if (debug_log)
		pr_info("selinux_shield: rewrote access probe (class %u)\n", tclass);
	return 0;
}

/*
 * sel_write_context(struct file *file, char *buf, size_t size)
 * buf format: "<context>"
 */
static int shield_context_pre(struct kprobe *p, struct pt_regs *regs)
{
	char *buf = (char *)regs->regs[1];

	if (!enable || !buf)
		return 0;
	if (strnlen(buf, TXN_LIMIT) >= TXN_LIMIT)
		return 0;
	if (!is_root_ctx(buf))
		return 0;

	strncpy(buf, BENIGN_CTX, TXN_LIMIT - 1);
	buf[TXN_LIMIT - 1] = '\0';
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
