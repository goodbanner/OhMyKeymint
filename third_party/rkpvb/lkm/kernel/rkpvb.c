// SPDX-License-Identifier: GPL-2.0
//
// rkpvb - Duck-Detector-only RKP boot-state patch (loadable kernel module)
// ===========================================================================
//
// WHAT THIS DOES, IN ONE SENTENCE
//   Inside Duck Detector (always) and the apps the user picked (WebUI: Boot
//   state switch under each app), right before the app reads the RKP provisioning-info
//   extension's vb_state (CBOR map key 8) out of an attestation certificate,
//   rewrite that value so the app sees "green" instead of the device's real
//   orange/yellow/red boot state - without touching the certificate's signed
//   bytes, so the chain still verifies.
//
// WHY A KERNEL MODULE, AND WHY A HARDWARE BREAKPOINT
//   Duck Detector actively hunts for the usual userspace hooks: it CRC-checks
//   libc/libart/.text for inline hooks, walks the GOT/PLT for redirected
//   entries, and - the killer for uprobes - compares executable pages against
//   their backing file to catch the BRK byte a uprobe leaves as a privately
//   copied (COW) page. Anything that edits code or a GOT entry in Duck's
//   address space is therefore visible to Duck.
//
//   A CPU hardware breakpoint (an arm64 debug register, BRP) changes NO bytes
//   anywhere: not in .text, not in the GOT, not as a COW page. It is set only
//   on the target apps' own threads, as a per-task perf breakpoint, so no other
//   process on the phone is affected and the global boot state is never
//   altered - nothing but the apps the user chose is lied to. It is
//   not a ptrace breakpoint either, so the NT_ARM_HW_BREAK regset Duck reads
//   from a traced child of its own stays empty.
//
// WHERE THE BREAKPOINT SITS
//   Conscrypt reads an X.509 extension value with
//       NativeCrypto_X509_get_ext_oid -> ASN1ToByteArray<ASN1_OCTET_STRING>(
//           ..., X509_EXTENSION_get_data(ext), i2d_ASN1_OCTET_STRING)
//   i2d_ASN1_OCTET_STRING(obj, out) serialises the extension's OCTET STRING.
//   x0 on entry is the ASN1_STRING* whose ->data/->length is the extension
//   value - for OID 1.3.6.1.4.1.11129.2.1.30 that payload is the CBOR map that
//   carries vb_state at key 8. We breakpoint the FIRST instruction of
//   i2d_ASN1_OCTET_STRING (its VA, identical in every zygote child, is computed
//   by the userspace helper and passed as bp_addr) and edit that parsed buffer
//   in place before conscrypt copies it up to Java. getEncoded() and every
//   signature check use BoringSSL's saved original DER, so rewriting this parsed
//   copy leaves all signatures valid.
//
// STEPPING PAST THE BREAKPOINT (arm64) - read this before touching the handler
//   A breakpoint exception is taken BEFORE the instruction runs. arm64 has no
//   "resume flag" (x86 has RF), so returning to the same PC hits the same
//   breakpoint again. The kernel's breakpoint handler only steps a thread past
//   a hit when the perf event uses perf's DEFAULT overflow handler; with a
//   custom handler (ours, or ptrace's) it assumes the owner moves the thread on.
//   The first build of this module did not, so a hooked Duck thread re-hit
//   i2d_ASN1_OCTET_STRING forever at 100% CPU: Duck's TEE scan froze on its
//   very first getExtensionValue() and Android reported or killed the app.
//
//   rkpvb_step_over() therefore does, on EVERY hit, exactly what
//   arch/arm64/kernel/hw_breakpoint.c does for a default handler: mark this
//   thread's breakpoints suspended (thread.debug.bps_disabled), switch the EL0
//   breakpoint slots off on this CPU, and arm a one-instruction software step.
//   When the step completes, the kernel's own single-step handler
//   (reinstall_suspended_bps / try_step_suspended_breakpoints) sees
//   bps_disabled, switches the slots back on and ends the step - no SIGTRAP
//   ever reaches the app. The per-task flag also keeps the slots off across a
//   context switch or migration in between: hw_breakpoint_thread_switch() and
//   the install path both honour it. Unchanged from 5.10 to 6.18.
//
// THE EDIT (size-safe)
//   The CBOR value is a definite-length text string: 0x60|len then the bytes.
//   A definite map header counts PAIRS, not bytes, so shrinking one value does
//   not disturb the map header.
//     * value length >= 5 (e.g. "orange"/"yellow"): rewrite it as the 6-byte
//       item 0x65 "green", shift the trailing CBOR bytes left by the
//       difference, and shrink the ASN1_STRING->length so conscrypt copies up
//       the shorter buffer.
//     * value length < 5 (e.g. "red"): "green" would not fit, so instead flip
//       the map KEY from 8 to 9 (its last byte, 0x08 -> 0x09). Duck then
//       finds no vb_state at key 8 and - per its own logic, a missing/unverified
//       state produces no row - raises no warning.
//   The walker understands every definite-length CBOR item (1/2/4/8-byte
//   arguments, tags, simple values, floats) so an undocumented nested key 5
//   before key 8 is skipped correctly; it bails out, changing nothing, on
//   anything it cannot measure (indefinite lengths, nesting deeper than
//   CBOR_MAX_DEPTH).
//
// WHO GETS THE PATCH
//   Duck Detector always: its package is the compile-time constant TARGET_PKG
//   and the loader fills duck_uid from it. Duck cannot be switched off.
//   Besides Duck, the apps the user picked in the WebUI, passed in the root-only
//   "apps" parameter as uid:package pairs (rkpvb_apps.h). Writing that file
//   while loaded swaps the list live: new apps are armed at once, removed ones
//   disarmed, no reload.
//     * The uid is only a cheap filter deciding which processes are worth
//       arming. Before patching a process we read THAT process's own argv[0]:
//       for Duck it must be exactly TARGET_PKG - the same bytes AND the NUL
//       right after them, so Duck's ":ksu_timing"-style helpers and look-alike
//       packages do not match; for a picked app its package, or its package
//       and ":" for its other processes. A process is re-checked on each hit
//       until it matches (the zygote renames argv[0] only during
//       bindApplication); a match is remembered per process instance, and a
//       hit in an app no longer on the list is never patched.
//     * A process instance is identified by its tgid AND its leader's start
//       time, so a later, unrelated process that reuses a target's old pid can
//       never inherit its state.
//
// CONTEXT SAFETY
//   The breakpoint handler and the kprobe pre-handlers run in atomic context
//   (debug exception / preemption-disabled), so they must not sleep: they only
//   touch the small process-state table under a spinlock, do nofault user
//   copies, flip this thread's own debug state, and defer anything that can
//   sleep. All register/unregister of breakpoints (which can sleep) happens in
//   process context, guarded by a mutex, never from a handler.
//
// LIFECYCLE / HOT (UN)LOAD
//   commit_creds (kprobe)      - a zygote child just took an app uid; if it is
//                                a target's, start tracking the process and
//                                queue a task_work that arms this thread
//                                before it runs any more user code.
//   wake_up_new_task (kprobe)  - a new thread of a tracked process; queue a
//                                task_work on it so it self-arms before it
//                                runs. (Breakpoints are deliberately NOT
//                                perf-inherited: a fork child Duck traces must
//                                keep all of its debug slots free.)
//   module init                - hot load while targets already run: every
//                                live process with a target's appid is tracked
//                                and each of its threads armed.
//   apps written               - the same scan for the new list, after
//                                disarming threads of apps no longer on it.
//   arm time                   - dead armed entries are reaped here (process
//                                context), bounding memory without an exit hook.
//   module exit                - drop both kprobes, wait for any queued
//                                task_work (module code) to finish, then free
//                                every breakpoint; rmmod works at runtime.
//
//   Kernels without kprobes (many non-GKI ones) get the same two hooks from
//   tracepoints instead: task_rename stands in for commit_creds (a zygote
//   child names itself right after it takes the app uid, before any app code
//   runs) and sched_process_fork for wake_up_new_task. Used only when the
//   kprobes cannot be registered.
//
// OLDER AND CUSTOM KERNELS
//   CI builds one object per GKI KMI. Any other kernel (non-GKI 4.9 to 5.4,
//   custom builds) gets its own object from its own source and config through
//   the fork workflow (docs/custom-lkm.md); this file compiles from 4.9 on.
//   Such an object is only as right as the source it was built from, so
//   layout_ok() refuses to start when task_struct does not read back sanely.
//
// This file is original work for RKP-Mfr-Auto-Match. It shares no code with any
// private StrongBox-hiding module; only the generic "generic-GKI object loaded
// by maxsteeel/lkmloader, built per KMI in a DDK container" shape is in common.

#include <linux/version.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/kprobes.h>
#include <linux/perf_event.h>
#include <linux/hw_breakpoint.h>
#include <linux/sched.h>
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 11, 0)
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/sched/mm.h>
#endif
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/task_work.h>
#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/thread_info.h>
#include <linux/err.h>
#include <linux/ratelimit.h>
#include <linux/pid.h>
#include <linux/string.h>
#ifdef CONFIG_TRACEPOINTS
#include <linux/tracepoint.h>
#endif
#include <asm/debug-monitors.h>
#include <asm/hw_breakpoint.h>
#include <asm/sysreg.h>

#define RKPVB_TAG "rkpvb: "

// Duck Detector: always patched, whatever the apps list says (see "WHO GETS THE
// PATCH" above). Compile-time constant on purpose.
static const char TARGET_PKG[] = "com.eltavine.duckdetector";

// The apps parameter's format and parser (pure C, tested on the host).
#include "rkpvb_apps.h"

// ---- module parameters (filled by the loader, derived only from TARGET_PKG) ----
static unsigned long bp_addr;   // VA of i2d_ASN1_OCTET_STRING in every zygote child
module_param(bp_addr, ulong, 0444);
MODULE_PARM_DESC(bp_addr, "user VA of i2d_ASN1_OCTET_STRING (from the helper)");

static int duck_uid = -1;       // Duck's full uid; appid = duck_uid % RKPVB_AID_USER_OFFSET
module_param(duck_uid, int, 0444);
MODULE_PARM_DESC(duck_uid, "Duck Detector's uid, resolved by the loader from the package");

static int debug;               // 1 = chatty dmesg
module_param(debug, int, 0644);
MODULE_PARM_DESC(debug, "verbose logging");

#define dlog(fmt, ...) do { if (debug) pr_info(RKPVB_TAG fmt, ##__VA_ARGS__); } while (0)

// How many vb_state rewrites Duck has received since load: read-only proof
// that the patch is applied, shown by the WebUI next to the real value
// ("orange, Duck sees green"). Writing it is refused.
static atomic_t patched_count = ATOMIC_INIT(0);
static int patched_get(char *buf, const struct kernel_param *kp)
{
	return scnprintf(buf, PAGE_SIZE, "%d\n", atomic_read(&patched_count));
}
static int patched_set(const char *val, const struct kernel_param *kp)
{
	return -EPERM;
}
static const struct kernel_param_ops patched_ops = {
	.set = patched_set,
	.get = patched_get,
};
module_param_cb(patched, &patched_ops, NULL, 0444);
MODULE_PARM_DESC(patched, "vb_state rewrites Duck received since load (read-only)");

static bool shutting_down;

// ---- targets: Duck, plus the picked apps (read in atomic context) ------------
static struct vb_app apps_tab[RKPVB_MAX_APPS];
static int apps_n;
static DEFINE_SPINLOCK(targets_lock);

// strscpy() is __must_check before 4.19; a name that did not fit (never: the
// parser caps them) comes out empty, which no argv[0] matches.
static void copy_pkg(char *dst, const char *src, size_t len)
{
	if (strscpy(dst, src, len) < 0)
		dst[0] = '\0';
}

// Which target a uid belongs to: 0 = Duck, 1..n = a picked app, -1 = none.
// Copies the target's package into pkg when asked.
static int target_of(kuid_t uid, char *pkg, size_t len)
{
	int appid = (int)(__kuid_val(uid) % RKPVB_AID_USER_OFFSET), i, r = -1;
	unsigned long flags;

	if (appid < RKPVB_AID_APP_START || appid > RKPVB_AID_APP_END)
		return -1;
	if (duck_uid >= 0 && appid == duck_uid % RKPVB_AID_USER_OFFSET) {
		if (pkg)
			copy_pkg(pkg, TARGET_PKG, len);
		return 0;
	}
	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < apps_n; i++) {
		if (apps_tab[i].appid == appid) {
			if (pkg)
				copy_pkg(pkg, apps_tab[i].pkg, len);
			r = 1 + i;
			break;
		}
	}
	spin_unlock_irqrestore(&targets_lock, flags);
	return r;
}

static bool is_target(kuid_t uid)
{
	return target_of(uid, NULL, 0) >= 0;
}

// ---- process-state table (touched from atomic handlers: spinlock only) -----
//  state: 0 = empty slot / not tracked
//         'U' = tracked (has Duck's appid), argv[0] not yet confirmed
//         'Y' = argv[0] confirmed exactly TARGET_PKG, patch allowed
//  A process is (tgid, leader start time). Slots are never left to fill up:
//  Duck starts 4-5 processes with its uid per launch (main, :ksu_timing,
//  :srcu_timing, :zygisk_fd_detector, its app zygote), so when the table is
//  full the least recently seen process - normally long dead - gives up its
//  slot. (The first build had 8 slots that were never freed, so after about
//  two Duck launches new Duck processes went untracked and the patch silently
//  stopped working.)
#define MAX_TRACKED 32
static struct {
	pid_t tgid;
	char state;
	u64 born;       // group leader's start_time
	u64 last;       // LRU stamp
} tracked[MAX_TRACKED];
static u64 tracked_tick;
static DEFINE_SPINLOCK(tracked_lock);

static u64 proc_born(struct task_struct *t)
{
	return t->group_leader->start_time;
}

static char tgid_state(pid_t tgid, u64 born)
{
	unsigned long flags;
	char s = 0;
	int i;
	spin_lock_irqsave(&tracked_lock, flags);
	for (i = 0; i < MAX_TRACKED; i++)
		if (tracked[i].state && tracked[i].tgid == tgid && tracked[i].born == born) {
			s = tracked[i].state;
			tracked[i].last = ++tracked_tick;
			break;
		}
	spin_unlock_irqrestore(&tracked_lock, flags);
	return s;
}

// Insert or update. 'U' never downgrades an already confirmed 'Y'.
static void set_tgid_state(pid_t tgid, u64 born, char state)
{
	unsigned long flags;
	int i, slot = -1, lru = 0;
	spin_lock_irqsave(&tracked_lock, flags);
	for (i = 0; i < MAX_TRACKED; i++) {
		if (tracked[i].state && tracked[i].tgid == tgid && tracked[i].born == born) {
			if (state == 'Y' || tracked[i].state != 'Y')
				tracked[i].state = state;
			tracked[i].last = ++tracked_tick;
			goto out;
		}
		if (!tracked[i].state) {
			if (slot < 0)
				slot = i;
		} else if (tracked[i].last < tracked[lru].last) {
			lru = i;
		}
	}
	if (slot < 0)
		slot = lru;     // full: evict the least recently seen process
	tracked[slot].tgid = tgid;
	tracked[slot].born = born;
	tracked[slot].state = state;
	tracked[slot].last = ++tracked_tick;
out:
	spin_unlock_irqrestore(&tracked_lock, flags);
}

// ---- CBOR surgery on the parsed extension value ---------------------------
// Pure byte logic, kept in its own header so tests/rkpvb_cbor.test.sh can run it
// on the build host against real-shaped provisioning maps.
#include "rkpvb_cbor.h"

// ---- user memory access that works on tagged pointers (atomic context) -----
// Android tags heap pointers: TBI puts 0xb4 in the top byte of every malloc()
// result (MTE, when on, puts a tag there too). The kernel's
// copy_{from,to}_user_nofault() now range-check the raw address with
// __access_ok() (6.1.y since ~6.1.150, 6.12, 6.18), which rejects every
// tagged pointer. The ASN1_STRING and its data come from BoringSSL's malloc,
// so the first build could not read a single one ("cannot read the
// ASN1_STRING") and never patched anything. Range-check the untagged address
// here, then access through the original pointer: the arm64 uaccess routines
// keep the tag (they only clear bit 55), so an MTE process stays tag-correct.
#ifdef TASK_SIZE_MAX
#define USER_TOP TASK_SIZE_MAX
#else
#define USER_TOP (UL(1) << VA_BITS)              // 5.10 has no TASK_SIZE_MAX
#endif

// Before 5.4 there was no tagged-address ABI, so bionic does not tag pointers
// there; dropping the top byte is still what the hardware ignores (TBI).
#ifndef untagged_addr
#define untagged_addr(addr) ((unsigned long)(addr) & ~(0xffUL << 56))
#endif

static bool user_range_ok(unsigned long uaddr, size_t n)
{
	unsigned long a = untagged_addr(uaddr);
	return n <= USER_TOP && a <= USER_TOP - n;
}

static int peek_user(void *dst, unsigned long uaddr, size_t n)
{
	unsigned long left;
	if (!uaddr || !user_range_ok(uaddr, n))
		return -EFAULT;
	pagefault_disable();
	left = __copy_from_user_inatomic(dst, (const void __user *)uaddr, n);
	pagefault_enable();
	return left ? -EFAULT : 0;
}

static int poke_user(unsigned long uaddr, const void *src, size_t n)
{
	unsigned long left;
	if (!uaddr || !user_range_ok(uaddr, n))
		return -EFAULT;
	pagefault_disable();
	left = __copy_to_user_inatomic((void __user *)uaddr, src, n);
	pagefault_enable();
	return left ? -EFAULT : 0;
}

// ---- the process check (atomic context) -----------------------------------
// argv[0] must be the target's package: the same bytes AND the NUL right after
// them; a picked app's other processes ("pkg:remote") pass too, Duck's never.
static bool cmdline_matches(const char *pkg, bool other_procs)
{
	struct mm_struct *mm = current->mm;
	char buf[RKPVB_PKG_MAX + 1];         // the name plus the byte after it
	size_t n = strlen(pkg);
	unsigned long start;
	if (!mm || !n || n >= RKPVB_PKG_MAX)
		return false;
	start = READ_ONCE(mm->arg_start);
	if (!start)
		return false;
	if (peek_user(buf, start, n + 1))
		return false;
	if (memcmp(buf, pkg, n))
		return false;
	return buf[n] == '\0' || (other_procs && buf[n] == ':');
}

// ---- stepping past our breakpoint (atomic context) ------------------------
// See "STEPPING PAST THE BREAKPOINT" at the top. This mirrors the user-mode
// branch of the kernel's breakpoint handler for a default perf handler; the
// kernel's single-step handler undoes it.
#define BCR_E           0x1ULL                  // DBGBCR<n>_EL1.E (enable)
#define BCR_PMC_MASK    (0x3ULL << 1)           // DBGBCR<n>_EL1.PMC
#define BCR_PMC_EL0     ((u64)AARCH64_BREAKPOINT_EL0 << 1)

#define BCR_R(n) case n: AARCH64_DBG_READ(n, bcr, v); break
#define BCR_W(n) case n: AARCH64_DBG_WRITE(n, bcr, v); break

static u64 bcr_read(int n)
{
	u64 v = 0;
	switch (n) {
	BCR_R(0); BCR_R(1); BCR_R(2); BCR_R(3); BCR_R(4); BCR_R(5); BCR_R(6); BCR_R(7);
	BCR_R(8); BCR_R(9); BCR_R(10); BCR_R(11); BCR_R(12); BCR_R(13); BCR_R(14); BCR_R(15);
	}
	return v;
}

static void bcr_write(int n, u64 v)
{
	switch (n) {
	BCR_W(0); BCR_W(1); BCR_W(2); BCR_W(3); BCR_W(4); BCR_W(5); BCR_W(6); BCR_W(7);
	BCR_W(8); BCR_W(9); BCR_W(10); BCR_W(11); BCR_W(12); BCR_W(13); BCR_W(14); BCR_W(15);
	}
}

// breakpoint slots this CPU implements (ID_AA64DFR0_EL1.BRPs + 1); never touch
// a DBGBCR beyond them, an unimplemented one is UNDEFINED.
static int brps_here(void)
{
	int n = (int)((read_sysreg(id_aa64dfr0_el1) >> 12) & 0xf) + 1;
	return n > ARM_MAX_BRP ? ARM_MAX_BRP : n;
}

static void rkpvb_step_over(struct pt_regs *regs)
{
	struct debug_info *di = &current->thread.debug;
	int i, n;

	// Ours are EL0 breakpoints, so the hit is always from user mode. If this
	// thread's breakpoints are already suspended, a step past this very hit is
	// already set up (a duplicate slot fired in the same exception): arming a
	// second one would end in a stray SIGTRAP.
	if (!user_mode(regs) || di->bps_disabled)
		return;

	// toggle_bp_registers(AARCH64_DBG_REG_BCR, DBG_ACTIVE_EL0, 0)
	di->bps_disabled = 1;
	n = brps_here();
	for (i = 0; i < n; i++) {
		u64 ctrl = bcr_read(i);
		if ((ctrl & BCR_E) && (ctrl & BCR_PMC_MASK) == BCR_PMC_EL0)
			bcr_write(i, ctrl & ~BCR_E);
	}

	// A pending watchpoint step re-enables breakpoints too when it completes.
	if (di->wps_disabled)
		return;

	if (test_thread_flag(TIF_SINGLESTEP)) {
		di->suspended_step = 1;              // someone else is stepping already
	} else {
		set_thread_flag(TIF_SINGLESTEP);     // user_enable_single_step(current)
		regs->pstate |= DBG_SPSR_SS;
	}
}

// ---- the breakpoint handler (atomic context) ------------------------------
// struct asn1_string_st { int length; int type; unsigned char *data; long flags; }
struct asn1_string_peek { int length; int type; unsigned long data; };

#define PATCH_MAX 512   // the provisioning map is ~20-200 bytes

// What one hit did, for the debug=1 log line (one per hit, rate-limited).
enum hit_result {
	HIT_UNTRACKED, HIT_NOT_TARGET, HIT_BAD_PTR, HIT_SIZE, HIT_READ_FAIL,
	HIT_NO_EDIT, HIT_GREEN, HIT_KEY8_HIDDEN, HIT_WRITE_FAIL,
};
static const char * const hit_name[] = {
	"untracked process", "argv[0] is not the app", "cannot read the ASN1_STRING",
	"value size out of range", "cannot read the value", "no vb_state edit",
	"vb_state -> green", "vb_state key 8 -> 9", "cannot write the value",
};
struct hit_info {
	enum hit_result result;
	unsigned long ptr;                       // x0 (the ASN1_STRING*), as passed
	int len;                                 // ASN1_STRING->length, when read
	int nhead;                               // bytes of head[] filled
	unsigned char head[8];                   // first bytes of the value
};

static void rkpvb_patch_hit(struct pt_regs *regs, struct hit_info *hi)
{
	struct asn1_string_peek st;
	unsigned long obj;
	unsigned char kbuf[PATCH_MAX];
	char pkg[RKPVB_PKG_MAX];
	int newlen, tgt;
	bool did_edit;
	pid_t tgid = current->tgid;
	u64 born = proc_born(current);
	char state = tgid_state(tgid, born);

	hi->result = HIT_UNTRACKED;
	if (!state)
		return;                              // not a process we track
	tgt = target_of(current_uid(), pkg, sizeof(pkg));
	if (tgt < 0)
		return;                              // its app was taken off the list
	hi->result = HIT_NOT_TARGET;
	if (state != 'Y') {                      // not confirmed yet: check argv[0]
		if (!cmdline_matches(pkg, tgt > 0))
			return;
		set_tgid_state(tgid, born, 'Y');
		dlog("confirmed pid=%d (%s)\n", tgid, pkg);
	}

	hi->result = HIT_BAD_PTR;
	obj = regs->regs[0];                     // x0 = ASN1_STRING*
	hi->ptr = obj;
	if (peek_user(&st, obj, sizeof(st)))
		return;
	hi->len = st.length;
	hi->result = HIT_SIZE;
	if (st.length <= 0 || st.length > (int)sizeof(kbuf) || !st.data)
		return;
	hi->result = HIT_READ_FAIL;
	if (peek_user(kbuf, st.data, st.length))
		return;
	hi->nhead = min_t(int, st.length, (int)sizeof(hi->head));
	memcpy(hi->head, kbuf, hi->nhead);

	hi->result = HIT_NO_EDIT;
	newlen = patch_vb(kbuf, st.length, &did_edit);
	if (!did_edit)
		return;

	hi->result = HIT_WRITE_FAIL;
	if (poke_user(st.data, kbuf, newlen))
		return;
	hi->result = newlen != st.length ? HIT_GREEN : HIT_KEY8_HIDDEN;
	if (newlen != st.length) {               // tell conscrypt the new size
		int nl = newlen;
		if (poke_user(obj, &nl, sizeof(nl)))
			hi->result = HIT_WRITE_FAIL;
	}
}

static DEFINE_RATELIMIT_STATE(hit_rs, 5 * HZ, 60);

static void rkpvb_bp_handler(struct perf_event *bp,
			     struct perf_sample_data *data,
			     struct pt_regs *regs)
{
	struct hit_info hi = { 0 };

	rkpvb_patch_hit(regs, &hi);              // never changes control flow
	rkpvb_step_over(regs);                   // always: move the thread on
	if (hi.result == HIT_GREEN || hi.result == HIT_KEY8_HIDDEN)
		atomic_inc(&patched_count);

	if (debug && __ratelimit(&hit_rs))
		pr_info(RKPVB_TAG "hit pid=%d tid=%d x0=%lx len=%d head=%*phN: %s\n",
			current->tgid, current->pid, hi.ptr, hi.len, hi.nhead, hi.head,
			hit_name[hi.result]);
}

// ---- arming / freeing (process context: mutex OK) -------------------------
struct armed {
	struct list_head node;
	struct perf_event *bp;
	struct task_struct *task;
};

static LIST_HEAD(armed_list);
static DEFINE_MUTEX(armed_lock);

// task_works queued by the kprobes and not yet run. Their callback is module
// code, so exit waits for this to reach zero before the module can go.
static atomic_t pending_tw = ATOMIC_INIT(0);

static void arm_free_locked(struct armed *a)   // armed_lock held
{
	list_del(&a->node);
	if (a->bp)
		unregister_hw_breakpoint(a->bp);
	put_task_struct(a->task);
	kfree(a);
}

// reap entries whose task has exited; bounds memory without an exit kprobe.
static void reap_dead(void)                     // armed_lock held
{
	struct armed *a, *tmp;
	list_for_each_entry_safe(a, tmp, &armed_list, node)
		if (a->task->exit_state || !pid_alive(a->task))
			arm_free_locked(a);
}

static bool armed_locked(struct task_struct *task)   // armed_lock held
{
	struct armed *it;
	list_for_each_entry(it, &armed_list, node)
		if (it->task == task)
			return true;
	return false;
}

static void arm_task(struct task_struct *task)
{
	struct perf_event_attr attr;
	struct armed *a;
	struct perf_event *bp;
	bool keep = false;

	if (READ_ONCE(shutting_down) || !bp_addr)
		return;

	mutex_lock(&armed_lock);
	reap_dead();
	if (armed_locked(task)) {
		mutex_unlock(&armed_lock);
		return;
	}
	mutex_unlock(&armed_lock);

	a = kzalloc(sizeof(*a), GFP_KERNEL);
	if (!a)
		return;

	hw_breakpoint_init(&attr);
	attr.bp_addr = bp_addr;
	attr.bp_len = HW_BREAKPOINT_LEN_4;
	attr.bp_type = HW_BREAKPOINT_X;

	bp = register_user_hw_breakpoint(&attr, rkpvb_bp_handler, NULL, task);
	if (IS_ERR_OR_NULL(bp)) {                // NULL: kernel built without hw breakpoints
		dlog("register bp on tid=%d failed: %ld\n", task->pid, PTR_ERR(bp));
		kfree(a);
		return;
	}
	get_task_struct(task);
	a->bp = bp;
	a->task = task;

	// Re-check under the lock: the hot-load scan and a thread's own task_work
	// can race to arm the same thread, and two slots on one address must never
	// both be live; exit may also have started meanwhile.
	mutex_lock(&armed_lock);
	if (!READ_ONCE(shutting_down) && !armed_locked(task)) {
		list_add(&a->node, &armed_list);
		keep = true;
	}
	mutex_unlock(&armed_lock);

	if (!keep) {
		unregister_hw_breakpoint(bp);
		put_task_struct(task);
		kfree(a);
		return;
	}
	dlog("armed tid=%d\n", task->pid);
}

// task_work body: a tracked thread self-arms just before returning to user.
static void arm_tw(struct callback_head *head)
{
	if (!(current->flags & PF_EXITING))
		arm_task(current);
	kfree(head);
	atomic_dec(&pending_tw);                // last touch; exit waits for zero
}

// task_work_add()'s last argument was a bool before 5.10 and TWA_RESUME since:
// both mean "run it on the next return to user space".
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#define RKPVB_TWA TWA_RESUME
#else
#define RKPVB_TWA true
#endif

static void queue_arm(struct task_struct *task)
{
	struct callback_head *tw;
	if (READ_ONCE(shutting_down))
		return;
	tw = kzalloc(sizeof(*tw), GFP_ATOMIC);
	if (!tw)
		return;
	init_task_work(tw, arm_tw);
	atomic_inc(&pending_tw);
	if (task_work_add(task, tw, RKPVB_TWA)) {    // task is dying; nothing to do
		atomic_dec(&pending_tw);
		kfree(tw);
	}
}

// ---- kprobes (atomic context) ---------------------------------------------
static int kp_commit_creds(struct kprobe *p, struct pt_regs *regs)
{
	struct cred *new = (struct cred *)regs->regs[0];
	if (!new || READ_ONCE(shutting_down))
		return 0;
	// Only a process that TAKES a target's uid here (a zygote child or USAP
	// being specialised from root) is new to us. Every execve() also commits
	// creds, and Duck runs dozens of shell helpers that keep its uid: tracking
	// those would only crowd the table, since their argv[0] is never the app's.
	if (is_target(new->uid) && !is_target(current_cred()->uid)) {
		set_tgid_state(current->tgid, proc_born(current), 'U');
		queue_arm(current);
		dlog("tracking pid=%d (uid %u)\n", current->tgid, __kuid_val(new->uid));
	}
	return 0;
}

static int kp_wake_new(struct kprobe *p, struct pt_regs *regs)
{
	struct task_struct *t = (struct task_struct *)regs->regs[0];
	if (!t || READ_ONCE(shutting_down))
		return 0;
	if (t->tgid == t->pid)                  // a new process, not a thread: skip
		return 0;
	if (tgid_state(t->tgid, proc_born(t)))
		queue_arm(t);
	return 0;
}

static struct kprobe kp_cc = { .symbol_name = "commit_creds" };
static struct kprobe kp_wn = { .symbol_name = "wake_up_new_task" };
static bool kp_cc_on, kp_wn_on;

// ---- the same two hooks from tracepoints, for kernels without kprobes -------
#ifdef CONFIG_TRACEPOINTS
static struct tracepoint *tp_rename, *tp_fork;
static bool tp_rename_on, tp_fork_on;

static void tp_find(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "task_rename"))
		tp_rename = tp;
	else if (!strcmp(tp->name, "sched_process_fork"))
		tp_fork = tp;
}

// A zygote child (or USAP) names itself in SpecializeCommon right after it
// takes the app uid and before any app code runs: the stand-in for the
// commit_creds hook. Renames done by exec (helpers Duck runs keep its uid) and
// by threads of a process already tracked are skipped, as there.
static void tp_on_rename(void *data, struct task_struct *task, const char *comm)
{
	if (task != current || READ_ONCE(shutting_down))
		return;
	if (current->in_execve)                 // 4.9 to 6.18 all have it
		return;
	if (!is_target(current_uid()) || tgid_state(current->tgid, proc_born(current)))
		return;
	set_tgid_state(current->tgid, proc_born(current), 'U');
	queue_arm(current);
	dlog("tracking pid=%d (uid %u, rename)\n", current->tgid, __kuid_val(current_uid()));
}

// A new thread of a tracked process, before it first runs: as wake_up_new_task.
static void tp_on_fork(void *data, struct task_struct *parent, struct task_struct *child)
{
	if (READ_ONCE(shutting_down) || child->tgid == child->pid)
		return;
	if (tgid_state(child->tgid, proc_born(child)))
		queue_arm(child);
}

static int tp_hooks_on(void)
{
	int ret;
	for_each_kernel_tracepoint(tp_find, NULL);
	if (!tp_rename || !tp_fork)
		return -ENOENT;
	ret = tracepoint_probe_register(tp_rename, (void *)tp_on_rename, NULL);
	if (ret)
		return ret;
	tp_rename_on = true;
	ret = tracepoint_probe_register(tp_fork, (void *)tp_on_fork, NULL);
	if (ret)
		return ret;
	tp_fork_on = true;
	return 0;
}

static void tp_hooks_off(void)
{
	if (tp_rename_on)
		tracepoint_probe_unregister(tp_rename, (void *)tp_on_rename, NULL);
	if (tp_fork_on)
		tracepoint_probe_unregister(tp_fork, (void *)tp_on_fork, NULL);
	if (tp_rename_on || tp_fork_on)
		tracepoint_synchronize_unregister();     // no probe still running
	tp_rename_on = tp_fork_on = false;
}
#else
static int tp_hooks_on(void) { return -ENOSYS; }
static void tp_hooks_off(void) { }
#endif

static const char *hooks = "none";

// ---- hot-load scan: Duck may already be running when we insmod -------------
#define SCAN_MAX_THREADS 512
static void scan_running(void)
{
	struct task_struct *g, *t, **threads;
	int n = 0, procs = 0, i;

	threads = kcalloc(SCAN_MAX_THREADS, sizeof(*threads), GFP_KERNEL);
	if (!threads)
		return;

	// Track every live process with a target's appid (main process, helper
	// processes, app zygote) and snapshot their threads under one rcu section,
	// taking a ref on each; arm outside rcu, since register_user_hw_breakpoint
	// sleeps. argv[0] still decides, per hit, which of them may ever be patched.
	rcu_read_lock();
	for_each_process(g) {
		if (!is_target(task_uid(g)))
			continue;
		set_tgid_state(g->tgid, proc_born(g), 'U');
		procs++;
		for_each_thread(g, t) {
			if (n >= SCAN_MAX_THREADS)
				break;
			get_task_struct(t);
			threads[n++] = t;
		}
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		arm_task(threads[i]);
		put_task_struct(threads[i]);
	}
	kfree(threads);
	if (n)
		dlog("scan: armed %d thread(s) in %d target process(es)\n", n, procs);
}

// After the apps list shrank: free the breakpoints of threads whose app is no
// longer a target, so they stop taking the exception at all.
static void disarm_non_targets(void)
{
	struct armed *a, *tmp;
	int n = 0;
	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node) {
		bool keep;
		rcu_read_lock();
		keep = is_target(task_uid(a->task));
		rcu_read_unlock();
		if (!keep) {
			arm_free_locked(a);
			n++;
		}
	}
	mutex_unlock(&armed_lock);
	if (n)
		dlog("disarmed %d thread(s) of apps taken off the list\n", n);
}

// ---- the apps parameter: root-only, swappable while loaded -----------------
// cfg_lock orders a write against init (sysfs exists before init runs) and
// exit (it outlives exit until the module is freed).
static DEFINE_MUTEX(cfg_lock);
static bool live;                        // init done: writes arm and disarm

static int apps_set(const char *val, const struct kernel_param *kp)
{
	struct vb_app *tab;
	unsigned long flags;
	int n;

	tab = kcalloc(RKPVB_MAX_APPS, sizeof(*tab), GFP_KERNEL);
	if (!tab)
		return -ENOMEM;
	n = rkpvb_parse_apps(val, tab, RKPVB_MAX_APPS);
	if (n < 0) {
		kfree(tab);
		pr_err(RKPVB_TAG "apps: not uid:package,... - list unchanged\n");
		return -EINVAL;
	}
	mutex_lock(&cfg_lock);
	spin_lock_irqsave(&targets_lock, flags);
	memcpy(apps_tab, tab, sizeof(apps_tab));
	apps_n = n;
	spin_unlock_irqrestore(&targets_lock, flags);
	if (live && !READ_ONCE(shutting_down)) {
		disarm_non_targets();
		scan_running();
		pr_info(RKPVB_TAG "apps: %d besides Duck\n", n);
	}
	mutex_unlock(&cfg_lock);
	kfree(tab);
	return 0;
}

static int apps_get(char *buf, const struct kernel_param *kp)
{
	unsigned long flags;
	int i, len = 0;
	spin_lock_irqsave(&targets_lock, flags);
	for (i = 0; i < apps_n && len < PAGE_SIZE - RKPVB_PKG_MAX - 16; i++)
		len += scnprintf(buf + len, PAGE_SIZE - len, "%s%d:%s", i ? "," : "",
				 apps_tab[i].appid, apps_tab[i].pkg);
	spin_unlock_irqrestore(&targets_lock, flags);
	len += scnprintf(buf + len, PAGE_SIZE - len, "\n");
	return len;
}

static const struct kernel_param_ops apps_ops = {
	.set = apps_set,
	.get = apps_get,
};
module_param_cb(apps, &apps_ops, NULL, 0600);
MODULE_PARM_DESC(apps, "apps besides Duck: uid:package,... (root only; writable while loaded)");

// ---------------------------------------------------------------------------
static void rkpvb_teardown(void)
{
	struct armed *a, *tmp;
	int i;

	WRITE_ONCE(shutting_down, true);
	if (kp_cc_on)
		unregister_kprobe(&kp_cc);           // waits for running pre-handlers
	if (kp_wn_on)
		unregister_kprobe(&kp_wn);
	kp_cc_on = kp_wn_on = false;
	tp_hooks_off();

	// A queued self-arm runs module code when its thread next returns to user
	// space - normally within microseconds of being queued. Wait for all of
	// them before the module text can go away.
	for (i = 0; atomic_read(&pending_tw) > 0 && i < 500; i++)
		msleep(10);
	if (atomic_read(&pending_tw) > 0)
		pr_warn(RKPVB_TAG "%d arm request(s) still queued at unload\n",
			atomic_read(&pending_tw));
	synchronize_rcu();
	msleep(20);                              // let the last arm_tw return

	mutex_lock(&armed_lock);
	list_for_each_entry_safe(a, tmp, &armed_list, node)
		arm_free_locked(a);
	mutex_unlock(&armed_lock);
}

// A custom build is only as right as the source and config it came from. Read
// a few task_struct fields of the loader's own task two ways; on a struct
// layout that does not match the running kernel they disagree, and loading
// stops before anything is hooked.
static bool layout_ok(void)
{
	struct task_struct *t = current;
	return t->mm && t->mm == t->active_mm &&
	       t->group_leader && t->group_leader->tgid == t->tgid &&
	       t->pid == pid_nr(task_pid(t)) && t->tgid == pid_nr(task_tgid(t));
}

// kprobes first (what every GKI build has used); tracepoints when this kernel
// has no kprobes or refuses these two.
static int hooks_on(void)
{
	int ret;
	kp_cc.pre_handler = kp_commit_creds;
	kp_wn.pre_handler = kp_wake_new;
	ret = register_kprobe(&kp_cc);
	if (!ret) {
		kp_cc_on = true;
		ret = register_kprobe(&kp_wn);
		if (!ret) {
			kp_wn_on = true;
			hooks = "kprobes";
			return 0;
		}
		unregister_kprobe(&kp_cc);
		kp_cc_on = false;
	}
	pr_info(RKPVB_TAG "kprobes unavailable (%d); trying tracepoints\n", ret);
	ret = tp_hooks_on();
	if (!ret) {
		hooks = "tracepoints";
		return 0;
	}
	tp_hooks_off();
	return ret;
}

static int __init rkpvb_init(void)
{
	int ret;

	if (!layout_ok()) {
		pr_err(RKPVB_TAG "task_struct does not match this kernel; refusing to load\n");
		return -ENOEXEC;
	}
	if (!bp_addr) {
		pr_err(RKPVB_TAG "no bp_addr given; refusing to load\n");
		return -EINVAL;
	}
	if (duck_uid < 0 && !apps_n) {
		pr_err(RKPVB_TAG "no app to patch: Duck is not installed and no app was picked\n");
		return -EINVAL;
	}
	mutex_lock(&cfg_lock);

	ret = hooks_on();
	if (ret) {
		pr_err(RKPVB_TAG "no kprobes or tracepoints to hook: %d\n", ret);
		mutex_unlock(&cfg_lock);
		rkpvb_teardown();
		return ret;
	}

	scan_running();
	live = true;
	mutex_unlock(&cfg_lock);

	pr_info(RKPVB_TAG "loaded; bp_addr=0x%lx duck_uid=%d apps=%d hooks=%s\n",
		bp_addr, duck_uid, apps_n, hooks);
	return 0;
}

static void __exit rkpvb_exit(void)
{
	mutex_lock(&cfg_lock);                   // no apps write runs past this
	WRITE_ONCE(shutting_down, true);
	mutex_unlock(&cfg_lock);
	rkpvb_teardown();
	pr_info(RKPVB_TAG "unloaded\n");
}

module_init(rkpvb_init);
module_exit(rkpvb_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Najip Ali Munajat");
MODULE_DESCRIPTION("RKP vb_state patch for Duck Detector and picked apps via per-task hw breakpoint");
