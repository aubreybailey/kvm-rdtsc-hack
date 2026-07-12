#include "hook.h"
#include <linux/kvm_types.h>
#include <linux/kvm_host.h>
#include <linux/delay.h>
#include <linux/sched.h>
#include <asm/kvm_host.h>
#include <asm/svm.h>
#include "kallsyms.c"

MODULE_DESCRIPTION("KVM RDTSC interception — hides VM exit overhead from guest RDTSC.");
MODULE_AUTHOR("Merged from kvm-rdtsc-hack + BetterTiming");
MODULE_LICENSE("GPL");

static int vmhook_init(void);
static void vmhook_fini(void);

module_init(vmhook_init);
module_exit(vmhook_fini);

#define printkvm(format, ...) printk(KBUILD_MODNAME ": " format, ##__VA_ARGS__)

#define VMCB_PTR_OFFSET   0x1a60
#define VMCB_TSC_OFFSET   0x50
#define VMCB_EXIT_CODE    0x70
#define VMCB_CLEAN_BITS   0xc0

/*
 * Bare-metal cost of the rdtsc instruction on Zen 4/5 (~25 cycles).
 * This "leaks through" per intercepted RDTSC so consecutive rdtsc;rdtsc
 * in the guest shows a realistic delta instead of 0.
 */
#define NATIVE_RDTSC_COST 25

#define TS_NONE       0
#define TS_FULL       1  /* CPUID/WBINVD/etc — accumulate full exit time */
#define TS_RDTSC      2  /* RDTSC — accumulate exit time minus native cost */

static int target_pid;
module_param(target_pid, int, 0644);
MODULE_PARM_DESC(target_pid, "QEMU PID to target (0 = all VMs)");

static bool shutting_down;

static int (*fn_skip_instruction)(struct kvm_vcpu *vcpu);

struct vcpu_timing_info {
	struct kvm_vcpu *vcpu;
	u64 last_entry_tsc;
	u64 total_exit_time;
	int timing_sensitive;
} vcpu_timing[KVM_MAX_VCPUS];

static struct vcpu_timing_info *get_timing_info(struct kvm_vcpu *vcpu)
{
	struct vcpu_timing_info *info = &vcpu_timing[vcpu->vcpu_idx];

	if (info->vcpu != vcpu) {
		*info = (struct vcpu_timing_info) {
			.vcpu = vcpu,
			.last_entry_tsc = 0,
			.total_exit_time = 0,
			.timing_sensitive = TS_NONE
		};
	}

	return info;
}

static inline void *get_vmcb(struct kvm_vcpu *vcpu)
{
	return *(void **)((char *)vcpu + VMCB_PTR_OFFSET);
}

/*
 * svm_vcpu_run hook — wraps each VMRUN/VMEXIT cycle.
 *
 * Accumulation happens here (not in the RDTSC handler) to capture the
 * FULL exit round-trip including hardware VMRUN/VMEXIT transitions and
 * the handler-to-VMRUN gap.  A single rdtsc() is used for both the
 * accumulation measurement and the new last_entry_tsc, eliminating any
 * gap between them and giving an exact delta of NATIVE_RDTSC_COST
 * between consecutive intercepted RDTSCs.
 */
DEFINE_STATIC_FUNCTION_HOOK(int, svm_vcpu_run, struct kvm_vcpu *vcpu,
			    bool spec_ctrl_intercepted)
{
	DEFINE_ORIGINAL(svm_vcpu_run);
	struct vcpu_timing_info *info;
	void *vmcb;
	u32 *intercepts;
	int ts;
	u64 now;

	if (target_pid && current->tgid != target_pid)
		return orig_fn(vcpu, spec_ctrl_intercepted);

	info = get_timing_info(vcpu);

	if (READ_ONCE(shutting_down)) {
		vmcb = get_vmcb(vcpu);
		if (vmcb) {
			intercepts = (u32 *)vmcb;
			intercepts[INTERCEPT_RDTSC / 32] &=
				~(1u << (INTERCEPT_RDTSC % 32));
			intercepts[INTERCEPT_RDTSCP / 32] &=
				~(1u << (INTERCEPT_RDTSCP % 32));
			*(u32 *)((char *)vmcb + VMCB_CLEAN_BITS) &= ~1u;
		}
		return orig_fn(vcpu, spec_ctrl_intercepted);
	}

	ts = info->timing_sensitive;

	vmcb = get_vmcb(vcpu);
	if (vmcb) {
		intercepts = (u32 *)vmcb;
		intercepts[INTERCEPT_RDTSC / 32] |=
			(1u << (INTERCEPT_RDTSC % 32));
		intercepts[INTERCEPT_RDTSCP / 32] |=
			(1u << (INTERCEPT_RDTSCP % 32));
		*(u32 *)((char *)vmcb + VMCB_CLEAN_BITS) &= ~1u;
	}

	now = rdtsc();
	if (ts && info->last_entry_tsc) {
		u64 exit_time = now - info->last_entry_tsc;

		if (ts == TS_RDTSC && exit_time > NATIVE_RDTSC_COST)
			exit_time -= NATIVE_RDTSC_COST;
		info->total_exit_time += exit_time;
		info->timing_sensitive = TS_NONE;
	}
	info->last_entry_tsc = now;

	return orig_fn(vcpu, spec_ctrl_intercepted);
}

/*
 * svm_handle_exit hook — intercept RDTSC/RDTSCP VM exits.
 *
 * Returns synthetic TSC = now - (total_exit_time + exit_duration).
 * This simplifies to last_entry_tsc - total_exit_time, making the
 * result independent of handler execution time.  The handler does NOT
 * accumulate exit_duration into total — that's done by svm_vcpu_run
 * on the next entry (with NATIVE_RDTSC_COST subtracted).
 */
DEFINE_STATIC_FUNCTION_HOOK(int, svm_handle_exit, struct kvm_vcpu *vcpu,
			    int exit_fastpath)
{
	DEFINE_ORIGINAL(svm_handle_exit);
	struct vcpu_timing_info *info;
	void *vmcb;
	u64 exit_code, now, exit_duration, adjusted;

	if (target_pid && current->tgid != target_pid)
		return orig_fn(vcpu, exit_fastpath);

	info = get_timing_info(vcpu);
	vmcb = get_vmcb(vcpu);

	if (!vmcb)
		return orig_fn(vcpu, exit_fastpath);

	exit_code = *(u64 *)((char *)vmcb + VMCB_EXIT_CODE);

	if (exit_code == SVM_EXIT_RDTSC || exit_code == SVM_EXIT_RDTSCP) {
		now = rdtsc();
		exit_duration = now - info->last_entry_tsc;
		adjusted = now - (info->total_exit_time + exit_duration);

		vcpu->arch.regs[VCPU_REGS_RAX] = (u32)adjusted;
		vcpu->arch.regs[VCPU_REGS_RDX] = (u32)(adjusted >> 32);

		if (exit_code == SVM_EXIT_RDTSCP)
			vcpu->arch.regs[VCPU_REGS_RCX] = 0;

		fn_skip_instruction(vcpu);
		info->timing_sensitive = TS_RDTSC;

		return 1;
	}

	return orig_fn(vcpu, exit_fastpath);
}

DEFINE_STATIC_FUNCTION_HOOK(int, kvm_emulate_cpuid, struct kvm_vcpu *vcpu)
{
	DEFINE_ORIGINAL(kvm_emulate_cpuid);
	if (!target_pid || current->tgid == target_pid)
		get_timing_info(vcpu)->timing_sensitive = TS_FULL;
	return orig_fn(vcpu);
}

DEFINE_STATIC_FUNCTION_HOOK(int, kvm_emulate_wbinvd, struct kvm_vcpu *vcpu)
{
	DEFINE_ORIGINAL(kvm_emulate_wbinvd);
	if (!target_pid || current->tgid == target_pid)
		get_timing_info(vcpu)->timing_sensitive = TS_FULL;
	return orig_fn(vcpu);
}

DEFINE_STATIC_FUNCTION_HOOK(int, kvm_emulate_xsetbv, struct kvm_vcpu *vcpu)
{
	DEFINE_ORIGINAL(kvm_emulate_xsetbv);
	if (!target_pid || current->tgid == target_pid)
		get_timing_info(vcpu)->timing_sensitive = TS_FULL;
	return orig_fn(vcpu);
}

DEFINE_STATIC_FUNCTION_HOOK(int, kvm_emulate_invd, struct kvm_vcpu *vcpu)
{
	DEFINE_ORIGINAL(kvm_emulate_invd);
	if (!target_pid || current->tgid == target_pid)
		get_timing_info(vcpu)->timing_sensitive = TS_FULL;
	return orig_fn(vcpu);
}

static const fthinit_t hook_list[] = {
	HLIST_NAME_ENTRY(svm_vcpu_run),
	HLIST_NAME_ENTRY(svm_handle_exit),
	HLIST_NAME_ENTRY(kvm_emulate_cpuid),
	HLIST_NAME_ENTRY(kvm_emulate_wbinvd),
	HLIST_NAME_ENTRY(kvm_emulate_xsetbv),
	HLIST_NAME_ENTRY(kvm_emulate_invd),
};

static int vmhook_init(void)
{
	int ret;

	printkvm("initializing...\n");

	ret = init_kallsyms();
	if (ret) {
		printkvm("kallsyms_lookup_name resolution failed (ret=%d)\n",
			 ret);
		return ret;
	}

	fn_skip_instruction = (typeof(fn_skip_instruction))
		kallsyms_lookup_name("kvm_skip_emulated_instruction");

	if (!fn_skip_instruction) {
		printkvm("FATAL: kvm_skip_emulated_instruction not found\n");
		return -ENOENT;
	}

	WRITE_ONCE(shutting_down, false);

	ret = start_hook_list(hook_list, ARRAY_SIZE(hook_list));

	if (ret == 1) {
		printkvm("failed: ftrace_set_filter_ip error\n");
		return -EFAULT;
	} else if (ret == 2) {
		printkvm("failed: register_ftrace_function error\n");
		return -EFAULT;
	} else if (ret) {
		printkvm("failed: hook setup error %d\n", ret);
		return -EFAULT;
	}

	printkvm("initialized (%zu hooks, native_rdtsc_cost=%d)\n",
		 ARRAY_SIZE(hook_list), NATIVE_RDTSC_COST);
	return 0;
}

static void vmhook_fini(void)
{
	int i, ret;

	printkvm("unloading...\n");

	WRITE_ONCE(shutting_down, true);
	msleep(200);

	for (i = 0; i < KVM_MAX_VCPUS; i++) {
		struct vcpu_timing_info *info = &vcpu_timing[i];

		if (info->vcpu) {
			void *vmcb = get_vmcb(info->vcpu);

			if (vmcb) {
				u32 *intercepts = (u32 *)vmcb;

				intercepts[INTERCEPT_RDTSC / 32] &=
					~(1u << (INTERCEPT_RDTSC % 32));
				intercepts[INTERCEPT_RDTSCP / 32] &=
					~(1u << (INTERCEPT_RDTSCP % 32));
				*(u32 *)((char *)vmcb + VMCB_CLEAN_BITS) &=
					~1u;
			}
		}
	}

	ret = end_hook_list(hook_list, ARRAY_SIZE(hook_list));
	if (ret)
		printkvm("warning: ftrace unhook failed (ret=%d)\n", ret);

	printkvm("unloaded\n");
}
