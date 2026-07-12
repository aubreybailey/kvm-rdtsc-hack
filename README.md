# kvm-rdtsc — Hide VM Exit Overhead from Guest RDTSC

An out-of-tree Linux kernel module that hides KVM VM exit timing overhead from guest RDTSC measurements. This defeats RDTSC-based VM detection used by anti-cheat software (EAC, BattlEye) and tools like [pafish](https://github.com/a0rtega/pafish).

## What it does

When a guest executes `RDTSC` → `CPUID` → `RDTSC`, the second RDTSC normally shows ~5000+ cycles of overhead from the CPUID VM exit. Anti-cheat detects this as evidence of virtualization. This module intercepts RDTSC and returns synthetic TSC values with the exit overhead subtracted, making the delta look like bare-metal (~25 cycles).

**Passes both pafish RDTSC tests simultaneously:**
- `[*] Checking the difference between CPU timestamp counters (rdtsc) ... OK`
- `[*] Checking the difference between CPU timestamp counters (rdtsc) forcing VM exit ... OK`

## How it works

Uses ftrace to hook KVM functions (no kernel patching required):

1. **`svm_vcpu_run`** — Before each VMRUN, sets RDTSC intercept and accumulates exit time from the previous timing-sensitive exit. Uses a single `rdtsc()` for both accumulation and the entry timestamp, eliminating measurement gaps.

2. **`svm_handle_exit`** — On RDTSC/RDTSCP exits, returns `host_tsc - total_accumulated_exit_time - current_exit_duration`. This makes the synthetic TSC value independent of handler execution time.

3. **`kvm_emulate_cpuid` / `kvm_emulate_wbinvd` / etc.** — Mark exits as "timing-sensitive" so their overhead is subtracted from future RDTSC results.

The key insight: by accumulating `exit_time - NATIVE_RDTSC_COST` (25 cycles) for RDTSC exits, consecutive `rdtsc; rdtsc` in the guest shows exactly 25 cycles — matching bare-metal behavior. Non-timing-sensitive exits (interrupts, I/O) are NOT subtracted, so they appear naturally in the guest TSC as they would on real hardware.

## Requirements

- Linux kernel 6.x+ (tested on 7.0.0-27-generic)
- AMD CPU with SVM (uses AMD VMCB structures)
- KVM + kvm_amd loaded
- Secure Boot: MOK-signed module or Secure Boot disabled

## Build & Load

```bash
make
# Sign for Secure Boot (if needed)
/usr/src/linux-headers-$(uname -r)/scripts/sign-file sha256 \
    /path/to/MOK.priv /path/to/MOK.der kvm-rdtsc.ko

sudo insmod kvm-rdtsc.ko
# Check: dmesg | grep kvm_rdtsc
```

## Safe Unload

The module includes safe shutdown — it clears RDTSC intercept bits from all VMCBs before unhooking, preventing the "unexpected exit reason 0x6e" crash that occurs if intercepts are left in place without a handler.

```bash
sudo rmmod kvm_rdtsc
# VM continues running normally
```

## Lineage

This module merges techniques from three projects:

- **[h33p/kvm-rdtsc-hack](https://github.com/h33p/kvm-rdtsc-hack)** — Ftrace hook framework, per-vCPU tracking, kallsyms resolution
- **[SamuelTulach/BetterTiming](https://github.com/SamuelTulach/BetterTiming)** — Cumulative exit-time algorithm (total_exit_time concept)
- **[WCharacter/RDTSC-KVM-Handler](https://github.com/WCharacter/RDTSC-KVM-Handler)** — Direct RDTSC interception via SVM exit handling

The original projects targeted older kernels (5.x) with APIs that no longer exist in 6.x+. This version is rewritten for modern kernels using `svm_vcpu_run` and `svm_handle_exit` hooks.

## Limitations

- **AMD only** — Uses SVM VMCB structures. Intel VMX support would require different offsets.
- **Affects all VMs** — Intercepts RDTSC for every guest vCPU on the host. A per-VM filter is not yet implemented.
- **Hardcoded struct offsets** — `VMCB_PTR_OFFSET` (0x1a60) is kernel-version-specific. If your kernel's `struct vcpu_svm` layout differs, the module will crash. Verify with: `pahole -C vcpu_svm /usr/lib/debug/lib/modules/$(uname -r)/kernel/arch/x86/kvm/kvm-amd.ko`
- **Performance overhead** — Every guest RDTSC causes a VM exit (~2000 cycles overhead per call). Negligible for gaming, noticeable for RDTSC-heavy workloads.

## License

GPL-2.0 (inherited from kvm-rdtsc-hack)
