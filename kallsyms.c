#include <linux/module.h>
#include <linux/kprobes.h>

typedef unsigned long (*kallsyms_fn_t)(const char *);

static kallsyms_fn_t real_kallsyms_lookup_name;

int init_kallsyms(void);
unsigned long kallsyms_lookup_name(const char *name)
{
	return real_kallsyms_lookup_name(name);
}

int init_kallsyms(void)
{
	struct kprobe kp = {0};
	int ret;

	kp.symbol_name = "kallsyms_lookup_name";

	ret = register_kprobe(&kp);
	if (ret < 0)
		return ret;

	real_kallsyms_lookup_name = (kallsyms_fn_t)kp.addr;
	unregister_kprobe(&kp);

	return 0;
}
