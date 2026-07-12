obj-m += kvm-rdtsc.o
kvm-rdtsc-objs := main.o hook.o

ccflags-y += -std=gnu11

KDIR := /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

install:
	$(MAKE) -C $(KDIR) M=$(PWD) modules_install
	depmod -a

load:
	@PID=$$(pgrep -f 'qemu.*win11' | head -1); \
	if [ -n "$$PID" ]; then \
		echo "Loading with target_pid=$$PID (win11)"; \
		insmod kvm-rdtsc.ko target_pid=$$PID; \
	else \
		echo "win11 not running, loading for all VMs"; \
		insmod kvm-rdtsc.ko; \
	fi

unload:
	rmmod kvm-rdtsc
