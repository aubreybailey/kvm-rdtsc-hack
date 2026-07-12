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
	insmod kvm-rdtsc.ko constant_tsc_offset=1600

unload:
	rmmod kvm-rdtsc
