KDIR   ?= $(HOME)/projects/thingino/thingino-linux
CROSS  ?= $(HOME)/toolchains/mipsel-thingino-linux-uclibc_sdk-buildroot/bin/mipsel-linux-
ARCH   ?= mips

obj-m := jz-hash.o

all:
	$(MAKE) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS) -C $(KDIR) M=$(CURDIR) clean

.PHONY: all clean
