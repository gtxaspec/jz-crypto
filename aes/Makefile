KDIR   ?= $(HOME)/projects/thingino/thingino-linux
CROSS  ?= $(HOME)/toolchains/mipsel-thingino-linux-uclibc_sdk-buildroot/bin/mipsel-linux-
ARCH   ?= mips

obj-m := jz-aes.o

all:
	$(MAKE) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS) -C $(KDIR) M=$(CURDIR) modules

clean:
	$(MAKE) ARCH=$(ARCH) CROSS_COMPILE=$(CROSS) -C $(KDIR) M=$(CURDIR) clean

# Userspace test program
test_aes: test_aes.c test_aes.h
	$(CROSS)gcc -O2 -Wall -o $@ $<

deploy: all test_aes
	scp jz-aes.ko test_aes root@10.25.1.204:/tmp/

.PHONY: all clean deploy
