#
# jz-crypto — Ingenic T-series hardware crypto accelerators
#
# Two separate kernel modules under one umbrella:
#   aes/   — AES-128/192/256 ECB/CBC engine + mbedTLS AES_ALT
#   hash/  — MD5/SHA1/SHA224/SHA256/SHA384/SHA512 engine + mbedTLS SHA_ALT
#

.PHONY: all aes hash clean

all: aes hash

aes:
	$(MAKE) -C aes all

hash:
	$(MAKE) -C hash all

clean:
	$(MAKE) -C aes clean
	$(MAKE) -C hash clean
