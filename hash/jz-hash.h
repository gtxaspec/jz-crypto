/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Ingenic JZ hash hardware accelerator
 *
 * Supports all T-series SoCs:
 *   T10-T31, T40/T41 (PRJ007 register layout)
 *   T32/T33           (PRJ008 register layout)
 *
 * Algorithms: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512.
 * Incremental digest via init/update/final on a per-fd session, plus
 * a one-shot IOCTL_HASH_DO for atomic operation (no lock-across-syscalls).
 */
#ifndef __JZ_HASH_H__
#define __JZ_HASH_H__

#include <linux/ioctl.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/completion.h>
#include <linux/clk.h>

enum jz_hash_algo {
	JZ_HASH_MD5	= 0,
	JZ_HASH_SHA1	= 1,
	JZ_HASH_SHA224	= 2,
	JZ_HASH_SHA256	= 3,
	JZ_HASH_SHA384	= 4,
	JZ_HASH_SHA512	= 5,
};

/*
 * Public ABI.
 *
 * UPDATE: submit block-aligned input (64 bytes for MD5/SHA1/SHA224/SHA256,
 *         128 bytes for SHA384/SHA512). @digest/@digest_len ignored.
 * FINAL:  submit final block-aligned padded input (may be zero length).
 *         Digest written to @digest; @digest_len set to bytes written.
 * DO:     one-shot — init+update+final in one syscall. @src is the full
 *         padded message. @digest receives the digest.
 */
struct hash_para {
	unsigned int algo;			/* enum jz_hash_algo */
	unsigned char __user *src;		/* input (block-aligned) */
	unsigned int src_len;			/* input byte count */
	unsigned char __user *digest;		/* output — FINAL/DO only */
	unsigned int digest_len;		/* output: bytes written (FINAL/DO) */
};

/* ioctl interface */
#define JZHASH_IOC_MAGIC	'H'
#define IOCTL_HASH_GET_PARA	_IOR(JZHASH_IOC_MAGIC, 110, struct hash_para)
#define IOCTL_HASH_INIT		_IOW(JZHASH_IOC_MAGIC, 120, struct hash_para)
#define IOCTL_HASH_UPDATE	_IOW(JZHASH_IOC_MAGIC, 121, struct hash_para)
#define IOCTL_HASH_FINAL	_IOWR(JZHASH_IOC_MAGIC, 122, struct hash_para)
#define IOCTL_HASH_DO		_IOWR(JZHASH_IOC_MAGIC, 123, struct hash_para)

/*
 * Register offsets.
 *
 * PRJ007 (T10-T31, T40, T41):
 *   HSDI/HSDO/HSCG packed at 0x14/0x18/0x1c.
 * PRJ008 (T32, T33):
 *   HSBNUM inserted at 0x14; HSDI/HSDO/HSCG shifted to 0x18/0x1c/0x20.
 */
#if defined(CONFIG_SOC_PRJ008)
#define HASH_HSCR	0x00
#define HASH_HSSR	0x04
#define HASH_HSINTM	0x08
#define HASH_HSSA	0x0c
#define HASH_HSTC	0x10		/* DMA transfer count (32-bit words) */
#define HASH_HSBNUM	0x14		/* total block count (16-byte units) */
#define HASH_HSDI	0x18
#define HASH_HSDO	0x1c
#define HASH_HSCG	0x20
#define HASH_REG_SPAN	0x24
#else
#define HASH_HSCR	0x00
#define HASH_HSSR	0x04
#define HASH_HSINTM	0x08
#define HASH_HSSA	0x0c
#define HASH_HSTC	0x10		/* DMA transfer count (64-byte SHA blocks) */
#define HASH_HSDI	0x14
#define HASH_HSDO	0x18
#define HASH_HSCG	0x1c
#define HASH_REG_SPAN	0x20
#endif

/* HSCR bits (verified against vendor driver for both PRJ007 and PRJ008) */
#define HSCR_ENABLE	(1U << 0)
#define HSCR_MODE_SHIFT	1		/* bits 1-3: algorithm select */
#define HSCR_MODE_MASK	(0x7U << HSCR_MODE_SHIFT)
#define HSCR_INIT	(1U << 4)	/* reset internal digest state */
#define HSCR_DMA_EN	(1U << 5)
#define HSCR_DMA_START	(1U << 6)
#define HSCR_SHA_MODE	(1U << 7)	/* SHA family (set for non-MD5) */
#define HSCR_MD5_MODE	(1U << 8)	/* MD5 family */
#define HSCR_DEFAULT	0x30000000U	/* vendor reset value */

/* HSSR / HSINTM bits — write-1-to-clear semantics on HSSR */
#define HSSR_ORD	(1U << 0)	/* one-round done (last DMA burst) */
#define HSSR_MRD	(1U << 1)	/* multi-round done (intermediate) */
#define HSSR_DONE_MASK	(HSSR_ORD | HSSR_MRD)

/* HSCG bits */
#define HSCG_CLK_EN	(1U << 0)

/* Digest word counts (32-bit words read from HSDO) */
#define HASH_ROUNDS_MD5		4
#define HASH_ROUNDS_SHA1	5
#define HASH_ROUNDS_SHA224	7
#define HASH_ROUNDS_SHA256	8
#define HASH_ROUNDS_SHA384	12
#define HASH_ROUNDS_SHA512	16

/* Per-fd session */
struct hash_session {
	struct hash_operation *hash;
	int algo;		/* enum jz_hash_algo; -1 if not initialized */
	int streaming;		/* 1 between INIT and FINAL */
};

/*
 * Global device state. One instance per hardware engine.
 *
 * Locking model:
 *   @lock is held (a) for the entire duration of a streaming session
 *   (from IOCTL_HASH_INIT until IOCTL_HASH_FINAL — or until the owning
 *   fd is closed), and (b) for the entire IOCTL_HASH_DO call. This
 *   protects the hardware's internal digest state from being clobbered
 *   by a concurrent user.
 *
 *   @owner names the fd that holds @lock. release() checks this and
 *   drops the lock if the owning fd closes mid-stream (e.g. process
 *   killed after INIT but before FINAL).
 */
struct hash_operation {
	struct miscdevice hash_dev;
	struct resource *res;
	void __iomem *iomem;
	struct clk *clk;
	struct device *dev;
	int irq;
	char name[16];

	dma_addr_t src_addr_p;
	unsigned char *src_addr_v;
	unsigned int dma_datalen;

	struct mutex lock;			/* held across init..final or for entire DO */
	struct file *owner;			/* non-NULL: fd holding @lock */
	struct completion done_comp;
};

#define JZ_HASH_DMA_DATALEN	(16 * 1024)

#define miscdev_to_hashops(mdev) \
	container_of(mdev, struct hash_operation, hash_dev)

static inline unsigned int hash_reg_read(struct hash_operation *h, int offset)
{
	return readl(h->iomem + offset);
}

static inline void hash_reg_write(struct hash_operation *h, int offset,
				  unsigned int val)
{
	writel(val, h->iomem + offset);
}

static inline void hash_reg_set(struct hash_operation *h, int offset,
				unsigned int bits)
{
	hash_reg_write(h, offset, hash_reg_read(h, offset) | bits);
}

/*
 * Block size and digest length per algorithm.
 * Block size: chunk size the hardware consumes per round.
 *   MD5/SHA1/SHA224/SHA256: 64 bytes (512 bits)
 *   SHA384/SHA512:         128 bytes (1024 bits)
 * Digest length: number of 32-bit words written to HSDO by FINAL.
 */
static inline unsigned int hash_block_size(int algo)
{
	switch (algo) {
	case JZ_HASH_MD5:
	case JZ_HASH_SHA1:
	case JZ_HASH_SHA224:
	case JZ_HASH_SHA256:
		return 64;
	case JZ_HASH_SHA384:
	case JZ_HASH_SHA512:
		return 128;
	default:
		return 0;
	}
}

static inline unsigned int hash_digest_rounds(int algo)
{
	switch (algo) {
	case JZ_HASH_MD5:	return HASH_ROUNDS_MD5;
	case JZ_HASH_SHA1:	return HASH_ROUNDS_SHA1;
	case JZ_HASH_SHA224:	return HASH_ROUNDS_SHA224;
	case JZ_HASH_SHA256:	return HASH_ROUNDS_SHA256;
	case JZ_HASH_SHA384:	return HASH_ROUNDS_SHA384;
	case JZ_HASH_SHA512:	return HASH_ROUNDS_SHA512;
	default:		return 0;
	}
}

#endif /* __JZ_HASH_H__ */
