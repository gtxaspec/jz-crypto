// SPDX-License-Identifier: GPL-2.0
/*
 * Ingenic JZ hash hardware accelerator driver.
 *
 * Based on the Ingenic T33 SDK sample_hash driver, cleaned up to cover
 * the full T-series range with correct locking, IRQ handling, and
 * kernel-version compat.
 *
 * Supports all T-series SoCs:
 *   T10-T31, T40/T41 — PRJ007 register layout
 *   T32/T33           — PRJ008 register layout
 *
 * Algorithms: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512.
 *
 * Concurrency:
 *   Multiple fds may open /dev/hash simultaneously. A single mutex
 *   (hash->lock) serializes access to the HW engine. It is held:
 *     (a) for the duration of a streaming session (INIT .. FINAL) —
 *         no other fd may use the engine between those calls;
 *     (b) for the entire IOCTL_HASH_DO call.
 *   release() drops the lock if the fd that called INIT is closed
 *   without calling FINAL (e.g. process killed).
 */

#include <linux/err.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/clk.h>
#include <linux/platform_device.h>
#include <linux/io.h>
#include <linux/interrupt.h>
#include <linux/dma-mapping.h>
#include <linux/version.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include <soc/base.h>
#if defined(CONFIG_SOC_T40) || defined(CONFIG_SOC_T41)
#include <dt-bindings/interrupt-controller/t40-irq.h>
#elif defined(CONFIG_SOC_PRJ007)
#include <dt-bindings/interrupt-controller/PRJ007-irq.h>
#elif defined(CONFIG_SOC_PRJ008)
#include <dt-bindings/interrupt-controller/PRJ008-irq.h>
#else
#include <soc/irq.h>
#endif

#include "jz-hash.h"

/*
 * SoC guard — the hash engine was first introduced in T21. T20 has no
 * hash block. Bail at compile time with a friendly message rather than
 * failing obscurely on missing HASH_IOBASE / IRQ_HASH.
 */
#if defined(CONFIG_SOC_T10) || defined(CONFIG_SOC_T20)
#error "T10/T20 do not have a hash engine; build jz-hash only on T21+"
#endif

/*
 * DMA allocation compat — dma_alloc_noncoherent signature changed in 5.9.
 * Noncoherent with explicit sync is 2-3x faster than coherent on MIPS.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
#define jz_dma_alloc(dev, sz, dma, gfp) \
	dma_alloc_noncoherent(dev, sz, dma, DMA_TO_DEVICE, gfp)
#define jz_dma_free(dev, sz, va, dma) \
	dma_free_noncoherent(dev, sz, va, dma, DMA_TO_DEVICE)
#else
#define jz_dma_alloc(dev, sz, dma, gfp) \
	dma_alloc_noncoherent(dev, sz, dma, gfp)
#define jz_dma_free(dev, sz, va, dma) \
	dma_free_noncoherent(dev, sz, va, dma)
#endif

/*
 * reinit_completion() was added in 3.13. Earlier kernels had
 * INIT_COMPLETION() which zeroes the done counter the same way.
 * Either works once the completion struct has been initialized.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(3, 13, 0)
#define reinit_completion(x)	INIT_COMPLETION(*(x))
#endif

/* Timeout per DMA burst — generous but catches a stuck engine. */
#define HASH_DMA_TIMEOUT_MS	1000

/* --- Hardware primitives ------------------------------------------------- */

/*
 * Reset HSCR to a known state and configure the algorithm.
 * Caller must hold hash->lock.
 */
static void jz_hash_hw_init(struct hash_operation *hash, int algo)
{
	unsigned int mode;

	/* Mode bits (from vendor driver) */
	switch (algo) {
	case JZ_HASH_MD5:	mode = 0; break;
	case JZ_HASH_SHA1:	mode = 1; break;
	case JZ_HASH_SHA224:	mode = 2; break;
	case JZ_HASH_SHA256:	mode = 3; break;
	case JZ_HASH_SHA384:	mode = 4; break;
	case JZ_HASH_SHA512:	mode = 5; break;
	default:		mode = 0; break;
	}

	/* Reset registers to defaults. */
	hash_reg_write(hash, HASH_HSCR, HSCR_DEFAULT);
	hash_reg_write(hash, HASH_HSSR, 0);
	hash_reg_write(hash, HASH_HSINTM, 0);
	hash_reg_write(hash, HASH_HSTC, 0);
	hash_reg_write(hash, HASH_HSSA, 0);
	hash_reg_write(hash, HASH_HSCG, 0);

	/* Enable clock. */
	hash_reg_set(hash, HASH_HSCG, HSCG_CLK_EN);

	/* Algorithm select + enable + family bit + init (reset digest state). */
	hash_reg_write(hash, HASH_HSCR,
		       HSCR_DEFAULT |
		       (mode << HSCR_MODE_SHIFT) |
		       HSCR_ENABLE |
		       (algo == JZ_HASH_MD5 ? HSCR_MD5_MODE : HSCR_SHA_MODE) |
		       HSCR_INIT);
}

/*
 * Submit one DMA burst and wait for completion.
 * @data: kernel virtual address of data to hash (must be in hash->src_addr_v).
 * @len:  byte length (must be a multiple of the algorithm's block size).
 * Caller must hold hash->lock.
 */
static int jz_hash_hw_dma(struct hash_operation *hash, unsigned int len)
{
	long remaining;
	unsigned int hscr;

	/* Arm completion *before* kicking DMA — reinit must precede any
	 * chance of the IRQ firing. */
	reinit_completion(&hash->done_comp);

	/* Clear stale done bits, unmask both done interrupts. */
	hash_reg_write(hash, HASH_HSSR, HSSR_DONE_MASK);
	hash_reg_write(hash, HASH_HSINTM, HSSR_DONE_MASK);

	/* Program transfer count for this DMA burst. */
#if defined(CONFIG_SOC_PRJ008)
	hash_reg_write(hash, HASH_HSTC, len / 4);		/* 32-bit words */
#else
	hash_reg_write(hash, HASH_HSTC, len / 64);		/* 64-byte SHA blocks */
#endif
	hash_reg_write(hash, HASH_HSSA, hash->src_addr_p);

	dma_sync_single_for_device(hash->dev, hash->src_addr_p, len,
				   DMA_TO_DEVICE);

	/* Enable DMA channel, then kick off. Two writes because DMA_START
	 * is edge-triggered — keeping them separate matches vendor ordering
	 * and avoids races on slower SoCs. */
	hscr = hash_reg_read(hash, HASH_HSCR);
	hash_reg_write(hash, HASH_HSCR, hscr | HSCR_DMA_EN);
	hash_reg_set(hash, HASH_HSCR, HSCR_DMA_START);

	remaining = wait_for_completion_killable_timeout(
			&hash->done_comp,
			msecs_to_jiffies(HASH_DMA_TIMEOUT_MS));
	if (remaining == 0) {
		dev_err(hash->dev, "DMA burst timed out (len=%u)\n", len);
		return -ETIMEDOUT;
	}
	if (remaining < 0)
		return (int)remaining;		/* -ERESTARTSYS */

	return 0;
}

/*
 * Consume @src/@src_len bytes in JZ_HASH_DMA_DATALEN-sized chunks.
 * Caller must hold hash->lock.
 */
static int jz_hash_feed(struct hash_operation *hash,
			const unsigned char __user *src, unsigned int src_len,
			unsigned int block_size)
{
	unsigned int offset = 0;
	int ret;

	if (src_len % block_size)
		return -EINVAL;

	/* PRJ008 needs total block count (16-byte units) up front. */
#if defined(CONFIG_SOC_PRJ008)
	hash_reg_write(hash, HASH_HSBNUM, src_len / 16);
#endif

	while (offset < src_len) {
		unsigned int len = min_t(unsigned int,
					 src_len - offset,
					 hash->dma_datalen);

		/* Round down to block boundary for intermediate chunks.
		 * Final chunk is handled naturally since src_len is already
		 * block-aligned. */
		len -= len % block_size;
		if (!len)
			return -EINVAL;		/* should not happen */

		if (copy_from_user(hash->src_addr_v,
				   src + offset, len))
			return -EFAULT;

		ret = jz_hash_hw_dma(hash, len);
		if (ret)
			return ret;

		offset += len;
	}
	return 0;
}

/*
 * Read the final digest from HSDO into a user buffer.
 * Caller must hold hash->lock.
 */
static int jz_hash_read_digest(struct hash_operation *hash, int algo,
			       unsigned char __user *dst, unsigned int *written)
{
	unsigned int digest[HASH_ROUNDS_SHA512];	/* max size */
	unsigned int rounds = hash_digest_rounds(algo);
	unsigned int i;

	if (rounds == 0 || rounds > ARRAY_SIZE(digest))
		return -EINVAL;

	for (i = 0; i < rounds; i++)
		digest[i] = hash_reg_read(hash, HASH_HSDO);

	if (copy_to_user(dst, digest, rounds * sizeof(*digest)))
		return -EFAULT;

	*written = rounds * sizeof(*digest);
	return 0;
}

/* --- ioctl handlers ------------------------------------------------------ */

/*
 * IOCTL_HASH_DO — one-shot: init, feed all data, extract digest.
 * Atomic: holds hash->lock across the whole operation.
 */
static int jz_hash_do_oneshot(struct hash_session *sess, struct hash_para *p)
{
	struct hash_operation *hash = sess->hash;
	unsigned int block_size;
	int ret;

	block_size = hash_block_size(p->algo);
	if (!block_size)
		return -EINVAL;
	if (p->src_len == 0 || p->src_len % block_size)
		return -EINVAL;
	if (!p->src || !p->digest)
		return -EINVAL;

	mutex_lock(&hash->lock);

	jz_hash_hw_init(hash, p->algo);
	ret = jz_hash_feed(hash, p->src, p->src_len, block_size);
	if (ret)
		goto out;

	ret = jz_hash_read_digest(hash, p->algo, p->digest, &p->digest_len);
out:
	mutex_unlock(&hash->lock);
	return ret;
}

/*
 * IOCTL_HASH_INIT — start a streaming session. Takes hash->lock and
 * holds it until the matching FINAL (or until the fd is closed).
 */
static int jz_hash_do_init(struct hash_session *sess, struct file *file,
			   struct hash_para *p)
{
	struct hash_operation *hash = sess->hash;

	if (!hash_block_size(p->algo))
		return -EINVAL;

	/* If this fd already holds the lock from an earlier INIT, restart. */
	if (sess->streaming) {
		WARN_ON(hash->owner != file);
		jz_hash_hw_init(hash, p->algo);
		sess->algo = p->algo;
		return 0;
	}

	if (mutex_lock_killable(&hash->lock))
		return -ERESTARTSYS;
	hash->owner = file;
	sess->algo = p->algo;
	sess->streaming = 1;
	jz_hash_hw_init(hash, p->algo);
	return 0;
}

/*
 * IOCTL_HASH_UPDATE — feed a block-aligned chunk. Lock already held by INIT.
 */
static int jz_hash_do_update(struct hash_session *sess, struct file *file,
			     struct hash_para *p)
{
	struct hash_operation *hash = sess->hash;
	unsigned int block_size;

	if (!sess->streaming || hash->owner != file)
		return -EINVAL;

	block_size = hash_block_size(sess->algo);
	if (p->src_len == 0 || p->src_len % block_size)
		return -EINVAL;
	if (!p->src)
		return -EINVAL;

	return jz_hash_feed(hash, p->src, p->src_len, block_size);
}

/*
 * IOCTL_HASH_FINAL — feed final (padded) chunk, extract digest, release lock.
 */
static int jz_hash_do_final(struct hash_session *sess, struct file *file,
			    struct hash_para *p)
{
	struct hash_operation *hash = sess->hash;
	unsigned int block_size;
	int ret;

	if (!sess->streaming || hash->owner != file)
		return -EINVAL;

	block_size = hash_block_size(sess->algo);
	if (!p->digest)
		return -EINVAL;
	if (p->src_len) {
		if (p->src_len % block_size || !p->src)
			return -EINVAL;
		ret = jz_hash_feed(hash, p->src, p->src_len, block_size);
		if (ret)
			goto out;
	}

	ret = jz_hash_read_digest(hash, sess->algo, p->digest, &p->digest_len);
out:
	sess->streaming = 0;
	hash->owner = NULL;
	mutex_unlock(&hash->lock);
	return ret;
}

/* --- file operations ----------------------------------------------------- */

static int hash_open(struct inode *inode, struct file *file)
{
	struct miscdevice *dev = file->private_data;
	struct hash_operation *hash = miscdev_to_hashops(dev);
	struct hash_session *sess;

	sess = kzalloc(sizeof(*sess), GFP_KERNEL);
	if (!sess)
		return -ENOMEM;

	sess->hash = hash;
	sess->algo = -1;
	sess->streaming = 0;
	file->private_data = sess;
	return 0;
}

static int hash_release(struct inode *inode, struct file *file)
{
	struct hash_session *sess = file->private_data;
	struct hash_operation *hash;

	if (!sess)
		return 0;

	hash = sess->hash;
	/* If this fd died mid-stream, drop the lock so others can use HW. */
	if (sess->streaming && hash->owner == file) {
		hash->owner = NULL;
		mutex_unlock(&hash->lock);
	}
	kfree(sess);
	return 0;
}

static long hash_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct hash_session *sess = file->private_data;
	void __user *argp = (void __user *)arg;
	struct hash_para p;
	int ret;

	switch (cmd) {
	case IOCTL_HASH_GET_PARA:
		/* No persistent para state — return zeroed, kept for ABI symmetry. */
		memset(&p, 0, sizeof(p));
		if (copy_to_user(argp, &p, sizeof(p)))
			return -EFAULT;
		return 0;

	case IOCTL_HASH_INIT:
		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		return jz_hash_do_init(sess, file, &p);

	case IOCTL_HASH_UPDATE:
		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		return jz_hash_do_update(sess, file, &p);

	case IOCTL_HASH_FINAL:
		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		ret = jz_hash_do_final(sess, file, &p);
		if (ret)
			return ret;
		if (copy_to_user(argp, &p, sizeof(p)))
			return -EFAULT;
		return 0;

	case IOCTL_HASH_DO:
		if (copy_from_user(&p, argp, sizeof(p)))
			return -EFAULT;
		ret = jz_hash_do_oneshot(sess, &p);
		if (ret)
			return ret;
		if (copy_to_user(argp, &p, sizeof(p)))
			return -EFAULT;
		return 0;

	default:
		return -ENOTTY;
	}
}

static const struct file_operations hash_fops = {
	.owner		= THIS_MODULE,
	.open		= hash_open,
	.release	= hash_release,
	.unlocked_ioctl	= hash_ioctl,
};

/* --- IRQ handler --------------------------------------------------------- */

static irqreturn_t hash_irq_handler(int irq, void *data)
{
	struct hash_operation *hash = data;
	unsigned int status = hash_reg_read(hash, HASH_HSSR);
	unsigned int mask = hash_reg_read(hash, HASH_HSINTM);
	unsigned int pending = status & mask;

	if (!pending)
		return IRQ_NONE;

	/* Write-1-to-clear. Don't RMW — HW may be setting new bits between
	 * our read and write, and RMW would lose them. */
	hash_reg_write(hash, HASH_HSSR, pending);

	if (pending & HSSR_DONE_MASK)
		complete(&hash->done_comp);

	return IRQ_HANDLED;
}

/* --- platform driver ----------------------------------------------------- */

static int jz_hash_probe(struct platform_device *pdev)
{
	struct hash_operation *hash;
	int ret;

	hash = kzalloc(sizeof(*hash), GFP_KERNEL);
	if (!hash)
		return -ENOMEM;

	snprintf(hash->name, sizeof(hash->name), "jz-hash");
	hash->dev = &pdev->dev;

	/* Map registers */
	hash->res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!hash->res) {
		dev_err(&pdev->dev, "no memory resource\n");
		ret = -EINVAL;
		goto err_free;
	}
	hash->res = request_mem_region(hash->res->start,
				       resource_size(hash->res), pdev->name);
	if (!hash->res) {
		dev_err(&pdev->dev, "failed to request mem region\n");
		ret = -EBUSY;
		goto err_free;
	}
	hash->iomem = ioremap(hash->res->start, resource_size(hash->res));
	if (!hash->iomem) {
		dev_err(&pdev->dev, "failed to ioremap\n");
		ret = -ENOMEM;
		goto err_release;
	}

	/* IRQ */
	hash->irq = platform_get_irq(pdev, 0);
	if (hash->irq <= 0) {
		dev_err(&pdev->dev, "no IRQ\n");
		ret = -EINVAL;
		goto err_unmap;
	}
	ret = request_irq(hash->irq, hash_irq_handler, IRQF_SHARED,
			  hash->name, hash);
	if (ret) {
		dev_err(&pdev->dev, "failed to request IRQ %d\n", hash->irq);
		goto err_unmap;
	}

	/* DMA buffer (input only — HW reads input, provides output via HSDO) */
	hash->src_addr_v = jz_dma_alloc(&pdev->dev, JZ_HASH_DMA_DATALEN,
					&hash->src_addr_p, GFP_KERNEL);
	if (!hash->src_addr_v) {
		dev_err(&pdev->dev, "failed to alloc DMA buffer\n");
		ret = -ENOMEM;
		goto err_irq;
	}
	hash->dma_datalen = JZ_HASH_DMA_DATALEN;

	/* misc device */
	hash->hash_dev.minor = MISC_DYNAMIC_MINOR;
	hash->hash_dev.fops = &hash_fops;
	hash->hash_dev.name = "hash";
	ret = misc_register(&hash->hash_dev);
	if (ret) {
		dev_err(&pdev->dev, "failed to register misc device\n");
		goto err_dma;
	}

	/* Ungate hash clock. Clock name is "gate_hash" on every T-series
	 * SDK we've seen; older 3.10 kernels accept clk_enable without an
	 * explicit prepare, newer kernels require clk_prepare_enable. */
	hash->clk = clk_get(&pdev->dev, "gate_hash");
	if (IS_ERR(hash->clk)) {
		dev_err(&pdev->dev, "clk_get(gate_hash) failed\n");
		ret = PTR_ERR(hash->clk);
		goto err_misc;
	}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 0, 0)
	clk_prepare_enable(hash->clk);
#else
	clk_enable(hash->clk);
#endif

	mutex_init(&hash->lock);
	init_completion(&hash->done_comp);
	hash->owner = NULL;

	platform_set_drvdata(pdev, hash);
	dev_info(&pdev->dev, "hash engine ready (DMA %uK)\n",
		 JZ_HASH_DMA_DATALEN / 1024);
	return 0;

err_misc:
	misc_deregister(&hash->hash_dev);
err_dma:
	jz_dma_free(&pdev->dev, JZ_HASH_DMA_DATALEN,
		    hash->src_addr_v, hash->src_addr_p);
err_irq:
	free_irq(hash->irq, hash);
err_unmap:
	iounmap(hash->iomem);
err_release:
	release_mem_region(hash->res->start, resource_size(hash->res));
err_free:
	kfree(hash);
	return ret;
}

static int jz_hash_remove(struct platform_device *pdev)
{
	struct hash_operation *hash = platform_get_drvdata(pdev);

	misc_deregister(&hash->hash_dev);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 0, 0)
	clk_disable_unprepare(hash->clk);
#else
	clk_disable(hash->clk);
#endif
	clk_put(hash->clk);
	jz_dma_free(&pdev->dev, JZ_HASH_DMA_DATALEN,
		    hash->src_addr_v, hash->src_addr_p);
	free_irq(hash->irq, hash);
	iounmap(hash->iomem);
	release_mem_region(hash->res->start, resource_size(hash->res));
	kfree(hash);
	return 0;
}

static struct platform_driver jz_hash_driver = {
	.probe	= jz_hash_probe,
	.remove	= jz_hash_remove,
	.driver	= {
		.name	= "jz-hash",
		.owner	= THIS_MODULE,
	},
};

/* --- self-registered platform device (out-of-tree) ---------------------- */

static struct resource jz_hash_resources[] = {
	[0] = {
		.start	= HASH_IOBASE,
		.end	= HASH_IOBASE + HASH_REG_SPAN - 1,
		.flags	= IORESOURCE_MEM,
	},
	[1] = {
#if defined(CONFIG_SOC_T40) || defined(CONFIG_SOC_T41) || \
    defined(CONFIG_SOC_PRJ007) || defined(CONFIG_SOC_PRJ008)
		.start	= IRQ_HASH + 8,
		.end	= IRQ_HASH + 8,
#else
		.start	= IRQ_HASH,
		.end	= IRQ_HASH,
#endif
		.flags	= IORESOURCE_IRQ,
	},
};

static void jz_hash_dev_release(struct device *dev) { }

static struct platform_device jz_hash_device = {
	.name		= "jz-hash",
	.id		= 0,
	.resource	= jz_hash_resources,
	.num_resources	= ARRAY_SIZE(jz_hash_resources),
	.dev = {
		.release = jz_hash_dev_release,
	},
};

static int __init jz_hash_mod_init(void)
{
	int ret;

	ret = platform_device_register(&jz_hash_device);
	if (ret) {
		pr_err("jz-hash: failed to register device\n");
		return ret;
	}
	ret = platform_driver_register(&jz_hash_driver);
	if (ret) {
		platform_device_unregister(&jz_hash_device);
		return ret;
	}
	return 0;
}

static void __exit jz_hash_mod_exit(void)
{
	platform_driver_unregister(&jz_hash_driver);
	platform_device_unregister(&jz_hash_device);
}

module_init(jz_hash_mod_init);
module_exit(jz_hash_mod_exit);

MODULE_DESCRIPTION("Ingenic JZ hash hardware accelerator");
MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("Ingenic / thingino");
