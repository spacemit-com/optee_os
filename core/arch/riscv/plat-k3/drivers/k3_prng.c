// SPDX-License-Identifier: BSD-2-Clause
/* SpacemiT K3 vendor RNG driver. */

#include <io.h>
#include <initcall.h>
#include <kernel/delay.h>
#include <kernel/mutex.h>
#include <k3_ccu.h>
#include <k3_prng.h>
#include <k3_sec_eng.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <riscv.h>
#include <rng_support.h>
#include <string.h>
#include <tee/cache.h>
#include <tee/tee_cryp_utl.h>
#include <trace.h>
#include <util.h>

/* Register layout used by the vendor-provided asr_rng.c implementation. */
#define K3_RNG_SQU_CTRL		0x44
#define K3_PRNG_CTRL		0xc0
#define K3_PRNG_DATA_LOW		0xc4
#define K3_TRNG_CTRL		0xd0

/* The RNG source is internal, so only RNG_DEST_ADDR is used by DMA. */
#define K3_RNG_BYTE_CNT		0x04
#define K3_RNG_SRC_ADDR		0x14
#define K3_RNG_DEST_ADDR	0x24
#define K3_RNG_INT_MASK		0x84
#define K3_RNG_RESET_SEL	0x94
#define K3_RNG_INT_STATUS	0xa4

#define RNG_FIFO_CLR		BIT(30)
#define PRNG_VALID		BIT(31)
#define RNG_EN			BIT(0)

#define RNG_DMA_DONE		BIT(0)
#define RNG_DMA_ABORT		BIT(1)
#define RNG_DMA_CHAN_EN		BIT(0)
#define RNG_DMA_CHAN_ACTIVE	BIT(13)
/* DMA destinations are 16-byte aligned; use a matching 16-byte burst. */
#define K3_RNG_DMA_CTRL_VALUE	U(0x03c60303)
#define K3_RNG_DMA_MAX_SIZE	U(0xfff0)
#define K3_RNG_DMA_MIN_SIZE	U(16)
#define K3_RNG_DMA_ALIGNMENT	U(16)

#define TRNG_LDO_PU		BIT(6)
#define TRNG_REG_SEL		BIT(4)

#define K3_RNG_READY_TIMEOUT_US		U(100000)
#define K3_RNG_DMA_TIMEOUT_US		U(100000)
#define K3_RNG_WORD_RETRIES		10000

/*
 * PRNG needs its MMIO window registered in main.c (K3_TRNG_MAP_BASE); the
 * mapping must be aligned to SMALL_PAGE_SIZE.
 */
static vaddr_t trng_base;
static bool prng_initialized;
static bool last_word_valid;
static uint32_t last_word;
static struct mutex prng_lock = MUTEX_INITIALIZER;

static struct mutex prng_dma_lock = MUTEX_INITIALIZER;

static uint32_t k3_mmio_write_readback(vaddr_t addr, uint32_t val)
{
	io_write32(addr, val);
	/* Order writes across the PMUAP and WTM MMIO regions on RISC-V. */
	mb();
	return io_read32(addr);
}

static void k3_rng_clear_fifo(void)
{
	uint32_t val = io_read32(trng_base + K3_RNG_SQU_CTRL);

	k3_mmio_write_readback(trng_base + K3_RNG_SQU_CTRL,
			       val | RNG_FIFO_CLR);
}

static TEE_Result k3_rng_poll_ctrl(uint32_t mask, uint32_t *ctrl)
{
	uint64_t deadline = timeout_init_us(K3_RNG_READY_TIMEOUT_US);

	while (!timeout_elapsed(deadline)) {
		*ctrl = io_read32(trng_base + K3_PRNG_CTRL);
		if (*ctrl & mask)
			return TEE_SUCCESS;
		riscv_cpu_pause();
	}
	/* Cover a status transition concurrent with the timeout check. */
	*ctrl = io_read32(trng_base + K3_PRNG_CTRL);
	if (*ctrl & mask)
		return TEE_SUCCESS;

	return TEE_ERROR_BUSY;
}

static void k3_trng_map(void)
{
	if (!trng_base) {
		trng_base = (vaddr_t)phys_to_virt(K3_TRNG_MAP_BASE,
						  MEM_AREA_IO_SEC,
						  K3_TRNG_MAP_SIZE);
		if (trng_base)
			trng_base += K3_TRNG_BASE - K3_TRNG_MAP_BASE;
	}
}

static TEE_Result k3_prng_hw_init(void)
{
	TEE_Result res;
	uint32_t val;
	uint32_t ctrl;

	k3_trng_map();
	if (!trng_base)
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * WTM RNG and TE200 share this clock path. If the build does not own
	 * the TE200 clock, k3_ccu_ensure() reports NOT_SUPPORTED and the RNG
	 * keeps working with whatever the other world set up.
	 */
	res = k3_ccu_enable(K3_CLK_TE200);
	if (res && res != TEE_ERROR_NOT_SUPPORTED)
		return res;

	/* The supplied driver selects its PRNG path by clearing these bits. */
	val = io_read32(trng_base + K3_TRNG_CTRL);
	val &= ~(TRNG_REG_SEL | TRNG_LDO_PU);
	k3_mmio_write_readback(trng_base + K3_TRNG_CTRL, val);

	k3_rng_clear_fifo();
	ctrl = io_read32(trng_base + K3_PRNG_CTRL);
	ctrl &= ~(RNG_EN);
	k3_mmio_write_readback(trng_base + K3_PRNG_CTRL, ctrl);

	ctrl |= RNG_EN;
	k3_mmio_write_readback(trng_base + K3_PRNG_CTRL, ctrl);
	res = k3_rng_poll_ctrl(PRNG_VALID, &ctrl);
	if (res)
		return res;

	prng_initialized = true;
	return TEE_SUCCESS;
}

static TEE_Result k3_prng_ensure_initialized(void)
{
	TEE_Result res = TEE_SUCCESS;
	uint32_t ctrl = 0;

	if (!prng_initialized)
		return k3_prng_hw_init();

	ctrl = io_read32(trng_base + K3_PRNG_CTRL);
	if (!(ctrl & RNG_EN)) {
		IMSG("K3 PRNG lost enable state: ctrl=%#" PRIx32, ctrl);
		goto reinitialize;
	}

	if (ctrl & PRNG_VALID)
		return TEE_SUCCESS;

	res = k3_rng_poll_ctrl(PRNG_VALID, &ctrl);
	if (!res)
		return TEE_SUCCESS;

	EMSG("K3 PRNG data-valid timeout: ctrl=%#" PRIx32, ctrl);

reinitialize:
	prng_initialized = false;
	last_word_valid = false;
	return k3_prng_hw_init();
}

static TEE_Result k3_prng_read_word(uint32_t *word)
{
	unsigned int retry = 0;

	for (retry = 0; retry < K3_RNG_WORD_RETRIES; retry++) {
		k3_rng_clear_fifo();
		*word = io_read32(trng_base + K3_PRNG_DATA_LOW);
		if (!last_word_valid || *word != last_word) {
			last_word = *word;
			last_word_valid = true;
			return TEE_SUCCESS;
		}
		riscv_cpu_pause();
	}

	EMSG("K3 vendor RNG repeated one word %#" PRIx32, *word);
	return TEE_ERROR_SECURITY;
}

static TEE_Result k3_prng_dma_validate(paddr_t dest, size_t size, paddr_t *end)
{
	if (!size || size > K3_RNG_DMA_MAX_SIZE || size > UINT16_MAX ||
	    (dest & (K3_RNG_DMA_ALIGNMENT - 1)) ||
	    (size & (K3_RNG_DMA_ALIGNMENT - 1)) ||
	    ADD_OVERFLOW(dest, size - 1, end))
		return TEE_ERROR_BAD_PARAMETERS;

	/* A single SEC_CIU high write field applies to the whole transfer. */
	if ((dest >> 32) != (*end >> 32))
		return TEE_ERROR_NOT_SUPPORTED;

	return TEE_SUCCESS;
}

static void k3_prng_dma_start(paddr_t dest, size_t size)
{
	/* The source is internal; all bytes come from the RNG engine. */
	k3_rng_clear_fifo();
	k3_mmio_write_readback(trng_base + K3_RNG_INT_MASK,
			       io_read32(trng_base + K3_RNG_INT_MASK) |
			       RNG_DMA_DONE | RNG_DMA_ABORT);
	k3_mmio_write_readback(trng_base + K3_RNG_BYTE_CNT, (uint32_t)size);
	k3_mmio_write_readback(trng_base + K3_RNG_SRC_ADDR, 0);
	k3_mmio_write_readback(trng_base + K3_RNG_DEST_ADDR, (uint32_t)dest);

	k3_mmio_write_readback(trng_base + K3_RNG_RESET_SEL,
			       io_read32(trng_base + K3_RNG_RESET_SEL) |
			       RNG_DMA_DONE | RNG_DMA_ABORT);
	(void)io_read32(trng_base + K3_RNG_INT_STATUS); /* clear stale status */
	k3_mmio_write_readback(trng_base + K3_RNG_SQU_CTRL,
			       K3_RNG_DMA_CTRL_VALUE);
	/* Ensure the start sequence reaches the peripheral before polling. */
	mb();
}

static TEE_Result k3_prng_dma_wait(paddr_t dest, size_t size)
{
	uint64_t deadline = timeout_init_us(K3_RNG_DMA_TIMEOUT_US);
	uint32_t status = 0;
	uint32_t squ_ctrl = 0;

	while (!timeout_elapsed(deadline)) {
		status = io_read32(trng_base + K3_RNG_INT_STATUS);
		if (status & RNG_DMA_ABORT) {
			EMSG("K3 PRNG DMA aborted: dest=%#" PRIxPA
			     " size=%zu status=%#" PRIx32,
			     dest, size, status);
			return TEE_ERROR_GENERIC;
		}
		if (status & RNG_DMA_DONE)
			return TEE_SUCCESS;

		squ_ctrl = io_read32(trng_base + K3_RNG_SQU_CTRL);
		if (!(squ_ctrl & RNG_DMA_CHAN_EN)) {
			/*
			 * CHANEN is automatically cleared after a transfer completes.
			 * CHANACT reports whether the channel is still active. DONE is
			 * read-clear and may already be gone when CHANEN is observed as 0.
			 */
			if (status & RNG_DMA_ABORT)
				return TEE_ERROR_GENERIC;
			if (!(squ_ctrl & RNG_DMA_CHAN_ACTIVE))
				return TEE_SUCCESS;

			EMSG("K3 PRNG DMA stopped without completion: dest=%#" PRIxPA
			     " size=%zu status=%#" PRIx32 " squ_ctrl=%#" PRIx32,
			     dest, size, status, squ_ctrl);
			return TEE_ERROR_GENERIC;
		}
		riscv_cpu_pause();
	}

	EMSG("K3 PRNG DMA timeout: dest=%#" PRIxPA " size=%zu status=%#" PRIx32
	     " squ_ctrl=%#" PRIx32,
	     dest, size, status, squ_ctrl);
	return TEE_ERROR_BUSY;
}

static TEE_Result k3_prng_dma_fill(paddr_t dest, size_t size)
{
	paddr_t end = dest;
	TEE_Result res = TEE_SUCCESS;

	res = k3_prng_dma_validate(dest, size, &end);
	if (res)
		return res;

	/* Keep the high address stable for this transfer. */
	mutex_lock(&prng_dma_lock);
	res = k3_sec_ciu_validate_dma_window();
	if (res)
		goto out_unlock;
	res = k3_sec_ciu_set_dma_addr_high(K3_SEC_CIU_DMA_WRITE, dest);
	if (res)
		goto out_unlock;

	k3_prng_dma_start(dest, size);
	res = k3_prng_dma_wait(dest, size);

out_unlock:
	mutex_unlock(&prng_dma_lock);
	return res;
}

static size_t k3_prng_dma_contig_len(void *buf, size_t len, paddr_t *pa)
{
	vaddr_t begin = (vaddr_t)buf;
	vaddr_t end = 0;
	vaddr_t page = 0;
	paddr_t first_pa = 0;
	paddr_t expected_pa = 0;
	size_t dma_len = 0;

	if (!buf || !pa || (begin & (K3_RNG_DMA_ALIGNMENT - 1)) ||
	    len < K3_RNG_DMA_MIN_SIZE)
		return 0;

	dma_len = MIN(len, (size_t)K3_RNG_DMA_MAX_SIZE);
	dma_len = ROUNDDOWN(dma_len, K3_RNG_DMA_ALIGNMENT);
	if (!dma_len || ADD_OVERFLOW(begin, dma_len, &end))
		return 0;

	first_pa = virt_to_phys(buf);
	if (!first_pa || (first_pa & (K3_RNG_DMA_ALIGNMENT - 1)))
		return 0;
	*pa = first_pa;

	if (ROUNDUP2_OVERFLOW(begin, SMALL_PAGE_SIZE, &page))
		return 0;
	if (page == begin && ADD_OVERFLOW(page, SMALL_PAGE_SIZE, &page))
		return 0;

	while (page < end) {
		if (ADD_OVERFLOW(first_pa, page - begin, &expected_pa))
			return 0;
		if (virt_to_phys((void *)page) != expected_pa) {
			dma_len = ROUNDDOWN(page - begin, K3_RNG_DMA_ALIGNMENT);
			break;
		}
		if (ADD_OVERFLOW(page, SMALL_PAGE_SIZE, &page))
			return 0;
	}

	/* A page boundary may have reduced the candidate to 16 bytes. */
	if (dma_len < K3_RNG_DMA_MIN_SIZE)
		return 0;

	return dma_len;
}

/*
 * Apply the same continuous-output test to data produced by DMA as to data
 * read through the CPU path.  DMA lengths are 16-byte aligned, hence also
 * divisible by the 32-bit test word size.
 */
static TEE_Result k3_prng_check_dma_output(const void *buf, size_t len)
{
	const uint8_t *ptr = buf;

	if (!buf || (len % sizeof(uint32_t)))
		return TEE_ERROR_BAD_PARAMETERS;

	while (len) {
		uint32_t word = 0;

		memcpy(&word, ptr, sizeof(word));
		if (last_word_valid && word == last_word) {
			EMSG("K3 vendor RNG repeated one DMA word %#" PRIx32, word);
			return TEE_ERROR_SECURITY;
		}

		last_word = word;
		last_word_valid = true;
		ptr += sizeof(word);
		len -= sizeof(word);
	}

	return TEE_SUCCESS;
}

TEE_Result hw_get_random_bytes(void *buf, size_t len)
{
	uint8_t *out = buf;
	uint32_t word = 0;
	size_t copy = 0;
	TEE_Result res = TEE_SUCCESS;
	bool clock_reopened = false;

	if (!buf && len)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!len)
		return TEE_SUCCESS;

	mutex_lock(&prng_lock);
	/*
	 * The REE may gate the shared TE200/WTM RNG clock after OP-TEE has
	 * initialized the PRNG.  Check it before every request so that the
	 * following RNG MMIO accesses cannot stall on a disabled clock.
	 *
	 * Reopening the clock can also lose peripheral state, so force a full
	 * PRNG reinitialization and discard the continuous-test history.
	 *
	 * NOT_SUPPORTED means the clock belongs to the other world: there is
	 * nothing to reopen and the RNG proceeds as it is.
	 */
	res = k3_ccu_ensure(K3_CLK_TE200, &clock_reopened);
	if (res == TEE_ERROR_NOT_SUPPORTED) {
		res = TEE_SUCCESS;
		clock_reopened = false;
	}
	if (!res && clock_reopened) {
		IMSG("K3 PRNG: TE200 clock was disabled, restored and reinitializing");
		prng_initialized = false;
		last_word_valid = false;
	}
	if (!res)
		res = k3_prng_ensure_initialized();
	while (!res && len) {
		vaddr_t va = (vaddr_t)out;
		paddr_t pa = 0;
		size_t dma_len = k3_prng_dma_contig_len(out, len, &pa);

		if (dma_len) {
			/* Preserve dirty data at cache-line boundaries. */
			res = cache_operation(TEE_CACHEFLUSH, out, dma_len);
			if (res)
				break;
			res = k3_prng_dma_fill(pa, dma_len);
			if (res == TEE_ERROR_NOT_IMPLEMENTED ||
			    res == TEE_ERROR_NOT_SUPPORTED) {
				/* DMA unavailable; use the generic path. */
				res = TEE_SUCCESS;
				dma_len = 0;
			}
			if (res)
				break;
			if (dma_len) {
				/* Order DMA writes before invalidation. */
				mb();
				res = cache_operation(TEE_CACHEINVALIDATE, out,
						      dma_len);
				if (res)
					break;
				res = k3_prng_check_dma_output(out, dma_len);
				if (res)
					break;

				out += dma_len;
				len -= dma_len;
				continue;
			}
		}

		res = k3_prng_read_word(&word);
		if (res)
			break;
		copy = MIN(len, sizeof(word));
		if (va & (K3_RNG_DMA_ALIGNMENT - 1))
			copy = MIN(copy, K3_RNG_DMA_ALIGNMENT -
				   (va & (K3_RNG_DMA_ALIGNMENT - 1)));
		memcpy(out, &word, copy);
		out += copy;
		len -= copy;
	}
	mutex_unlock(&prng_lock);

	return res;
}

TEE_Result k3_prng_init(void)
{
	TEE_Result res;

	mutex_lock(&prng_lock);
	/*
	 * Reset before programming so this is safe to call again: a resumed
	 * platform has lost the PRNG state even though the flags below still
	 * say otherwise.  last_word_valid must go too -- a stale baseline
	 * would make the first word after reinit look like a repeat.
	 */
	prng_initialized = false;
	last_word_valid = false;
	res = k3_prng_hw_init();
	if (!res)
		IMSG("K3 PRNG enabled");
	mutex_unlock(&prng_lock);

	return res;
}
