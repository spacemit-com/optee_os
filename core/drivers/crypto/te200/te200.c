// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <config.h>
#include <compiler.h>
#include <initcall.h>
#include <io.h>
#include <kernel/cache_helpers.h>
#include <kernel/mutex.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <trace.h>
#include <util.h>

#include "ce_lite/src/ce_common.h"
#include "te200.h"
#if defined(CFG_TE200_ACA_DRV)
#include "te200_aca.h"
#endif
#include "te200_pal.h"
#include "te200_regs.h"

/*
 * te200_mu protects short public/common TE200 MMIO sequences only. Do not
 * expand it into an algorithm context lifetime lock. Engines with live state
 * across init/update/final, such as HASH, must use their own owner state.
 */
static struct mutex te200_mu = MUTEX_INITIALIZER;
/*
 * te200_state_mu guards the one-time init/registration state flags
 * (te200_initialized, te200_registered) and serializes te200_init_once() /
 * te200_probe() registration. Lock order is always state_mu -> te200_mu,
 * never the reverse: te200_probe_readonly() takes te200_mu while holding
 * state_mu, but no path takes state_mu while holding te200_mu.
 */
static struct mutex te200_state_mu = MUTEX_INITIALIZER;
static struct mutex te200_hash_owner_mu = MUTEX_INITIALIZER;
/*
 * te200_sca_transaction_mu owns one complete SCA cipher transaction. It is
 * deliberately distinct from te200_hash_owner_mu: SCA hardware state does not
 * survive between public cipher updates, so this lock never spans a drvcrypt
 * context lifetime and blocking on it cannot deadlock the same thread.
 */
static struct mutex te200_sca_transaction_mu = MUTEX_INITIALIZER;
static struct mutex te200_aca_owner_mu = MUTEX_INITIALIZER;
static vaddr_t te200_base;
static bool te200_initialized;
static bool te200_registered;

static TEE_Result te200_map(void)
{
	void *va = NULL;

	if (te200_base)
		return TEE_SUCCESS;

	va = phys_to_virt(TE200_BASE, MEM_AREA_IO_SEC, TE200_SIZE);
	if (!va)
		va = core_mmu_add_mapping(MEM_AREA_IO_SEC, TE200_BASE,
					  TE200_SIZE);
	if (!va)
		return TEE_ERROR_GENERIC;

	te200_base = (vaddr_t)va;
	te200_set_ce_base(te200_base);
	return TEE_SUCCESS;
}

TEE_Result __weak te200_plat_ensure_clocks(bool *reopened __unused)
{
#if defined(CFG_TE200_PLATFORM_ENABLE_CLOCKS)
	return TEE_ERROR_NOT_IMPLEMENTED;
#else
	if (reopened)
		*reopened = false;
	return TEE_SUCCESS;
#endif
}

TEE_Result te200_begin_access(bool *reopened)
{
	return te200_plat_ensure_clocks(reopened);
}

void te200_end_access(void)
{
}

static uint32_t te200_top_read(uint32_t ofs)
{
	return io_read32(te200_base + ofs);
}

/* CFG_TE200_HOST_ID expands to an integer literal (0 or 1). */
static uint32_t te200_host_num(uint32_t cfg1, uint32_t shift, uint32_t mask)
{
	return (cfg1 & mask) >> shift;
}

static void te200_log_cfg(uint32_t cfg1)
{
	/*
	 * IMSG is compiled out below TRACE_INFO, which would leave v unused
	 * and, under CFG_WERROR, break the build.
	 */
	__maybe_unused uint32_t v = cfg1;

	IMSG("TE200 cfg: otp_exist=%u otp_init=%u otp_words=%u "
	     "trng_src=%u hosts: rn=%u aca=%u hash=%u sca=%u",
	     (v >> TE200_TOP_STAT_CFG1_OTP_EXIST_SHIFT) &
	     TE200_TOP_STAT_CFG1_OTP_EXIST_MASK,
	     (v >> TE200_TOP_STAT_CFG1_OTP_INIT_VALUE_SHIFT) &
	     TE200_TOP_STAT_CFG1_OTP_INIT_VALUE_MASK,
	     (v >> TE200_TOP_STAT_CFG1_OTP_TEST_WORD_SIZE_SHIFT) &
	     TE200_TOP_STAT_CFG1_OTP_TEST_WORD_SIZE_MASK,
	     (v >> TE200_TOP_STAT_CFG1_TRNG_INTER_SRC_EXIST_SHIFT) &
	     TE200_TOP_STAT_CFG1_TRNG_INTER_SRC_EXIST_MASK,
	     (v >> TE200_TOP_STAT_CFG1_RN_POOL_HOST_NUM_SHIFT) &
	     TE200_TOP_STAT_CFG1_RN_POOL_HOST_NUM_MASK,
	     (v >> TE200_TOP_STAT_CFG1_ACA_HOST_NUM_SHIFT) &
	     TE200_TOP_STAT_CFG1_ACA_HOST_NUM_MASK,
	     (v >> TE200_TOP_STAT_CFG1_HASH_HOST_NUM_SHIFT) &
	     TE200_TOP_STAT_CFG1_HASH_HOST_NUM_MASK,
	     (v >> TE200_TOP_STAT_CFG1_SCA_HOST_NUM_SHIFT) &
	     TE200_TOP_STAT_CFG1_SCA_HOST_NUM_MASK);
}

static TEE_Result te200_validate_host(uint32_t cfg1)
{
	uint32_t host = CFG_TE200_HOST_ID;
	uint32_t required = 0;
	uint32_t aca_hosts = 0;
	uint32_t sca_hosts = 0;
	uint32_t hash_hosts = 0;
	uint32_t rn_pool_hosts = 0;

	/* host_num fields are 2 bits wide, so at most 4 host slots exist */
	_Static_assert(CFG_TE200_HOST_ID < 4,
		       "CFG_TE200_HOST_ID exceeds the 2-bit host_num field");
	required = host + 1;

	aca_hosts = te200_host_num(cfg1, TE200_TOP_STAT_CFG1_ACA_HOST_NUM_SHIFT,
				       TE200_TOP_STAT_CFG1_ACA_HOST_NUM_MASK);
	sca_hosts = te200_host_num(cfg1, TE200_TOP_STAT_CFG1_SCA_HOST_NUM_SHIFT,
				       TE200_TOP_STAT_CFG1_SCA_HOST_NUM_MASK);
	hash_hosts = te200_host_num(cfg1, TE200_TOP_STAT_CFG1_HASH_HOST_NUM_SHIFT,
					 TE200_TOP_STAT_CFG1_HASH_HOST_NUM_MASK);
	rn_pool_hosts = te200_host_num(cfg1,
					 TE200_TOP_STAT_CFG1_RN_POOL_HOST_NUM_SHIFT,
					 TE200_TOP_STAT_CFG1_RN_POOL_HOST_NUM_MASK);

	if (required > aca_hosts || required > sca_hosts || required > hash_hosts) {
		EMSG("TE200 host%u unavailable: cfg1=0x%08x", host, cfg1);
		return TEE_ERROR_GENERIC;
	}

	if (!IS_ENABLED(CFG_TE200_USE_DUMMY_TRNG) && required > rn_pool_hosts) {
		EMSG("TE200 host%u unavailable for RN pool: cfg1=0x%08x",
		     host, cfg1);
		return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}

TEE_Result te200_probe_readonly(void)
{
	TEE_Result res = TEE_SUCCESS;
	__maybe_unused uint32_t version = 0;
	uint32_t cfg1 = 0;
	__maybe_unused uint32_t clock_ctl = 0;
	__maybe_unused uint32_t reset_ctl = 0;

	res = te200_map();
	if (res)
		return res;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	version = te200_top_read(TE200_TOP_STAT_VER);
	cfg1 = te200_top_read(TE200_TOP_STAT_CFG1);
	clock_ctl = te200_top_read(TE200_TOP_CTL_CLOCK_CTL);
	reset_ctl = te200_top_read(TE200_TOP_CTL_RESET_CTL);

	res = te200_validate_host(cfg1);
	if (res)
		goto out;

	DMSG("TE200 version=0x%08x cfg1=0x%08x clock=0x%08x reset=0x%08x",
	     version, cfg1, clock_ctl, reset_ctl);
	te200_log_cfg(cfg1);
out:
	te200_unlock();
	te200_end_access();
	return res;
}

TEE_Result te200_init_once(void)
{
	TEE_Result res = TEE_SUCCESS;

	mutex_lock(&te200_state_mu);
	if (te200_initialized)
		goto out;

	res = te200_probe_readonly();
	if (res)
		goto out;

	/* ce_drv_init() does unlocked MMIO reads; safe here because init is
	 * serialized by te200_state_mu (held above) and runs once from the
	 * initcall before any concurrent access is possible. */
	res = ce_drv_init();
	if (res)
		goto out;

	te200_initialized = true;
	IMSG("TE200 base initialized");

out:
	mutex_unlock(&te200_state_mu);
	return res;
}

/*
 * Bring the engine up and register the algorithm backends.
 *
 * Written to be called more than once: the cached hardware view is dropped on
 * entry so a resumed platform re-programs the engine, while the registrations
 * below stay guarded by te200_registered and are skipped on the repeat.
 */
TEE_Result te200_probe(void)
{
	TEE_Result res = TEE_SUCCESS;

	res = te200_plat_validate_dma_window();
	if (res) {
		EMSG("TE200 DMA window validation failed: 0x%08x", res);
		return res;
	}

	mutex_lock(&te200_state_mu);
	te200_initialized = false;
	mutex_unlock(&te200_state_mu);

	res = te200_init_once();
	if (res) {
		EMSG("TE200 base init failed: 0x%08x", res);
		return res;
	}

	mutex_lock(&te200_state_mu);
	if (te200_registered) {
		mutex_unlock(&te200_state_mu);
		return TEE_SUCCESS;
	}
	mutex_unlock(&te200_state_mu);

	IMSG("TE200 base available");

#if defined(CFG_TE200_HASH_DRV)
	res = te200_hash_register();
	if (res)
		return res;
#endif

#if defined(CFG_TE200_CIPHER_DRV)
	res = te200_cipher_register();
	if (res)
		return res;
#endif

#if defined(CFG_TE200_ACA_DRV)
	res = te200_aca_register();
	if (res)
		return res;
#endif

#if defined(CFG_TE200_ACA_RSA)
	res = te200_rsa_register();
	if (res)
		return res;
#endif

	/*
	 * One ECC backend serves both ECDSA and SM2-DSA, so register it when
	 * either is enabled. Gating on ECDSA alone left an SM2-only build with
	 * no caller, and --gc-sections then dropped the whole ECC/BN chain.
	 */
#if defined(CFG_TE200_ACA_ECDSA) || defined(CFG_TE200_ACA_SM2DSA)
	res = te200_ecc_register();
	if (res)
		return res;
#endif

	/* All sub-drivers registered: mark registered only now so a failure
	 * above is not masked and te200_probe() can retry on a later boot. */
	te200_registered = true;
	return res;
}

TEE_Result te200_va2pa_contig(const void *va, size_t len, paddr_t *pa)
{
	vaddr_t begin = (vaddr_t)va;
	vaddr_t end = 0;
	vaddr_t cur = 0;
	paddr_t first_pa = 0;
	paddr_t prev_pa = 0;
	size_t page_size = SMALL_PAGE_SIZE;

	if (!va || !pa)
		return TEE_ERROR_BAD_PARAMETERS;

	first_pa = virt_to_phys((void *)begin);
	if (!first_pa)
		return TEE_ERROR_BAD_PARAMETERS;

	*pa = first_pa;
	if (!len)
		return TEE_SUCCESS;

	if (ADD_OVERFLOW(begin, len - 1, &end))
		return TEE_ERROR_BAD_PARAMETERS;

	if (ROUNDUP2_OVERFLOW(begin, page_size, &cur))
		return TEE_ERROR_BAD_PARAMETERS;
	if (cur == begin && ADD_OVERFLOW(cur, page_size, &cur))
		return TEE_ERROR_BAD_PARAMETERS;

	while (cur <= end) {
		paddr_t cur_pa = virt_to_phys((void *)cur);

		if (ADD_OVERFLOW(first_pa, cur - begin, &prev_pa))
			return TEE_ERROR_BAD_PARAMETERS;
		if (!cur_pa || cur_pa != prev_pa)
			return TEE_ERROR_BAD_PARAMETERS;

		if (ADD_OVERFLOW(cur, page_size, &cur))
			return TEE_ERROR_BAD_PARAMETERS;
	}

	return TEE_SUCCESS;
}

TEE_Result __weak
te200_plat_set_dma_addr_high(enum te200_dma_engine engine __unused,
			     enum te200_dma_direction dir __unused,
			     paddr_t pa)
{
	if ((uint64_t)pa >> 32)
		return TEE_ERROR_NOT_IMPLEMENTED;

	return TEE_SUCCESS;
}

TEE_Result __weak te200_plat_validate_dma_window(void)
{
	return TEE_SUCCESS;
}

/*
 * The generic driver cannot know how a platform selects the ladder root, so
 * the default is "nothing to check". A platform that has a root-source
 * selector must override this: on such platforms the wrong setting does not
 * fail, it silently ladders a blank OTP window.
 */
TEE_Result __weak te200_plat_assert_ladder_root(void)
{
	return TEE_SUCCESS;
}

/*
 * Platforms without a lifecycle concept keep booting: the gate is strictly
 * opt-in and only a platform override may refuse.
 */
TEE_Result __weak te200_plat_boot_gate(bool chip_id_burned __unused,
				       int root_state __unused)
{
	return TEE_SUCCESS;
}

/*
 * No root material without a platform: a wrapped-key blob is only meaningful
 * where the matching root secret unwraps it, so the generic driver holds none.
 */
TEE_Result __weak
te200_plat_get_ladder_root(const struct te200_ladder_root **root __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result te200_dma_addr_prepare(enum te200_dma_engine engine,
				  enum te200_dma_direction dir,
				  paddr_t pa, size_t len,
				  uint32_t *pa_low)
{
	paddr_t end = pa;
	TEE_Result res = TEE_SUCCESS;

	if (!pa_low)
		return TEE_ERROR_BAD_PARAMETERS;
	if (len > UINT32_MAX)
		return TEE_ERROR_BAD_PARAMETERS;
	if (len && ADD_OVERFLOW(pa, len - 1, &end))
		return TEE_ERROR_BAD_PARAMETERS;
	/* Crossing a 4GiB boundary cannot be represented by the hardware's
	 * high-address routing, so report it as unsupported rather than a hard
	 * parameter error: callers fall back to software only on
	 * NOT_IMPLEMENTED. */
	if (((uint64_t)pa >> 32) != ((uint64_t)end >> 32))
		return TEE_ERROR_NOT_IMPLEMENTED;

	res = te200_plat_set_dma_addr_high(engine, dir, pa);
	if (res)
		return res;

	*pa_low = (uint32_t)pa;
	return TEE_SUCCESS;
}

TEE_Result te200_cache_clean(const void *buf, size_t len)
{
	if (!len)
		return TEE_SUCCESS;
	if (!buf)
		return TEE_ERROR_BAD_PARAMETERS;

	dcache_clean_range((void *)buf, len);
	return TEE_SUCCESS;
}

TEE_Result te200_cache_invalidate(void *buf, size_t len)
{
	if (!len)
		return TEE_SUCCESS;
	if (!buf)
		return TEE_ERROR_BAD_PARAMETERS;

	dcache_inv_range(buf, len);
	return TEE_SUCCESS;
}

TEE_Result te200_cache_clean_invalidate(void *buf, size_t len)
{
	if (!len)
		return TEE_SUCCESS;
	if (!buf)
		return TEE_ERROR_BAD_PARAMETERS;

	dcache_cleaninv_range(buf, len);
	return TEE_SUCCESS;
}

void te200_lock(void)
{
	mutex_lock(&te200_mu);
}

void te200_unlock(void)
{
	mutex_unlock(&te200_mu);
}

bool te200_hash_owner_trylock(void)
{
	return mutex_trylock(&te200_hash_owner_mu);
}

void te200_hash_owner_unlock(void)
{
	mutex_unlock(&te200_hash_owner_mu);
}

void te200_sca_transaction_lock(void)
{
	mutex_lock(&te200_sca_transaction_mu);
}

void te200_sca_transaction_unlock(void)
{
	mutex_unlock(&te200_sca_transaction_mu);
}

void te200_aca_owner_lock(void)
{
	mutex_lock(&te200_aca_owner_mu);
}

void te200_aca_owner_unlock(void)
{
	mutex_unlock(&te200_aca_owner_mu);
}
