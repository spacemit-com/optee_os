// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <io.h>
#include <kernel/mutex.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <tee_api_types.h>
#include <util.h>

#include <k3_ccu.h>
#include "../../../drivers/crypto/te200/te200.h"
#include "k3_te200.h"

#define K3_SEC_CIU_DDR_ACCESS_CTRL	U(0x00c)
#define K3_SEC_CIU_TE200_READ_SHIFT	U(16)
#define K3_SEC_CIU_TE200_WRITE_SHIFT	U(0)
#define K3_SEC_CIU_TE200_HIGH_MASK	GENMASK_32(5, 0)
#define K3_TE200_SUPPORTED_DMA_HIGH	U(1)

static vaddr_t k3_sec_ciu_base;
static struct mutex k3_sec_ciu_mu = MUTEX_INITIALIZER;
/*
 * One DDR_ACCESS_CTRL high field per direction serves every TE200 engine, so
 * these flags are per-direction: the first engine to program one covers all.
 */
static bool k3_te200_read_high_set;
static bool k3_te200_write_high_set;

static TEE_Result k3_te200_map_reg(paddr_t pa, size_t size, vaddr_t *va)
{
	void *addr = NULL;

	if (!va)
		return TEE_ERROR_BAD_PARAMETERS;

	addr = core_mmu_add_mapping(MEM_AREA_IO_SEC, pa, size);
	if (!addr)
		return TEE_ERROR_GENERIC;

	*va = (vaddr_t)addr;
	return TEE_SUCCESS;
}

static TEE_Result k3_te200_get_sec_ciu_base(vaddr_t *va)
{
	TEE_Result res = TEE_SUCCESS;

	if (!va)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!k3_sec_ciu_base) {
		res = k3_te200_map_reg(SEC_CIU_BASE, SEC_CIU_SIZE,
				       &k3_sec_ciu_base);
		if (res)
			return res;
	}

	*va = k3_sec_ciu_base;
	return TEE_SUCCESS;
}

static TEE_Result k3_te200_set_dma_high(enum te200_dma_direction dir,
					paddr_t pa)
{
	vaddr_t sec_ciu = 0;
	paddr_t high = pa >> 32;
	uint32_t shift = 0;
	bool *configured = NULL;
	TEE_Result res = TEE_SUCCESS;

	/*
	 * K3 routes the current OP-TEE DRAM/SHMEM placement through a SEC_CIU
	 * quirk: the platform config places DRAM, trusted DRAM, and reserved
	 * shared memory in the 4GiB..8GiB range (DRAM_BASE=0x102000000,
	 * CFG_TDDRAM_START=0x171000000, CFG_SHMEM_START=0x172000000), so engine
	 * DMA buffers currently require the fixed high field for the
	 * 0x1_xxxx_xxxx window. TE200 queue entries still carry only low32
	 * addresses; SEC_CIU supplies that high field for every engine.
	 *
	 * This is not a generic TE200 DMA address-extension model. Until the
	 * platform defines and protects a broader TE200-visible memory policy,
	 * only pa >> 32 == 1 is accepted. Other ranges fail closed and the
	 * error is returned to the caller: what it does next is the caller's
	 * policy, not this layer's. Future PMP policy is expected to fence the
	 * accepted window.
	 */
	if (high != K3_TE200_SUPPORTED_DMA_HIGH) {
		DMSG("TE200: DMA addr 0x%lx outside supported window", pa);
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	switch (dir) {
	case TE200_DMA_READ:
		shift = K3_SEC_CIU_TE200_READ_SHIFT;
		configured = &k3_te200_read_high_set;
		break;
	case TE200_DMA_WRITE:
		shift = K3_SEC_CIU_TE200_WRITE_SHIFT;
		configured = &k3_te200_write_high_set;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}

	mutex_lock(&k3_sec_ciu_mu);
	if (*configured)
		goto out;

	res = k3_te200_get_sec_ciu_base(&sec_ciu);
	if (res)
		goto out;

	io_clrsetbits32(sec_ciu + K3_SEC_CIU_DDR_ACCESS_CTRL,
			K3_SEC_CIU_TE200_HIGH_MASK << shift,
			(uint32_t)high << shift);
	*configured = true;

out:
	mutex_unlock(&k3_sec_ciu_mu);
	return res;
}

TEE_Result te200_plat_ensure_clocks(bool *reopened)
{
	bool changed = false;
	TEE_Result res = TEE_SUCCESS;

	/*
	 * Temporary runtime workaround: keep the secure engine clock available
	 * when REE drops it so TE200 MMIO does not stall.
	 */
	if (reopened)
		*reopened = false;

	res = k3_ccu_ensure(K3_CLK_TE200, &changed);
	if (res)
		return res;
	if (reopened)
		*reopened = changed;

	return TEE_SUCCESS;
}

TEE_Result te200_plat_set_dma_addr_high(enum te200_dma_engine engine,
					enum te200_dma_direction dir,
					paddr_t pa)
{
	switch (engine) {
	case TE200_DMA_ENGINE_HASH:
	case TE200_DMA_ENGINE_SCA:
		/* One shared SEC_CIU high field serves both engines */
		return k3_te200_set_dma_high(dir, pa);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

TEE_Result te200_plat_validate_dma_window(void)
{
	paddr_t tddram_start = CFG_TDDRAM_START;
	paddr_t tddram_end = CFG_TDDRAM_START + CFG_TDDRAM_SIZE - 1;
	paddr_t shmem_start = CFG_SHMEM_START;
	paddr_t shmem_end = CFG_SHMEM_START + CFG_SHMEM_SIZE - 1;

	/* Check TDDRAM is in supported window */
	if ((tddram_start >> 32) != K3_TE200_SUPPORTED_DMA_HIGH ||
	    (tddram_end >> 32) != K3_TE200_SUPPORTED_DMA_HIGH) {
		EMSG("TE200: TDDRAM [0x%lx-0x%lx] outside supported DMA window",
		     tddram_start, tddram_end);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	/* Check SHMEM is in supported window */
	if ((shmem_start >> 32) != K3_TE200_SUPPORTED_DMA_HIGH ||
	    (shmem_end >> 32) != K3_TE200_SUPPORTED_DMA_HIGH) {
		EMSG("TE200: SHMEM [0x%lx-0x%lx] outside supported DMA window",
		     shmem_start, shmem_end);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	DMSG("TE200: Memory layout validated for hardware DMA");
	return TEE_SUCCESS;
}
