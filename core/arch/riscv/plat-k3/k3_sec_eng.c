// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <io.h>
#include <kernel/mutex.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <platform_config.h>
#include <trace.h>
#include <util.h>

#include <k3_sec_eng.h>

#define K3_SEC_CIU_DDR_ACCESS_CTRL	U(0x00c)
#define K3_SEC_CIU_DMA_READ_SHIFT	U(16)
#define K3_SEC_CIU_DMA_WRITE_SHIFT	U(0)
#define K3_SEC_CIU_DMA_HIGH_MASK		GENMASK_32(5, 0)
#define K3_SEC_CIU_SUPPORTED_DMA_HIGH	U(1)

static vaddr_t k3_sec_ciu_base;
static struct mutex k3_sec_ciu_mu = MUTEX_INITIALIZER;

static TEE_Result k3_sec_ciu_get_base(vaddr_t *base)
{
	if (!base)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!k3_sec_ciu_base) {
		k3_sec_ciu_base = (vaddr_t)phys_to_virt(SEC_CIU_BASE,
						       MEM_AREA_IO_SEC,
						       SEC_CIU_SIZE);
		if (!k3_sec_ciu_base)
			return TEE_ERROR_GENERIC;
	}

	*base = k3_sec_ciu_base;
	return TEE_SUCCESS;
}

TEE_Result k3_sec_ciu_set_dma_addr_high(
				 enum k3_sec_ciu_dma_direction direction,
				 paddr_t pa)
{
	vaddr_t base = 0;
	paddr_t high = pa >> 32;
	uint32_t shift = 0;
	uint32_t field_mask = 0;
	uint32_t before = 0;
	uint32_t after = 0;
	TEE_Result res = TEE_SUCCESS;

	if (high != K3_SEC_CIU_SUPPORTED_DMA_HIGH)
		return TEE_ERROR_NOT_IMPLEMENTED;

	switch (direction) {
	case K3_SEC_CIU_DMA_READ:
		shift = K3_SEC_CIU_DMA_READ_SHIFT;
		break;
	case K3_SEC_CIU_DMA_WRITE:
		shift = K3_SEC_CIU_DMA_WRITE_SHIFT;
		break;
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
	field_mask = K3_SEC_CIU_DMA_HIGH_MASK << shift;

	mutex_lock(&k3_sec_ciu_mu);
	res = k3_sec_ciu_get_base(&base);
	if (res)
		goto out;

	before = io_read32(base + K3_SEC_CIU_DDR_ACCESS_CTRL);
	io_clrsetbits32(base + K3_SEC_CIU_DDR_ACCESS_CTRL, field_mask,
			(uint32_t)high << shift);
	after = io_read32(base + K3_SEC_CIU_DDR_ACCESS_CTRL);
	if ((after & field_mask) != ((uint32_t)high << shift) ||
	    (after & ~field_mask) != (before & ~field_mask)) {
		EMSG("SEC_CIU: DMA high-address programming failed");
		res = TEE_ERROR_GENERIC;
	}

out:
	mutex_unlock(&k3_sec_ciu_mu);
	return res;
}

TEE_Result k3_sec_ciu_validate_dma_window(void)
{
	paddr_t tddram_start = CFG_TDDRAM_START;
	paddr_t tddram_end = CFG_TDDRAM_START + CFG_TDDRAM_SIZE - 1;
	paddr_t shmem_start = CFG_SHMEM_START;
	paddr_t shmem_end = CFG_SHMEM_START + CFG_SHMEM_SIZE - 1;

	if ((tddram_start >> 32) != K3_SEC_CIU_SUPPORTED_DMA_HIGH ||
	    (tddram_end >> 32) != K3_SEC_CIU_SUPPORTED_DMA_HIGH) {
		EMSG("SEC_CIU: TDDRAM [%#" PRIxPA "-%#" PRIxPA
		     "] outside supported DMA window", tddram_start, tddram_end);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	if ((shmem_start >> 32) != K3_SEC_CIU_SUPPORTED_DMA_HIGH ||
	    (shmem_end >> 32) != K3_SEC_CIU_SUPPORTED_DMA_HIGH) {
		EMSG("SEC_CIU: SHMEM [%#" PRIxPA "-%#" PRIxPA
		     "] outside supported DMA window", shmem_start, shmem_end);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	return TEE_SUCCESS;
}
