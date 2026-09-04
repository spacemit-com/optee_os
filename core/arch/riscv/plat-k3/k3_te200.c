// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <platform_config.h>
#include <tee_api_types.h>

#include <k3_ccu.h>
#include <k3_sec_eng.h>
#include "../../../drivers/crypto/te200/te200.h"
#include "k3_te200.h"

static TEE_Result k3_te200_set_dma_high(enum te200_dma_direction dir,
					paddr_t pa)
{
	switch (dir) {
	case TE200_DMA_READ:
		return k3_sec_ciu_set_dma_addr_high(K3_SEC_CIU_DMA_READ, pa);
	case TE200_DMA_WRITE:
		return k3_sec_ciu_set_dma_addr_high(K3_SEC_CIU_DMA_WRITE, pa);
	default:
		return TEE_ERROR_BAD_PARAMETERS;
	}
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
	return k3_sec_ciu_validate_dma_window();
}
