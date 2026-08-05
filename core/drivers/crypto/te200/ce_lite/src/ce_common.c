// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <config.h>
#include <tee_api_types.h>
#include <trace.h>

#include "ce_common.h"

ce_hw_cfg_t ce_hw_cfg;

static bool ce_host_available(uint32_t host_num)
{
	return CFG_TE200_HOST_ID + 1 <= host_num;
}

int32_t ce_drv_init(void)
{
	pal_memset(&ce_hw_cfg, 0, sizeof(ce_hw_cfg));
	ce_hw_cfg = IO_READ32(TE200_TOP_STAT_CFG1);

	if (!IS_ENABLED(CFG_TE200_USE_DUMMY_TRNG) &&
	    !ce_host_available(ce_hw_cfg.cfg.rn_pool_host_num)) {
		EMSG("Bad TE200 host id %u for RN pool", CFG_TE200_HOST_ID);
		return TEE_ERROR_GENERIC;
	}

	if (!ce_host_available(ce_hw_cfg.cfg.aca_host_num)) {
		EMSG("Bad TE200 host id %u for ACA", CFG_TE200_HOST_ID);
		return TEE_ERROR_GENERIC;
	}

	if (!ce_host_available(ce_hw_cfg.cfg.sca_host_num)) {
		EMSG("Bad TE200 host id %u for SCA", CFG_TE200_HOST_ID);
		return TEE_ERROR_GENERIC;
	}

	if (!ce_host_available(ce_hw_cfg.cfg.hash_host_num)) {
		EMSG("Bad TE200 host id %u for HASH", CFG_TE200_HOST_ID);
		return TEE_ERROR_GENERIC;
	}

	ce_config_hw();

	if (IS_ENABLED(CFG_TE200_CE_LITE_DEBUG))
		DMSG("TE200 host%u cfg1=0x%08x", CFG_TE200_HOST_ID,
		     ce_hw_cfg);

	return TEE_SUCCESS;
}

void ce_drv_exit(void)
{
}
