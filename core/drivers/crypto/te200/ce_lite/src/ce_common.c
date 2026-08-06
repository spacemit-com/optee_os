// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <config.h>
#include <tee_api_types.h>
#include <trace.h>

#include "ce_common.h"

ce_hw_cfg_t ce_hw_cfg;

TEE_Result ce_drv_init(void)
{
	pal_memset(&ce_hw_cfg, 0, sizeof(ce_hw_cfg));
	ce_hw_cfg = IO_READ32(TE200_TOP_STAT_CFG1);

	/*
	 * Host availability (aca/sca/hash/rn_pool host_num vs
	 * CFG_TE200_HOST_ID) is already validated by te200_validate_host()
	 * during te200_probe_readonly() before ce_drv_init() runs, so do not
	 * re-check it here. ce_hw_cfg is still populated because
	 * ACA_SRAM_SIZE (ce_aca.h) consumes cfg.aca_sram_size.
	 */
	ce_config_hw();

	if (IS_ENABLED(CFG_TE200_CE_LITE_DEBUG))
		DMSG("TE200 host%u cfg1=0x%08x", CFG_TE200_HOST_ID,
		     ce_hw_cfg);

	return TEE_SUCCESS;
}

void ce_drv_exit(void)
{
}
