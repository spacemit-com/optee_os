// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include "ce_config.h"

#include <config.h>
#include <trace.h>

void ce_config_hw(void)
{
	if (IS_ENABLED(CFG_TE200_CE_LITE_DEBUG))
		DMSG("TE200 CE Lite base config applied");
}
