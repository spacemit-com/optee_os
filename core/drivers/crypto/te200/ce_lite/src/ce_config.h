/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef CE_LITE_CE_CONFIG_H
#define CE_LITE_CE_CONFIG_H

#include <config.h>
#include <stdint.h>

#include "te200_pal.h"

#ifndef CE_CFG_HOST_ID
#define CE_CFG_HOST_ID CFG_TE200_HOST_ID
#endif

#ifndef CE_CFG_WITH_DCACHE
#define CE_CFG_WITH_DCACHE 1
#endif

#ifndef CE_CFG_BASE_ADDR
#define CE_CFG_BASE_ADDR te200_ce_base()
#endif

void ce_config_hw(void);

#endif /* CE_LITE_CE_CONFIG_H */
