/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#ifndef K3_REGMAP_H
#define K3_REGMAP_H

#include <tee_api_types.h>
#include <types_ext.h>

TEE_Result k3_regmap_update(paddr_t pa, size_t width, uint32_t val,
			    uint32_t mask);
TEE_Result k3_regmap_write(paddr_t pa, size_t width, uint32_t val);

#endif /* K3_REGMAP_H */
