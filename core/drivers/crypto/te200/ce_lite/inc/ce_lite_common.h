/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef CE_LITE_COMMON_H
#define CE_LITE_COMMON_H

#include <stdint.h>
#include <tee_api_types.h>

typedef uint32_t ce_algo_t;

#define CE_ALG_SHA1			0x50000002
#define CE_ALG_SHA224			0x50000003
#define CE_ALG_SHA256			0x50000004
#define CE_ALG_SM3			0x50000007

#define CE_SHA1_BLK_SIZE		64UL
#define CE_SHA224_BLK_SIZE		64UL
#define CE_SHA256_BLK_SIZE		64UL
#define CE_SM3_BLK_SIZE			64UL
#define CE_MAX_HASH_BLOCK		CE_SHA256_BLK_SIZE

#define CE_SHA1_HASH_SIZE		20UL
#define CE_SHA224_HASH_SIZE		28UL
#define CE_SHA256_HASH_SIZE		32UL
#define CE_SM3_HASH_SIZE		32UL
#define CE_MAX_HASH_SIZE		CE_SHA256_HASH_SIZE

TEE_Result ce_drv_init(void);
void ce_drv_exit(void);

#endif /* CE_LITE_COMMON_H */
