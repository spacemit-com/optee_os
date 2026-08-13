/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef CE_COMMON_H
#define CE_COMMON_H

#include <stdint.h>

#include "ce_lite_config.h"
#include "ce_lite_common.h"
#include "ce_config.h"
#include "te200_pal.h"
#include "te200_regs.h"

/* Raw CFG1 register value. Field extraction uses the explicit
 * TE200_TOP_STAT_CFG1_*_SHIFT/MASK macros (te200_regs.h) instead of a C
 * bitfield: bitfield layout is implementation-defined and would silently
 * misdecode on a different compiler or endianness. */
typedef uint32_t ce_hw_cfg_t;

extern ce_hw_cfg_t ce_hw_cfg;

#define CE_ADDR(ofs)		(CE_CFG_BASE_ADDR + (ofs))
#define IO_READ32(ofs)		te200_io_read32(ofs)
#define IO_WRITE32(ofs, val)	te200_io_write32((ofs), (val))

#define TOP_CTL_CLOCK_CTL	TE200_TOP_CTL_CLOCK_CTL
#define TOP_CTL_RESET_CTL	TE200_TOP_CTL_RESET_CTL

#define TOP_CTL_CLOCK_CTL_HASH_CLK_EN_SHIFT	U(0)
#define TOP_CTL_RESET_CTL_HASH_SRESET_SHIFT	U(0)
#define TOP_CTL_CLOCK_CTL_SCA_CLK_EN_SHIFT	U(1)
#define TOP_CTL_RESET_CTL_SCA_SRESET_SHIFT	U(1)

#define TOP_CTL_CLOCK_CTL_ACA_CLK_EN_SHIFT	U(2)
#define TOP_CTL_RESET_CTL_ACA_SRESET_SHIFT	U(2)

#define ACA_OFS			TE200_ACA_OFS(CE_CFG_HOST_ID)
#define HASH_OFS		TE200_HASH_OFS(CE_CFG_HOST_ID)
#define SCA_OFS			TE200_SCA_OFS(CE_CFG_HOST_ID)

#ifndef OSAL_CACHE_LINE_SIZE
#define OSAL_CACHE_LINE_SIZE	64U
#endif

#ifndef CE_ARRAY_SIZE
#define CE_ARRAY_SIZE(a)	ARRAY_SIZE(a)
#endif

/*
 * Single-evaluation aliases that compare in a common type: both operands are
 * coerced to the first argument's type so MIN/MAX do not warn on mixed
 * signedness (e.g. CE_MIN(uint32_t, 0x40)). Call sites use small non-negative
 * values, so coercing the second operand is lossless there.
 */
#define CE_MIN(a, b) \
	__extension__({ __typeof__(a) _a = (a); __typeof__(a) _b = (b); \
			_a < _b ? _a : _b; })
#define CE_MAX(a, b) \
	__extension__({ __typeof__(a) _a = (a); __typeof__(a) _b = (b); \
			_a > _b ? _a : _b; })
#define CE_ROUND_UP(x, a)	ROUNDUP2(x, a)
#define CE_ROUND_DOWN(x, a)	ROUNDDOWN2(x, a)
#define CE_IS_ALIGNED(x, a)	IS_ALIGNED(x, a)

#ifndef __ce_dma_aligned
#define __ce_dma_aligned	__attribute__((aligned(OSAL_CACHE_LINE_SIZE)))
#endif

#define GET_BITS(v, s, w)	(((v) >> (s)) & GENMASK_32((w) - 1, 0))
#define FIELD_GET(val, rn, fn)	GET_BITS((val), rn ## _ ## fn ## _SHIFT, \
					 rn ## _ ## fn ## _WIDTH)

#define CHECK_SUCCESS_GOTO(ret, label) \
	do { \
		if ((ret) != TEE_SUCCESS) \
			goto label; \
	} while (0)

/* The maximum retry count when calling random fuction */
#define CE_RANDOM_RETRY_CNT (30)

#endif /* CE_COMMON_H */
