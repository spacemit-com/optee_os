/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef CE_COMMON_H
#define CE_COMMON_H

#include <stdint.h>

#include "ce_lite_config.h"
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

int32_t ce_drv_init(void);
void ce_drv_exit(void);

#endif /* CE_COMMON_H */
