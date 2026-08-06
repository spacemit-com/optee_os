/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef TE200_PAL_H
#define TE200_PAL_H

#include <assert.h>
#include <config.h>
#include <stddef.h>
#include <stdint.h>

void *pal_memset(void *s, int c, size_t n);
void *pal_memcpy(void *dest, const void *src, size_t n);
void *pal_malloc(size_t size);
void *pal_calloc(size_t nmemb, size_t size);
void pal_free(void *ptr);
void pal_udelay(uint32_t us);
void pal_mdelay(uint32_t ms);

uint32_t te200_io_read32(uint32_t ofs);
void te200_io_write32(uint32_t ofs, uint32_t val);
uintptr_t te200_ce_base(void);
void te200_set_ce_base(uintptr_t base);

/*
 * PAL_ASSERT is a debug-only sanity check: assert() compiles to nothing under
 * NDEBUG (CFG_TEE_CORE_DEBUG=n), per C standard semantics. It is not a
 * security boundary — anything reachable from a TA must validate through
 * TEE_Result error returns, never through PAL_ASSERT.
 */
#define PAL_ASSERT(cond)	assert(cond)
#endif /* TE200_PAL_H */
