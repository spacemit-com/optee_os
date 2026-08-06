// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <io.h>
#include <kernel/delay.h>
#include <malloc.h>
#include <string.h>

#include "te200_pal.h"

static uintptr_t te200_base;

void *pal_memset(void *s, int c, size_t n)
{
	return memset(s, c, n);
}

void *pal_memcpy(void *dest, const void *src, size_t n)
{
	return memcpy(dest, src, n);
}

void *pal_malloc(size_t size)
{
	return malloc(size);
}

void *pal_calloc(size_t nmemb, size_t size)
{
	return calloc(nmemb, size);
}

void pal_free(void *ptr)
{
	free(ptr);
}

void pal_udelay(uint32_t us)
{
	udelay(us);
}

void pal_mdelay(uint32_t ms)
{
	mdelay(ms);
}

uint32_t te200_io_read32(uint32_t ofs)
{
	assert(te200_base);
	return io_read32((vaddr_t)(te200_base + ofs));
}

void te200_io_write32(uint32_t ofs, uint32_t val)
{
	assert(te200_base);
	io_write32((vaddr_t)(te200_base + ofs), val);
}

uintptr_t te200_ce_base(void)
{
	return te200_base;
}

void te200_set_ce_base(uintptr_t base)
{
	te200_base = base;
}
