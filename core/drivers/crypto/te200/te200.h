/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef TE200_H
#define TE200_H

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <types_ext.h>

struct crypto_hash_ctx;

TEE_Result te200_init_once(void);
TEE_Result te200_probe(void);
TEE_Result te200_probe_readonly(void);
TEE_Result te200_va2pa_contig(const void *va, size_t len, paddr_t *pa);
TEE_Result te200_cache_clean(const void *buf, size_t len);
TEE_Result te200_cache_invalidate(void *buf, size_t len);
TEE_Result te200_cache_clean_invalidate(void *buf, size_t len);
void te200_lock(void);
void te200_unlock(void);
bool te200_hash_owner_trylock(void);
void te200_hash_owner_unlock(void);
TEE_Result te200_hash_alloc_ctx(struct crypto_hash_ctx **ctx, uint32_t algo);
TEE_Result te200_hash_register(void);

#endif /* TE200_H */
