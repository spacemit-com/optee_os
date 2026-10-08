/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef TE200_H
#define TE200_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>
#include <types_ext.h>

struct crypto_hash_ctx;

enum te200_dma_engine {
	TE200_DMA_ENGINE_HASH,
	TE200_DMA_ENGINE_SCA,
};

enum te200_dma_direction {
	TE200_DMA_READ,
	TE200_DMA_WRITE,
};

TEE_Result te200_init_once(void);
TEE_Result te200_probe(void);
TEE_Result te200_probe_readonly(void);
TEE_Result te200_begin_access(bool *reopened);
void te200_end_access(void);
TEE_Result te200_plat_ensure_clocks(bool *reopened);
TEE_Result te200_va2pa_contig(const void *va, size_t len, paddr_t *pa);
TEE_Result te200_dma_addr_prepare(enum te200_dma_engine engine,
				  enum te200_dma_direction dir,
				  paddr_t pa, size_t len,
				  uint32_t *pa_low);
TEE_Result te200_plat_set_dma_addr_high(enum te200_dma_engine engine,
					enum te200_dma_direction dir,
					paddr_t pa);
TEE_Result te200_plat_validate_dma_window(void);

/*
 * The generic driver cannot know how a platform selects the ladder root or
 * which wrapped-key material its root secret unwraps; both are platform
 * facts, hence hooks with weak defaults in te200.c.
 */
TEE_Result te200_plat_assert_ladder_root(void);

/*
 * Ladder root data: @eks is the wrapped-key blob the engine unwraps with a
 * root secret software cannot read (layout in ce_lite_cipher.h); @key_bits
 * is the length of the unwrapped key, which then lives only inside the
 * engine.
 */
struct te200_ladder_root {
	const uint8_t *eks;
	size_t eks_len;
	uint32_t key_bits;
};

TEE_Result te200_plat_get_ladder_root(const struct te200_ladder_root **root);
TEE_Result te200_cache_clean(const void *buf, size_t len);
TEE_Result te200_cache_invalidate(void *buf, size_t len);
TEE_Result te200_cache_clean_invalidate(void *buf, size_t len);
void te200_lock(void);
void te200_unlock(void);
bool te200_hash_owner_trylock(void);
void te200_hash_owner_unlock(void);
/*
 * Blocking ownership of one complete SCA cipher transaction
 * (INIT -> PROC* -> FINISH). Scoped to a single public update, so it cannot
 * be held across a drvcrypt context lifetime. Lock order is this mutex ->
 * platform DMA-high serialization -> the short te200_mu MMIO lock.
 */
void te200_sca_transaction_lock(void);
void te200_sca_transaction_unlock(void);

void te200_aca_owner_lock(void);
void te200_aca_owner_unlock(void);
TEE_Result te200_hash_alloc_ctx(struct crypto_hash_ctx **ctx, uint32_t algo);
TEE_Result te200_hash_register(void);
TEE_Result te200_cipher_register(void);
TEE_Result te200_rsa_register(void);
TEE_Result te200_ecc_register(void);

#endif /* TE200_H */
