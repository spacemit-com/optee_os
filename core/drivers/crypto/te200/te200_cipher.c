// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <compiler.h>
#include <config.h>
#include <drvcrypt.h>
#include <drvcrypt_cipher.h>
#include <malloc.h>
#include <mm/core_mmu.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_defines.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#include "ce_lite/inc/ce_lite_cipher.h"
#include "ce_lite/src/ce_common.h"
#include "te200.h"

#define TE200_CIPHER_DMA_ALIGN		OSAL_CACHE_LINE_SIZE
#define TE200_CIPHER_BLOCK		CE_MAX_SCA_BLOCK
#define TE200_CIPHER_STAGING_SIZE	SMALL_PAGE_SIZE

/*
 * SCA hardware state does not survive between public update() calls, so every
 * update rebuilds a complete INIT -> PROC* -> FINISH transaction. All chaining
 * state lives here in software and is committed only after FINISH succeeds.
 */
struct te200_cipher_ctx {
	uint32_t tee_algo;
	ce_algo_t ce_algo;
	uint32_t chain_mode;
	size_t block_size;
	uint8_t key[CE_MAX_SCA_KEY_SIZE];
	uint32_t keybits;
	bool encrypt;
	bool initialized;
	/* CBC chaining value: previous ciphertext block */
	uint8_t chain[TE200_CIPHER_BLOCK];
	/* CTR counter plus the partially consumed keystream block */
	uint8_t counter[TE200_CIPHER_BLOCK];
	uint8_t stream[TE200_CIPHER_BLOCK];
	size_t stream_pos;
	/*
	 * DMA-visible scratch owned by this context. Allocated once at
	 * alloc_ctx() so copy_state() never allocates.
	 */
	uint8_t *dma_key;
	paddr_t dma_key_pa;
	uint8_t *dma_iv;
	paddr_t dma_iv_pa;
	uint8_t *staging;
	paddr_t staging_pa;
	size_t staging_size;
};

/* Increment a 128-bit big-endian counter, matching bootrom COUNTER_INCREASE */
static void te200_cipher_ctr_add(uint8_t ctr[TE200_CIPHER_BLOCK], uint64_t n)
{
	size_t i = TE200_CIPHER_BLOCK;

	while (i-- && n) {
		uint32_t sum = (uint32_t)ctr[i] + (uint32_t)(n & 0xffU);

		ctr[i] = (uint8_t)sum;
		n >>= 8;
		n += sum >> 8;
	}
}

static TEE_Result te200_cipher_map_algo(uint32_t algo, ce_algo_t *ce_algo,
					uint32_t *chain_mode)
{
	if (!IS_ENABLED(CFG_TE200_HAS_SCA))
		return TEE_ERROR_NOT_IMPLEMENTED;

	switch (algo) {
	case TEE_ALG_AES_ECB_NOPAD:
		if (!IS_ENABLED(CFG_TE200_CIPHER_AES))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_AES_ECB_NOPAD;
		*chain_mode = TEE_CHAIN_MODE_ECB_NOPAD;
		return TEE_SUCCESS;
	case TEE_ALG_AES_CBC_NOPAD:
		if (!IS_ENABLED(CFG_TE200_CIPHER_AES))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_AES_CBC_NOPAD;
		*chain_mode = TEE_CHAIN_MODE_CBC_NOPAD;
		return TEE_SUCCESS;
	case TEE_ALG_AES_CTR:
		if (!IS_ENABLED(CFG_TE200_CIPHER_AES))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_AES_CTR;
		*chain_mode = TEE_CHAIN_MODE_CTR;
		return TEE_SUCCESS;
	case TEE_ALG_SM4_ECB_NOPAD:
		if (!IS_ENABLED(CFG_TE200_CIPHER_SM4))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SM4_ECB_NOPAD;
		*chain_mode = TEE_CHAIN_MODE_ECB_NOPAD;
		return TEE_SUCCESS;
	case TEE_ALG_SM4_CBC_NOPAD:
		if (!IS_ENABLED(CFG_TE200_CIPHER_SM4))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SM4_CBC_NOPAD;
		*chain_mode = TEE_CHAIN_MODE_CBC_NOPAD;
		return TEE_SUCCESS;
	case TEE_ALG_SM4_CTR:
		if (!IS_ENABLED(CFG_TE200_CIPHER_SM4))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SM4_CTR;
		*chain_mode = TEE_CHAIN_MODE_CTR;
		return TEE_SUCCESS;
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

static bool te200_cipher_is_sm4(const struct te200_cipher_ctx *c)
{
	return c->tee_algo == TEE_ALG_SM4_ECB_NOPAD ||
	       c->tee_algo == TEE_ALG_SM4_CBC_NOPAD ||
	       c->tee_algo == TEE_ALG_SM4_CTR;
}

static TEE_Result te200_cipher_alloc_dma(uint8_t **buf, paddr_t *pa,
					 size_t size)
{
	size_t len = ROUNDUP(size, TE200_CIPHER_DMA_ALIGN);
	uint8_t *alloc = memalign(TE200_CIPHER_DMA_ALIGN, len);
	TEE_Result res = TEE_SUCCESS;

	if (!alloc)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = te200_va2pa_contig(alloc, len, pa);
	if (res) {
		free(alloc);
		return res;
	}

	memset(alloc, 0, len);
	*buf = alloc;
	return TEE_SUCCESS;
}

static void te200_cipher_free_dma(uint8_t **buf, size_t size)
{
	if (!*buf)
		return;

	memzero_explicit(*buf, ROUNDUP(size, TE200_CIPHER_DMA_ALIGN));
	free(*buf);
	*buf = NULL;
}

static void te200_cipher_free_ctx(void *ctx)
{
	struct te200_cipher_ctx *c = ctx;

	if (!c)
		return;

	te200_cipher_free_dma(&c->dma_key, CE_MAX_SCA_KEY_SIZE);
	te200_cipher_free_dma(&c->dma_iv, TE200_CIPHER_BLOCK);
	te200_cipher_free_dma(&c->staging, c->staging_size);

	memzero_explicit(c, sizeof(*c));
	free(c);
}

static TEE_Result te200_cipher_alloc_ctx(void **ctx, uint32_t algo)
{
	struct te200_cipher_ctx *c = NULL;
	ce_algo_t ce_algo = 0;
	uint32_t chain_mode = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	res = te200_cipher_map_algo(algo, &ce_algo, &chain_mode);
	if (res)
		return res;

	c = calloc(1, sizeof(*c));
	if (!c)
		return TEE_ERROR_OUT_OF_MEMORY;

	c->tee_algo = algo;
	c->ce_algo = ce_algo;
	c->chain_mode = chain_mode;
	c->block_size = TE200_CIPHER_BLOCK;
	c->staging_size = TE200_CIPHER_STAGING_SIZE;

	res = te200_cipher_alloc_dma(&c->dma_key, &c->dma_key_pa,
				     CE_MAX_SCA_KEY_SIZE);
	if (res)
		goto err;
	res = te200_cipher_alloc_dma(&c->dma_iv, &c->dma_iv_pa,
				     TE200_CIPHER_BLOCK);
	if (res)
		goto err;
	res = te200_cipher_alloc_dma(&c->staging, &c->staging_pa,
				     c->staging_size);
	if (res)
		goto err;

	*ctx = c;
	return TEE_SUCCESS;

err:
	te200_cipher_free_ctx(c);
	return res;
}

static TEE_Result te200_cipher_init(struct drvcrypt_cipher_init *dinit)
{
	struct te200_cipher_ctx *c = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!dinit || !dinit->ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	c = dinit->ctx;

	/* No two-key mode (XTS) is mapped onto this backend */
	if (dinit->key2.length || dinit->key2.data)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!dinit->key1.data || !dinit->key1.length)
		return TEE_ERROR_BAD_PARAMETERS;

	if (dinit->key1.length == 16) {
		c->keybits = 128;
	} else if (dinit->key1.length == 32) {
		if (te200_cipher_is_sm4(c))
			return TEE_ERROR_BAD_PARAMETERS;
		c->keybits = 256;
	} else {
		return TEE_ERROR_BAD_PARAMETERS;
	}

	if (c->chain_mode == TEE_CHAIN_MODE_ECB_NOPAD) {
		if (dinit->iv.length)
			return TEE_ERROR_BAD_PARAMETERS;
	} else {
		if (!dinit->iv.data || dinit->iv.length != c->block_size)
			return TEE_ERROR_BAD_PARAMETERS;
	}

	res = te200_init_once();
	if (res)
		return res;

	memzero_explicit(c->key, sizeof(c->key));
	memzero_explicit(c->chain, sizeof(c->chain));
	memzero_explicit(c->counter, sizeof(c->counter));
	memzero_explicit(c->stream, sizeof(c->stream));
	c->stream_pos = 0;
	c->encrypt = dinit->encrypt;

	memcpy(c->key, dinit->key1.data, dinit->key1.length);

	if (c->chain_mode == TEE_CHAIN_MODE_CBC_NOPAD)
		memcpy(c->chain, dinit->iv.data, c->block_size);
	else if (c->chain_mode == TEE_CHAIN_MODE_CTR)
		memcpy(c->counter, dinit->iv.data, c->block_size);

	c->initialized = true;
	return TEE_SUCCESS;
}

static void te200_cipher_final(void *ctx)
{
	struct te200_cipher_ctx *c = ctx;

	if (!c)
		return;

	c->initialized = false;
	c->stream_pos = 0;
	memzero_explicit(c->key, sizeof(c->key));
	memzero_explicit(c->chain, sizeof(c->chain));
	memzero_explicit(c->counter, sizeof(c->counter));
	memzero_explicit(c->stream, sizeof(c->stream));
}

/*
 * Copy logical state only. DMA scratch, physical addresses, and hardware
 * ownership are never shared, so a copied context can rebuild its own
 * transactions independently.
 */
static void te200_cipher_copy_state(void *dst_ctx, void *src_ctx)
{
	struct te200_cipher_ctx *dst = dst_ctx;
	struct te200_cipher_ctx *src = src_ctx;

	if (!dst || !src || dst->tee_algo != src->tee_algo)
		return;

	dst->encrypt = src->encrypt;
	dst->initialized = src->initialized;
	dst->keybits = src->keybits;
	dst->stream_pos = src->stream_pos;
	memcpy(dst->key, src->key, sizeof(dst->key));
	memcpy(dst->chain, src->chain, sizeof(dst->chain));
	memcpy(dst->counter, src->counter, sizeof(dst->counter));
	memcpy(dst->stream, src->stream, sizeof(dst->stream));
}

/*
 * Execute one complete SCA transaction over len bytes of full blocks. iv
 * selects the mode-specific loaded value: the CBC chaining block, the CTR
 * counter, or NULL for ECB. Caller owns the SCA transaction lock, has already
 * made src/dst coherent, and passes physical addresses inside one window.
 */
static TEE_Result te200_cipher_hw_run(struct te200_cipher_ctx *c,
				      const uint8_t *iv, paddr_t src_pa,
				      paddr_t dst_pa, size_t len)
{
	ce_cipher_ctx_t ce_ctx = { };
	uint32_t key_pa_low = 0;
	uint32_t iv_pa_low = 0;
	uint32_t src_pa_low = 0;
	uint32_t dst_pa_low = 0;
	TEE_Result res = TEE_SUCCESS;

	memcpy(c->dma_key, c->key, c->keybits >> 3);
	res = te200_cache_clean(c->dma_key, CE_MAX_SCA_KEY_SIZE);
	if (res)
		goto out;

	if (iv) {
		memcpy(c->dma_iv, iv, c->block_size);
		res = te200_cache_clean(c->dma_iv, TE200_CIPHER_BLOCK);
		if (res)
			goto out;
	}

	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA, TE200_DMA_READ,
				     c->dma_key_pa, CE_MAX_SCA_KEY_SIZE,
				     &key_pa_low);
	if (res)
		goto out;
	if (iv) {
		res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA,
					     TE200_DMA_READ, c->dma_iv_pa,
					     c->block_size, &iv_pa_low);
		if (res)
			goto out;
	}
	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA, TE200_DMA_READ,
				     src_pa, len, &src_pa_low);
	if (res)
		goto out;
	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA, TE200_DMA_WRITE,
				     dst_pa, len, &dst_pa_low);
	if (res)
		goto out;

	res = ce_cipher_init(&ce_ctx, c->ce_algo);
	if (res)
		goto out;

	res = ce_cipher_setkey(&ce_ctx, c->key, c->keybits);
	if (res)
		goto free_ce;
	res = ce_cipher_set_op_mode(&ce_ctx,
				    c->encrypt ? CE_ENCRYPT : CE_DECRYPT);
	if (res)
		goto free_ce;
	if (iv) {
		res = ce_cipher_set_iv(&ce_ctx, iv);
		if (res)
			goto free_ce;
	}

	res = ce_cipher_start_pa(&ce_ctx, key_pa_low, iv_pa_low);
	if (res)
		goto free_ce;

	res = ce_cipher_update_pa(&ce_ctx, src_pa_low, dst_pa_low, len);
	if (res)
		goto free_ce;

	res = ce_cipher_finish(&ce_ctx);

free_ce:
	ce_cipher_free(&ce_ctx);
out:
	memzero_explicit(c->dma_key, CE_MAX_SCA_KEY_SIZE);
	if (iv)
		memzero_explicit(c->dma_iv, TE200_CIPHER_BLOCK);
	return res;
}

/* True when the buffers can be handed to the SCA DMA without staging */
static bool te200_cipher_direct(const uint8_t *src, uint8_t *dst, size_t len,
				paddr_t *src_pa, paddr_t *dst_pa)
{
	if (te200_va2pa_contig(src, len, src_pa))
		return false;
	if (te200_va2pa_contig(dst, len, dst_pa))
		return false;

	return true;
}

/*
 * Process one chunk of full blocks in a single transaction and commit the
 * mode state only once FINISH has succeeded. For CBC decrypt the last input
 * ciphertext block is saved before the DMA runs, so in-place buffers
 * (src == dst) do not lose the next chaining value.
 */
static TEE_Result te200_cipher_chunk(struct te200_cipher_ctx *c,
				     const uint8_t *src, uint8_t *dst,
				     size_t len, paddr_t src_pa,
				     paddr_t dst_pa)
{
	uint8_t next_chain[TE200_CIPHER_BLOCK] = { };
	const uint8_t *iv = NULL;
	TEE_Result res = TEE_SUCCESS;

	switch (c->chain_mode) {
	case TEE_CHAIN_MODE_CBC_NOPAD:
		iv = c->chain;
		if (!c->encrypt)
			memcpy(next_chain, src + len - c->block_size,
			       c->block_size);
		break;
	case TEE_CHAIN_MODE_CTR:
		iv = c->counter;
		break;
	default:
		break;
	}

	if (src == dst) {
		res = te200_cache_clean_invalidate(dst, len);
	} else {
		res = te200_cache_clean(src, len);
		if (!res)
			res = te200_cache_clean_invalidate(dst, len);
	}
	if (res)
		goto out;

	res = te200_cipher_hw_run(c, iv, src_pa, dst_pa, len);
	if (res)
		goto out;

	res = te200_cache_invalidate(dst, len);
	if (res)
		goto out;

	switch (c->chain_mode) {
	case TEE_CHAIN_MODE_CBC_NOPAD:
		if (c->encrypt)
			memcpy(c->chain, dst + len - c->block_size,
			       c->block_size);
		else
			memcpy(c->chain, next_chain, c->block_size);
		break;
	case TEE_CHAIN_MODE_CTR:
		te200_cipher_ctr_add(c->counter, len / c->block_size);
		break;
	default:
		break;
	}

out:
	memzero_explicit(next_chain, sizeof(next_chain));
	return res;
}

/* Drive full blocks through direct DMA when possible, otherwise via staging */
static TEE_Result te200_cipher_blocks(struct te200_cipher_ctx *c,
				      const uint8_t *src, uint8_t *dst,
				      size_t len)
{
	paddr_t src_pa = 0;
	paddr_t dst_pa = 0;
	size_t off = 0;
	size_t chunk_max = ROUNDDOWN(c->staging_size, c->block_size);
	TEE_Result res = TEE_SUCCESS;

	if (!len)
		return TEE_SUCCESS;

	if (te200_cipher_direct(src, dst, len, &src_pa, &dst_pa))
		return te200_cipher_chunk(c, src, dst, len, src_pa, dst_pa);

	while (off < len) {
		size_t chunk = MIN(chunk_max, len - off);

		memcpy(c->staging, src + off, chunk);
		res = te200_cipher_chunk(c, c->staging, c->staging, chunk,
					 c->staging_pa, c->staging_pa);
		if (res)
			break;
		memcpy(dst + off, c->staging, chunk);
		off += chunk;
	}

	memzero_explicit(c->staging, chunk_max);
	return res;
}

/* Consume bytes left over from a previously generated CTR keystream block */
static size_t te200_cipher_ctr_drain(struct te200_cipher_ctx *c,
				     const uint8_t *src, uint8_t *dst,
				     size_t len)
{
	size_t n = 0;

	if (!c->stream_pos)
		return 0;

	n = MIN(c->block_size - c->stream_pos, len);
	for (size_t i = 0; i < n; i++)
		dst[i] = src[i] ^ c->stream[c->stream_pos + i];

	c->stream_pos += n;
	if (c->stream_pos == c->block_size) {
		c->stream_pos = 0;
		memzero_explicit(c->stream, sizeof(c->stream));
	}

	return n;
}

/*
 * Produce one keystream block for a partial tail by encrypting a zero block
 * in CTR mode, then XOR it in software. The counter advances by one block and
 * the unused keystream bytes stay pending for the next update.
 */
static TEE_Result te200_cipher_ctr_tail(struct te200_cipher_ctx *c,
					const uint8_t *src, uint8_t *dst,
					size_t len)
{
	uint8_t zero[TE200_CIPHER_BLOCK] = { };
	uint8_t ks[TE200_CIPHER_BLOCK] = { };
	TEE_Result res = TEE_SUCCESS;

	memcpy(c->staging, zero, c->block_size);
	res = te200_cipher_chunk(c, c->staging, c->staging, c->block_size,
				 c->staging_pa, c->staging_pa);
	if (res)
		goto out;

	memcpy(ks, c->staging, c->block_size);
	for (size_t i = 0; i < len; i++)
		dst[i] = src[i] ^ ks[i];

	memcpy(c->stream, ks, c->block_size);
	c->stream_pos = len;

out:
	memzero_explicit(c->staging, c->block_size);
	memzero_explicit(ks, sizeof(ks));
	return res;
}

static TEE_Result te200_cipher_do_ctr(struct te200_cipher_ctx *c,
				      const uint8_t *src, uint8_t *dst,
				      size_t len)
{
	size_t done = te200_cipher_ctr_drain(c, src, dst, len);
	size_t full = 0;
	TEE_Result res = TEE_SUCCESS;

	if (done == len)
		return TEE_SUCCESS;

	full = ROUNDDOWN(len - done, c->block_size);
	if (full) {
		res = te200_cipher_blocks(c, src + done, dst + done, full);
		if (res)
			return res;
		done += full;
	}

	if (done < len)
		res = te200_cipher_ctr_tail(c, src + done, dst + done,
					    len - done);

	return res;
}

static TEE_Result te200_cipher_update(struct drvcrypt_cipher_update *dupdate)
{
	struct te200_cipher_ctx *c = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!dupdate || !dupdate->ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	c = dupdate->ctx;
	if (!c->initialized)
		return TEE_ERROR_BAD_STATE;
	if (!dupdate->src.length)
		return TEE_SUCCESS;
	if (!dupdate->src.data || !dupdate->dst.data)
		return TEE_ERROR_BAD_PARAMETERS;
	if (dupdate->dst.length < dupdate->src.length)
		return TEE_ERROR_SHORT_BUFFER;
	/*
	 * The direction belongs to the context: crypto_cipher_update() leaves
	 * drvcrypt_cipher_update::encrypt unset, so only init() carries it.
	 */
	if (c->chain_mode != TEE_CHAIN_MODE_CTR &&
	    (dupdate->src.length % c->block_size))
		return TEE_ERROR_BAD_PARAMETERS;

	te200_sca_transaction_lock();
	if (c->chain_mode == TEE_CHAIN_MODE_CTR)
		res = te200_cipher_do_ctr(c, dupdate->src.data,
					  dupdate->dst.data,
					  dupdate->src.length);
	else
		res = te200_cipher_blocks(c, dupdate->src.data,
					  dupdate->dst.data,
					  dupdate->src.length);
	te200_sca_transaction_unlock();

	return res;
}

static struct drvcrypt_cipher te200_cipher_ops = {
	.alloc_ctx = te200_cipher_alloc_ctx,
	.free_ctx = te200_cipher_free_ctx,
	.init = te200_cipher_init,
	.update = te200_cipher_update,
	.final = te200_cipher_final,
	.copy_state = te200_cipher_copy_state,
};
