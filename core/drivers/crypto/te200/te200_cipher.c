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
	/*
	 * Non-NULL once init() delegated this operation to the software AES
	 * backend (AES-192, which SCA cannot encode). All callbacks dispatch
	 * on it; the SCA scratch above is then unused.
	 */
	struct crypto_cipher_ctx *sw;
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

/*
 * AES-192 has no SCA encoding: the key-size field knows only 128 and 256
 * (ce_cipher.h SCA_KEY_128/SCA_KEY_256), and ce_cipher_setkey() whitelists
 * exactly those. The framework cannot route around it either: it falls back
 * to software only when alloc_ctx() answers NOT_IMPLEMENTED, and alloc_ctx()
 * sees the algorithm but never the key length, so the rejection lands in
 * init() where there is no second fallback. Serve the key size here.
 *
 * This does not recurse the way te200_ecc.c warns about: the ECC layer
 * overwrites key->ops with its own dispatch table, while
 * crypto_aes_{ecb,cbc,ctr}_alloc_ctx() return LibTomCrypt contexts whose ops
 * point at the software implementation.
 */
static TEE_Result te200_cipher_sw_alloc(struct te200_cipher_ctx *c)
{
	switch (c->tee_algo) {
	case TEE_ALG_AES_ECB_NOPAD:
		return crypto_aes_ecb_alloc_ctx(&c->sw);
	case TEE_ALG_AES_CBC_NOPAD:
		return crypto_aes_cbc_alloc_ctx(&c->sw);
	case TEE_ALG_AES_CTR:
		return crypto_aes_ctr_alloc_ctx(&c->sw);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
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

	if (c->sw) {
		c->sw->ops->free_ctx(c->sw);
		c->sw = NULL;
	}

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

	/* A re-init must not leak a previously delegated context. */
	if (c->sw) {
		c->sw->ops->free_ctx(c->sw);
		c->sw = NULL;
	}

	if (dinit->key1.length == 16) {
		c->keybits = 128;
	} else if (dinit->key1.length == 32) {
		if (te200_cipher_is_sm4(c))
			return TEE_ERROR_BAD_PARAMETERS;
		c->keybits = 256;
	} else if (dinit->key1.length == 24 && !te200_cipher_is_sm4(c)) {
		/*
		 * The IV and the key are validated by the software backend's
		 * own init(), so this returns before the checks below.
		 */
		res = te200_cipher_sw_alloc(c);
		if (res)
			return res;
		res = c->sw->ops->init(c->sw,
				       dinit->encrypt ? TEE_MODE_ENCRYPT :
							TEE_MODE_DECRYPT,
				       dinit->key1.data, dinit->key1.length,
				       NULL, 0, dinit->iv.data,
				       dinit->iv.length);
		if (res) {
			c->sw->ops->free_ctx(c->sw);
			c->sw = NULL;
			return res;
		}
		c->encrypt = dinit->encrypt;
		c->initialized = true;
		return TEE_SUCCESS;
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

	/* The software backend finishes its own state; nothing else is live. */
	if (c->sw) {
		c->sw->ops->final(c->sw);
		c->initialized = false;
		return;
	}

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
 * transactions independently. The software context is per-operation, so a
 * delegated source is forked here instead of being shared.
 */
static void te200_cipher_copy_state(void *dst_ctx, void *src_ctx)
{
	struct te200_cipher_ctx *dst = dst_ctx;
	struct te200_cipher_ctx *src = src_ctx;

	if (!dst || !src || dst->tee_algo != src->tee_algo)
		return;

	if (src->sw) {
		/*
		 * alloc_ctx() never sees the key length, so a destination
		 * allocated by the framework has no software context yet:
		 * build one the same way init() does.
		 */
		if (!dst->sw && te200_cipher_sw_alloc(dst)) {
			CRYPTO_TRACE("cipher copy_state: no software context");
			dst->initialized = false;
			return;
		}
		dst->sw->ops->copy_state(dst->sw, src->sw);
	} else if (dst->sw) {
		/* The source runs on the engine, so the copy must too. */
		dst->sw->ops->free_ctx(dst->sw);
		dst->sw = NULL;
	}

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

	/* Delegated operation: no engine state, so no transaction lock. */
	if (c->sw)
		return c->sw->ops->update(c->sw, dupdate->last,
					  dupdate->src.data,
					  dupdate->src.length,
					  dupdate->dst.data);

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

#if defined(CFG_TE200_CIPHER_SELFTEST)
/*
 * Boot-time known-answer and state tests. These drive the same callbacks the
 * framework will use, so a pass exercises the real hardware transaction path.
 * Ciphertexts are NIST SP 800-38A for AES ECB/CBC/CTR; the AES-128 ECB and CBC
 * values match the published vectors directly.
 */
#include "te200_cipher_vectors.h"

struct te200_cipher_kat {
	const char *name;
	uint32_t algo;
	const uint8_t *key;
	size_t key_len;
	bool use_iv;
	const uint8_t *ct;
	/* Trailing: set only on rows the software backend must serve. */
	bool software;
};

static const struct te200_cipher_kat te200_cipher_kats[] = {
#if defined(CFG_TE200_CIPHER_AES)
	{ "aes128-ecb", TEE_ALG_AES_ECB_NOPAD, kat_key16, 16, false,
	  ct_aes128_ecb },
	{ "aes128-cbc", TEE_ALG_AES_CBC_NOPAD, kat_key16, 16, true,
	  ct_aes128_cbc },
	{ "aes128-ctr", TEE_ALG_AES_CTR, kat_key16, 16, true, ct_aes128_ctr },
	{ "aes256-ecb", TEE_ALG_AES_ECB_NOPAD, kat_key32, 32, false,
	  ct_aes256_ecb },
	{ "aes256-cbc", TEE_ALG_AES_CBC_NOPAD, kat_key32, 32, true,
	  ct_aes256_cbc },
	{ "aes256-ctr", TEE_ALG_AES_CTR, kat_key32, 32, true, ct_aes256_ctr },
	{ "aes192-ecb", TEE_ALG_AES_ECB_NOPAD, kat_key24, 24, false,
	  ct_aes192_ecb, true },
	{ "aes192-cbc", TEE_ALG_AES_CBC_NOPAD, kat_key24, 24, true,
	  ct_aes192_cbc, true },
	{ "aes192-ctr", TEE_ALG_AES_CTR, kat_key24, 24, true, ct_aes192_ctr, true },
#endif
#if defined(CFG_TE200_CIPHER_SM4)
	{ "sm4-ecb", TEE_ALG_SM4_ECB_NOPAD, kat_key16, 16, false, ct_sm4_ecb },
	{ "sm4-cbc", TEE_ALG_SM4_CBC_NOPAD, kat_key16, 16, true, ct_sm4_cbc },
	{ "sm4-ctr", TEE_ALG_SM4_CTR, kat_key16, 16, true, ct_sm4_ctr },
#endif
};

/* Allocate a context and run init() with this vector's key and IV. */
static TEE_Result te200_cipher_kat_start(void **ctx,
					 const struct te200_cipher_kat *k,
					 bool encrypt)
{
	struct drvcrypt_cipher_init dinit = { };
	TEE_Result res = TEE_SUCCESS;

	res = te200_cipher_alloc_ctx(ctx, k->algo);
	if (res)
		return res;

	dinit.ctx = *ctx;
	dinit.encrypt = encrypt;
	dinit.key1.data = (uint8_t *)k->key;
	dinit.key1.length = k->key_len;
	if (k->use_iv) {
		dinit.iv.data = (uint8_t *)kat_iv;
		dinit.iv.length = TE200_CIPHER_BLOCK;
	}

	res = te200_cipher_init(&dinit);
	if (res)
		return res;

	/*
	 * Assert the route, not just the output: a hardware row that silently
	 * ends up in software would still match its vector while exercising
	 * nothing, and a delegated row reaching the engine could not have
	 * worked at all.
	 */
	if (!!((struct te200_cipher_ctx *)*ctx)->sw != k->software) {
		EMSG("TE200 cipher selftest: %s route mismatch", k->name);
		return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}

/*
 * Run one operation as a sequence of updates split at the given offsets. A
 * zero-length split list means a single update over the whole buffer.
 */
static TEE_Result te200_cipher_run(const struct te200_cipher_kat *k,
				   bool encrypt, const uint8_t *in,
				   uint8_t *out, size_t len,
				   const size_t *splits, size_t nsplits)
{
	struct drvcrypt_cipher_update dupdate = { };
	void *ctx = NULL;
	size_t off = 0;
	size_t i = 0;
	TEE_Result res = TEE_SUCCESS;

	res = te200_cipher_kat_start(&ctx, k, encrypt);
	if (res)
		goto out;

	for (i = 0; i <= nsplits; i++) {
		size_t end = (i < nsplits) ? splits[i] : len;

		if (end < off || end > len) {
			res = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}
		dupdate.ctx = ctx;
		dupdate.encrypt = encrypt;
		dupdate.last = (i == nsplits);
		dupdate.src.data = (uint8_t *)in + off;
		dupdate.src.length = end - off;
		dupdate.dst.data = out + off;
		dupdate.dst.length = end - off;
		res = te200_cipher_update(&dupdate);
		if (res)
			goto out;
		off = end;
	}

out:
	te200_cipher_final(ctx);
	te200_cipher_free_ctx(ctx);
	return res;
}

static TEE_Result te200_cipher_kat_one(const struct te200_cipher_kat *k)
{
	uint8_t buf[sizeof(kat_pt)] = { };
	const size_t half = sizeof(kat_pt) / 2;
	bool ctr = k->algo == TEE_ALG_AES_CTR || k->algo == TEE_ALG_SM4_CTR;
	TEE_Result res = TEE_SUCCESS;

	/* Encrypt, single update */
	res = te200_cipher_run(k, true, kat_pt, buf, sizeof(buf), NULL, 0);
	if (res)
		return res;
	if (consttime_memcmp(buf, k->ct, sizeof(buf))) {
		EMSG("TE200 cipher KAT %s: encrypt mismatch", k->name);
		return TEE_ERROR_SECURITY;
	}

	/* Decrypt, single update */
	memset(buf, 0, sizeof(buf));
	res = te200_cipher_run(k, false, k->ct, buf, sizeof(buf), NULL, 0);
	if (res)
		return res;
	if (consttime_memcmp(buf, kat_pt, sizeof(buf))) {
		EMSG("TE200 cipher KAT %s: decrypt mismatch", k->name);
		return TEE_ERROR_SECURITY;
	}

	/* Split encrypt at a block boundary must match the single update */
	memset(buf, 0, sizeof(buf));
	res = te200_cipher_run(k, true, kat_pt, buf, sizeof(buf), &half, 1);
	if (res)
		return res;
	if (consttime_memcmp(buf, k->ct, sizeof(buf))) {
		EMSG("TE200 cipher KAT %s: split encrypt mismatch", k->name);
		return TEE_ERROR_SECURITY;
	}

	/* In-place encrypt, exercising src == dst DMA overlap */
	memcpy(buf, kat_pt, sizeof(buf));
	res = te200_cipher_run(k, true, buf, buf, sizeof(buf), NULL, 0);
	if (res)
		return res;
	if (consttime_memcmp(buf, k->ct, sizeof(buf))) {
		EMSG("TE200 cipher KAT %s: in-place encrypt mismatch", k->name);
		return TEE_ERROR_SECURITY;
	}

	/* In-place decrypt: CBC must preserve the chain from the input */
	res = te200_cipher_run(k, false, buf, buf, sizeof(buf), NULL, 0);
	if (res)
		return res;
	if (consttime_memcmp(buf, kat_pt, sizeof(buf))) {
		EMSG("TE200 cipher KAT %s: in-place decrypt mismatch", k->name);
		return TEE_ERROR_SECURITY;
	}

	if (!ctr)
		return TEE_SUCCESS;

	/*
	 * CTR is a stream mode: unaligned lengths and splits at non-block
	 * offsets must still match a prefix of the aligned result.
	 */
	{
		static const size_t odd[] = { 17, 31 };
		static const size_t mid[] = { 7 };
		size_t i = 0;

		for (i = 0; i < ARRAY_SIZE(odd); i++) {
			memset(buf, 0, sizeof(buf));
			res = te200_cipher_run(k, true, kat_pt, buf, odd[i],
					       NULL, 0);
			if (res)
				return res;
			if (consttime_memcmp(buf, k->ct, odd[i])) {
				EMSG("TE200 cipher KAT %s: CTR %zu mismatch",
				     k->name, odd[i]);
				return TEE_ERROR_SECURITY;
			}
		}

		memset(buf, 0, sizeof(buf));
		res = te200_cipher_run(k, true, kat_pt, buf, sizeof(buf),
				       mid, 1);
		if (res)
			return res;
		if (consttime_memcmp(buf, k->ct, sizeof(buf))) {
			EMSG("TE200 cipher KAT %s: CTR mid-block split mismatch",
			     k->name);
			return TEE_ERROR_SECURITY;
		}
	}

	return TEE_SUCCESS;
}

/*
 * copy_state() must yield a context that continues the same stream. Both the
 * source and the copy rebuild their own hardware transactions afterwards.
 */
static TEE_Result te200_cipher_test_copy_state(const struct te200_cipher_kat *k)
{
	struct drvcrypt_cipher_update dupdate = { };
	uint8_t out[sizeof(kat_pt)] = { };
	uint8_t copy_out[sizeof(kat_pt)] = { };
	const size_t half = sizeof(kat_pt) / 2;
	void *ctx = NULL;
	void *dup = NULL;
	TEE_Result res = TEE_SUCCESS;

	res = te200_cipher_kat_start(&ctx, k, true);
	if (res)
		goto out_ctx;
	res = te200_cipher_alloc_ctx(&dup, k->algo);
	if (res)
		goto out;

	/* Process the first half, then fork the context */
	dupdate.ctx = ctx;
	dupdate.encrypt = true;
	dupdate.src.data = (uint8_t *)kat_pt;
	dupdate.src.length = half;
	dupdate.dst.data = out;
	dupdate.dst.length = half;
	res = te200_cipher_update(&dupdate);
	if (res)
		goto out;

	te200_cipher_copy_state(dup, ctx);
	memcpy(copy_out, out, half);

	/* Both contexts must produce the same remaining ciphertext */
	dupdate.ctx = ctx;
	dupdate.last = true;
	dupdate.src.data = (uint8_t *)kat_pt + half;
	dupdate.src.length = sizeof(kat_pt) - half;
	dupdate.dst.data = out + half;
	dupdate.dst.length = sizeof(kat_pt) - half;
	res = te200_cipher_update(&dupdate);
	if (res)
		goto out;

	dupdate.ctx = dup;
	dupdate.dst.data = copy_out + half;
	res = te200_cipher_update(&dupdate);
	if (res)
		goto out;

	if (consttime_memcmp(out, k->ct, sizeof(out)) ||
	    consttime_memcmp(copy_out, k->ct, sizeof(copy_out))) {
		EMSG("TE200 cipher copy_state: stream mismatch");
		res = TEE_ERROR_SECURITY;
	}

out:
	te200_cipher_final(dup);
	te200_cipher_free_ctx(dup);
out_ctx:
	te200_cipher_final(ctx);
	te200_cipher_free_ctx(ctx);
	return res;
}

/*
 * Two contexts updated alternately must not disturb each other. Each update is
 * an independent locked transaction, so interleaving is the case that would
 * expose state leaking through the engine.
 */
static TEE_Result te200_cipher_test_interleave(void)
{
	const struct te200_cipher_kat *k = &te200_cipher_kats[0];
	struct drvcrypt_cipher_update dupdate = { };
	uint8_t out[2][sizeof(kat_pt)] = { };
	const size_t step = TE200_CIPHER_BLOCK;
	void *ctx[2] = { };
	size_t off = 0;
	size_t i = 0;
	TEE_Result res = TEE_SUCCESS;

	for (i = 0; i < 2; i++) {
		res = te200_cipher_kat_start(&ctx[i], k, true);
		if (res)
			goto out;
	}

	for (off = 0; off < sizeof(kat_pt); off += step) {
		for (i = 0; i < 2; i++) {
			dupdate.ctx = ctx[i];
			dupdate.encrypt = true;
			dupdate.last = off + step >= sizeof(kat_pt);
			dupdate.src.data = (uint8_t *)kat_pt + off;
			dupdate.src.length = step;
			dupdate.dst.data = out[i] + off;
			dupdate.dst.length = step;
			res = te200_cipher_update(&dupdate);
			if (res)
				goto out;
		}
	}

	for (i = 0; i < 2; i++) {
		if (consttime_memcmp(out[i], k->ct, sizeof(kat_pt))) {
			EMSG("TE200 cipher interleave: context %zu mismatch", i);
			res = TEE_ERROR_SECURITY;
			goto out;
		}
	}

out:
	for (i = 0; i < 2; i++) {
		if (ctx[i]) {
			te200_cipher_final(ctx[i]);
			te200_cipher_free_ctx(ctx[i]);
		}
	}
	return res;
}

static TEE_Result te200_cipher_selftest(void)
{
	const struct te200_cipher_kat *sw = NULL;
	size_t i = 0;
	TEE_Result res = TEE_SUCCESS;

	/* No algorithm selected (AES and SM4 both off): nothing to test. */
	if (!IS_ENABLED(CFG_TE200_CIPHER_AES) &&
	    !IS_ENABLED(CFG_TE200_CIPHER_SM4)) {
		EMSG("TE200 cipher selftest skipped: no algorithm selected");
		return TEE_SUCCESS;
	}

	for (i = 0; i < ARRAY_SIZE(te200_cipher_kats); i++) {
		res = te200_cipher_kat_one(&te200_cipher_kats[i]);
		if (res) {
			EMSG("TE200 cipher selftest failed at %s: 0x%08x",
			     te200_cipher_kats[i].name, res);
			return res;
		}
	}

	res = te200_cipher_test_copy_state(&te200_cipher_kats[0]);
	if (res)
		return res;

	/*
	 * The delegated path forks its operation state too. Resolved by
	 * property rather than by index, so reordering the table cannot
	 * silently point this at an engine row.
	 */
	for (i = 0; i < ARRAY_SIZE(te200_cipher_kats); i++) {
		if (te200_cipher_kats[i].software &&
		    te200_cipher_kats[i].algo == TEE_ALG_AES_ECB_NOPAD) {
			sw = &te200_cipher_kats[i];
			break;
		}
	}
	if (sw) {
		res = te200_cipher_test_copy_state(sw);
		if (res)
			return res;
	}

	res = te200_cipher_test_interleave();
	if (res)
		return res;

	IMSG("TE200 cipher selftest passed: %zu algorithms",
	     ARRAY_SIZE(te200_cipher_kats));

	return TEE_SUCCESS;
}
#else
static TEE_Result te200_cipher_selftest(void)
{
	return TEE_SUCCESS;
}
#endif /* CFG_TE200_CIPHER_SELFTEST */

TEE_Result te200_cipher_register(void)
{
	TEE_Result res = TEE_SUCCESS;

	IMSG("TE200 cipher register: drv_cipher=%d selftest=%d",
	     IS_ENABLED(CFG_CRYPTO_DRV_CIPHER),
	     IS_ENABLED(CFG_TE200_CIPHER_SELFTEST));

	if (!IS_ENABLED(CFG_CRYPTO_DRV_CIPHER)) {
		IMSG("TE200 cipher register skipped: CFG_CRYPTO_DRV_CIPHER disabled");
		return TEE_SUCCESS;
	}

	/* No algorithm selected (AES and SM4 both off): nothing to register. */
	if (!IS_ENABLED(CFG_TE200_CIPHER_AES) &&
	    !IS_ENABLED(CFG_TE200_CIPHER_SM4)) {
		IMSG("TE200 cipher register skipped: no algorithm selected");
		return TEE_SUCCESS;
	}

	/*
	 * Run the tests before registering: a failing engine must not become
	 * the system cipher provider, and the results are never recomputed in
	 * software.
	 */
	res = te200_cipher_selftest();
	if (res) {
		EMSG("TE200 cipher selftest failed, not registering: 0x%08x",
		     res);
		return res;
	}

	res = drvcrypt_register_cipher(&te200_cipher_ops);
	if (res) {
		EMSG("TE200 cipher register failed: 0x%08x", res);
		return res;
	}
	IMSG("TE200 cipher registered: AES%s ECB/CBC/CTR",
	     IS_ENABLED(CFG_TE200_CIPHER_SM4) ? " and SM4" : "");

	return TEE_SUCCESS;
}
