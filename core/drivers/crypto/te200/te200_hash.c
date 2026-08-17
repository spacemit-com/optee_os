// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <assert.h>
#include <config.h>
#include <compiler.h>
#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <drvcrypt_hash.h>
#include <malloc.h>
#include <mm/core_mmu.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#include "ce_lite/inc/ce_lite_hash.h"
#include "ce_lite/src/ce_common.h"
#include "ce_lite/src/ce_hash.h"
#include "te200.h"

#define TE200_HASH_DMA_ALIGN OSAL_CACHE_LINE_SIZE

struct te200_hash_ctx {
	struct crypto_hash_ctx hash_ctx;
	ce_dgst_ctx_t ce_ctx;
	ce_algo_t ce_algo;
	uint32_t tee_algo;
	size_t digest_size;
	size_t block_size;
	bool started;
	bool hw_owned;
	bool use_soft_shadow;
	void *soft_ctx;
	uint8_t *block_buf;
	size_t block_buf_len;
	paddr_t block_pa;
	size_t block_idx;
	uint8_t *digest_buf;
	size_t digest_buf_len;
	paddr_t digest_pa;
};

static const struct crypto_hash_ops te200_hash_ops;

/* Set when the boot-time selftest fails: the hardware hash path is then
 * disabled (every algorithm maps to NOT_IMPLEMENTED) so callers fall back to
 * the software hash instead of trusting a broken engine. */
static bool te200_hash_selftest_failed;

#if defined(CFG_TE200_HASH_SELFTEST)
static TEE_Result te200_hash_selftest_algo(uint32_t algo,
					   const uint8_t *expected,
					   size_t expected_len)
{
	static const uint8_t abc[] = "abc";
	struct crypto_hash_ctx *ctx = NULL;
	uint8_t digest[TEE_MAX_HASH_SIZE] = { 0 };
	TEE_Result res = TEE_SUCCESS;

	res = crypto_hash_alloc_ctx((void **)&ctx, algo);
	if (res)
		return res;

	res = crypto_hash_init(ctx);
	if (res)
		goto out;
	res = crypto_hash_update(ctx, abc, sizeof(abc) - 1);
	if (res)
		goto out;
	res = crypto_hash_final(ctx, digest, expected_len);
	if (res)
		goto out;

	if (memcmp(digest, expected, expected_len)) {
		EMSG("TE200 hash selftest algo 0x%08" PRIx32 " mismatch",
		     algo);
		EMSG("digest: %02x%02x%02x%02x %02x%02x%02x%02x",
		     digest[0], digest[1], digest[2], digest[3],
		     digest[4], digest[5], digest[6], digest[7]);
		EMSG("expected: %02x%02x%02x%02x %02x%02x%02x%02x",
		     expected[0], expected[1], expected[2], expected[3],
		     expected[4], expected[5], expected[6], expected[7]);
		res = TEE_ERROR_SECURITY;
	}

out:
	crypto_hash_free_ctx(ctx);
	return res;
}

static TEE_Result te200_hash_selftest_copy_state(uint32_t algo,
						 const uint8_t *expected,
						 size_t expected_len)
{
	static const uint8_t data_a[] = "a";
	static const uint8_t data_bc[] = "bc";
	struct crypto_hash_ctx *src = NULL;
	struct crypto_hash_ctx *dst = NULL;
	uint8_t src_digest[TEE_MAX_HASH_SIZE] = { 0 };
	uint8_t dst_digest[TEE_MAX_HASH_SIZE] = { 0 };
	TEE_Result res = TEE_SUCCESS;

	res = crypto_hash_alloc_ctx((void **)&src, algo);
	if (res)
		return res;

	res = crypto_hash_alloc_ctx((void **)&dst, algo);
	if (res)
		goto out;

	res = crypto_hash_init(src);
	if (res)
		goto out;

	res = crypto_hash_update(src, data_a, sizeof(data_a) - 1);
	if (res)
		goto out;

	crypto_hash_copy_state(dst, src);

	res = crypto_hash_update(src, data_bc, sizeof(data_bc) - 1);
	if (res)
		goto out;

	res = crypto_hash_final(src, src_digest, expected_len);
	if (res)
		goto out;

	res = crypto_hash_update(dst, data_bc, sizeof(data_bc) - 1);
	if (res)
		goto out;

	res = crypto_hash_final(dst, dst_digest, expected_len);
	if (res)
		goto out;

	if (memcmp(src_digest, expected, expected_len) ||
	    memcmp(dst_digest, expected, expected_len)) {
		EMSG("TE200 hash copy_state selftest algo 0x%08" PRIx32
		     " mismatch", algo);
		res = TEE_ERROR_SECURITY;
	}

out:
	crypto_hash_free_ctx(src);
	crypto_hash_free_ctx(dst);
	return res;
}

static TEE_Result te200_hash_selftest_busy_fallback(uint32_t algo,
						    const uint8_t *expected,
						    size_t expected_len)
{
	static const uint8_t data_a[] = "a";
	static const uint8_t data_bc[] = "bc";
	static const uint8_t abc[] = "abc";
	struct crypto_hash_ctx *owner = NULL;
	struct crypto_hash_ctx *busy = NULL;
	uint8_t owner_digest[TEE_MAX_HASH_SIZE] = { 0 };
	uint8_t busy_digest[TEE_MAX_HASH_SIZE] = { 0 };
	TEE_Result res = TEE_SUCCESS;

	res = crypto_hash_alloc_ctx((void **)&owner, algo);
	if (res)
		return res;

	res = crypto_hash_alloc_ctx((void **)&busy, algo);
	if (res)
		goto out;

	res = crypto_hash_init(owner);
	if (res)
		goto out;

	res = crypto_hash_update(owner, data_a, sizeof(data_a) - 1);
	if (res)
		goto out;

	res = crypto_hash_init(busy);
	if (res)
		goto out;

	res = crypto_hash_update(busy, abc, sizeof(abc) - 1);
	if (res)
		goto out;

	res = crypto_hash_final(busy, busy_digest, expected_len);
	if (res)
		goto out;

	res = crypto_hash_update(owner, data_bc, sizeof(data_bc) - 1);
	if (res)
		goto out;

	res = crypto_hash_final(owner, owner_digest, expected_len);
	if (res)
		goto out;

	if (memcmp(owner_digest, expected, expected_len) ||
	    memcmp(busy_digest, expected, expected_len)) {
		EMSG("TE200 hash busy fallback selftest algo 0x%08" PRIx32
		     " mismatch", algo);
		res = TEE_ERROR_SECURITY;
	}

out:
	crypto_hash_free_ctx(owner);
	crypto_hash_free_ctx(busy);
	return res;
}

static TEE_Result te200_hash_selftest(void)
{
	TEE_Result res = TEE_SUCCESS;
	bool tested = false;

	IMSG("TE200 hash selftest start");

	if (IS_ENABLED(CFG_TE200_HASH_SHA1)) {
		res = te200_hash_selftest_algo(TEE_ALG_SHA1,
					       (const uint8_t [])
					       { 0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
						 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
						 0x9c, 0xd0, 0xd8, 0x9d },
					       TEE_SHA1_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_copy_state(TEE_ALG_SHA1,
						     (const uint8_t [])
						     { 0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
						       0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
						       0x9c, 0xd0, 0xd8, 0x9d },
						     TEE_SHA1_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_busy_fallback(TEE_ALG_SHA1,
							(const uint8_t [])
							{ 0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a,
							  0xba, 0x3e, 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c,
							  0x9c, 0xd0, 0xd8, 0x9d },
							TEE_SHA1_HASH_SIZE);
		if (res)
			return res;
		tested = true;
		IMSG("TE200 hash selftest SHA1 passed");
	}

	if (IS_ENABLED(CFG_TE200_HASH_SHA224)) {
		res = te200_hash_selftest_algo(TEE_ALG_SHA224,
					       (const uint8_t [])
					       { 0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22,
						 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
						 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7,
						 0xe3, 0x6c, 0x9d, 0xa7 },
					       TEE_SHA224_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_copy_state(TEE_ALG_SHA224,
						     (const uint8_t [])
						     { 0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22,
						       0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
						       0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7,
						       0xe3, 0x6c, 0x9d, 0xa7 },
						     TEE_SHA224_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_busy_fallback(TEE_ALG_SHA224,
							(const uint8_t [])
							{ 0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22,
							  0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2, 0x55, 0xb3,
							  0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7,
							  0xe3, 0x6c, 0x9d, 0xa7 },
							TEE_SHA224_HASH_SIZE);
		if (res)
			return res;
		tested = true;
		IMSG("TE200 hash selftest SHA224 passed");
	}

	if (IS_ENABLED(CFG_TE200_HASH_SHA256)) {
		res = te200_hash_selftest_algo(TEE_ALG_SHA256,
					       (const uint8_t [])
					       { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
						 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
						 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
						 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad },
					       TEE_SHA256_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_copy_state(TEE_ALG_SHA256,
						     (const uint8_t [])
						     { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
						       0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
						       0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
						       0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad },
						     TEE_SHA256_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_busy_fallback(TEE_ALG_SHA256,
							(const uint8_t [])
							{ 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
							  0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
							  0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
							  0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad },
							TEE_SHA256_HASH_SIZE);
		if (res)
			return res;
		tested = true;
		IMSG("TE200 hash selftest SHA256 passed");
	}

	if (IS_ENABLED(CFG_TE200_HASH_SM3)) {
		res = te200_hash_selftest_algo(TEE_ALG_SM3,
					       (const uint8_t [])
					       { 0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
						 0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
						 0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
						 0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0 },
					       TEE_SM3_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_copy_state(TEE_ALG_SM3,
						     (const uint8_t [])
						     { 0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
						       0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
						       0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
						       0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0 },
						     TEE_SM3_HASH_SIZE);
		if (res)
			return res;
		res = te200_hash_selftest_busy_fallback(TEE_ALG_SM3,
							(const uint8_t [])
							{ 0x66, 0xc7, 0xf0, 0xf4, 0x62, 0xee, 0xed, 0xd9,
							  0xd1, 0xf2, 0xd4, 0x6b, 0xdc, 0x10, 0xe4, 0xe2,
							  0x41, 0x67, 0xc4, 0x87, 0x5c, 0xf2, 0xf7, 0xa2,
							  0x29, 0x7d, 0xa0, 0x2b, 0x8f, 0x4b, 0xa8, 0xe0 },
							TEE_SM3_HASH_SIZE);
		if (res)
			return res;
		tested = true;
		IMSG("TE200 hash selftest SM3 passed");
	}

	if (!tested) {
		IMSG("TE200 hash selftest skipped: no supported algorithms");
		return TEE_SUCCESS;
	}

	IMSG("TE200 hash selftest passed");
	return res;
}
#endif

static struct te200_hash_ctx *to_te200_hash_ctx(struct crypto_hash_ctx *ctx)
{
	assert(ctx && ctx->ops == &te200_hash_ops);

	return container_of(ctx, struct te200_hash_ctx, hash_ctx);
}

static TEE_Result te200_hash_map_algo(uint32_t algo, ce_algo_t *ce_algo,
				      size_t *digest_size, size_t *block_size)
{
	if (!IS_ENABLED(CFG_TE200_HAS_HASH) || te200_hash_selftest_failed)
		return TEE_ERROR_NOT_IMPLEMENTED;

	switch (algo) {
	case TEE_ALG_SHA1:
		if (!IS_ENABLED(CFG_TE200_HASH_SHA1))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SHA1;
		*digest_size = TEE_SHA1_HASH_SIZE;
		*block_size = CE_SHA1_BLK_SIZE;
		return TEE_SUCCESS;
	case TEE_ALG_SHA224:
		if (!IS_ENABLED(CFG_TE200_HASH_SHA224))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SHA224;
		*digest_size = TEE_SHA224_HASH_SIZE;
		*block_size = CE_SHA224_BLK_SIZE;
		return TEE_SUCCESS;
	case TEE_ALG_SHA256:
		if (!IS_ENABLED(CFG_TE200_HASH_SHA256))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SHA256;
		*digest_size = TEE_SHA256_HASH_SIZE;
		*block_size = CE_SHA256_BLK_SIZE;
		return TEE_SUCCESS;
	case TEE_ALG_SM3:
		if (!IS_ENABLED(CFG_TE200_HASH_SM3))
			return TEE_ERROR_NOT_IMPLEMENTED;
		*ce_algo = CE_ALG_SM3;
		*digest_size = TEE_SM3_HASH_SIZE;
		*block_size = CE_SM3_BLK_SIZE;
		return TEE_SUCCESS;
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

static TEE_Result te200_hash_alloc_soft_ctx(struct te200_hash_ctx *hash)
{
	struct crypto_hash_ctx *soft_ctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	switch (hash->tee_algo) {
	case TEE_ALG_SHA1:
		res = crypto_sha1_alloc_ctx(&soft_ctx);
		break;
	case TEE_ALG_SHA224:
		res = crypto_sha224_alloc_ctx(&soft_ctx);
		break;
	case TEE_ALG_SHA256:
		res = crypto_sha256_alloc_ctx(&soft_ctx);
		break;
	case TEE_ALG_SM3:
		res = crypto_sm3_alloc_ctx(&soft_ctx);
		break;
	default:
		res = TEE_ERROR_NOT_IMPLEMENTED;
		break;
	}
	if (res)
		return res;

	hash->soft_ctx = soft_ctx;
	return TEE_SUCCESS;
}

static void te200_hash_free_hw(struct te200_hash_ctx *hash)
{
	bool release_owner = hash->hw_owned;

	ce_dgst_free(&hash->ce_ctx);

	hash->hw_owned = false;
	hash->started = false;

	if (release_owner)
		te200_hash_owner_unlock();
}

static void te200_hash_switch_to_soft(struct te200_hash_ctx *hash)
{
	te200_hash_free_hw(hash);
	hash->use_soft_shadow = true;
	hash->started = true;
	hash->block_idx = 0;
	memzero_explicit(hash->block_buf, hash->block_size);
}

static TEE_Result te200_hash_pa_contig(const void *buf, size_t len,
				       paddr_t *pa)
{
	TEE_Result res = TEE_SUCCESS;

	if (!pa)
		return TEE_ERROR_BAD_PARAMETERS;

	res = te200_va2pa_contig(buf, len, pa);
	if (res)
		return res;

	return TEE_SUCCESS;
}

static bool te200_hash_direct_safe(const uint8_t *data, size_t len,
				   paddr_t *pa)
{
	if (!len)
		return true;

	return !te200_hash_pa_contig(data, len, pa);
}

static TEE_Result te200_hash_alloc_dma_buf(uint8_t **buf, size_t *buf_len,
					   paddr_t *buf_pa, size_t size)
{
	size_t alloc_len = ROUNDUP(size, TE200_HASH_DMA_ALIGN);
	uint8_t *alloc = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!buf || !buf_len || !buf_pa || !size)
		return TEE_ERROR_BAD_PARAMETERS;

	alloc = memalign(TE200_HASH_DMA_ALIGN, alloc_len);
	if (!alloc)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = te200_hash_pa_contig(alloc, alloc_len, buf_pa);
	if (res) {
		free(alloc);
		return res;
	}

	memset(alloc, 0, alloc_len);
	*buf = alloc;
	*buf_len = alloc_len;
	return TEE_SUCCESS;
}

static TEE_Result te200_hash_hw_update_pa(struct te200_hash_ctx *hash,
					  paddr_t data_pa, size_t len)
{
	uint32_t data_pa_low = 0;
	TEE_Result res = TEE_SUCCESS;

	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_HASH, TE200_DMA_READ,
				     data_pa, len, &data_pa_low);
	if (res)
		return res;

	res = ce_dgst_update_pa(&hash->ce_ctx, data_pa_low, len);

	if (res == TEE_ERROR_COMMUNICATION || res == TEE_ERROR_BAD_STATE)
		te200_hash_free_hw(hash);

	return res;
}

static TEE_Result te200_hash_hw_update_direct(struct te200_hash_ctx *hash,
					      const uint8_t *data, size_t len,
					      paddr_t data_pa)
{
	TEE_Result res = TEE_SUCCESS;

	res = te200_cache_clean(data, len);
	if (res)
		return res;

	return te200_hash_hw_update_pa(hash, data_pa, len);
}

static TEE_Result te200_hash_hw_feed(struct te200_hash_ctx *hash,
				     const uint8_t *data, size_t len,
				     paddr_t data_pa)
{
	TEE_Result res = TEE_SUCCESS;
	const uint8_t *in = data;
	paddr_t in_pa = data_pa;
	size_t left = len;
	size_t cur_sz = 0;

	if (hash->block_idx) {
		cur_sz = MIN(hash->block_size - hash->block_idx, left);
		memcpy(hash->block_buf + hash->block_idx, in, cur_sz);
		hash->block_idx += cur_sz;
		in += cur_sz;
		in_pa += cur_sz;
		left -= cur_sz;
	}

	if (hash->block_idx == hash->block_size) {
		res = te200_hash_hw_update_direct(hash, hash->block_buf,
						  hash->block_size,
						  hash->block_pa);
		if (res)
			return res;
		memzero_explicit(hash->block_buf, hash->block_size);
		hash->block_idx = 0;
	}

	cur_sz = ROUNDDOWN(left, hash->block_size);
	if (cur_sz) {
		res = te200_hash_hw_update_direct(hash, in, cur_sz, in_pa);
		if (res)
			return res;
		in += cur_sz;
		in_pa += cur_sz;
		left -= cur_sz;
	}

	if (left) {
		memcpy(hash->block_buf, in, left);
		hash->block_idx = left;
	}

	return TEE_SUCCESS;
}

static TEE_Result te200_hash_hw_update_bounce(struct te200_hash_ctx *hash,
					     const uint8_t *data, size_t len)
{
	TEE_Result res = TEE_SUCCESS;
	uint8_t *bounce = NULL;
	size_t bounce_len = SMALL_PAGE_SIZE;
	size_t off = 0;
	paddr_t pa = 0;

	bounce = memalign(SMALL_PAGE_SIZE, bounce_len);
	if (!bounce)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = te200_hash_pa_contig(bounce, bounce_len, &pa);
	if (res)
		goto out;

	while (off < len) {
		size_t chunk = MIN(bounce_len, len - off);

		memcpy(bounce, data + off, chunk);
		res = te200_hash_hw_feed(hash, bounce, chunk, pa);
		if (res)
			goto out;
		memzero_explicit(bounce, chunk);
		off += chunk;
	}

out:
	memzero_explicit(bounce, bounce_len);
	free(bounce);
	return res;
}

static TEE_Result te200_hash_init(struct crypto_hash_ctx *ctx)
{
	struct te200_hash_ctx *hash = to_te200_hash_ctx(ctx);
	TEE_Result res = TEE_SUCCESS;

	if (hash->started)
		te200_hash_free_hw(hash);

	hash->use_soft_shadow = false;
	hash->block_idx = 0;
	memzero_explicit(hash->block_buf, hash->block_size);

	res = crypto_hash_init(hash->soft_ctx);
	if (res)
		return res;

	res = te200_init_once();
	if (res)
		return res;

	if (!te200_hash_owner_trylock()) {
		hash->use_soft_shadow = true;
		hash->started = true;
		return TEE_SUCCESS;
	}
	hash->hw_owned = true;

#if defined(CFG_TE200_PLATFORM_ENABLE_CLOCKS)
	{
		bool reopened = false;

		res = te200_begin_access(&reopened);
		if (res)
			goto err;
		te200_end_access();
		if (reopened) {
			res = hash_engine_reset();
			if (res)
				goto err;
		}
	}
#endif

	res = ce_dgst_init(&hash->ce_ctx, hash->ce_algo);
	if (!res)
		res = ce_dgst_start(&hash->ce_ctx);

	if (res)
		goto err;

	hash->started = true;
	return TEE_SUCCESS;

err:
	te200_hash_free_hw(hash);
	return res;
}

static TEE_Result te200_hash_update(struct crypto_hash_ctx *ctx,
				    const uint8_t *data, size_t len)
{
	struct te200_hash_ctx *hash = to_te200_hash_ctx(ctx);
	TEE_Result res = TEE_SUCCESS;
	paddr_t data_pa = 0;

	if (!len)
		return TEE_SUCCESS;
	if (!data)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!hash->started)
		return TEE_ERROR_BAD_STATE;

	if (!hash->use_soft_shadow) {
		if (!hash->hw_owned)
			return TEE_ERROR_BAD_STATE;
		if (te200_hash_direct_safe(data, len, &data_pa))
			res = te200_hash_hw_feed(hash, data, len, data_pa);
		else
			res = te200_hash_hw_update_bounce(hash, data, len);
		if (res) {
			if (res == TEE_ERROR_NOT_IMPLEMENTED) {
				te200_hash_switch_to_soft(hash);
				goto soft_update;
			}
			te200_hash_free_hw(hash);
			return res;
		}
	}

soft_update:
	res = crypto_hash_update(hash->soft_ctx, data, len);
	if (res && !hash->use_soft_shadow)
		te200_hash_free_hw(hash);

	return res;
}

static TEE_Result te200_hash_final(struct crypto_hash_ctx *ctx,
				   uint8_t *digest, size_t len)
{
	struct te200_hash_ctx *hash = to_te200_hash_ctx(ctx);
	uint8_t block_digest[TEE_MAX_HASH_SIZE] = { 0 };
	uint8_t *tmp_digest = digest;
	TEE_Result res = TEE_SUCCESS;

	if (!len || !digest)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!hash->started)
		return TEE_ERROR_BAD_STATE;
	if (hash->digest_size > sizeof(block_digest))
		return TEE_ERROR_BAD_STATE;
	if (len < hash->digest_size)
		tmp_digest = block_digest;

	if (hash->use_soft_shadow) {
		res = crypto_hash_final(hash->soft_ctx, tmp_digest,
					hash->digest_size);
	} else {
		uint32_t digest_pa_low = 0;

		if (!hash->hw_owned) {
			res = TEE_ERROR_BAD_STATE;
			goto out;
		}

		if (hash->block_idx) {
			res = te200_hash_hw_update_direct(hash, hash->block_buf,
							  hash->block_idx,
							  hash->block_pa);
			if (res) {
				if (res == TEE_ERROR_NOT_IMPLEMENTED) {
					te200_hash_switch_to_soft(hash);
					goto soft_final;
				}
				te200_hash_free_hw(hash);
				goto out;
			}
			memzero_explicit(hash->block_buf, hash->block_size);
			hash->block_idx = 0;
		}

		res = te200_cache_clean_invalidate(hash->digest_buf,
						   hash->digest_size);
		if (res) {
			te200_hash_free_hw(hash);
			goto out;
		}

		res = te200_dma_addr_prepare(TE200_DMA_ENGINE_HASH,
					     TE200_DMA_WRITE,
					     hash->digest_pa,
					     hash->digest_size,
					     &digest_pa_low);
		if (res) {
			if (res == TEE_ERROR_NOT_IMPLEMENTED) {
				te200_hash_switch_to_soft(hash);
				goto soft_final;
			}
			te200_hash_free_hw(hash);
			goto out;
		}

		res = ce_dgst_finish_pa(&hash->ce_ctx, digest_pa_low);
		te200_hash_free_hw(hash);

		if (res)
			goto out;

		res = te200_cache_invalidate(hash->digest_buf,
					     hash->digest_size);
		if (res)
			goto out;

		tmp_digest = hash->digest_buf;
	}
	goto copy_digest;

soft_final:
	res = crypto_hash_final(hash->soft_ctx, tmp_digest, hash->digest_size);

copy_digest:
	if (!res && len < hash->digest_size)
		memcpy(digest, tmp_digest, len);
	else if (!res && tmp_digest != digest)
		memcpy(digest, tmp_digest, hash->digest_size);

out:
	memzero_explicit(block_digest, sizeof(block_digest));
	if (res)
		return res;

	hash->started = false;
	return TEE_SUCCESS;
}

static void te200_hash_free_ctx(struct crypto_hash_ctx *ctx)
{
	struct te200_hash_ctx *hash = to_te200_hash_ctx(ctx);

	if (hash->started)
		te200_hash_free_hw(hash);
	if (hash->soft_ctx)
		crypto_hash_free_ctx(hash->soft_ctx);
	if (hash->block_buf) {
		memzero_explicit(hash->block_buf, hash->block_buf_len);
		free(hash->block_buf);
	}
	if (hash->digest_buf) {
		memzero_explicit(hash->digest_buf, hash->digest_buf_len);
		free(hash->digest_buf);
	}

	memzero_explicit(hash, sizeof(*hash));
	free(hash);
}

static void te200_hash_copy_state(struct crypto_hash_ctx *dst_ctx,
				  struct crypto_hash_ctx *src_ctx)
{
	struct te200_hash_ctx *dst = to_te200_hash_ctx(dst_ctx);
	struct te200_hash_ctx *src = to_te200_hash_ctx(src_ctx);

	assert(dst->tee_algo == src->tee_algo);

	if (dst->started)
		te200_hash_free_hw(dst);

	crypto_hash_copy_state(dst->soft_ctx, src->soft_ctx);
	dst->use_soft_shadow = true;
	dst->hw_owned = false;
	dst->started = src->started;
	dst->block_idx = src->block_idx;
	if (dst->block_idx)
		memcpy(dst->block_buf, src->block_buf, dst->block_idx);
}

static const struct crypto_hash_ops te200_hash_ops = {
	.init = te200_hash_init,
	.update = te200_hash_update,
	.final = te200_hash_final,
	.free_ctx = te200_hash_free_ctx,
	.copy_state = te200_hash_copy_state,
};

TEE_Result te200_hash_alloc_ctx(struct crypto_hash_ctx **ctx, uint32_t algo)
{
	TEE_Result res = TEE_SUCCESS;
	struct te200_hash_ctx *hash = NULL;
	ce_algo_t ce_algo = 0;
	size_t digest_size = 0;
	size_t block_size = 0;

	if (!ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	res = te200_hash_map_algo(algo, &ce_algo, &digest_size, &block_size);
	if (res)
		return res;

	hash = calloc(1, sizeof(*hash));
	if (!hash)
		return TEE_ERROR_OUT_OF_MEMORY;

	hash->hash_ctx.ops = &te200_hash_ops;
	hash->ce_algo = ce_algo;
	hash->tee_algo = algo;
	hash->digest_size = digest_size;
	hash->block_size = block_size;

	res = te200_hash_alloc_soft_ctx(hash);
	if (res) {
		free(hash);
		return res;
	}

	res = te200_hash_alloc_dma_buf(&hash->block_buf, &hash->block_buf_len,
				       &hash->block_pa, hash->block_size);
	if (!res)
		res = te200_hash_alloc_dma_buf(&hash->digest_buf,
					       &hash->digest_buf_len,
					       &hash->digest_pa,
					       hash->digest_size);
	if (res) {
		te200_hash_free_ctx(&hash->hash_ctx);
		return res;
	}

	*ctx = &hash->hash_ctx;
	return TEE_SUCCESS;
}

TEE_Result te200_hash_register(void)
{
	TEE_Result res = TEE_SUCCESS;

	IMSG("TE200 hash register: drv_hash=%d selftest=%d",
	     IS_ENABLED(CFG_CRYPTO_DRV_HASH),
	     IS_ENABLED(CFG_TE200_HASH_SELFTEST));

	if (!IS_ENABLED(CFG_CRYPTO_DRV_HASH)) {
		IMSG("TE200 hash register skipped: CFG_CRYPTO_DRV_HASH disabled");
		return TEE_SUCCESS;
	}

	res = drvcrypt_register_hash(te200_hash_alloc_ctx);
	if (res) {
		EMSG("TE200 hash register failed: 0x%08x", res);
		return res;
	}
	IMSG("TE200 hash registered");

#if defined(CFG_TE200_HASH_SELFTEST)
	IMSG("TE200 hash selftest enabled");
	res = te200_hash_selftest();
	if (res) {
		te200_hash_selftest_failed = true;
		EMSG("TE200 hash selftest failed: 0x%08x", res);
		res = TEE_SUCCESS;
	} else {
		IMSG("TE200 hash selftest passed");
	}
#else
	IMSG("TE200 hash selftest disabled");
#endif

	return res;
}
