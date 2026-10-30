// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   AES primitives keyed by the TE200 key ladder, for HUK derivation.
 *
 * The AES key is what the ladder unwraps from platform-supplied wrapped-key
 * material using a root secret software cannot read, so software hands the
 * engine that material and reads back ciphertext: neither the root secret nor
 * the working key is ever in OP-TEE memory. That is also why this file is not
 * a drvcrypt cipher backend - a cipher backend must be able to decrypt
 * caller data under a caller-known key.
 *
 * The ladder root is a platform property rather than an argument, and the
 * platform hook asserts it on every call: on this platform the root source is
 * a control register bit, and selecting the (blank) OTP device-root window
 * instead of the fuse root would silently ladder a zero root.
 */

#include <config.h>
#include <malloc.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "ce_lite/inc/ce_lite_cipher.h"
#include "ce_lite/inc/ce_lite_common.h"
#include "ce_lite/src/ce_common.h"
#include "te200.h"
#include "te200_sca_root.h"

#define SCA_ROOT_DMA_ALIGN	OSAL_CACHE_LINE_SIZE

/*
 * Ladder root, resolved once from the platform. The driver holds no blob of
 * its own: wrapped-key material is only meaningful where the matching root
 * secret unwraps it.
 */
static const struct te200_ladder_root *root;

/*
 * Commit the ladder's root source, leaving the key material alone.
 *
 * The engine refuses a SEC/ROOT class key until its root source has been
 * committed, and this register window is where that commitment lives on a
 * part that emulates its OTP. It is a property of using the ladder, not of any
 * one platform: the driver is the only thing that issues ladder transactions,
 * so it is the driver that has to make the source usable first.
 *
 * Sealing without writing the key window is the point. What the engine then
 * unwraps with is whatever the previous stage left there, so the root stays
 * the device's own secret rather than a value this driver invented.
 *
 * Called from sca_root_resolve(), i.e. when the ladder is first used. LOCK_EN
 * cannot be cleared in software, so one write per boot is all it can take; the
 * flag below keeps it to one without reading the register back on every call.
 *
 * Unsealed, the first SCA INIT is rejected and the caller sees a key failure
 * (interrupt status 0x6) instead of a missing seal -- which is why this runs
 * before the first transaction rather than lazily on the first error.
 */
static bool seal_done;

static void sca_root_seal(void)
{
	uint32_t ctl;

	if (seal_done)
		return;

	ctl = IO_READ32(TE200_TOP_CTL_CLOCK_CTL);

	/*
	 * The window keeps its contents and its seal only while the block is
	 * clocked; a write without this is silently dropped.
	 */
	if (!(ctl & TE200_TOP_CLK_OTP_EN))
		IO_WRITE32(TE200_TOP_CTL_CLOCK_CTL, ctl | TE200_TOP_CLK_OTP_EN);

	ctl = IO_READ32(TE200_OTP_DUMMY_CFG);
	IO_WRITE32(TE200_OTP_DUMMY_CFG, ctl | TE200_OTP_DUMMY_LOCK_EN);

	DMSG("TE200: ladder root source sealed (cfg=0x%08" PRIx32 ")",
	     IO_READ32(TE200_OTP_DUMMY_CFG));

	seal_done = true;
}

static TEE_Result sca_root_resolve(void)
{
	const struct te200_ladder_root *plat = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (root)
		return TEE_SUCCESS;

	res = te200_plat_get_ladder_root(&plat);
	if (res)
		return res;
	if (!plat || !plat->eks || plat->eks_len != CE_EKS_SIZE)
		return TEE_ERROR_BAD_STATE;
	if (plat->key_bits != 128 && plat->key_bits != 256)
		return TEE_ERROR_BAD_STATE;

	/* The ladder is about to be used, so its root source must be usable. */
	sca_root_seal();

	root = plat;

	return TEE_SUCCESS;
}

/* One DMA buffer, grown to fit the largest request seen so far. */
struct sca_root_buf {
	uint8_t *va;
	paddr_t pa;
	size_t len;
};

/*
 * Scratch for one ladder transaction. Every SCA transaction runs under the
 * caller's te200_sca_transaction_lock(), so one set of buffers is enough and
 * no per-call allocation is needed after the first request.
 */
struct sca_root_scratch {
	struct sca_root_buf eks;
	struct sca_root_buf iv;
	struct sca_root_buf in;
	struct sca_root_buf out;
	bool eks_loaded;
};

static struct sca_root_scratch scratch;

static void sca_root_buf_free(struct sca_root_buf *b)
{
	if (b->va) {
		memzero_explicit(b->va, b->len);
		free(b->va);
	}
	memset(b, 0, sizeof(*b));
}

static TEE_Result sca_root_buf_ensure(struct sca_root_buf *b, size_t size)
{
	size_t len = ROUNDUP(size, SCA_ROOT_DMA_ALIGN);
	uint8_t *alloc = NULL;
	paddr_t pa = 0;
	TEE_Result res = TEE_SUCCESS;

	if (b->len >= len)
		return TEE_SUCCESS;

	alloc = memalign(SCA_ROOT_DMA_ALIGN, len);
	if (!alloc)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = te200_va2pa_contig(alloc, len, &pa);
	if (res) {
		free(alloc);
		return res;
	}

	sca_root_buf_free(b);
	memset(alloc, 0, len);
	b->va = alloc;
	b->pa = pa;
	b->len = len;

	return TEE_SUCCESS;
}

static TEE_Result sca_root_prepare_buf(struct sca_root_buf *b, size_t size)
{
	TEE_Result res = TEE_SUCCESS;

	res = sca_root_buf_ensure(b, size);
	if (res)
		return res;

	return te200_cache_clean(b->va, size);
}

/*
 * One complete ladder transaction: INIT (ladder unwraps the eks), PROC over
 * @len bytes, FINISH. Caller holds the SCA transaction lock.
 */
static TEE_Result sca_root_hw_run(ce_algo_t alg, const uint8_t *iv,
				  const uint8_t *in, size_t len, uint8_t *out)
{
	ce_cipher_ctx_t ctx = { };
	uint32_t eks_pa = 0;
	uint32_t iv_pa = 0;
	uint32_t in_pa = 0;
	uint32_t out_pa = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!scratch.eks_loaded) {
		res = sca_root_prepare_buf(&scratch.eks, root->eks_len);
		if (res)
			goto out;
		memcpy(scratch.eks.va, root->eks, root->eks_len);
		res = te200_cache_clean(scratch.eks.va, root->eks_len);
		if (res)
			goto out;
		scratch.eks_loaded = true;
	}

	memcpy(scratch.in.va, in, len);
	res = te200_cache_clean(scratch.in.va, len);
	if (res)
		goto out;

	/* Dirty destination lines must not be written back over the output. */
	res = te200_cache_clean_invalidate(scratch.out.va, len);
	if (res)
		goto out;

	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA, TE200_DMA_READ,
				     scratch.eks.pa, root->eks_len,
				     &eks_pa);
	if (res)
		goto out;
	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA, TE200_DMA_READ,
				     scratch.in.pa, len, &in_pa);
	if (res)
		goto out;
	res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA, TE200_DMA_WRITE,
				     scratch.out.pa, len, &out_pa);
	if (res)
		goto out;
	if (iv) {
		memcpy(scratch.iv.va, iv, TE200_SCA_ROOT_BLOCK);
		res = te200_cache_clean(scratch.iv.va, TE200_SCA_ROOT_BLOCK);
		if (res)
			goto out;
		res = te200_dma_addr_prepare(TE200_DMA_ENGINE_SCA,
					     TE200_DMA_READ, scratch.iv.pa,
					     TE200_SCA_ROOT_BLOCK, &iv_pa);
		if (res)
			goto out;
	}

	res = ce_cipher_init(&ctx, alg);
	if (res)
		goto out;
	res = ce_cipher_set_seckey(&ctx, SCA_ROOT_KEY, eks_pa, root->key_bits);
	if (res)
		goto out;
	res = ce_cipher_set_op_mode(&ctx, CE_ENCRYPT);
	if (res)
		goto out;
	if (iv) {
		res = ce_cipher_set_iv(&ctx, scratch.iv.va);
		if (res)
			goto out;
	}
	/* The ladder addresses the key through eks_pa, so key_pa is unused. */
	res = ce_cipher_start_pa(&ctx, 0, iv_pa);
	if (res)
		goto out;
	res = ce_cipher_update_pa(&ctx, in_pa, out_pa, len);
	if (res)
		goto out;
	res = ce_cipher_finish(&ctx);
	if (res)
		goto out;

	res = te200_cache_invalidate(scratch.out.va, len);
	if (res)
		goto out;
	memcpy(out, scratch.out.va, len);

out:
	ce_cipher_free(&ctx);
	return res;
}

static TEE_Result sca_root_crypt(ce_algo_t alg, const uint8_t *iv,
				 const uint8_t *in, uint8_t *out, size_t len)
{
	TEE_Result res = TEE_SUCCESS;

	if (!in || !out || !len ||
	    (len % TE200_SCA_ROOT_BLOCK) || len > UINT32_MAX)
		return TEE_ERROR_BAD_PARAMETERS;
	if (alg == CE_ALG_AES_CBC_NOPAD && !iv)
		return TEE_ERROR_BAD_PARAMETERS;

	res = te200_init_once();
	if (res)
		return res;

	res = sca_root_resolve();
	if (res)
		return res;

	res = te200_plat_assert_ladder_root();
	if (res)
		return res;

	te200_sca_transaction_lock();

	res = sca_root_buf_ensure(&scratch.in, len);
	if (res)
		goto out;
	res = sca_root_buf_ensure(&scratch.out, len);
	if (res)
		goto out;
	if (iv) {
		res = sca_root_buf_ensure(&scratch.iv, TE200_SCA_ROOT_BLOCK);
		if (res)
			goto out;
	}

	res = sca_root_hw_run(alg, iv, in, len, out);

out:
	te200_sca_transaction_unlock();

	return res;
}

TEE_Result te200_sca_ecb_root(const uint8_t in[TE200_SCA_ROOT_BLOCK],
			      uint8_t out[TE200_SCA_ROOT_BLOCK])
{
	return sca_root_crypt(CE_ALG_AES_ECB_NOPAD, NULL, in, out,
			      TE200_SCA_ROOT_BLOCK);
}

TEE_Result te200_sca_cbc_root(const uint8_t iv[TE200_SCA_ROOT_BLOCK],
			      const uint8_t *in, uint8_t *out, size_t len)
{
	return sca_root_crypt(CE_ALG_AES_CBC_NOPAD, iv, in, out, len);
}
