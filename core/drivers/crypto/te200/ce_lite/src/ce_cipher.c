/*
 * Copyright (c) 2020-2021, Arm Technology (China) Co., Ltd.
 * All rights reserved.
 *
 * The content of this file or document is CONFIDENTIAL and PROPRIETARY
 * to Arm Technology (China) Co., Ltd. It is subject to the terms of a
 * License Agreement between Licensee and Arm Technology (China) Co., Ltd
 * restricting among other things, the use, reproduction, distribution
 * and transfer.  Each of the embodiments, including this information and,
 * any derivative work shall retain this copyright notice.
 */

#include <compiler.h>
#include <kernel/delay.h>
#include <stdbool.h>
#include <trace.h>

#include "ce_lite_cipher.h"
#include "ce_cipher.h"
#include "te200.h"

#if defined(CE_LITE_CIPHER)

#define SCA_WAIT_TIMEOUT_US	U(100000)

static TEE_Result sca_reset_locked(void)
{
	uint32_t reg = 0;

	reg = IO_READ32(TOP_CTL_RESET_CTL);
	IO_WRITE32(TOP_CTL_RESET_CTL, reg | SCA_RESET);
	/*
	 * Assert the soft reset, hold it 1us (TRM wants >3 CE clock cycles;
	 * 1us covers CE clocks down to 3MHz), then release. The release-to-RUN
	 * gap is covered by the reset deassert path in hardware; verified on
	 * board.
	 */
	pal_udelay(1);
	reg = IO_READ32(TOP_CTL_RESET_CTL);
	IO_WRITE32(TOP_CTL_RESET_CTL, reg & ~SCA_RESET);

	reg = IO_READ32(SCA_CTL_REG_OFS);
	IO_WRITE32(SCA_CTL_REG_OFS, reg | SCA_CTL_RUN);

	return TEE_SUCCESS;
}

static TEE_Result sca_engine_reset(void)
{
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	res = sca_reset_locked();
	te200_unlock();
	te200_end_access();

	return res;
}

/*
 * Bring the SCA engine up idempotently. Engine clock and RUN are not part of
 * any caller-visible API: a transaction owns its own bring-up so no external
 * user can gate the clock or reset the engine behind the transaction lock.
 * Caller must hold te200_lock().
 */
static void sca_ensure_running_locked(void)
{
	uint32_t reg = IO_READ32(TOP_CTL_CLOCK_CTL);

	if (!(reg & SCA_CLK_EN))
		IO_WRITE32(TOP_CTL_CLOCK_CTL, reg | SCA_CLK_EN);

	reg = IO_READ32(SCA_CTL_REG_OFS);
	if (!(reg & SCA_CTL_RUN))
		IO_WRITE32(SCA_CTL_REG_OFS, reg | SCA_CTL_RUN);
}

static TEE_Result sca_wait_done(void)
{
	uint32_t intr = 0;
	uint32_t stat = 0;
	uint64_t timeout = 0;
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	timeout = timeout_init_us(SCA_WAIT_TIMEOUT_US);
	while (!timeout_elapsed(timeout)) {
		te200_lock();
		intr = IO_READ32(SCA_INTR_STAT_REG_OFS);
		if (intr & ~SCA_INTR_STAT_BENIGN) {
			IO_WRITE32(SCA_INTR_STAT_REG_OFS, intr);
			EMSG("SCA failure interrupt status: 0x%08" PRIx32
			     " stat=0x%08" PRIx32, intr,
			     IO_READ32(SCA_STAT_REG_OFS));
			te200_unlock();
			te200_end_access();
			return TEE_ERROR_COMMUNICATION;
		}
		IO_WRITE32(SCA_INTR_STAT_REG_OFS, intr);

		stat = IO_READ32(SCA_STAT_REG_OFS);
		if (((stat & SCA_ENG_STATE) <= SCA_ENG_WAIT_COMM) &&
		    ((stat >> SCA_QUE_AVAIL_SLOTS_OFS) == SCA_QUEUE_DEPTH)) {
			te200_unlock();
			te200_end_access();
			return TEE_SUCCESS;
		}
		te200_unlock();

		pal_udelay(1);
	}

	te200_end_access();
	EMSG("SCA wait timeout: intr=0x%08" PRIx32 " stat=0x%08" PRIx32,
	     intr, stat);
	return TEE_ERROR_BUSY;
}

/*
 * Build the SCA INIT command word from the software context. A user key
 * (SCA_EXT_KEY) carries its own length; a ladder class (SCA_ROOT_KEY /
 * SCA_MODEL_KEY) instead says how long the key the ladder unwraps to is.
 */
static TEE_Result sca_init_cmd(const ce_sca_crypt_t *sctx, uint32_t *cmd,
			       bool *load_iv)
{
	uint32_t chain_mode = CE_ALG_GET_CHAIN_MODE(sctx->alg);
	ce_algo_t main_alg = CE_ALG_GET_MAIN_ALG(sctx->alg);
	uint32_t user_key = sctx->key_type == SCA_EXT_KEY;
	uint32_t keybits = user_key ? sctx->key.keybits : sctx->ek1bits;
	uint32_t t = sctx->key_type;

	*load_iv = false;

	switch (main_alg) {
#if defined(CE_LITE_AES)
	case CE_MAIN_ALGO_AES:
		t |= SCA_AES_ALG;
		if (keybits == 128)
			t |= SCA_KEY_128;
		else if (keybits == 256)
			t |= SCA_KEY_256;
		else
			return TEE_ERROR_BAD_PARAMETERS;
		break;
#endif
#if defined(CE_LITE_SM4)
	case CE_MAIN_ALGO_SM4:
		t |= SCA_SM4_ALG;
		if (keybits != 128)
			return TEE_ERROR_BAD_PARAMETERS;
		t |= SCA_KEY_128;
		break;
#endif
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	switch (chain_mode) {
#if defined(CE_LITE_CIPHER_MODE_ECB)
	case CE_CHAIN_MODE_ECB_NOPAD:
		t |= SCA_ECB_MODE;
		break;
#endif
#if defined(CE_LITE_CIPHER_MODE_CBC)
	case CE_CHAIN_MODE_CBC_NOPAD:
		t |= SCA_CBC_MODE | SCA_LOADIV | SCA_IV_ADDR_FORMAT;
		*load_iv = true;
		break;
#endif
#if defined(CE_LITE_CIPHER_MODE_CTR)
	case CE_CHAIN_MODE_CTR:
		t |= SCA_CTR_MODE | SCA_LOADIV | SCA_IV_ADDR_FORMAT;
		*load_iv = true;
		break;
#endif
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	*cmd = t | SCA_KEY_ADDR_FORMAT | SCA_INIT;
	return TEE_SUCCESS;
}

static TEE_Result sca_cmd_submit_init(const ce_sca_crypt_t *sctx,
				      uint32_t key_pa, uint32_t iv_pa)
{
	uint32_t cmd = 0;
	uint32_t i = 0;
	bool load_iv = false;
	TEE_Result res = TEE_SUCCESS;

	res = sca_init_cmd(sctx, &cmd, &load_iv);
	if (res)
		return res;

	if (load_iv && !iv_pa)
		return TEE_ERROR_BAD_PARAMETERS;
	/* A user key is addressed by caller key_pa; a ladder blob by eks_pa. */
	if (sctx->key_type == SCA_EXT_KEY && !key_pa)
		return TEE_ERROR_BAD_PARAMETERS;
	if (sctx->key_type != SCA_EXT_KEY && !sctx->eks_pa)
		return TEE_ERROR_BAD_PARAMETERS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	sca_ensure_running_locked();
	IO_WRITE32(SCA_QUE_REG_OFS, cmd);
	if (sctx->key_type == SCA_EXT_KEY) {
		IO_WRITE32(SCA_QUE_REG_OFS, key_pa);
	} else {
		/* ek3, ek2, ek1 in that order, one address word each. */
		for (i = 0; i < CE_EKS_SLOTS; i++)
			IO_WRITE32(SCA_QUE_REG_OFS,
				   sctx->eks_pa + i * CE_EKS_STEP);
	}
	if (load_iv)
		IO_WRITE32(SCA_QUE_REG_OFS, iv_pa);
	te200_unlock();
	te200_end_access();

	return res;
}

static TEE_Result sca_cmd_submit_proc(const ce_sca_crypt_t *sctx,
				      uint32_t src_pa, uint32_t dst_pa,
				      size_t len)
{
	uint32_t cmd = SCA_PROC;
	TEE_Result res = TEE_SUCCESS;

	cmd |= (sctx->op == CE_ENCRYPT) ? SCA_ENCRYPTION : SCA_DECRYPTION;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	IO_WRITE32(SCA_QUE_REG_OFS, cmd);
	IO_WRITE32(SCA_QUE_REG_OFS, src_pa);
	IO_WRITE32(SCA_QUE_REG_OFS, (uint32_t)len);
	IO_WRITE32(SCA_QUE_REG_OFS, dst_pa);
	te200_unlock();
	te200_end_access();

	return TEE_SUCCESS;
}

static TEE_Result sca_cmd_submit_finish(void)
{
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	IO_WRITE32(SCA_QUE_REG_OFS, SCA_FINISH);
	te200_unlock();
	te200_end_access();

	return TEE_SUCCESS;
}

/*
 * A command has already been queued and the transaction cannot be completed.
 * Reset SCA so the next owner does not inherit a dirty queue and mark the
 * context invalid when recovery cannot be proven.
 */
static void sca_abort(ce_sca_crypt_t *sctx, TEE_Result res)
{
	if (sca_engine_reset() != TEE_SUCCESS || res == TEE_ERROR_BAD_STATE)
		sctx->state = CIPHER_STATE_INVALID;
	else
		sctx->state = CIPHER_STATE_IDLE;
}

TEE_Result ce_cipher_init(ce_cipher_ctx_t *ctx, ce_algo_t alg)
{
	ce_sca_crypt_t *sctx = NULL;

	if (!ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	switch (alg) {
#if defined(CE_LITE_AES)
	case CE_ALG_AES_ECB_NOPAD:
	case CE_ALG_AES_CBC_NOPAD:
	case CE_ALG_AES_CTR:
		break;
#endif
#if defined(CE_LITE_SM4)
	case CE_ALG_SM4_ECB_NOPAD:
	case CE_ALG_SM4_CBC_NOPAD:
	case CE_ALG_SM4_CTR:
		break;
#endif
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}

	sctx = pal_calloc(1, sizeof(*sctx));
	if (!sctx)
		return TEE_ERROR_OUT_OF_MEMORY;

	sctx->state = CIPHER_STATE_IDLE;
	sctx->alg = alg;
	sctx->blksz = CE_MAX_SCA_BLOCK;
	sctx->key_type = SCA_EXT_KEY;
	ctx->crypt = sctx;

	return TEE_SUCCESS;
}

void ce_cipher_free(ce_cipher_ctx_t *ctx)
{
	if (!ctx || !ctx->crypt)
		return;

	if (ctx->crypt->state == CIPHER_STATE_RUNNING)
		sca_engine_reset();

	pal_memset(ctx->crypt, 0, sizeof(*ctx->crypt));
	pal_free(ctx->crypt);
	ctx->crypt = NULL;
}

TEE_Result ce_cipher_set_iv(ce_cipher_ctx_t *ctx, const uint8_t *iv)
{
	if (!ctx || !ctx->crypt || !iv)
		return TEE_ERROR_BAD_PARAMETERS;

	pal_memcpy(ctx->crypt->iv, iv, ctx->crypt->blksz);
	ctx->crypt->flags |= CIPHER_IV_READY_FLAG;

	return TEE_SUCCESS;
}

TEE_Result ce_cipher_set_op_mode(ce_cipher_ctx_t *ctx, ce_operation_t op)
{
	if (!ctx || !ctx->crypt)
		return TEE_ERROR_BAD_PARAMETERS;
	if (op != CE_ENCRYPT && op != CE_DECRYPT)
		return TEE_ERROR_BAD_PARAMETERS;

	/* CTR keystream generation always runs the forward transform */
	if (CE_ALG_GET_CHAIN_MODE(ctx->crypt->alg) == CE_CHAIN_MODE_CTR)
		ctx->crypt->op = CE_ENCRYPT;
	else
		ctx->crypt->op = op;

	ctx->crypt->flags |= CIPHER_OP_READY_FLAG;

	return TEE_SUCCESS;
}

TEE_Result ce_cipher_setkey(ce_cipher_ctx_t *ctx, const uint8_t *key,
			    uint32_t keybits)
{
	ce_sca_crypt_t *sctx = NULL;

	if (!ctx || !ctx->crypt || !key)
		return TEE_ERROR_BAD_PARAMETERS;

	sctx = ctx->crypt;

	if (keybits != 128 && keybits != 256)
		return TEE_ERROR_BAD_PARAMETERS;
	if (CE_ALG_GET_MAIN_ALG(sctx->alg) != CE_MAIN_ALGO_AES &&
	    keybits != 128)
		return TEE_ERROR_BAD_PARAMETERS;

	pal_memcpy(sctx->key.key, key, keybits >> 3);
	sctx->key.keybits = keybits;
	/* A user key supersedes any ladder class: drop the stale state. */
	sctx->key_type = SCA_EXT_KEY;
	sctx->eks_pa = 0;
	sctx->ek1bits = 0;
	sctx->flags |= CIPHER_KEY_READY_FLAG;

	return TEE_SUCCESS;
}

TEE_Result ce_cipher_set_seckey(ce_cipher_ctx_t *ctx, uint32_t key_class,
				uint32_t eks_pa, uint32_t ek1bits)
{
	ce_sca_crypt_t *sctx = NULL;

	if (!ctx || !ctx->crypt || !eks_pa)
		return TEE_ERROR_BAD_PARAMETERS;
	if (key_class != SCA_ROOT_KEY && key_class != SCA_MODEL_KEY)
		return TEE_ERROR_BAD_PARAMETERS;
	if (ek1bits != 128 && ek1bits != 256)
		return TEE_ERROR_BAD_PARAMETERS;
	if (CE_ALG_GET_MAIN_ALG(ctx->crypt->alg) != CE_MAIN_ALGO_AES &&
	    ek1bits != 128)
		return TEE_ERROR_BAD_PARAMETERS;

	sctx = ctx->crypt;
	sctx->key_type = key_class;
	sctx->eks_pa = eks_pa;
	sctx->ek1bits = ek1bits;
	sctx->flags |= CIPHER_KEY_READY_FLAG;

	return TEE_SUCCESS;
}

TEE_Result ce_cipher_start_pa(ce_cipher_ctx_t *ctx, uint32_t key_pa,
			      uint32_t iv_pa)
{
	ce_sca_crypt_t *sctx = NULL;
	uint32_t expected = CIPHER_KEY_READY_FLAG | CIPHER_OP_READY_FLAG;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx || !ctx->crypt)
		return TEE_ERROR_BAD_PARAMETERS;

	sctx = ctx->crypt;
	if (sctx->state != CIPHER_STATE_IDLE)
		return TEE_ERROR_BAD_STATE;

	if (CE_ALG_GET_CHAIN_MODE(sctx->alg) != CE_CHAIN_MODE_ECB_NOPAD)
		expected |= CIPHER_IV_READY_FLAG;
	if ((sctx->flags & expected) != expected)
		return TEE_ERROR_BAD_STATE;

	res = sca_cmd_submit_init(sctx, key_pa, iv_pa);
	if (res) {
		/*
		 * Parameter and capability rejections happen before anything
		 * is queued, so only a real submission failure needs a reset.
		 */
		if (res != TEE_ERROR_BAD_PARAMETERS &&
		    res != TEE_ERROR_NOT_IMPLEMENTED)
			sca_abort(sctx, res);
		return res;
	}

	res = sca_wait_done();
	if (res) {
		sca_abort(sctx, res);
		return res;
	}

	sctx->state = CIPHER_STATE_RUNNING;
	return TEE_SUCCESS;
}

TEE_Result ce_cipher_update_pa(ce_cipher_ctx_t *ctx, uint32_t src_pa,
			       uint32_t dst_pa, size_t len)
{
	ce_sca_crypt_t *sctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx || !ctx->crypt)
		return TEE_ERROR_BAD_PARAMETERS;

	sctx = ctx->crypt;
	if (sctx->state != CIPHER_STATE_RUNNING)
		return TEE_ERROR_BAD_STATE;
	if (!len)
		return TEE_SUCCESS;
	if (len > UINT32_MAX)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!CE_IS_ALIGNED(len, sctx->blksz))
		return TEE_ERROR_BAD_PARAMETERS;
	if (!src_pa || !dst_pa)
		return TEE_ERROR_BAD_PARAMETERS;
	if (src_pa > UINT32_MAX - (len - 1) || dst_pa > UINT32_MAX - (len - 1))
		return TEE_ERROR_BAD_PARAMETERS;

	res = sca_cmd_submit_proc(sctx, src_pa, dst_pa, len);
	if (res) {
		sca_abort(sctx, res);
		return res;
	}

	res = sca_wait_done();
	if (res) {
		sca_abort(sctx, res);
		return res;
	}

	return TEE_SUCCESS;
}

TEE_Result ce_cipher_finish(ce_cipher_ctx_t *ctx)
{
	ce_sca_crypt_t *sctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx || !ctx->crypt)
		return TEE_ERROR_BAD_PARAMETERS;

	sctx = ctx->crypt;
	if (sctx->state != CIPHER_STATE_RUNNING)
		return TEE_ERROR_BAD_STATE;

	res = sca_cmd_submit_finish();
	if (res) {
		sca_abort(sctx, res);
		return res;
	}

	res = sca_wait_done();
	if (res) {
		sca_abort(sctx, res);
		return res;
	}

	sctx->state = CIPHER_STATE_IDLE;
	return TEE_SUCCESS;
}

#else

TEE_Result ce_cipher_init(ce_cipher_ctx_t *ctx __unused,
			  ce_algo_t alg __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

void ce_cipher_free(ce_cipher_ctx_t *ctx __unused)
{
}

TEE_Result ce_cipher_set_iv(ce_cipher_ctx_t *ctx __unused,
			    const uint8_t *iv __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_cipher_set_op_mode(ce_cipher_ctx_t *ctx __unused,
				 ce_operation_t op __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_cipher_setkey(ce_cipher_ctx_t *ctx __unused,
			    const uint8_t *key __unused,
			    uint32_t keybits __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_cipher_set_seckey(ce_cipher_ctx_t *ctx __unused,
				uint32_t key_class __unused,
				uint32_t eks_pa __unused,
				uint32_t ek1bits __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_cipher_start_pa(ce_cipher_ctx_t *ctx __unused,
			      uint32_t key_pa __unused,
			      uint32_t iv_pa __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_cipher_update_pa(ce_cipher_ctx_t *ctx __unused,
			       uint32_t src_pa __unused,
			       uint32_t dst_pa __unused,
			       size_t len __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_cipher_finish(ce_cipher_ctx_t *ctx __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

#endif /* CE_LITE_CIPHER */
