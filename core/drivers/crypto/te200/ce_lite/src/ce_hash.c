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

#include "ce_lite_hash.h"
#include "ce_hash.h"
#include "te200.h"
#if defined(CE_LITE_HASH)

#define HASH_WAIT_TIMEOUT_US	U(100000)

static void hash_reset_locked(void)
{
	uint32_t reg = 0;

	reg = IO_READ32(TOP_CTL_RESET_CTL);
	IO_WRITE32(TOP_CTL_RESET_CTL,
		   reg | (1U << TOP_CTL_RESET_CTL_HASH_SRESET_SHIFT));
	pal_udelay(1);
	reg = IO_READ32(TOP_CTL_RESET_CTL);
	IO_WRITE32(TOP_CTL_RESET_CTL,
		   reg & ~(1U << TOP_CTL_RESET_CTL_HASH_SRESET_SHIFT));
	reg = IO_READ32(HASH_CTRL_REG);
	IO_WRITE32(HASH_CTRL_REG, reg | (1U << HASH_CTRL_REG_HASH_RUN_SHIFT));
}

TEE_Result hash_engine_reset(void)
{
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	hash_reset_locked();
	te200_unlock();
	te200_end_access();

	return TEE_SUCCESS;
}

static const hash_info_t hash_lists[] = {
#if defined(CE_LITE_SM3)
	{
		.name = "SM3",
		.algo = CE_ALG_SM3,
		.block_size = CE_SM3_BLK_SIZE,
		.dgst_size = CE_SM3_HASH_SIZE,
	},
#endif
#if defined(CE_LITE_SHA256)
	{
		.name = "SHA256",
		.algo = CE_ALG_SHA256,
		.block_size = CE_SHA256_BLK_SIZE,
		.dgst_size = CE_SHA256_HASH_SIZE,
	},
#endif
#if defined(CE_LITE_SHA224)
	{
		.name = "SHA224",
		.algo = CE_ALG_SHA224,
		.block_size = CE_SHA224_BLK_SIZE,
		.dgst_size = CE_SHA224_HASH_SIZE,
	},
#endif
#if defined(CE_LITE_SHA1)
	{
		.name = "SHA1",
		.algo = CE_ALG_SHA1,
		.block_size = CE_SHA1_BLK_SIZE,
		.dgst_size = CE_SHA1_HASH_SIZE,
	},
#endif
};

static const hash_info_t *hash_get_info(ce_algo_t algo)
{
	size_t i = 0;

	for (i = 0; i < CE_ARRAY_SIZE(hash_lists); i++) {
		if (algo == hash_lists[i].algo)
			return &hash_lists[i];
	}

	return NULL;
}

static TEE_Result hash_algo_to_te_algo(ce_algo_t algo, uint32_t *te_algo)
{
	if (!te_algo)
		return TEE_ERROR_BAD_PARAMETERS;

	switch (algo) {
#if defined(CE_LITE_SHA1)
	case CE_ALG_SHA1:
		*te_algo = 0U;
		return TEE_SUCCESS;
#endif
#if defined(CE_LITE_SHA224)
	case CE_ALG_SHA224:
		*te_algo = 1U;
		return TEE_SUCCESS;
#endif
#if defined(CE_LITE_SHA256)
	case CE_ALG_SHA256:
		*te_algo = 2U;
		return TEE_SUCCESS;
#endif
#if defined(CE_LITE_SM3)
	case CE_ALG_SM3:
		*te_algo = 3U;
		return TEE_SUCCESS;
#endif
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

/*
 * Clock gating and RUN have different lifetimes: the clock is owned by the
 * platform and may be re-enabled by anyone, while RUN is engine state that
 * nothing restores once an external agent clears it. This is the only
 * bring-up path - no boot init sets either - so RUN cannot be assumed to
 * still be set here: a queued command would then never be fetched and only
 * surface as a wait timeout. Establish both before every operation instead
 * of asserting either. Caller must hold te200_lock().
 */
static TEE_Result hash_ensure_ready_locked(void)
{
	uint32_t reg = IO_READ32(TOP_CTL_CLOCK_CTL);

	if (!(reg & BIT32(TOP_CTL_CLOCK_CTL_HASH_CLK_EN_SHIFT))) {
		IO_WRITE32(TOP_CTL_CLOCK_CTL,
			   reg | BIT32(TOP_CTL_CLOCK_CTL_HASH_CLK_EN_SHIFT));
		if (!(IO_READ32(TOP_CTL_CLOCK_CTL) &
		      BIT32(TOP_CTL_CLOCK_CTL_HASH_CLK_EN_SHIFT))) {
			EMSG("HASH clock stuck disabled: clock=0x%08x",
			     IO_READ32(TOP_CTL_CLOCK_CTL));
			return TEE_ERROR_BAD_STATE;
		}
	}

	reg = IO_READ32(HASH_CTRL_REG);
	if (!(reg & BIT32(HASH_CTRL_REG_HASH_RUN_SHIFT)))
		IO_WRITE32(HASH_CTRL_REG,
			   reg | BIT32(HASH_CTRL_REG_HASH_RUN_SHIFT));

	return TEE_SUCCESS;
}

static TEE_Result hash_wait_done(void)
{
	uint32_t intr = 0;
	uint32_t stat = 0;
	uint64_t timeout = 0;
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	timeout = timeout_init_us(HASH_WAIT_TIMEOUT_US);
	while (!timeout_elapsed(timeout)) {
		te200_lock();
		intr = IO_READ32(HASH_INTR_STAT_REG);
		IO_WRITE32(HASH_INTR_STAT_REG, intr);
		if (intr & (~0x11U)) {
			EMSG("HASH failure interrupt status: 0x%x", intr);
			te200_unlock();
			te200_end_access();
			return TEE_ERROR_COMMUNICATION;
		}

		stat = IO_READ32(HASH_STAT_REG);
		if ((HASH_QUEUE_DEPTH ==
		     FIELD_GET(stat, HASH_STAT_REG, QUEUE_AVAIL_SLOTS)) &&
		    (FIELD_GET(stat, HASH_STAT_REG, ENGINE_STAT) <= 0x1U)) {
			te200_unlock();
			te200_end_access();
			return TEE_SUCCESS;
		}
		te200_unlock();

		pal_udelay(1);
	}

	te200_end_access();
	EMSG("HASH wait timeout: intr=0x%08x stat=0x%08x", intr, stat);
	return TEE_ERROR_BUSY;
}

static TEE_Result hash_op_init(ce_algo_t algo)
{
	uint32_t te_algo = 0;
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;

	te200_lock();
	res = hash_ensure_ready_locked();
	if (!res) {
		res = hash_algo_to_te_algo(algo, &te_algo);
		if (!res) {
			IO_WRITE32(HASH_QUEUE_REG, (0x80U << HASH_QUEUE_REG_OP_SHIFT) |
				   ((te_algo & 0x7U) << 5));
		}
	}
	te200_unlock();
	te200_end_access();
	if (res)
		return res;
	return TEE_SUCCESS;
}

static TEE_Result hash_op_proc_pa(uint32_t msg_pa, size_t msg_size)
{
	TEE_Result res = TEE_SUCCESS;

	if (!msg_size)
		return TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;
	te200_lock();
	IO_WRITE32(HASH_QUEUE_REG, 0x40U << HASH_QUEUE_REG_OP_SHIFT);
	IO_WRITE32(HASH_QUEUE_REG, msg_pa);
	IO_WRITE32(HASH_QUEUE_REG, (uint32_t)msg_size);
	te200_unlock();
	te200_end_access();
	return TEE_SUCCESS;
}

static TEE_Result hash_op_final_pa(uint32_t out_pa)
{
	TEE_Result res = TEE_SUCCESS;

	res = te200_begin_access(NULL);
	if (res)
		return res;
	te200_lock();
	IO_WRITE32(HASH_QUEUE_REG,
		   (0x20U << HASH_QUEUE_REG_OP_SHIFT) | (uint32_t)(0x1U << 7));
	IO_WRITE32(HASH_QUEUE_REG, out_pa);
	te200_unlock();
	te200_end_access();
	return TEE_SUCCESS;
}

TEE_Result ce_dgst(ce_algo_t algo __unused, const uint8_t *in __unused,
		   size_t len __unused, uint8_t *hash __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_init(ce_dgst_ctx_t *ctx, ce_algo_t algo)
{
	hash_ctx_t *hash_ctx = NULL;
	const hash_info_t *info = NULL;

	if (!ctx)
		return TEE_ERROR_BAD_PARAMETERS;
	info = hash_get_info(algo);
	if (!info)
		return TEE_ERROR_NOT_IMPLEMENTED;

	hash_ctx = pal_calloc(1, sizeof(*hash_ctx));
	if (!hash_ctx)
		return TEE_ERROR_OUT_OF_MEMORY;

	hash_ctx->algo = algo;
	hash_ctx->info = info;
	hash_ctx->state = HASH_STATE_IDLE;
	ctx->ctx = hash_ctx;

	return TEE_SUCCESS;
}

void ce_dgst_free(ce_dgst_ctx_t *ctx)
{
	if (!ctx || !ctx->ctx)
		return;

	if ((HASH_STATE_BUSY == ctx->ctx->state) ||
	    (HASH_STATE_ERR == ctx->ctx->state))
		hash_engine_reset();

	pal_memset(ctx->ctx, 0, sizeof(hash_ctx_t));
	pal_free(ctx->ctx);
	ctx->ctx = NULL;
}

TEE_Result ce_dgst_start(ce_dgst_ctx_t *ctx)
{
	hash_ctx_t *hash_ctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx || !ctx->ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	hash_ctx = ctx->ctx;
	if (hash_ctx->state != HASH_STATE_IDLE)
		return TEE_ERROR_BAD_STATE;

	res = hash_op_init(hash_ctx->algo);
	if (res) {
		hash_ctx->state = HASH_STATE_INVALID;
		return res;
	}

	res = hash_wait_done();
	if (res) {
		/*
		 * The init command is already queued; a failed wait leaves it
		 * (and possibly a dirty engine) behind, so reset before the next
		 * retry to avoid re-running it against a stale context.
		 */
		hash_ctx->state = HASH_STATE_INVALID;
		if (hash_engine_reset() != TEE_SUCCESS)
			EMSG("HASH engine reset failed after init wait timeout");
		return res;
	}

	hash_ctx->block_idx = 0;
	hash_ctx->state = HASH_STATE_BUSY;
	return TEE_SUCCESS;
}

TEE_Result ce_dgst_update(ce_dgst_ctx_t *ctx __unused,
			  const uint8_t *in __unused, size_t len __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_update_pa(ce_dgst_ctx_t *ctx, uint32_t in_pa, size_t len)
{
	hash_ctx_t *hash_ctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx || !ctx->ctx)
		return TEE_ERROR_BAD_PARAMETERS;
	if (len > UINT32_MAX)
		return TEE_ERROR_BAD_PARAMETERS;
	if (len && in_pa > UINT32_MAX - (len - 1))
		return TEE_ERROR_BAD_PARAMETERS;

	hash_ctx = ctx->ctx;
	if (hash_ctx->state != HASH_STATE_BUSY)
		return TEE_ERROR_BAD_STATE;
	if (!len)
		return TEE_SUCCESS;

	res = hash_op_proc_pa(in_pa, len);
	if (res)
		goto err;

	res = hash_wait_done();
	if (res)
		goto err;

	return TEE_SUCCESS;

err:
	if (res == TEE_ERROR_COMMUNICATION || res == TEE_ERROR_BUSY ||
	    res == TEE_ERROR_BAD_STATE) {
		if (res == TEE_ERROR_BAD_STATE)
			hash_ctx->state = HASH_STATE_INVALID;
		else
			hash_ctx->state = HASH_STATE_ERR;
	}
	return res;
}

TEE_Result ce_dgst_finish(ce_dgst_ctx_t *ctx __unused, uint8_t *hash __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_finish_pa(ce_dgst_ctx_t *ctx, uint32_t hash_pa)
{
	hash_ctx_t *hash_ctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	if (!ctx || !ctx->ctx)
		return TEE_ERROR_BAD_PARAMETERS;

	hash_ctx = ctx->ctx;
	if ((hash_ctx->state != HASH_STATE_BUSY) &&
	    (hash_ctx->state != HASH_STATE_ERR))
		return TEE_ERROR_BAD_STATE;
	if (hash_ctx->state == HASH_STATE_ERR) {
		res = TEE_ERROR_GENERIC;
		goto cleanup;
	}

	res = hash_op_final_pa(hash_pa);
	if (res) {
		hash_ctx->state = HASH_STATE_INVALID;
		goto cleanup;
	}

	res = hash_wait_done();
	if (res)
		goto cleanup;

	hash_ctx->state = HASH_STATE_IDLE;

cleanup:
	return res;
}

#else

/* No HASH engine: the reset entry point is still referenced by te200_hash.c
 * (guarded by CFG_TE200_PLATFORM_ENABLE_CLOCKS), so provide a stub matching
 * the unconditional declaration in ce_hash.h instead of letting it link-fail
 * when CFG_TE200_HASH_DRV=y but CFG_TE200_HAS_HASH=n. */
TEE_Result hash_engine_reset(void)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst(ce_algo_t algo __unused, const uint8_t *in __unused,
		   size_t len __unused, uint8_t *hash __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_init(ce_dgst_ctx_t *ctx __unused, ce_algo_t algo __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

void ce_dgst_free(ce_dgst_ctx_t *ctx __unused)
{
}

TEE_Result ce_dgst_start(ce_dgst_ctx_t *ctx __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_update(ce_dgst_ctx_t *ctx __unused,
			  const uint8_t *in __unused, size_t len __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_update_pa(ce_dgst_ctx_t *ctx __unused,
			     uint32_t in_pa __unused, size_t len __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_finish(ce_dgst_ctx_t *ctx __unused, uint8_t *hash __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

TEE_Result ce_dgst_finish_pa(ce_dgst_ctx_t *ctx __unused,
			     uint32_t hash_pa __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

#endif /* CE_LITE_HASH */
