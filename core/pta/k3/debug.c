// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

/*
 * K3 secure debug pseudo TA (PTA).
 *
 * Provides the authorized debug authentication user TA with the device
 * identity, CDPK hash and minimum certificate version from eFuse, and
 * enables or disables AP JTAG access. Enabling debug requires the SP
 * lifecycle and SYS_BOOT policy checks to pass; gate writes respect the
 * hardware one-program lock. The user TA handles certificate verification.
 * No fuse writes or lifecycle transitions are performed here.
 */

#include <io.h>
#include <k3_efuse.h>
#include <k3_lcs.h>
#include <kernel/mutex.h>
#include <kernel/pseudo_ta.h>
#include <kernel/tee_misc.h>
#include <mm/core_memprot.h>
#include <pta_k3_debug.h>
#include <string.h>
#include <tee_api_defines.h>
#include <trace.h>

#define CIU_BASE 0xd4282c00U
#define CIU_SYS_BOOT 0x20U
#define CIU_SEC_PROG 0x140U
/* K3 SYS_BOOT_CNTRL: certificate authorization and permanent AP-JTAG deny. */
#define AP_CERTIFICATE BIT32(5)
#define AP_FOREVER_OFF BIT32(6)
#define ANTI_ROLLBACK BIT32(30)
#define AP_MASK (BIT32(0) | BIT32(1) | BIT32(2))
#define DFT_MASK BIT32(4)
#define DEBUG_MASK (AP_MASK | DFT_MASK)
#define ONE_PROG BIT32(31)

/* Caller identity enforced by the platform boundary. */
#define K3_DEBUG_CALLER_UUID \
	{ 0x8e90d7bc, 0x3aef, 0x4bb2, \
	  { 0x9a, 0x4c, 0x6d, 0x5b, 0x2f, 0x71, 0x83, 0x10 } }

static struct mutex debug_mu = MUTEX_INITIALIZER;

static vaddr_t ciu_base(void)
{
	static struct io_pa_va base = { .pa = CIU_BASE };

	return io_pa_or_va_secure(&base, 0x144);
}

/* Refuse writes after the hardware's one-program lock is asserted. */
static TEE_Result write_gate(uint32_t bits)
{
	vaddr_t va = ciu_base();
	uint32_t value = 0;

	if (!va)
		return TEE_ERROR_BAD_STATE;
	value = io_read32(va + CIU_SEC_PROG);
	if (value & ONE_PROG)
		return TEE_ERROR_BAD_STATE;
	io_write32(va + CIU_SEC_PROG, (value & ~DEBUG_MASK) | bits);
	if ((io_read32(va + CIU_SEC_PROG) & DEBUG_MASK) != bits)
		return TEE_ERROR_SECURITY;
	return TEE_SUCCESS;
}

static TEE_Result check_policy(void)
{
	enum k3_lcs lcs = K3_LCS_UNKNOWN;
	TEE_Result res = TEE_SUCCESS;
	vaddr_t va = ciu_base();
	uint32_t policy = 0;

	res = k3_lcs_get(&lcs);
	if (res)
		return res;
	if (lcs != K3_LCS_SP)
		return TEE_ERROR_ACCESS_DENIED;
	if (!va)
		return TEE_ERROR_ACCESS_DENIED;
	policy = io_read32(va + CIU_SYS_BOOT);
	if ((policy & AP_FOREVER_OFF) || !(policy & AP_CERTIFICATE))
		return TEE_ERROR_ACCESS_DENIED;
	return TEE_SUCCESS;
}

/* ASR serial framing with the K3 chip ID, before AES in the user TA. */
static TEE_Result get_uuid(uint8_t uuid[PTA_K3_DEBUG_UUID_SIZE])
{
	uint8_t bank[32] = { };
	TEE_Result res = k3_efuse_read_bank(0, bank);
	unsigned int i = 0;

	if (res)
		return res;
	memset(uuid, 0, PTA_K3_DEBUG_UUID_SIZE);
	if (bank[24] | bank[25] | bank[26] | bank[27]) {
		uuid[0] = bank[25];
		uuid[1] = bank[24];
		uuid[2] = '_';
		uuid[3] = bank[27];
		uuid[4] = bank[26];
	} else {
		memcpy(uuid, "SPA3609", 7);
	}
	res = k3_efuse_read_bank(7, bank);
	if (res)
		return res;
	/*
	 * Bank7 bit191 (Y[0]) -> uuid[8] bit0, bit251 -> uuid[15] bit4.
	 * Pack in little-endian bit order; the remaining manufacturing bytes
	 * stay zero. Exclude trim data and bits252..255 (test/version flags).
	 */
	for (i = 0; i < 61; i++) {
		unsigned int src = 191 + i;

		uuid[8 + i / 8] |= ((bank[src / 8] >> (src % 8)) & 1U) <<
				  (i % 8);
	}
	uuid[36] = 0x10;
	uuid[37] = 0x08;
	return TEE_SUCCESS;
}

static TEE_Result get_cdpkh(uint8_t hash[32])
{
	TEE_Result res = k3_efuse_read_bank(3, hash);

	if (res)
		return res;
	return TEE_SUCCESS;
}

static TEE_Result get_info(uint8_t info[PTA_K3_DEBUG_INFO_SIZE])
{
	uint8_t bank[32] = { };
	TEE_Result res = check_policy();
	uint32_t version = 0;
	unsigned int i = 0;

	if (res)
		return res;
	memset(info, 0, PTA_K3_DEBUG_INFO_SIZE);
	res = get_uuid(info);
	if (res)
		return res;
	res = get_cdpkh(info + 40);
	if (res)
		return res;
	if (io_read32(ciu_base() + CIU_SYS_BOOT) & ANTI_ROLLBACK) {
		res = k3_efuse_read_bank(5, bank);
		if (res)
			return res;
		/* ASR ARCN-Sec is bank5 bytes28..31, highest set bit + 1. */
		for (i = 0; i < 32; i++)
			if (bank[28 + i / 8] & (1U << (i % 8)))
				version = i + 1;
	}
	put_le32(info + 72, version);
	return TEE_SUCCESS;
}

static TEE_Result open_session(uint32_t types,
			      TEE_Param params[4] __unused,
			      void **ctx __unused)
{
	const TEE_UUID allowed = K3_DEBUG_CALLER_UUID;
	struct ts_session *s = ts_get_calling_session();

	if (types != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				   TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;
	if (!s || !is_user_ta_ctx(s->ctx) ||
	    memcmp(&s->ctx->uuid, &allowed, sizeof(allowed)))
		return TEE_ERROR_ACCESS_DENIED;
	return TEE_SUCCESS;
}

static TEE_Result invoke(void *ctx __unused, uint32_t cmd, uint32_t types,
			 TEE_Param params[4])
{
	TEE_Result res = TEE_ERROR_BAD_PARAMETERS;
	uint32_t bits = 0;

	mutex_lock(&debug_mu);
	if (cmd == PTA_K3_DEBUG_INFO && types ==
	    TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
			   TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE)) {
		if (params[0].memref.size < PTA_K3_DEBUG_INFO_SIZE) {
			res = TEE_ERROR_SHORT_BUFFER;
		} else {
			res = get_info(params[0].memref.buffer);
		}
		params[0].memref.size = PTA_K3_DEBUG_INFO_SIZE;
	} else if (cmd == PTA_K3_DEBUG_GET_UUID && types ==
		   TEE_PARAM_TYPES(TEE_PARAM_TYPE_MEMREF_OUTPUT, TEE_PARAM_TYPE_NONE,
				  TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE)) {
		if (params[0].memref.size < PTA_K3_DEBUG_UUID_SIZE) {
			res = TEE_ERROR_SHORT_BUFFER;
		} else {
			res = get_uuid(params[0].memref.buffer);
		}
		params[0].memref.size = PTA_K3_DEBUG_UUID_SIZE;
	} else if (cmd == PTA_K3_DEBUG_SET && types ==
		   TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT, TEE_PARAM_TYPE_NONE,
				  TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE)) {
		if (params[0].value.a < 1 || params[0].value.a > 3 ||
		    params[0].value.b)
			goto out;
		res = check_policy();
		if (res)
			goto out;
		/* ASR levels: 1 normal=0x5, 2 secure=0x3, 3 all AP=0x7. */
		bits = BIT32(0);
		if (params[0].value.a & 1)
			bits |= BIT32(2);
		if (params[0].value.a & 2)
			bits |= BIT32(1);
		res = write_gate(bits);
	} else if (cmd == PTA_K3_DEBUG_CLOSE && types ==
		   TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				  TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE)) {
		res = write_gate(0);
	}
out:
	mutex_unlock(&debug_mu);
	return res;
}

pseudo_ta_register(.uuid = PTA_K3_DEBUG_UUID, .name = "k3_debug.pta",
		   .flags = PTA_DEFAULT_FLAGS,
		   .open_session_entry_point = open_session,
		   .invoke_command_entry_point = invoke);
