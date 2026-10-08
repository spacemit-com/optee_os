// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   HUK subkey derivation through the TE200 SCA key ladder.
 *
 * Overrides the weak huk_subkey_derive() so every OP-TEE subkey (secure
 * storage SSK, RPMB, die ID, TA encryption, unique TA) is derived with the
 * platform's ladder root inside the TE200 engine: software never holds the
 * root secret, only wrapped-key material and ciphertext.
 *
 * OP-TEE's default construction is HMAC-SHA256(HUK, usage || const_data),
 * which needs the HUK bytes in software. The ladder gives the engine a key
 * instead of a hash key, so the construction is the reviewed CMAC-based one
 * from stm32_saes.c: SP 800-38B CMAC as the PRF over SP 800-108 counter mode,
 * keyed by WK - the working key the ladder unwraps, which exists only inside
 * the engine. Names are kept in three disjoint families, because mixing them
 * is how this file used to read wrong: WK3/WK2/WK are key-ladder stages (only
 * WK is a key), L/K1/K2 are the RFC 4493 CMAC subkeys (16-byte shift values,
 * not keys), and T0/T(i) are the KDF's CMAC outputs. Unlike stm32_saes.c there
 * is no software fallback: falling back
 * would silently key everything off the all-zero key that the weak OTP stub
 * in core/kernel/otp_stubs.c hands out.
 *
 * Device uniqueness comes from a single source: the ladder root secret is
 * per-die fuse material. The boot gate may additionally require a burned
 * chip ID, but the identity is a platform policy fact, not a KDF input.
 */

#include <assert.h>
#include <config.h>
#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <initcall.h>
#include <inttypes.h>
#include <kernel/huk_subkey.h>
#include <malloc.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>
#include <util.h>

#include "te200.h"
#if defined(CFG_TE200_HUK_SELFTEST)
#include "te200_huk_vectors.h"
#endif
#include "te200_sca_root.h"

#define TE200_HUK_LABEL		"OPTEE-HUK-SUBKEY"
#define TE200_HUK_LABEL_LEN	16U
#define TE200_HUK_BLOCK		TE200_SCA_ROOT_BLOCK
#define TE200_HUK_COUNTER_LEN	4U
#define TE200_HUK_USAGE_LEN	4U
#define TE200_HUK_LENBITS_LEN	4U

/* The frozen format carries the usage as 4 bytes, so the enum must not grow. */
static_assert(sizeof(enum huk_subkey_usage) <= TE200_HUK_USAGE_LEN);

/* out = (in << 1) ^ 0x87 when the shifted-out bit is set (SP 800-38B K1/K2) */
static void cmac_shift(uint8_t out[TE200_HUK_BLOCK],
		       const uint8_t in[TE200_HUK_BLOCK])
{
	uint8_t bit = 0;
	size_t i = TE200_HUK_BLOCK;

	while (i--) {
		out[i] = (uint8_t)((in[i] << 1) | bit);
		bit = (in[i] & 0x80) >> 7;
	}
	if (in[0] & 0x80)
		out[TE200_HUK_BLOCK - 1] ^= 0x87;
}

static void cmac_xor(uint8_t *dst, const uint8_t *src,
		     const uint8_t src_len)
{
	size_t i = 0;

	for (i = 0; i < src_len; i++)
		dst[i] ^= src[i];
}

/*
 * CMAC (SP 800-38B) keyed by WK. With CFG_TE200_HUK_SELFTEST=y the function
 * grows a second entry point (the @mode/@key parameters): CMAC_MODE_SWKEY
 * lets the boot self-test run the same code with a software AES key - the
 * only way to hold this implementation against RFC 4493, since the ladder's
 * WK cannot be read out. With the self-test off there is no caller for an
 * injected key, so the software back end and the @mode/@key parameters are
 * compiled out and the @mode/@key parameters are dropped with it; the
 * te200_kdf_prf()/te200_huk_kdf_ladder() wrappers hide the difference.
 *
 * The two entry points differ only in which primitive encrypts a block,
 * never in which blocks are encrypted: padding, the L/K1/K2 subkey
 * derivation, chaining and the final XOR are the same code either way, so
 * @msg_len may be any length in both modes: the KDF's T(i) message is
 * counter || input || T0 = 52 bytes, i.e. three chained blocks and a 4-byte
 * tail. Do not add a mode-dependent length check here - see the note at the
 * complete/partial decision below.
 */
#if defined(CFG_TE200_HUK_SELFTEST)
#define CMAC_MODE_LADDER	0
#define CMAC_MODE_SWKEY		1

static TEE_Result cmac_sw_encrypt(const uint8_t key[TE200_HUK_BLOCK],
				  const uint8_t in[TE200_HUK_BLOCK],
				  uint8_t out[TE200_HUK_BLOCK])
{
	struct crypto_cipher_ctx *ctx = NULL;
	TEE_Result res = TEE_SUCCESS;

	res = crypto_aes_ecb_alloc_ctx(&ctx);
	if (res)
		return res;
	res = ctx->ops->init(ctx, TEE_MODE_ENCRYPT, key, TE200_HUK_BLOCK,
			     NULL, 0, NULL, 0);
	if (!res)
		res = ctx->ops->update(ctx, true, in, TE200_HUK_BLOCK, out);
	ctx->ops->final(ctx);
	ctx->ops->free_ctx(ctx);

	return res;
}

/* Same for the chained blocks: AES-CBC with zero IV, tail stays in ctx. */
static TEE_Result cmac_sw_cbc(const uint8_t key[TE200_HUK_BLOCK],
			      const uint8_t *in, uint8_t *out, size_t len)
{
	struct crypto_cipher_ctx *ctx = NULL;
	uint8_t iv[TE200_HUK_BLOCK] = { };
	TEE_Result res = TEE_SUCCESS;

	res = crypto_aes_cbc_alloc_ctx(&ctx);
	if (res)
		return res;
	res = ctx->ops->init(ctx, TEE_MODE_ENCRYPT, key, TE200_HUK_BLOCK,
			     NULL, 0, iv, sizeof(iv));
	if (!res)
		res = ctx->ops->update(ctx, true, in, len, out);
	ctx->ops->final(ctx);
	ctx->ops->free_ctx(ctx);

	return res;
}
#endif /* CFG_TE200_HUK_SELFTEST */

#if defined(CFG_TE200_HUK_SELFTEST)
static TEE_Result te200_cmac_prf(const uint8_t *key, const uint8_t *msg,
				 size_t msg_len, int mode,
				 uint8_t out[TE200_HUK_BLOCK])
#else
static TEE_Result te200_cmac_prf(const uint8_t *msg, size_t msg_len,
				 uint8_t out[TE200_HUK_BLOCK])
#endif
{
#if defined(CFG_TE200_HUK_SELFTEST)
	const bool latched = mode == CMAC_MODE_LADDER;
#endif
	uint8_t zero[TE200_HUK_BLOCK] = { };
	uint8_t l[TE200_HUK_BLOCK] = { };
	uint8_t k1[TE200_HUK_BLOCK] = { };
	uint8_t k2[TE200_HUK_BLOCK] = { };
	uint8_t block[TE200_HUK_BLOCK] = { };
	uint8_t last[TE200_HUK_BLOCK] = { };
	uint8_t *chain = NULL;
	size_t full = 0;
	size_t tail = 0;
	bool complete = false;
	TEE_Result res = TEE_SUCCESS;

	if (!msg && msg_len)
		return TEE_ERROR_BAD_PARAMETERS;

	full = msg_len / TE200_HUK_BLOCK;
	/*
	 * A zero-length message is not "a complete block": RFC 4493 pads it
	 * with 0b10... and uses K2 like any other partial block. Without the
	 * `msg_len &&` it would take the complete path and, with full == 0,
	 * underflow full.
	 *
	 * Length is decided by the message alone, never by @mode: the KDF's
	 * T(i) message is counter || input || T0 = 4 + 32 + 16 = 52 bytes, i.e.
	 * three whole blocks and a 4-byte tail, so a mode-dependent check is
	 * exactly the bug the board caught (rejecting partial blocks in LADDER
	 * mode made huk_subkey_derive() fail with TEE_ERROR_BAD_PARAMETERS).
	 */
	complete = msg_len && (msg_len % TE200_HUK_BLOCK) == 0;

	if (complete) {
		if (full)
			memcpy(last, msg + (full - 1) * TE200_HUK_BLOCK,
			       TE200_HUK_BLOCK);
		tail = TE200_HUK_BLOCK;
		full--;
	} else {
		tail = msg_len % TE200_HUK_BLOCK;
		memcpy(last, msg + full * TE200_HUK_BLOCK, tail);
		last[tail] = 0x80;
	}

	/* L = E_WK(0^128), K1 = L << 1, K2 = K1 << 1 (RFC 4493 subkeys) */
#if defined(CFG_TE200_HUK_SELFTEST)
	if (latched)
		res = te200_sca_ecb_root(zero, l);
	else
		res = cmac_sw_encrypt(key, zero, l);
#else
	res = te200_sca_ecb_root(zero, l);
#endif
	if (res)
		goto out;
	cmac_shift(k1, l);
	cmac_shift(k2, k1);

	/* Every block but the last chains in CBC mode with a zero IV. */
	if (full) {
		chain = malloc(full * TE200_HUK_BLOCK);
		if (!chain) {
			res = TEE_ERROR_OUT_OF_MEMORY;
			goto out;
		}
#if defined(CFG_TE200_HUK_SELFTEST)
		if (latched)
			res = te200_sca_cbc_root(zero, msg, chain,
						 full * TE200_HUK_BLOCK);
		else
			res = cmac_sw_cbc(key, msg, chain,
					  full * TE200_HUK_BLOCK);
#else
		res = te200_sca_cbc_root(zero, msg, chain,
					 full * TE200_HUK_BLOCK);
#endif
		if (res)
			goto out;
		memcpy(block, chain + (full - 1) * TE200_HUK_BLOCK,
		       TE200_HUK_BLOCK);
	}

	cmac_xor(block, last, TE200_HUK_BLOCK);
	cmac_xor(block, complete ? k1 : k2, TE200_HUK_BLOCK);

	/*
	 * Encrypt the final block. CBC with a zero IV, not ECB, so
	 * both CMAC steps drive the ladder through the same mode; over a single
	 * block the two are identical anyway.
	 */
#if defined(CFG_TE200_HUK_SELFTEST)
	if (latched)
		res = te200_sca_cbc_root(zero, block, out, TE200_HUK_BLOCK);
	else
		res = cmac_sw_encrypt(key, block, out);
#else
	res = te200_sca_cbc_root(zero, block, out, TE200_HUK_BLOCK);
#endif

out:
	if (chain) {
		memzero_explicit(chain, full * TE200_HUK_BLOCK);
		free(chain);
	}
	memzero_explicit(l, sizeof(l));
	memzero_explicit(k1, sizeof(k1));
	memzero_explicit(k2, sizeof(k2));
	memzero_explicit(block, sizeof(block));
	memzero_explicit(last, sizeof(last));

	return res;
}

/*
 * Production runs the KDF on the ladder form of the PRF; the boot self-test
 * runs the same KDF code with a software key, so the known answer is
 * board-independent. Like te200_cmac_prf(), te200_huk_kdf() takes @key/@mode
 * in the self-test build and narrows without it; te200_huk_kdf_ladder()
 * hides the difference from production callers, and te200_kdf_prf() hides it
 * inside the KDF body, where key/mode are the function's own parameters.
 */
#if defined(CFG_TE200_HUK_SELFTEST)
#define te200_huk_kdf_ladder(...) \
	te200_huk_kdf(NULL, CMAC_MODE_LADDER, __VA_ARGS__)
#define te200_kdf_prf(msg, len, out) \
	te200_cmac_prf(key, msg, len, mode, out)
#else
#define te200_huk_kdf_ladder(...) te200_huk_kdf(__VA_ARGS__)
#define te200_kdf_prf(msg, len, out) te200_cmac_prf(msg, len, out)
#endif

/*
 * SP 800-108 counter mode over the CMAC PRF (mirrors stm32_saes_kdf()):
 *
 *   input = LABEL || [const_data || 0x00] || usage || len_bits
 *   T0    = CMAC(WK, input)
 *   T(i)  = CMAC(WK, i || input || T0),  subkey = T(1) || T(2) || ...
 *
 * T0 keeps a caller-supplied const_data from controlling the first PRF output
 * directly, which is what OP-TEE's generic construction gets from HMAC's key
 * padding. The whole layout is frozen: changing it changes every shipped
 * subkey.
 */
#if defined(CFG_TE200_HUK_SELFTEST)
static TEE_Result te200_huk_kdf(const uint8_t *key, int mode,
				enum huk_subkey_usage usage,
				const void *const_data, size_t const_data_len,
				uint8_t *subkey, size_t subkey_len)
#else
static TEE_Result te200_huk_kdf(enum huk_subkey_usage usage,
				const void *const_data, size_t const_data_len,
				uint8_t *subkey, size_t subkey_len)
#endif
{
	uint8_t t0[TE200_HUK_BLOCK] = { };
	uint8_t cmac[TE200_HUK_BLOCK] = { };
	uint8_t *input = NULL;
	uint8_t *counter_block = NULL;
	size_t input_len = TE200_HUK_LABEL_LEN + TE200_HUK_USAGE_LEN +
			   TE200_HUK_LENBITS_LEN;
	size_t done = 0;
	uint32_t usage_raw = (uint32_t)usage;
	uint32_t len_bits_be =
		TEE_U32_TO_BIG_ENDIAN((uint32_t)(subkey_len * 8));
	uint32_t index = 0;
	uint32_t index_be = 0;
	TEE_Result res = TEE_SUCCESS;

	if (const_data)
		input_len += const_data_len + 1;

	input = malloc(input_len);
	counter_block = malloc(TE200_HUK_COUNTER_LEN + input_len +
			       TE200_HUK_BLOCK);
	if (!input || !counter_block) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	{
		uint8_t *p = input;

		memcpy(p, TE200_HUK_LABEL, TE200_HUK_LABEL_LEN);
		p += TE200_HUK_LABEL_LEN;
		if (const_data) {
			memcpy(p, const_data, const_data_len);
			p += const_data_len;
			*p++ = 0x00;
		}
		/* usage as the raw enum bytes, as the frozen format says */
		memcpy(p, &usage_raw, TE200_HUK_USAGE_LEN);
		p += TE200_HUK_USAGE_LEN;
		memcpy(p, &len_bits_be, TE200_HUK_LENBITS_LEN);
		p += TE200_HUK_LENBITS_LEN;
	}

	res = te200_kdf_prf(input, input_len, t0);
	if (res)
		goto out;

	/* counter_block = [counter][input][T0]; counter set per iteration. */
	memcpy(counter_block + TE200_HUK_COUNTER_LEN, input, input_len);
	memcpy(counter_block + TE200_HUK_COUNTER_LEN + input_len, t0,
	       TE200_HUK_BLOCK);

	while (done < subkey_len) {
		index++;
		index_be = TEE_U32_TO_BIG_ENDIAN(index);
		memcpy(counter_block, &index_be, TE200_HUK_COUNTER_LEN);

		res = te200_kdf_prf(counter_block,
				    TE200_HUK_COUNTER_LEN + input_len +
				    TE200_HUK_BLOCK, cmac);
		if (res)
			goto out;

		memcpy(subkey + done, cmac,
		       MIN(subkey_len - done, TE200_HUK_BLOCK));
		done += TE200_HUK_BLOCK;
	}

out:
	if (input) {
		memzero_explicit(input, input_len);
		free(input);
	}
	if (counter_block) {
		memzero_explicit(counter_block, TE200_HUK_COUNTER_LEN +
				 input_len + TE200_HUK_BLOCK);
		free(counter_block);
	}
	memzero_explicit(t0, sizeof(t0));
	memzero_explicit(cmac, sizeof(cmac));

	return res;
}

/*
 * Ladder root fingerprint: encrypt the platform's known-answer block and
 * compare it with the zero-root answer. Measured once and cached, since the
 * root cannot change at runtime. The platform boot gate reads it through
 * te200_plat_huk_root_state(); the boot self-test runs the same probe.
 *
 * Returns whether the HUK is burned: TE200_HUK_BURN_UNKNOWN (no platform
 * known-answer data, or an engine error - not cached, so a later call
 * retries), TE200_HUK_UNBURNED or TE200_HUK_BURNED.
 */
static int huk_ladder_root_state(void)
{
	static int state;
	const struct te200_ladder_root *root = NULL;
	uint8_t out[TE200_HUK_BLOCK] = { };

	if (state)
		return state;
	if (te200_plat_get_ladder_root(&root) || !root ||
	    !root->kat_plain || !root->kat_zero_root)
		return TE200_HUK_BURN_UNKNOWN;
	if (te200_sca_ecb_root(root->kat_plain, out))
		return TE200_HUK_BURN_UNKNOWN;

	state = consttime_memcmp(out, root->kat_zero_root, sizeof(out)) ?
		TE200_HUK_BURNED : TE200_HUK_UNBURNED;
	memzero_explicit(out, sizeof(out));

	return state;
}

int te200_plat_huk_root_state(void)
{
	return huk_ladder_root_state();
}

TEE_Result huk_subkey_derive(enum huk_subkey_usage usage,
			     const void *const_data, size_t const_data_len,
			     uint8_t *subkey, size_t subkey_len)
{
	TEE_Result res = TEE_SUCCESS;

	if (!subkey || subkey_len > HUK_SUBKEY_MAX_LEN)
		return TEE_ERROR_BAD_PARAMETERS;
	if (!const_data && const_data_len)
		return TEE_ERROR_BAD_PARAMETERS;

	res = te200_init_once();
	if (res)
		return res;

	res = te200_huk_kdf_ladder(usage, const_data, const_data_len,
				   subkey, subkey_len);
	if (res)
		memzero_explicit(subkey, subkey_len);

	return res;
}

/*
 * Hold the hand-rolled CMAC against the algorithm it claims to be, with the
 * RFC 4493 examples. The ladder's WK cannot be read out, so the vectors key the
 * same code path with their own AES key: same padding, same L/K1/K2 derivation,
 * same chaining, only the primitive is software. L is checked on its own
 * because it pins the subkey derivation the tags then depend on.
 */
#if defined(CFG_TE200_HUK_SELFTEST)
static TEE_Result te200_cmac_selftest(void)
{
	uint8_t mac[TE200_HUK_BLOCK] = { };
	uint8_t zero[TE200_HUK_BLOCK] = { };
	uint32_t got = 0;
	uint32_t want = 0;
	size_t i = 0;
	TEE_Result res = TEE_SUCCESS;

	res = cmac_sw_encrypt(cmac_kat_key, zero, mac);
	if (res)
		goto out;
	if (consttime_memcmp(mac, cmac_kat_l, sizeof(mac))) {
		memcpy(&got, mac, sizeof(got));
		memcpy(&want, cmac_kat_l, sizeof(want));
		EMSG("HUK self-test: FAIL - CMAC subkey L: %08"PRIx32
		     " != %08"PRIx32, got, want);
		res = TEE_ERROR_SECURITY;
		goto out;
	}

	for (i = 0; i < ARRAY_SIZE(cmac_kat_examples); i++) {
		const struct cmac_kat_example *e = &cmac_kat_examples[i];

		res = te200_cmac_prf(cmac_kat_key, cmac_kat_msg, e->len,
				     CMAC_MODE_SWKEY, mac);
		if (res) {
			EMSG("HUK self-test: CMAC KAT (%zu bytes) failed: "
			     "0x%08"PRIx32,
			     e->len, res);
			goto out;
		}
		if (consttime_memcmp(mac, e->mac, sizeof(mac))) {
			memcpy(&got, mac, sizeof(got));
			memcpy(&want, e->mac, sizeof(want));
			EMSG("HUK self-test: FAIL - CMAC KAT %zu bytes: "
			     "%08"PRIx32" != %08"PRIx32,
			     e->len, got, want);
			res = TEE_ERROR_SECURITY;
			goto out;
		}
	}
	IMSG("HUK self-test: CMAC KAT ok (RFC 4493, %zu messages)",
	     ARRAY_SIZE(cmac_kat_examples));

out:
	memzero_explicit(mac, sizeof(mac));
	memzero_explicit(zero, sizeof(zero));

	return res;
}
#endif /* CFG_TE200_HUK_SELFTEST */

/*
 * Boot self-test. Every check has a value that was computed in advance -
 * failing loudly beats deriving keys from a ladder that is not running on the
 * expected root. Errors are reported but do not fail the boot, and nothing
 * downstream consumes this verdict: enforcement lives in the platform boot
 * gate, so the two stay decoupled.
 * With CFG_TE200_HUK_SELFTEST=n the body compiles down to a disabled notice.
 */
static TEE_Result te200_huk_selftest(void)
{
#if defined(CFG_TE200_HUK_SELFTEST)
	const struct te200_ladder_root *kat = NULL;
	uint8_t out[TE200_HUK_BLOCK] = { };
	uint8_t subkey[32] = { };
	uint8_t subkey2[32] = { };
	TEE_Result res = TEE_SUCCESS;

	res = te200_plat_get_ladder_root(&kat);
	if (res || !kat) {
		EMSG("HUK self-test: no ladder root from platform: 0x%08"PRIx32,
		     res);
		return res ? res : TEE_ERROR_BAD_STATE;
	}
	if (!kat->kat_plain || !kat->kat_zero_root) {
		EMSG("HUK self-test: platform supplied no known-answer values");
		return TEE_ERROR_BAD_STATE;
	}

	res = te200_cmac_selftest();
	if (res)
		return res;

	res = te200_init_once();
	if (res) {
		EMSG("HUK self-test: TE200 init failed: 0x%08"PRIx32, res);
		return res;
	}

	res = te200_sca_ecb_root(kat->kat_plain, out);
	if (res) {
		EMSG("HUK self-test: ladder ECB failed: 0x%08"PRIx32, res);
		goto out;
	}

	if (!consttime_memcmp(out, kat->kat_zero_root, sizeof(out))) {
		EMSG("HUK self-test: WARNING (insecure) - ladder root is "
		     "zero; subkeys are reproducible by anyone holding the "
		     "wrapped-key material");
	} else {
		IMSG("HUK self-test: ladder root is non-zero");
	}

	/*
	 * KDF KAT: SP 800-108 + input layout over the same code, keyed in
	 * software so the answer (kdf_kat_subkey, offline-computed) is the
	 * same on every board. The ladder form is covered by the live usage
	 * checks below, which need no per-board vector.
	 */
	res = te200_huk_kdf(cmac_kat_key, CMAC_MODE_SWKEY, HUK_SUBKEY_SSK,
			    NULL, 0, subkey, sizeof(subkey));
	if (res) {
		EMSG("HUK self-test: KDF KAT failed: 0x%08"PRIx32, res);
		goto out;
	}
	if (consttime_memcmp(subkey, kdf_kat_subkey, sizeof(subkey))) {
		EMSG("HUK self-test: FAIL - KDF known answer mismatch");
		res = TEE_ERROR_GENERIC;
		goto out;
	}
	IMSG("HUK self-test: KDF KAT ok (SP 800-108, software key)");

	/* Derivation must run, and usages must not collide. */
	res = te200_huk_kdf_ladder(HUK_SUBKEY_SSK, NULL, 0, subkey,
				   sizeof(subkey));
	if (res)
		goto out;
	res = te200_huk_kdf_ladder(HUK_SUBKEY_RPMB, NULL, 0, subkey2,
				   sizeof(subkey2));
	if (res)
		goto out;
	if (!consttime_memcmp(subkey, subkey2, sizeof(subkey))) {
		EMSG("HUK self-test: FAIL - two usages collide");
		res = TEE_ERROR_GENERIC;
		goto out;
	}
	res = te200_huk_kdf_ladder(HUK_SUBKEY_SSK, NULL, 0, subkey2,
				   sizeof(subkey2));
	if (res || consttime_memcmp(subkey, subkey2, sizeof(subkey))) {
		EMSG("HUK self-test: FAIL - derivation is not deterministic");
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	IMSG("HUK self-test: PASS (CMAC/RFC 4493, ladder + CMAC/SP800-108)");

out:
	memzero_explicit(out, sizeof(out));
	memzero_explicit(subkey, sizeof(subkey));
	memzero_explicit(subkey2, sizeof(subkey2));

	return res;
#else
	IMSG("HUK self-test: disabled (CFG_TE200_HUK_SELFTEST=n)");

	return TEE_SUCCESS;
#endif
}

static TEE_Result te200_huk_selftest_init(void)
{
	te200_huk_selftest();

	return TEE_SUCCESS;
}

/*
 * Runs after te200_probe() (same initcall level, earlier link order); the
 * self-test initializes the engine itself, so the order is not load-bearing.
 */
driver_init_late(te200_huk_selftest_init);
