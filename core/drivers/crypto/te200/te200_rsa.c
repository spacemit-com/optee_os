// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <drvcrypt.h>
#include <drvcrypt_acipher.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "ce_lite/inc/ce_lite_rsa.h"
#include "te200.h"

/*
 * CE Lite only accepts moduli in [CE_RSA_MIN_KEY_BITS, CE_RSA_MAX_KEY_BITS].
 * OP-TEE allows a TA to create RSA keys from 256 bits upwards, so a modulus
 * outside the hardware range is a static capability gap, not a runtime
 * failure, and is handled by the software primitive. This is the same
 * capability-delegation shape used for unsupported ECC curves; it is never
 * used as a fallback for ACA contention or hardware errors.
 */
static bool te200_rsa_size_supported(size_t n_bits)
{
	return n_bits >= CE_RSA_MIN_KEY_BITS &&
	       n_bits <= CE_RSA_MAX_KEY_BITS;
}

/* Export an OP-TEE bignum into a fixed-width big-endian buffer */
static TEE_Result bignum_to_fixed_bin(struct bignum *bn, size_t len,
				      uint8_t *buf)
{
	size_t bn_len = crypto_bignum_num_bytes(bn);

	if (!bn_len || bn_len > len)
		return TEE_ERROR_BAD_PARAMETERS;

	memset(buf, 0, len - bn_len);
	crypto_bignum_bn2bin(bn, buf + len - bn_len);

	return TEE_SUCCESS;
}

/*
 * drvcrypt callers expect the raw primitive to produce exactly one modulus
 * width of output, but the software primitive strips leading zeroes. Left-pad
 * its result so both paths return the same layout.
 */
static TEE_Result rsa_public_soft(struct rsa_public_key *key,
				  const uint8_t *src, size_t src_len,
				  uint8_t *dst, size_t *dst_len, size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	size_t out_len = n_size;

	if (*dst_len < n_size) {
		*dst_len = n_size;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = sw_crypto_acipher_rsanopad_encrypt(key, src, src_len, dst,
						 &out_len);
	if (res)
		return res;

	if (out_len > n_size)
		return TEE_ERROR_GENERIC;

	if (out_len < n_size) {
		memmove(dst + n_size - out_len, dst, out_len);
		memset(dst, 0, n_size - out_len);
	}

	*dst_len = n_size;

	return TEE_SUCCESS;
}

/*
 * Raw RSA public primitive on the ACA engine: out = in^E mod N, always
 * modulus-width. The ACA owner mutex covers exactly one synchronous
 * operation, from CE context setup to CE context release.
 */
static TEE_Result rsa_public_aca(struct rsa_public_key *key,
				 const uint8_t *src, size_t src_len,
				 uint8_t *dst, size_t *dst_len, size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	ce_rsa_context_t ctx = { };
	uint8_t *n_buf = NULL;
	uint8_t *e_buf = NULL;
	uint8_t *in_buf = NULL;
	uint8_t *out_buf = NULL;
	size_t e_size = crypto_bignum_num_bytes(key->e);
	bool ctx_valid = false;
	bool reopened = false;

	if (!e_size || e_size > n_size)
		return TEE_ERROR_BAD_PARAMETERS;

	if (*dst_len < n_size) {
		*dst_len = n_size;
		return TEE_ERROR_SHORT_BUFFER;
	}

	n_buf = calloc(1, n_size);
	e_buf = calloc(1, e_size);
	in_buf = calloc(1, n_size);
	out_buf = calloc(1, n_size);
	if (!n_buf || !e_buf || !in_buf || !out_buf) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	res = bignum_to_fixed_bin(key->n, n_size, n_buf);
	if (res)
		goto out;
	res = bignum_to_fixed_bin(key->e, e_size, e_buf);
	if (res)
		goto out;

	/* Shorter input is a valid representative; left-pad to modulus width */
	memcpy(in_buf + n_size - src_len, src, src_len);

	res = te200_begin_access(&reopened);
	if (res)
		goto out;

	te200_aca_owner_lock();

	res = ce_rsa_init(&ctx);
	if (res)
		goto out_unlock;
	ctx_valid = true;

	res = ce_rsa_import_raw(&ctx, n_buf, n_size, NULL, 0, NULL, 0, NULL, 0,
				e_buf, e_size);
	if (res)
		goto out_unlock;

	res = ce_rsa_check_pubkey(&ctx);
	if (res)
		goto out_unlock;

	/* Rejects input >= N internally */
	res = ce_rsa_public(&ctx, in_buf, out_buf);

out_unlock:
	if (ctx_valid)
		ce_rsa_free(&ctx);
	te200_aca_owner_unlock();
	te200_end_access();

	if (res)
		goto out;

	memcpy(dst, out_buf, n_size);
	*dst_len = n_size;

out:
	if (in_buf)
		memzero_explicit(in_buf, n_size);
	if (out_buf)
		memzero_explicit(out_buf, n_size);
	free(n_buf);
	free(e_buf);
	free(in_buf);
	free(out_buf);

	return res;
}

static TEE_Result te200_rsa_encrypt(struct drvcrypt_rsa_ed *rsa_data)
{
	struct rsa_public_key *key = NULL;
	size_t n_bits = 0;
	size_t n_size = 0;

	if (!rsa_data || !rsa_data->key.key || !rsa_data->message.data ||
	    !rsa_data->cipher.data)
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * This callback only implements the public primitive, so a private
	 * key here is a caller error rather than a capability gap.
	 */
	if (rsa_data->key.isprivate)
		return TEE_ERROR_BAD_PARAMETERS;

	switch (rsa_data->rsa_id) {
	case DRVCRYPT_RSA_NOPAD:
	case DRVCRYPT_RSASSA_PKCS_V1_5:
	case DRVCRYPT_RSASSA_PSS:
		/*
		 * All three run the same raw public primitive here.
		 * drvcrypt_rsassa_verify() has already produced or will
		 * compare the PKCS#1 v1.5 / PSS encoding.
		 */
		break;
	case DRVCRYPT_RSA_PKCS_V1_5:
	case DRVCRYPT_RSA_OAEP:
		/*
		 * RSAES padding is owned by this callback, not by the
		 * framework, and there is no automatic fallback. Hand the
		 * whole operation to the software primitive, which applies the
		 * padding and runs the exponentiation together.
		 */
		return sw_crypto_acipher_rsaes_encrypt(rsa_data->algo,
						       rsa_data->key.key,
						       rsa_data->label.data,
						       rsa_data->label.length,
						       rsa_data->mgf_algo,
						       rsa_data->message.data,
						       rsa_data->message.length,
						       rsa_data->cipher.data,
						       &rsa_data->cipher.length);
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}

	key = rsa_data->key.key;
	n_bits = crypto_bignum_num_bits(key->n);
	if (!n_bits)
		return TEE_ERROR_BAD_PARAMETERS;
	n_size = ROUNDUP_DIV(n_bits, 8);

	if (!rsa_data->message.length || rsa_data->message.length > n_size)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!te200_rsa_size_supported(n_bits)) {
		CRYPTO_TRACE("RSA %zu bits: software, outside ACA range",
			     n_bits);
		return rsa_public_soft(key, rsa_data->message.data,
				       rsa_data->message.length,
				       rsa_data->cipher.data,
				       &rsa_data->cipher.length, n_size);
	}

	CRYPTO_TRACE("RSA %zu bits: ACA", n_bits);

	return rsa_public_aca(key, rsa_data->message.data,
			      rsa_data->message.length, rsa_data->cipher.data,
			      &rsa_data->cipher.length, n_size);
}

/*
 * RSA private operations stay on the software primitive: ACA private
 * exponentiation needs the RNG task for blinding. This callback is mandatory
 * and the framework performs no automatic fallback, so it must implement the
 * operation rather than report it unsupported.
 */
static TEE_Result te200_rsa_decrypt(struct drvcrypt_rsa_ed *rsa_data)
{
	if (!rsa_data || !rsa_data->key.key || !rsa_data->message.data ||
	    !rsa_data->cipher.data)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!rsa_data->key.isprivate)
		return TEE_ERROR_BAD_PARAMETERS;

	switch (rsa_data->rsa_id) {
	case DRVCRYPT_RSA_NOPAD:
	case DRVCRYPT_RSASSA_PKCS_V1_5:
	case DRVCRYPT_RSASSA_PSS:
		return sw_crypto_acipher_rsanopad_decrypt(rsa_data->key.key,
							 rsa_data->cipher.data,
							 rsa_data->cipher.length,
							 rsa_data->message.data,
							 &rsa_data->message.length);
	case DRVCRYPT_RSA_PKCS_V1_5:
	case DRVCRYPT_RSA_OAEP:
		/* RSAES padding removal is owned by this callback */
		return sw_crypto_acipher_rsaes_decrypt(rsa_data->algo,
						       rsa_data->key.key,
						       rsa_data->label.data,
						       rsa_data->label.length,
						       rsa_data->mgf_algo,
						       rsa_data->cipher.data,
						       rsa_data->cipher.length,
						       rsa_data->message.data,
						       &rsa_data->message.length);
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}
}

static const struct drvcrypt_rsa te200_rsa_ops = {
	.alloc_keypair = sw_crypto_acipher_alloc_rsa_keypair,
	.alloc_publickey = sw_crypto_acipher_alloc_rsa_public_key,
	.free_publickey = sw_crypto_acipher_free_rsa_public_key,
	.free_keypair = sw_crypto_acipher_free_rsa_keypair,
	.gen_keypair = sw_crypto_acipher_gen_rsa_key,
	.encrypt = te200_rsa_encrypt,
	.decrypt = te200_rsa_decrypt,
	.optional = {
		/* OP-TEE owns PKCS#1 v1.5 / PSS / MGF1 encoding */
		.ssa_sign = NULL,
		.ssa_verify = NULL,
	},
};

TEE_Result te200_rsa_register(void)
{
	return drvcrypt_register_rsa(&te200_rsa_ops);
}
