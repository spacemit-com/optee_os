// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <drvcrypt.h>
#include <drvcrypt_acipher.h>
#include <mbedtls/bignum.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <string_ext.h>
#include <tee/tee_cryp_utl.h>
#include <tee_api_types.h>
#include <trace.h>
#include <util.h>

#include "ce_lite/inc/ce_lite_rsa.h"
#include "ce_lite/src/ce_aca_internal.h"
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
	/*
	 * ce_rsa_check_pubkey() demands 8 * ctx->len == bitlen(N), so a
	 * modulus that is not a whole number of bytes can never be described
	 * to CE Lite and must stay on the software primitive.
	 */
	return !(n_bits % 8) && n_bits >= CE_RSA_MIN_KEY_BITS &&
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

/*
 * RNG for ce_rsa_private(). CE Lite takes randomness from the caller, so the
 * software RNG serves it; the contract is 0 on success, non-zero on failure.
 */
static int32_t aca_rng_cb(void *unused __unused, uint8_t *buf, size_t len)
{
	return crypto_rng_read(buf, len) == TEE_SUCCESS ? 0 : -1;
}

/*
 * m = c^d mod n on ACA. This carries the dominant RSA cost: d is modulus-wide
 * where e is typically 17 bits. Output is always modulus width; callers that
 * need the stripped plaintext length trim it themselves.
 */
static TEE_Result rsa_private_aca(struct rsa_keypair *key, const uint8_t *src,
				  size_t src_len, uint8_t *dst,
				  size_t *dst_len, size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	ce_rsa_context_t ctx = { };
	uint8_t *n_buf = NULL;
	uint8_t *d_buf = NULL;
	uint8_t *e_buf = NULL;
	uint8_t *in_buf = NULL;
	uint8_t *out_buf = NULL;
	size_t d_size = crypto_bignum_num_bytes(key->d);
	size_t e_size = crypto_bignum_num_bytes(key->e);
	bool ctx_valid = false;
	bool reopened = false;

	if (!d_size || d_size > n_size || !e_size || e_size > n_size)
		return TEE_ERROR_BAD_PARAMETERS;

	if (src_len > n_size)
		return TEE_ERROR_BAD_PARAMETERS;

	if (*dst_len < n_size) {
		*dst_len = n_size;
		return TEE_ERROR_SHORT_BUFFER;
	}

	n_buf = calloc(1, n_size);
	d_buf = calloc(1, n_size);
	e_buf = calloc(1, e_size);
	in_buf = calloc(1, n_size);
	out_buf = calloc(1, n_size);
	if (!n_buf || !d_buf || !e_buf || !in_buf || !out_buf) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	res = bignum_to_fixed_bin(key->n, n_size, n_buf);
	if (res)
		goto out;
	res = bignum_to_fixed_bin(key->d, d_size, d_buf);
	if (res)
		goto out;
	res = bignum_to_fixed_bin(key->e, e_size, e_buf);
	if (res)
		goto out;

	memcpy(in_buf + n_size - src_len, src, src_len);

	res = te200_begin_access(&reopened);
	if (res)
		goto out;

	te200_aca_owner_lock();

	res = ce_rsa_init(&ctx);
	if (res)
		goto out_unlock;
	ctx_valid = true;

	/* P/Q stay NULL: ce_rsa_private() exponentiates with d, not CRT */
	res = ce_rsa_import_raw(&ctx, n_buf, n_size, NULL, 0, NULL, 0,
				d_buf, d_size, e_buf, e_size);
	if (res)
		goto out_unlock;

	res = ce_rsa_check_privkey(&ctx);
	if (res)
		goto out_unlock;

	res = ce_rsa_private(&ctx, aca_rng_cb, NULL, in_buf, out_buf);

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
	if (d_buf)
		memzero_explicit(d_buf, n_size);
	if (in_buf)
		memzero_explicit(in_buf, n_size);
	if (out_buf)
		memzero_explicit(out_buf, n_size);
	free(n_buf);
	free(d_buf);
	free(e_buf);
	free(in_buf);
	free(out_buf);

	return res;
}

/* ---- RSA private CRT -------------------------------------------------- */

/*
 * True when the keypair carries the full CRT parameter set (p, q, dp, dq,
 * qInv). TA-imported private keys supply these through TEE_ATTR_RSA_PRIME1 /
 * PRIME2 / EXPONENT1 / EXPONENT2 / COEFFICIENT; keys loaded with only N/D
 * leave them NULL and take the full-width D path instead.
 */
static bool rsa_keypair_has_crt(const struct rsa_keypair *key)
{
	return key->p && key->q && key->dp && key->dq && key->qp &&
	       crypto_bignum_num_bits(key->p) &&
	       crypto_bignum_num_bits(key->q) &&
	       crypto_bignum_num_bits(key->dp) &&
	       crypto_bignum_num_bits(key->dq) &&
	       crypto_bignum_num_bits(key->qp);
}

/* Import an OP-TEE bignum into a CE bn. The byte length is the bignum's
 * minimal width; the engine widens operands to the modulus block count. */
static TEE_Result bignum_to_ce_bn(struct bignum *src, ce_bn_t *bn)
{
	size_t len = crypto_bignum_num_bytes(src);
	uint8_t *buf = NULL;
	TEE_Result res;

	if (!len) {
		const uint8_t zero = 0;

		/* c mod p/q may be zero even for a valid RSA representative. */
		res = ce_bn_init(bn);
		if (!res)
			res = ce_bn_import(bn, &zero, sizeof(zero));
		return res;
	}

	buf = malloc(len);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	crypto_bignum_bn2bin(src, buf);

	res = ce_bn_init(bn);
	if (!res)
		res = ce_bn_import(bn, buf, len);

	memzero_explicit(buf, len);
	free(buf);
	return res;
}

/* Import a big-endian byte string at a fixed width so it shares the
 * modulus' block count (cmp_bn_equal XORs fixed-width blocks). */
static TEE_Result bin_to_ce_bn_fixed(const uint8_t *src, size_t src_len,
				     size_t width, ce_bn_t *bn)
{
	uint8_t *buf = NULL;
	TEE_Result res;

	buf = calloc(1, width);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	memcpy(buf + width - src_len, src, src_len);

	res = ce_bn_init(bn);
	if (!res)
		res = ce_bn_import(bn, buf, width);

	memzero_explicit(buf, width);
	free(buf);
	return res;
}

/*
 * RSA private operation via the Chinese Remainder Theorem, run on the ACA BN
 * engine except for the two base reductions (c mod p, c mod q).
 *
 * The engine's MODRED/MODEXP/MODMUL all reject an operand whose bit length
 * exceeds the modulus (ce_aca.c checks bitlen(operand) <= bitlen(modulus)),
 * so a full-width c cannot be reduced against a half-width p or q. Those two
 * reductions are the only software step and are also the cheapest.
 *
 * Garner recombination, all on the engine:
 *   m1 = c^dp mod p          (MODEXP)
 *   m2 = c^dq mod q          (MODEXP)
 *   h  = (m1 - m2)*qInv mod p   (MODSUB + MODMUL)
 *   m  = m2 + h*q mod n      (MODMUL + MODADD)
 * The anti-glitch re-verification C = m^e mod n and the C == c comparison
 * mirror ce_rsa_private(); CRT is more fault-sensitive than the full-width
 * exponentiation it replaces, so this check is the defence, not optional.
 */
static TEE_Result rsa_private_crt_aca(struct rsa_keypair *key,
				      const uint8_t *src, size_t src_len,
				      uint8_t *dst, size_t *dst_len,
				      size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	bool reopened = false;
	int32_t cmp = 0;
	struct bignum *c = NULL;
	struct bignum *cp = NULL;
	struct bignum *cq = NULL;
	ce_bn_t bn_c = { 0 };
	ce_bn_t bn_cp = { 0 };
	ce_bn_t bn_cq = { 0 };
	ce_bn_t bn_p = { 0 };
	ce_bn_t bn_q = { 0 };
	ce_bn_t bn_n = { 0 };
	ce_bn_t bn_e = { 0 };
	ce_bn_t bn_dp = { 0 };
	ce_bn_t bn_dq = { 0 };
	ce_bn_t bn_qp = { 0 };
	ce_bn_t bn_m1 = { 0 };
	ce_bn_t bn_m2 = { 0 };
	ce_bn_t bn_t = { 0 };
	ce_bn_t bn_h = { 0 };
	ce_bn_t bn_hq = { 0 };
	ce_bn_t bn_m = { 0 };
	ce_bn_t bn_C = { 0 };

	if (src_len > n_size)
		return TEE_ERROR_BAD_PARAMETERS;
	if (*dst_len < n_size) {
		*dst_len = n_size;
		return TEE_ERROR_SHORT_BUFFER;
	}

	/* c mod p / c mod q: the one software step (engine bit-width limit). */
	c = crypto_bignum_allocate(n_size * 8);
	cp = crypto_bignum_allocate(crypto_bignum_num_bits(key->p));
	cq = crypto_bignum_allocate(crypto_bignum_num_bits(key->q));
	if (!c || !cp || !cq) {
		res = TEE_ERROR_OUT_OF_MEMORY;
		goto out;
	}

	res = crypto_bignum_bin2bn(src, src_len, c);
	if (res)
		goto out;

	/* The raw primitive only accepts a representative below N. */
	if (crypto_bignum_compare(c, key->n) >= 0) {
		res = TEE_ERROR_BAD_PARAMETERS;
		goto out;
	}

	if (mbedtls_mpi_mod_mpi((mbedtls_mpi *)cp, (mbedtls_mpi *)c,
				(mbedtls_mpi *)key->p) ||
	    mbedtls_mpi_mod_mpi((mbedtls_mpi *)cq, (mbedtls_mpi *)c,
				(mbedtls_mpi *)key->q)) {
		res = TEE_ERROR_GENERIC;
		goto out;
	}

	/* Stage every operand into the CE bn domain before taking the lock. */
	res = bignum_to_ce_bn(key->p, &bn_p);
	if (!res)
		res = bignum_to_ce_bn(key->q, &bn_q);
	if (!res)
		res = bignum_to_ce_bn(key->n, &bn_n);
	if (!res)
		res = bignum_to_ce_bn(key->e, &bn_e);
	if (!res)
		res = bignum_to_ce_bn(key->dp, &bn_dp);
	if (!res)
		res = bignum_to_ce_bn(key->dq, &bn_dq);
	if (!res)
		res = bignum_to_ce_bn(key->qp, &bn_qp);
	if (!res)
		res = bignum_to_ce_bn(cp, &bn_cp);
	if (!res)
		res = bignum_to_ce_bn(cq, &bn_cq);
	if (!res)
		res = bin_to_ce_bn_fixed(src, src_len, n_size, &bn_c);
	if (res)
		goto out;

	/* Output operands need a valid context before the engine writes them. */
	res = ce_bn_init(&bn_m1);
	if (!res)
		res = ce_bn_init(&bn_m2);
	if (!res)
		res = ce_bn_init(&bn_t);
	if (!res)
		res = ce_bn_init(&bn_h);
	if (!res)
		res = ce_bn_init(&bn_hq);
	if (!res)
		res = ce_bn_init(&bn_m);
	if (!res)
		res = ce_bn_init(&bn_C);
	if (res)
		goto out;

	res = te200_begin_access(&reopened);
	if (res)
		goto out;

	te200_aca_owner_lock();

	/* Two half-width modular exponentiations. */
	res = ce_bn_exp_mod(&bn_m1, &bn_cp, &bn_dp, &bn_p);
	if (!res)
		res = ce_bn_exp_mod(&bn_m2, &bn_cq, &bn_dq, &bn_q);
	/* Garner recombination on the engine. */
	if (!res)
		res = ce_bn_sub_mod(&bn_t, &bn_m1, &bn_m2, &bn_p);
	if (!res)
		res = ce_bn_mul_mod(&bn_h, &bn_qp, &bn_t, &bn_p);
	if (!res)
		res = ce_bn_mul_mod(&bn_hq, &bn_h, &bn_q, &bn_n);
	if (!res)
		res = ce_bn_add_mod(&bn_m, &bn_m2, &bn_hq, &bn_n);
	/* Anti-glitch re-verification: C = m^e mod n must equal c. */
	if (!res)
		res = ce_bn_exp_mod(&bn_C, &bn_m, &bn_e, &bn_n);
	if (!res)
		res = ce_bn_cmp_bn_equal(&bn_C, &bn_c, &cmp);
	if (!res && cmp != 0)
		res = TEE_ERROR_SIGNATURE_INVALID;

	te200_aca_owner_unlock();
	te200_end_access();

	if (res)
		goto out;

	res = ce_bn_export(&bn_m, dst, n_size);
	if (res)
		goto out;
	*dst_len = n_size;

out:
	if (c)
		crypto_bignum_clear(c);
	if (cp)
		crypto_bignum_clear(cp);
	if (cq)
		crypto_bignum_clear(cq);
	crypto_bignum_free(&c);
	crypto_bignum_free(&cp);
	crypto_bignum_free(&cq);

	ce_bn_free(&bn_c);
	ce_bn_free(&bn_cp);
	ce_bn_free(&bn_cq);
	ce_bn_free(&bn_p);
	ce_bn_free(&bn_q);
	ce_bn_free(&bn_n);
	ce_bn_free(&bn_e);
	ce_bn_free(&bn_dp);
	ce_bn_free(&bn_dq);
	ce_bn_free(&bn_qp);
	ce_bn_free(&bn_m1);
	ce_bn_free(&bn_m2);
	ce_bn_free(&bn_t);
	ce_bn_free(&bn_h);
	ce_bn_free(&bn_hq);
	ce_bn_free(&bn_m);
	ce_bn_free(&bn_C);

	return res;
}

/*
 * EME-PKCS1-v1_5 encoding (RFC 8017 7.2.1):
 *   EM = 0x00 || 0x02 || PS || 0x00 || M
 * PS is at least 8 non-zero random bytes, so M is bounded by n_size - 11.
 */
static TEE_Result rsaes_v15_encode(const uint8_t *msg, size_t msg_len,
				   uint8_t *em, size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	size_t ps_len = 0;
	size_t i = 0;

	if (n_size < 11 || msg_len > n_size - 11)
		return TEE_ERROR_BAD_PARAMETERS;

	ps_len = n_size - msg_len - 3;

	em[0] = 0x00;
	em[1] = 0x02;

	res = crypto_rng_read(em + 2, ps_len);
	if (res)
		return res;

	/* PS must not contain a zero byte, it terminates the padding */
	for (i = 2; i < 2 + ps_len; i++) {
		while (!em[i]) {
			res = crypto_rng_read(&em[i], 1);
			if (res)
				return res;
		}
	}

	em[2 + ps_len] = 0x00;
	memcpy(em + 3 + ps_len, msg, msg_len);

	return TEE_SUCCESS;
}

/*
 * EME-OAEP encoding (RFC 8017 7.1.1) using the MGF1 the framework supplies:
 *   DB = lHash || PS || 0x01 || M, maskedDB = DB ^ MGF(seed)
 *   EM = 0x00 || maskedSeed || maskedDB
 */
static TEE_Result rsaes_oaep_encode(struct drvcrypt_rsa_ed *rsa_data,
				    uint8_t *em, size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	struct drvcrypt_rsa_mgf mgf_data = { };
	size_t h_len = rsa_data->digest_size;
	size_t msg_len = rsa_data->message.length;
	uint8_t *seed = em + 1;
	uint8_t *db = em + 1 + h_len;
	size_t db_len = 0;
	uint8_t *mask = NULL;
	size_t i = 0;

	if (!h_len || n_size < 2 * h_len + 2 ||
	    msg_len > n_size - 2 * h_len - 2)
		return TEE_ERROR_BAD_PARAMETERS;

	db_len = n_size - h_len - 1;

	mask = calloc(1, db_len > h_len ? db_len : h_len);
	if (!mask)
		return TEE_ERROR_OUT_OF_MEMORY;

	em[0] = 0x00;

	/* DB = lHash || 0x00.. || 0x01 || M */
	res = tee_hash_createdigest(rsa_data->hash_algo, rsa_data->label.data,
				    rsa_data->label.length, db, h_len);
	if (res)
		goto out;

	memset(db + h_len, 0, db_len - h_len - msg_len - 1);
	db[db_len - msg_len - 1] = 0x01;
	memcpy(db + db_len - msg_len, rsa_data->message.data, msg_len);

	res = crypto_rng_read(seed, h_len);
	if (res)
		goto out;

	/* maskedDB = DB ^ MGF(seed, db_len) */
	mgf_data.hash_algo = rsa_data->mgf_algo;
	mgf_data.digest_size = rsa_data->mgf_size;
	mgf_data.seed.data = seed;
	mgf_data.seed.length = h_len;
	mgf_data.mask.data = mask;
	mgf_data.mask.length = db_len;

	res = rsa_data->mgf(&mgf_data);
	if (res)
		goto out;

	for (i = 0; i < db_len; i++)
		db[i] ^= mask[i];

	/* maskedSeed = seed ^ MGF(maskedDB, h_len) */
	mgf_data.seed.data = db;
	mgf_data.seed.length = db_len;
	mgf_data.mask.data = mask;
	mgf_data.mask.length = h_len;

	res = rsa_data->mgf(&mgf_data);
	if (res)
		goto out;

	for (i = 0; i < h_len; i++)
		seed[i] ^= mask[i];

out:
	free(mask);

	return res;
}

static TEE_Result te200_rsa_encrypt(struct drvcrypt_rsa_ed *rsa_data)
{
	struct rsa_public_key *key = NULL;
	size_t n_bits = 0;
	size_t n_size = 0;
	bool encode = false;
	uint8_t *em = NULL;
	TEE_Result res = TEE_SUCCESS;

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
		 * framework. Build the encoded message here so the
		 * exponentiation itself can still run on ACA.
		 */
		encode = true;
		break;
	default:
		return TEE_ERROR_NOT_SUPPORTED;
	}

	key = rsa_data->key.key;
	n_bits = crypto_bignum_num_bits(key->n);
	if (!n_bits)
		return TEE_ERROR_BAD_PARAMETERS;
	n_size = ROUNDUP_DIV(n_bits, 8);

	/*
	 * RSAES bounds the message by the padding overhead, checked by the
	 * encoder. The raw primitive only needs a representative below N.
	 */
	if (!encode &&
	    (!rsa_data->message.length || rsa_data->message.length > n_size))
		return TEE_ERROR_BAD_PARAMETERS;

	if (encode) {
		em = calloc(1, n_size);
		if (!em)
			return TEE_ERROR_OUT_OF_MEMORY;

		if (rsa_data->rsa_id == DRVCRYPT_RSA_OAEP)
			res = rsaes_oaep_encode(rsa_data, em, n_size);
		else
			res = rsaes_v15_encode(rsa_data->message.data,
					       rsa_data->message.length, em,
					       n_size);
		if (res)
			goto out;
	}

	if (!te200_rsa_size_supported(n_bits)) {
		CRYPTO_TRACE("RSA %zu bits: software, unsupported modulus",
			     n_bits);
		res = rsa_public_soft(key, encode ? em : rsa_data->message.data,
				      encode ? n_size :
					       rsa_data->message.length,
				      rsa_data->cipher.data,
				      &rsa_data->cipher.length, n_size);
		goto out;
	}

	CRYPTO_TRACE("RSA %zu bits: ACA", n_bits);

	res = rsa_public_aca(key, encode ? em : rsa_data->message.data,
			     encode ? n_size : rsa_data->message.length,
			     rsa_data->cipher.data, &rsa_data->cipher.length,
			     n_size);

out:
	free(em);

	return res;
}

/*
 * Counterpart of rsa_public_soft() for the private primitive: rsadorep()
 * strips leading zeroes, but drvcrypt_rsassa_sign() adopts the length this
 * callback reports as the signature length, which must be one modulus width.
 */
static TEE_Result rsa_private_soft(struct rsa_keypair *key,
				   const uint8_t *src, size_t src_len,
				   uint8_t *dst, size_t *dst_len,
				   size_t n_size)
{
	TEE_Result res = TEE_SUCCESS;
	size_t out_len = n_size;

	if (*dst_len < n_size) {
		*dst_len = n_size;
		return TEE_ERROR_SHORT_BUFFER;
	}

	res = sw_crypto_acipher_rsanopad_decrypt(key, src, src_len, dst,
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
 * Private exponentiation, the dominant cost of RSA. NOPAD and RSASSA run the
 * raw primitive on ACA; RSAES keeps its padding removal in software. This
 * callback is mandatory and the framework performs no automatic fallback, so it
 * must implement the operation rather than report it unsupported.
 */
static TEE_Result te200_rsa_decrypt(struct drvcrypt_rsa_ed *rsa_data)
{
	TEE_Result res = TEE_SUCCESS;
	struct rsa_keypair *key = NULL;
	size_t n_bits = 0;
	size_t n_size = 0;

	if (!rsa_data || !rsa_data->key.key || !rsa_data->message.data ||
	    !rsa_data->cipher.data)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!rsa_data->key.isprivate)
		return TEE_ERROR_BAD_PARAMETERS;

	key = rsa_data->key.key;
	n_bits = crypto_bignum_num_bits(key->n);
	if (!n_bits)
		return TEE_ERROR_BAD_PARAMETERS;
	n_size = ROUNDUP_DIV(n_bits, 8);

	switch (rsa_data->rsa_id) {
	case DRVCRYPT_RSA_NOPAD:
	case DRVCRYPT_RSASSA_PKCS_V1_5:
	case DRVCRYPT_RSASSA_PSS:
		break;
	case DRVCRYPT_RSA_PKCS_V1_5:
	case DRVCRYPT_RSA_OAEP:
		/*
		 * Not offloaded, as in se050 and versal. libtomcrypt's
		 * rsa_decrypt_key_ex() fuses the exponentiation with padding
		 * removal, so reaching ACA here would mean reimplementing
		 * pkcs_1_v1_5_decode() and pkcs_1_oaep_decode() locally. The
		 * encrypt and sign directions are offloaded because drvcrypt
		 * already splits encoding from exponentiation there.
		 */
		CRYPTO_TRACE("RSA %zu bits: software, RSAES decrypt", n_bits);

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

	if (!te200_rsa_size_supported(n_bits)) {
		CRYPTO_TRACE("RSA %zu bits: software, unsupported modulus",
			     n_bits);

		if (rsa_data->rsa_id == DRVCRYPT_RSA_NOPAD)
			return sw_crypto_acipher_rsanopad_decrypt(key,
							 rsa_data->cipher.data,
							 rsa_data->cipher.length,
							 rsa_data->message.data,
							 &rsa_data->message.length);

		return rsa_private_soft(key, rsa_data->cipher.data,
					rsa_data->cipher.length,
					rsa_data->message.data,
					&rsa_data->message.length, n_size);
	}

	if (rsa_keypair_has_crt(key)) {
		CRYPTO_TRACE("RSA %zu bits: ACA CRT", n_bits);
		res = rsa_private_crt_aca(key, rsa_data->cipher.data,
					  rsa_data->cipher.length,
					  rsa_data->message.data,
					  &rsa_data->message.length, n_size);
	} else {
		CRYPTO_TRACE("RSA %zu bits: ACA", n_bits);
		res = rsa_private_aca(key, rsa_data->cipher.data,
				      rsa_data->cipher.length,
				      rsa_data->message.data,
				      &rsa_data->message.length, n_size);
	}
	if (res)
		return res;

	/*
	 * crypto_acipher_rsanopad_decrypt() reports this length to the TA as
	 * the plaintext size, so NOPAD must strip the leading zeroes the
	 * hardware emits. RSASSA keeps the full modulus width because
	 * rsassa.c:225 reads it as the signature length.
	 */
	if (rsa_data->rsa_id == DRVCRYPT_RSA_NOPAD) {
		uint8_t *m = rsa_data->message.data;
		size_t skip = 0;

		while (skip < n_size - 1 && !m[skip])
			skip++;

		rsa_data->message.length = n_size - skip;
		memmove(m, m + skip, rsa_data->message.length);
	}

	return TEE_SUCCESS;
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
	TEE_Result res = drvcrypt_register_rsa(&te200_rsa_ops);

	if (res)
		return res;

	IMSG("TE200 ACA RSA register: public and private %u-%u bits on ACA",
	     CE_RSA_MIN_KEY_BITS, CE_RSA_MAX_KEY_BITS);

	return TEE_SUCCESS;
}
