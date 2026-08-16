// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * TE200 ECDSA verify acceleration via the ACA engine.
 *
 * Only verification of supported curves (P-256, P-521) is accelerated.
 * All other operations — key generation, sign, shared secret, and verify
 * on unsupported curves — are delegated to the LibTomCrypt (LTC) software
 * backend saved before registration.  This is a static capability split:
 * the software path is never taken because of ACA contention or error.
 *
 * mbedtls is not supported: it does not implement crypto_asym_get_ecc_*_ops()
 * in this tree.  A missing ops pointer at probe time is treated as a fatal
 * configuration error and ECC acceleration is not registered.
 */

#include <config.h>
#include <crypto/crypto.h>
#include <crypto/crypto_impl.h>
#include <drvcrypt.h>
#include <drvcrypt_acipher.h>
#include <malloc.h>
#include <kernel/panic.h>
#include <string.h>
#include <tee_api_types.h>
#include <trace.h>
#include <utee_defines.h>

#include "ce_lite/inc/ce_lite_ecp.h"
#include "ce_lite/inc/ce_lite_ecdsa.h"
#include "te200.h"

/*
 * LTC ops saved before drvcrypt_register_ecc() overwrites the global slot.
 * Used for software delegation on unsupported curves and for all non-verify
 * operations.  Never NULL after a successful te200_ecc_register().
 */
static const struct crypto_ecc_public_ops  *ltc_pub_ops;
static const struct crypto_ecc_keypair_ops *ltc_pair_ops;

/* Map a TEE curve ID to the CE Lite group ID; return -1 if unsupported. */
static int tee_curve_to_ce(uint32_t tee_curve)
{
	switch (tee_curve) {
#if defined(CFG_TE200_ACA_CURVE_P256)
	case TEE_ECC_CURVE_NIST_P256:
		return CE_ECP_DP_SECP256R1;
#endif
#if defined(CFG_TE200_ACA_CURVE_P521)
	case TEE_ECC_CURVE_NIST_P521:
		return CE_ECP_DP_SECP521R1;
#endif
	default:
		return -1;
	}
}

/* ------------------------------------------------------------------ */
/* Key allocation / free — delegate to LTC so key->ops is set         */
/* ------------------------------------------------------------------ */

static TEE_Result do_alloc_keypair(struct ecc_keypair *key, uint32_t type,
				   size_t size_bits)
{
	return crypto_asym_alloc_ecc_keypair(key, type, size_bits);
}

static TEE_Result do_alloc_publickey(struct ecc_public_key *key, uint32_t type,
				     size_t size_bits)
{
	return crypto_asym_alloc_ecc_public_key(key, type, size_bits);
}

static void do_free_publickey(struct ecc_public_key *key)
{
	ltc_pub_ops->free(key);
}

/* ------------------------------------------------------------------ */
/* Key generation — always software (no private-key hardware path)    */
/* ------------------------------------------------------------------ */

static TEE_Result do_gen_keypair(struct ecc_keypair *key, size_t size_bits)
{
	return ltc_pair_ops->generate(key, size_bits);
}

/* ------------------------------------------------------------------ */
/* Sign — software only until CFG_TE200_ACA_SIGN is enabled           */
/* ------------------------------------------------------------------ */

static TEE_Result do_sign(struct drvcrypt_sign_data *sdata)
{
	/*
	 * Delegate explicitly rather than returning NOT_IMPLEMENTED so that
	 * registering TE200 does not silently remove sign capability from TAs.
	 */
	return ltc_pair_ops->sign(sdata->algo,
				  (struct ecc_keypair *)sdata->key,
				  sdata->message.data, sdata->message.length,
				  sdata->signature.data,
				  &sdata->signature.length);
}

/* ------------------------------------------------------------------ */
/* Shared secret — always software                                     */
/* ------------------------------------------------------------------ */

static TEE_Result do_shared_secret(struct drvcrypt_secret_data *sdata)
{
	return ltc_pair_ops->shared_secret(
		(struct ecc_keypair *)sdata->key_priv,
		(struct ecc_public_key *)sdata->key_pub,
		sdata->secret.data, &sdata->secret.length);
}

/* ------------------------------------------------------------------ */
/* ECDSA verify — ACA for supported curves, LTC for the rest          */
/* ------------------------------------------------------------------ */

static TEE_Result do_verify(struct drvcrypt_sign_data *sdata)
{
	struct ecc_public_key *pub = (struct ecc_public_key *)sdata->key;
	int ce_curve = tee_curve_to_ce(pub->curve);
	size_t coord_bytes = sdata->size_sec;
	const uint8_t *sig = sdata->signature.data;
	size_t sig_len = sdata->signature.length;
	ce_ecp_group_t grp = { 0 };
	ce_ecp_point_t Q = { { 0 } };
	ce_bn_t r = { NULL };
	ce_bn_t s = { NULL };
	TEE_Result ret = TEE_SUCCESS;
	bool reopened = false;

	/*
	 * Unsupported curve: static capability delegation to LTC.
	 * This is never triggered by ACA busy or error.
	 */
	if (ce_curve < 0)
		return ltc_pub_ops->verify(sdata->algo, pub,
					   sdata->message.data,
					   sdata->message.length,
					   sig, sig_len);

	/* Signature is raw r || s, each coord_bytes long. */
	if (sig_len != 2 * coord_bytes)
		return TEE_ERROR_BAD_PARAMETERS;

	ret = ce_ecp_group_init(&grp);
	if (ret)
		return ret;
	ret = ce_ecp_point_init(&Q);
	if (ret)
		goto free_grp;
	ret = ce_bn_init(&r);
	if (ret)
		goto free_Q;
	ret = ce_bn_init(&s);
	if (ret)
		goto free_r;

	ret = ce_ecp_group_load(&grp, (ce_ecp_group_id_t)ce_curve);
	if (ret)
		goto out;

	/*
	 * Import Qx and Qy from OP-TEE bignum to CE Lite BN.
	 * crypto_bignum_bn2bin() writes the minimal big-endian byte string
	 * (no leading zeros), which may be shorter than coord_bytes.
	 * Right-align into a coord_bytes buffer so ce_bn_import sees the
	 * correct width.
	 */
	{
		size_t x_len = crypto_bignum_num_bytes(pub->x);
		size_t y_len = crypto_bignum_num_bytes(pub->y);
		uint8_t *x_buf;
		uint8_t *y_buf;

		if (x_len > coord_bytes || y_len > coord_bytes) {
			ret = TEE_ERROR_BAD_PARAMETERS;
			goto out;
		}

		x_buf = calloc(1, coord_bytes);
		y_buf = calloc(1, coord_bytes);
		if (!x_buf || !y_buf) {
			free(x_buf);
			free(y_buf);
			ret = TEE_ERROR_OUT_OF_MEMORY;
			goto out;
		}

		/* Right-align: write at the end of the fixed-width buffer. */
		crypto_bignum_bn2bin(pub->x, x_buf + coord_bytes - x_len);
		crypto_bignum_bn2bin(pub->y, y_buf + coord_bytes - y_len);

		ret = ce_bn_import(&Q.X, x_buf, coord_bytes);
		if (!ret)
			ret = ce_bn_import(&Q.Y, y_buf, coord_bytes);
		free(x_buf);
		free(y_buf);
		if (ret)
			goto out;
	}

	/* Z = 1: affine representation. */
	ret = ce_bn_import(&Q.Z, (const uint8_t *)"\x01", 1);
	if (ret)
		goto out;

	ret = ce_bn_import(&r, sig, coord_bytes);
	if (ret)
		goto out;

#if defined(CFG_TE200_ACA_FAULT_INJECT)
	/*
	 * Provenance test only. Flip one bit of the signature's s component
	 * before it reaches the engine, so a correct ACA computation must
	 * report SIGNATURE_INVALID. This sits below the unsupported-curve
	 * delegation, so software-delegated curves are unaffected: if any
	 * accelerated-curve verify still succeeds, its result did not come
	 * from this hardware path.
	 */
	{
		static unsigned int inject_count;
		uint8_t *s_bytes = calloc(1, coord_bytes);

		if (!s_bytes) {
			ret = TEE_ERROR_OUT_OF_MEMORY;
			goto out;
		}
		memcpy(s_bytes, sig + coord_bytes, coord_bytes);
		s_bytes[coord_bytes - 1] ^= 0x01;
		IMSG("TE200 ACA fault inject #%u: curve %#"PRIx32", s LSB %#02x -> %#02x",
		     ++inject_count, pub->curve,
		     sig[2 * coord_bytes - 1], s_bytes[coord_bytes - 1]);
		ret = ce_bn_import(&s, s_bytes, coord_bytes);
		free(s_bytes);
	}
#else
	ret = ce_bn_import(&s, sig + coord_bytes, coord_bytes);
#endif
	if (ret)
		goto out;

	/*
	 * Acquire the ACA owner lock for the duration of this verify.
	 * The lock covers one complete synchronous ACA operation and is not
	 * held across OP-TEE API calls or the key's lifetime.
	 */
	ret = te200_begin_access(&reopened);
	if (ret)
		goto out;
	te200_aca_owner_lock();

	ret = ce_ecp_check_pubkey(&grp, &Q);
	if (ret) {
		ret = TEE_ERROR_BAD_PARAMETERS;
		goto unlock;
	}

	ret = ce_ecdsa_verify(&grp, sdata->message.data, sdata->message.length,
			      &Q, &r, &s);

unlock:
	te200_aca_owner_unlock();
	te200_end_access();
out:
	ce_bn_free(&s);
free_r:
	ce_bn_free(&r);
free_Q:
	ce_ecp_point_free(&Q);
free_grp:
	ce_ecp_group_free(&grp);
	return ret;
}

/* ------------------------------------------------------------------ */
/* SM2 encrypt/decrypt — not supported, return gracefully             */
/* ------------------------------------------------------------------ */

static TEE_Result do_encrypt(struct drvcrypt_ecc_ed *cdata __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

static TEE_Result do_decrypt(struct drvcrypt_ecc_ed *cdata __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

/* ------------------------------------------------------------------ */
/* Registration                                                        */
/* ------------------------------------------------------------------ */

static struct drvcrypt_ecc te200_ecc_ops = {
	.alloc_keypair    = do_alloc_keypair,
	.alloc_publickey  = do_alloc_publickey,
	.free_publickey   = do_free_publickey,
	.gen_keypair      = do_gen_keypair,
	.sign             = do_sign,
	.verify           = do_verify,
	.shared_secret    = do_shared_secret,
	.encrypt          = do_encrypt,
	.decrypt          = do_decrypt,
};

TEE_Result te200_ecc_register(void)
{
	TEE_Result res = TEE_SUCCESS;

	/*
	 * Save LTC ops before registration.  If the cryptolib does not
	 * provide them (e.g. mbedtls), skip registration rather than
	 * presenting a broken backend.
	 */
	ltc_pub_ops  = crypto_asym_get_ecc_public_ops(TEE_TYPE_ECDSA_PUBLIC_KEY);
	ltc_pair_ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_ECDSA_KEYPAIR);

	if (!ltc_pub_ops || !ltc_pair_ops) {
		EMSG("TE200 ECC: LTC ECC ops not available, skipping registration");
		return TEE_SUCCESS;
	}

	res = drvcrypt_register_ecc(&te200_ecc_ops);
	if (res)
		return res;

	/*
	 * Registration is otherwise silent, so a boot log cannot distinguish a
	 * registered backend from one skipped above. Name the accelerated
	 * curves; everything else stays on the saved software ops.
	 */
	IMSG("TE200 ACA ECC register: verify on ACA for%s%s, rest in software",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P256) ? " P-256" : "",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P521) ? " P-521" : "");

	return TEE_SUCCESS;
}
