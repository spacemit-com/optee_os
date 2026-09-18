// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * TE200 ECDSA verify acceleration via the ACA engine.
 *
 * Only verification of supported curves (P-256, P-521) is accelerated.
 * All other operations — key generation, sign, shared secret, and verify
 * on unsupported curves — are delegated to the LibTomCrypt (LTC) software
 * backend resolved by key type.  This is a static capability split:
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
#if defined(CFG_TE200_ACA_ECDSA)
#include "ce_lite/inc/ce_lite_ecdsa.h"
#endif
#if defined(CFG_TE200_ACA_SM2DSA)
#include "ce_lite/inc/ce_lite_sm2dsa.h"
#endif
#include "te200.h"

/*
 * Registering a CRYPTO_ECC backend takes over the whole slot, and the ECC layer
 * does not fall back to software on TEE_ERROR_NOT_IMPLEMENTED the way the RSA
 * layer does, so every operation ACA does not accelerate must be delegated to
 * keep it working.
 *
 * Delegation must never read key->ops. drvcrypt_asym_alloc_ecc_{keypair,
 * public_key}() overwrite key->ops with the ECC layer's own dispatch table
 * immediately after this backend's allocator returns, and every entry in that
 * table forwards straight back into this backend. Dispatching through key->ops
 * is therefore self-recursion, not delegation: SM2-PKE encrypt looped between
 * ecc_encrypt() and do_encrypt() until the core stopped returning to the REE.
 *
 * The cryptolib's per-key-type ops are resolved by key type instead. LTC keeps
 * a distinct ops object per type, so ECDSA, SM2-DSA and SM2-PKE do not share
 * sign/verify/encrypt implementations and a single saved ECDSA pointer would
 * sign SM2 keys with the wrong algorithm.
 */

/*
 * generate and free have no algorithm to key off, only the curve. In LTC all
 * SM2 key types share _ltc_ecc_generate_keypair and _ltc_ecc_free_public_key,
 * and ECDSA shares its ops with ECDH, so resolving by curve gives the same
 * implementation whichever enabled type is picked.
 */
static const struct crypto_ecc_keypair_ops *keypair_ops_by_curve(uint32_t curve)
{
	const struct crypto_ecc_keypair_ops *ops = NULL;

	if (curve != TEE_ECC_CURVE_SM2)
		return crypto_asym_get_ecc_keypair_ops(TEE_TYPE_ECDSA_KEYPAIR);

	ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_DSA_KEYPAIR);
	if (!ops)
		ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_PKE_KEYPAIR);
	if (!ops)
		ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_KEP_KEYPAIR);

	return ops;
}

static const struct crypto_ecc_public_ops *public_ops_by_curve(uint32_t curve)
{
	const struct crypto_ecc_public_ops *ops = NULL;

	if (curve != TEE_ECC_CURVE_SM2)
		return crypto_asym_get_ecc_public_ops(TEE_TYPE_ECDSA_PUBLIC_KEY);

	ops = crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_DSA_PUBLIC_KEY);
	if (!ops)
		ops = crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_PKE_PUBLIC_KEY);
	if (!ops)
		ops = crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_KEP_PUBLIC_KEY);

	return ops;
}

/* Map a TEE curve ID to the CE Lite group ID; return -1 if unsupported. */
static int tee_curve_to_ce(uint32_t tee_curve)
{
	switch (tee_curve) {
#if defined(CFG_TE200_ACA_CURVE_P192)
	case TEE_ECC_CURVE_NIST_P192:
		return CE_ECP_DP_SECP192R1;
#endif
#if defined(CFG_TE200_ACA_CURVE_P224)
	case TEE_ECC_CURVE_NIST_P224:
		return CE_ECP_DP_SECP224R1;
#endif
#if defined(CFG_TE200_ACA_CURVE_P256)
	case TEE_ECC_CURVE_NIST_P256:
		return CE_ECP_DP_SECP256R1;
#endif
#if defined(CFG_TE200_ACA_CURVE_P384)
	case TEE_ECC_CURVE_NIST_P384:
		return CE_ECP_DP_SECP384R1;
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
/* Key allocation / free — the cryptolib owns the bignums                */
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
	const struct crypto_ecc_public_ops *ops = public_ops_by_curve(key->curve);

	/* The bignums were allocated by the cryptolib, so it must free them. */
	if (ops && ops->free)
		ops->free(key);
}

/* ------------------------------------------------------------------ */
/* Key generation — always software (no private-key hardware path)    */
/* ------------------------------------------------------------------ */

static TEE_Result do_gen_keypair(struct ecc_keypair *key, size_t size_bits)
{
	const struct crypto_ecc_keypair_ops *ops =
		keypair_ops_by_curve(key->curve);

	if (!ops || !ops->generate)
		return TEE_ERROR_NOT_IMPLEMENTED;

	return ops->generate(key, size_bits);
}

/* ------------------------------------------------------------------ */
/* Sign — always delegated to the software backend                    */
/* ------------------------------------------------------------------ */

static TEE_Result do_sign(struct drvcrypt_sign_data *sdata)
{
	struct ecc_keypair *key = sdata->key;
	const struct crypto_ecc_keypair_ops *ops = NULL;

	/*
	 * Delegate explicitly rather than returning NOT_IMPLEMENTED so that
	 * registering TE200 does not silently remove sign capability from TAs.
	 * Resolve by algorithm: SM2-DSA sign (sm2_ltc_dsa_sign) is not the
	 * ECDSA one, so a fixed ECDSA ops pointer would sign SM2-DSA keys with
	 * the ECDSA algorithm and produce signatures no correct SM2 verify
	 * accepts.
	 */
	if (TEE_ALG_GET_MAIN_ALG(sdata->algo) == TEE_MAIN_ALGO_SM2_DSA_SM3)
		ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_DSA_KEYPAIR);
	else
		ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_ECDSA_KEYPAIR);

	if (!ops || !ops->sign)
		return TEE_ERROR_NOT_IMPLEMENTED;

	CRYPTO_TRACE("ECC algo %#" PRIx32 ": software, sign not offloaded",
		     sdata->algo);

	return ops->sign(sdata->algo, key,
			 sdata->message.data, sdata->message.length,
			 sdata->signature.data, &sdata->signature.length);
}

/* ------------------------------------------------------------------ */
/* Shared secret — always software                                     */
/* ------------------------------------------------------------------ */

static TEE_Result do_shared_secret(struct drvcrypt_secret_data *sdata)
{
	struct ecc_keypair *key = sdata->key_priv;
	const struct crypto_ecc_keypair_ops *ops = NULL;

	/*
	 * Only ECDH defines shared_secret in the cryptolib; SM2-KEP is driven
	 * through crypto_acipher_sm2_kep_derive(), which never reaches this
	 * backend.
	 */
	ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_ECDH_KEYPAIR);
	if (!ops || !ops->shared_secret)
		return TEE_ERROR_NOT_IMPLEMENTED;

	CRYPTO_TRACE("ECDH: software, shared secret not offloaded");

	return ops->shared_secret(key,
				  (struct ecc_public_key *)sdata->key_pub,
				  sdata->secret.data, &sdata->secret.length);
}

/*
 * Import an affine public point into a CE Lite point.
 *
 * crypto_bignum_bn2bin() writes the minimal big-endian string with no leading
 * zeros, so a short coordinate must be right-aligned in a fixed-width buffer or
 * ce_bn_import() would read it at the wrong magnitude. Z = 1 selects the affine
 * representation.
 */
static TEE_Result ecp_import_pubkey(ce_ecp_point_t *Q,
				    const struct ecc_public_key *pub,
				    size_t coord_bytes)
{
	size_t x_len = crypto_bignum_num_bytes(pub->x);
	size_t y_len = crypto_bignum_num_bytes(pub->y);
	uint8_t *buf = NULL;
	TEE_Result ret = TEE_SUCCESS;

	if (x_len > coord_bytes || y_len > coord_bytes)
		return TEE_ERROR_BAD_PARAMETERS;

	buf = calloc(1, coord_bytes);
	if (!buf)
		return TEE_ERROR_OUT_OF_MEMORY;

	crypto_bignum_bn2bin(pub->x, buf + coord_bytes - x_len);
	ret = ce_bn_import(&Q->X, buf, coord_bytes);
	if (ret)
		goto out;

	memset(buf, 0, coord_bytes);
	crypto_bignum_bn2bin(pub->y, buf + coord_bytes - y_len);
	ret = ce_bn_import(&Q->Y, buf, coord_bytes);
	if (ret)
		goto out;

	ret = ce_bn_import(&Q->Z, (const uint8_t *)"\x01", 1);
out:
	free(buf);
	return ret;
}

/*
 * SM2-DSA delegation target. Reached for a non-SM2 curve tagged with the
 * SM2-DSA algorithm, or in a build where SM2 is not accelerated at all.
 * The SM2-DSA verify implementation is not the ECDSA one, so it is resolved by
 * its own key type.
 */
static TEE_Result ltc_sm2_dsa_verify(struct drvcrypt_sign_data *sdata)
{
	struct ecc_public_key *pub = sdata->key;
	const struct crypto_ecc_public_ops *ops =
		crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_DSA_PUBLIC_KEY);

	if (!ops || !ops->verify)
		return TEE_ERROR_NOT_IMPLEMENTED;

	CRYPTO_TRACE("SM2-DSA verify: software, curve %#" PRIx32, pub->curve);

	return ops->verify(sdata->algo, pub,
			   sdata->message.data, sdata->message.length,
			   sdata->signature.data, sdata->signature.length);
}

#if defined(CFG_TE200_ACA_SM2DSA)
/* ------------------------------------------------------------------ */
/* SM2-DSA verify — ACA only, on the single SM2 curve                  */
/* ------------------------------------------------------------------ */

/*
 * sdata->message is e = SM3(ZA || M), already computed by the caller: OP-TEE's
 * SM2-DSA layer hashes ZA itself, exactly as the LTC backend expects. ZA is
 * therefore never derived here, so the TA's own ID is honoured and the
 * bootrom's fixed-ID helper is deliberately left out of this driver.
 */
static TEE_Result do_verify_sm2_dsa(struct drvcrypt_sign_data *sdata)
{
	struct ecc_public_key *pub = (struct ecc_public_key *)sdata->key;
	const size_t coord_bytes = 32;
	const uint8_t *sig = sdata->signature.data;
	ce_ecp_point_t Q = { { 0 } };
	ce_bn_t r = { NULL };
	ce_bn_t s = { NULL };
	TEE_Result ret = TEE_SUCCESS;
	bool reopened = false;

	/*
	 * The digest is imported as a plain integer, so an over-long buffer
	 * would silently change the verified value.
	 */
	if (!sdata->message.length || sdata->message.length > coord_bytes)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Signature is raw r || s. */
	if (sdata->signature.length != 2 * coord_bytes)
		return TEE_ERROR_BAD_PARAMETERS;

	ret = ce_ecp_point_init(&Q);
	if (ret)
		return ret;
	ret = ce_bn_init(&r);
	if (ret)
		goto free_Q;
	ret = ce_bn_init(&s);
	if (ret)
		goto free_r;

	ret = ecp_import_pubkey(&Q, pub, coord_bytes);
	if (ret)
		goto out;

	ret = ce_bn_import(&r, sig, coord_bytes);
	if (ret)
		goto out;
	ret = ce_bn_import(&s, sig + coord_bytes, coord_bytes);
	if (ret)
		goto out;

	/*
	 * Wait for the ACA owner lock: a busy engine never diverts SM2 verify
	 * to software. The lock spans one complete synchronous operation.
	 */
	ret = te200_begin_access(&reopened);
	if (ret)
		goto out;
	te200_aca_owner_lock();

	CRYPTO_TRACE("SM2-DSA verify: ACA");

	/* ce_sm2dsa_verify() loads the SM2 group and checks Q itself. */
	ret = ce_sm2dsa_verify(sdata->message.data, sdata->message.length,
			       &Q, &r, &s);

	te200_aca_owner_unlock();
	te200_end_access();
out:
	ce_bn_free(&s);
free_r:
	ce_bn_free(&r);
free_Q:
	ce_ecp_point_free(&Q);
	return ret;
}
#endif /* CFG_TE200_ACA_SM2DSA */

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
	 * SM2-DSA has its own verify equation and its own single curve, which
	 * tee_curve_to_ce() deliberately does not map, so it must be split off
	 * before the ECDSA path below. Only SM2-DSA is accelerated: the SM2
	 * PKE and KEP operations arrive through encrypt/decrypt and
	 * shared_secret, never here.
	 */
	if (TEE_ALG_GET_MAIN_ALG(sdata->algo) == TEE_MAIN_ALGO_SM2_DSA_SM3) {
#if defined(CFG_TE200_ACA_SM2DSA)
		if (pub->curve == TEE_ECC_CURVE_SM2)
			return do_verify_sm2_dsa(sdata);
#endif
		return ltc_sm2_dsa_verify(sdata);
	}

	/*
	 * Unsupported curve: static capability delegation to LTC.
	 * This is never triggered by ACA busy or error.
	 */
	if (ce_curve < 0) {
		const struct crypto_ecc_public_ops *ops =
			crypto_asym_get_ecc_public_ops(
				TEE_TYPE_ECDSA_PUBLIC_KEY);

		if (!ops || !ops->verify)
			return TEE_ERROR_NOT_IMPLEMENTED;

		CRYPTO_TRACE("ECDSA curve %#" PRIx32
			     ": software, unsupported curve", pub->curve);

		return ops->verify(sdata->algo, pub, sdata->message.data,
				   sdata->message.length, sig, sig_len);
	}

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

	ret = ecp_import_pubkey(&Q, pub, coord_bytes);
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

#if defined(CFG_TE200_ACA_ECDSA)
	CRYPTO_TRACE("ECDSA curve %#" PRIx32 ": ACA", pub->curve);

	ret = ce_ecdsa_verify(&grp, sdata->message.data, sdata->message.length,
			      &Q, &r, &s);
#else
	/*
	 * SM2-only build: no ECDSA curve maps, so the delegation above always
	 * returns first and this point is unreachable.
	 */
	ret = TEE_ERROR_NOT_IMPLEMENTED;
#endif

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
/* SM2-PKE encrypt/decrypt — software, delegated to keep it working   */
/* ------------------------------------------------------------------ */

/*
 * ACA accelerates no part of SM2-PKE, but returning an error here would break
 * it outright: the ECC layer routes TEE_ALG_SM2_PKE through whichever backend
 * owns CRYPTO_ECC and does not retry in software. Hand both directions to the
 * SM2-PKE ops, resolved from the cryptolib by key type.
 *
 * The two sides disagree on the 0x04 uncompressed-point indicator, so cdata
 * cannot be forwarded as-is. The ECC layer writes the byte itself and hands a
 * hardware backend the bare coordinate area (dst + 1, one byte shorter),
 * whereas these software ops emit and consume the indicator themselves. Undo
 * that adjustment on the way through, or SM2-PKE fails with a one-byte
 * TEE_ERROR_SHORT_BUFFER.
 */
#if defined(CFG_CRYPTO_SM2_PKE)
/* Registration already refused to proceed unless both ops were resolved. */
static TEE_Result do_encrypt(struct drvcrypt_ecc_ed *cdata)
{
	struct ecc_public_key *pub = cdata->key;
	uint8_t *dst = (uint8_t *)cdata->ciphertext.data - 1;
	size_t dst_len = cdata->ciphertext.length + 1;
	const struct crypto_ecc_public_ops *ops =
		crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_PKE_PUBLIC_KEY);
	TEE_Result res = TEE_SUCCESS;

	if (!ops || !ops->encrypt)
		return TEE_ERROR_NOT_IMPLEMENTED;

	res = ops->encrypt(pub, cdata->plaintext.data, cdata->plaintext.length,
			   dst, &dst_len);

	/* The caller re-adds the indicator byte it reserved. */
	if (!res || res == TEE_ERROR_SHORT_BUFFER)
		cdata->ciphertext.length = dst_len - 1;

	return res;
}

static TEE_Result do_decrypt(struct drvcrypt_ecc_ed *cdata)
{
	struct ecc_keypair *key = cdata->key;
	const uint8_t *src = cdata->ciphertext.data - 1;
	size_t src_len = cdata->ciphertext.length + 1;
	const struct crypto_ecc_keypair_ops *ops =
		crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_PKE_KEYPAIR);

	if (!ops || !ops->decrypt)
		return TEE_ERROR_NOT_IMPLEMENTED;

	return ops->decrypt(key, src, src_len, cdata->plaintext.data,
			    &cdata->plaintext.length);
}
#else
/* No SM2-PKE in the cryptolib, so nothing can reach these through the ECC layer. */
static TEE_Result do_encrypt(struct drvcrypt_ecc_ed *cdata __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}

static TEE_Result do_decrypt(struct drvcrypt_ecc_ed *cdata __unused)
{
	return TEE_ERROR_NOT_IMPLEMENTED;
}
#endif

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
	const struct crypto_ecc_public_ops *ecdsa_pub_ops;
	const struct crypto_ecc_keypair_ops *ecdsa_pair_ops;
	TEE_Result res = TEE_SUCCESS;

	/*
	 * Verify LTC ECDSA ops availability before registration.
	 * If the cryptolib does not provide them (e.g. mbedtls),
	 * skip registration rather than presenting a broken backend.
	 */
	ecdsa_pub_ops = crypto_asym_get_ecc_public_ops(TEE_TYPE_ECDSA_PUBLIC_KEY);
	ecdsa_pair_ops = crypto_asym_get_ecc_keypair_ops(TEE_TYPE_ECDSA_KEYPAIR);

	if (!ecdsa_pub_ops || !ecdsa_pair_ops) {
		EMSG("TE200 ECC: LTC ECDSA ops not available, skipping registration");
		return TEE_SUCCESS;
	}

#if defined(_CFG_CORE_LTC_SM2_DSA)
	/*
	 * Registering takes over SM2-DSA too. The backend delegates sign
	 * and non-SM2 curves to software, so LTC SM2-DSA ops must exist.
	 */
	if (!crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_DSA_PUBLIC_KEY) ||
	    !crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_DSA_KEYPAIR)) {
		EMSG("TE200 ECC: LTC SM2-DSA ops not available, skipping registration");
		return TEE_SUCCESS;
	}
#endif

#if defined(CFG_CRYPTO_SM2_PKE)
	/*
	 * SM2-PKE stays in software but flows through this backend once it owns
	 * the slot, so refuse to register rather than break a working algorithm.
	 */
	if (!crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_PKE_PUBLIC_KEY) ||
	    !crypto_asym_get_ecc_keypair_ops(TEE_TYPE_SM2_PKE_KEYPAIR)) {
		EMSG("TE200 ECC: LTC SM2-PKE ops not available, skipping registration");
		return TEE_SUCCESS;
	}
#endif

	res = drvcrypt_register_ecc(&te200_ecc_ops);
	if (res)
		return res;

	/*
	 * Registration is otherwise silent, so a boot log cannot distinguish a
	 * registered backend from one skipped above. Name the accelerated
	 * curves; everything else is delegated to the cryptolib.
	 */
	IMSG("TE200 ACA ECC register: verify on ACA for%s%s%s%s%s%s, rest in software",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P192) ? " P-192" : "",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P224) ? " P-224" : "",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P256) ? " P-256" : "",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P384) ? " P-384" : "",
	     IS_ENABLED(CFG_TE200_ACA_CURVE_P521) ? " P-521" : "",
	     IS_ENABLED(CFG_TE200_ACA_SM2DSA) ? " SM2" : "");

	return TEE_SUCCESS;
}
