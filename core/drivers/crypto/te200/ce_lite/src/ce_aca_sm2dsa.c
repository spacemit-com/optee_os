/*
 * Copyright (c) 2020-2021, Arm Technology (China) Co., Ltd.
 * All rights reserved.
 *
 * The content of this file or document is CONFIDENTIAL and PROPRIETARY
 * to Arm Technology (China) Co., Ltd. It is subject to the terms of a
 * License Agreement between Licensee and Arm Technology (China) Co., Ltd
 * restricting among other things, the use, reproduction, distribution
 * and transfer.  Each of the embodiments, including this information and,,
 * any derivative work shall retain this copyright notice.
 */

#include "ce_lite_config.h"
#include "ce_lite_common.h"
#include "ce_lite_bn.h"
#include "ce_lite_ecp.h"
#include "ce_lite_sm2dsa.h"
#include "ce_config.h"
#include "ce_common.h"
#include "ce_aca.h"
#include "ce_aca_internal.h"

#if defined(CE_LITE_SM2DSA)

/*
 * Departures from the bootrom original, all confined to this file:
 *
 * - Errors are TEE_Result / TEE_ERROR_* directly (decision D5), so the
 *   CE_ERROR_INVAL_KEY -> CE_ERROR_VERIFY_SIG remap becomes
 *   TEE_ERROR_BAD_PARAMETERS -> TEE_ERROR_SIGNATURE_INVALID.
 * - ce_sm2dsa_sign() and the context/signature helpers are dropped: signing
 *   stays disabled because this port cannot build it yet, and OP-TEE passes the
 *   raw r||s pair itself rather than parsing DER.
 * - ce_sm2_compute_id_digest() is dropped. OP-TEE's SM2 callers supply
 *   e = SM3(ZA || M) already computed, so ZA never belongs to this driver;
 *   keeping it would also pull a hash-engine dependency into an ACA path.
 */
TEE_Result ce_sm2dsa_verify(const uint8_t *buf,
                            size_t size,
                            const ce_ecp_point_t *Q,
                            const ce_bn_t *r,
                            const ce_bn_t *s)
{
    TEE_Result ret         = TEE_SUCCESS;
    ce_ecp_group_t sm2_grp = {0};
    ce_bn_t e              = {NULL};
    ce_bn_t u1             = {NULL};
    ce_bn_t u2             = {NULL};
    ce_ecp_point_t R       = {{0}};
    int32_t result         = 0;

    if ((NULL == buf) || (0 == size) || (NULL == Q) || (NULL == r) ||
        (NULL == s)) {
        return TEE_ERROR_BAD_PARAMETERS;
    }

    /*
     * SM2-DSA is defined only over its own curve, so the group is loaded
     * here instead of being passed in as it is for ECDSA.
     */
    ret = ce_ecp_group_init(&sm2_grp);
    CHECK_SUCCESS_GOTO(ret, end);
    ret = ce_ecp_group_load(&sm2_grp, CE_ECP_DP_SM2P256V1);
    CHECK_SUCCESS_GOTO(ret, end);

    /* only support verify digest size <= 256 bits. */
    if ((size * 8) > sm2_grp.pbits) {
        ret = TEE_ERROR_BAD_PARAMETERS;
        goto end;
    }

    /* make sure r and s are in range 1..n-1 */
    ret = ce_ecp_check_privkey((const ce_ecp_group_t *)(&sm2_grp), r);
    if (TEE_SUCCESS != ret) {
        if (TEE_ERROR_BAD_PARAMETERS == ret) {
            /* Actually we are checking signature, so change the return value */
            ret = TEE_ERROR_SIGNATURE_INVALID;
        }
        goto end;
    }
    ret = ce_ecp_check_privkey((const ce_ecp_group_t *)(&sm2_grp), s);
    if (TEE_SUCCESS != ret) {
        if (TEE_ERROR_BAD_PARAMETERS == ret) {
            /* Actually we are checking signature, so change the return value */
            ret = TEE_ERROR_SIGNATURE_INVALID;
        }
        goto end;
    }

    /* make sure Q is valid */
    ret = ce_ecp_check_pubkey((const ce_ecp_group_t *)(&sm2_grp), Q);
    CHECK_SUCCESS_GOTO(ret, end);

    ret = ce_ecp_point_init(&R);
    CHECK_SUCCESS_GOTO(ret, end);
    ret = ce_bn_init(&e);
    CHECK_SUCCESS_GOTO(ret, end);
    ret = ce_bn_init(&u1);
    CHECK_SUCCESS_GOTO(ret, end);
    ret = ce_bn_init(&u2);
    CHECK_SUCCESS_GOTO(ret, end);

    /* import digest to e */
    ret = ce_bn_import(&e, buf, size);
    CHECK_SUCCESS_GOTO(ret, end);

    /* t = (r + s) mod n */
    ret = ce_bn_add_mod(&u2, r, s, (const ce_bn_t *)(&(sm2_grp.N)));
    CHECK_SUCCESS_GOTO(ret, end);

    /* compare t with 0 */
    ret = ce_bn_cmp_u32((const ce_bn_t *)(&u2), 0, &result);
    CHECK_SUCCESS_GOTO(ret, end);
    if (result == 0) {
        ret = TEE_ERROR_SIGNATURE_INVALID;
        goto end;
    }

    /* R = s * G + u2 * Q */
    ret = ce_ecp_muladd((const ce_ecp_group_t *)(&sm2_grp),
                        &R,
                        s,
                        (const ce_ecp_point_t *)(&(sm2_grp.G)),
                        (const ce_bn_t *)(&u2),
                        Q);
    CHECK_SUCCESS_GOTO(ret, end);

    /* R == infinity means the signature is invalid (GB/T 32918.2 7.1). */
    {
        bool is_zero = false;

        ret = ce_ecp_is_zero(&R, &is_zero);
        if (ret)
            goto end;
        if (is_zero) {
            ret = TEE_ERROR_SIGNATURE_INVALID;
            goto end;
        }
    }

    /* (R.x + e) mod n*/
    ret = ce_bn_add_mod(&u1,
                        (const ce_bn_t *)(&(R.X)),
                        (const ce_bn_t *)(&e),
                        (const ce_bn_t *)(&(sm2_grp.N)));
    CHECK_SUCCESS_GOTO(ret, end);

    /* check if u1 is equal to r */
    ret =
        ce_bn_cmp_bn_equal((const ce_bn_t *)(&u1), (const ce_bn_t *)r, &result);
    CHECK_SUCCESS_GOTO(ret, end);
    if (0 != result) {
        ret = TEE_ERROR_SIGNATURE_INVALID;
        goto end;
    }

end:
    ce_ecp_group_free(&sm2_grp);
    ce_ecp_point_free(&R);
    ce_bn_free(&e);
    ce_bn_free(&u1);
    ce_bn_free(&u2);
    return ret;
}

#endif /* CE_LITE_SM2DSA */
