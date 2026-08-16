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

#ifndef __CE_LITE_SM2DSA_H__
#define __CE_LITE_SM2DSA_H__

#include "ce_lite_common.h"
#include "ce_lite_ecp.h"

#ifdef __cplusplus
extern "C" {
#endif

/******************************************************************************/
/*                               SM2DSA APIs */
/******************************************************************************/

/**
 * \brief           This function verifies the SM2 signature of a
 *                  previously-hashed message.
 *
 * \param[in] buf   The hashed content that was signed. This must be a readable
 *                  buffer of length \p size Bytes.
 * \param[in] size  The length of \p buf in Bytes. Currently supported size is:
 *                  0 < size <= 32 in Bytes.
 * \param[in] Q     The public key to use for verification. This must be
 *                  initialized and setup.
 * \param[in] r     The first integer of the signature.
 *                  This must be initialized.
 * \param[in] s     The second integer of the signature.
 *                  This must be initialized.
 * \return          \c TEE_SUCCESS on success.
 * \return          \c TEE_ERROR_BAD_PARAMETERS on detecting bad parameters.
 * \return          \c TEE_ERROR_SIGNATURE_INVALID if signature is invalid.
 * \return          \c TEE_ERROR_OUT_OF_MEMORY on memory allocation failed.
 * \return          \c TEE_ERROR_GENERIC if there is hardware error.
 */
TEE_Result ce_sm2dsa_verify(const uint8_t *buf,
                            size_t size,
                            const ce_ecp_point_t *Q,
                            const ce_bn_t *r,
                            const ce_bn_t *s);

#ifdef __cplusplus
}
#endif

#endif /* __CE_LITE_SM2DSA_H__ */
