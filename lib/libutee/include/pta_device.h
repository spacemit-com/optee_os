/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2019, Linaro Limited
 */

/*
 * Enumerate the pseudo TAs that have the TA_FLAG_DEVICE_ENUM flag enabled.
 */

#ifndef __PTA_DEVICE_H
#define __PTA_DEVICE_H

#define PTA_DEVICE_UUID { 0x7011a688, 0xddde, 0x4053, \
		{ 0xa5, 0xa9, 0x7b, 0x3c, 0x4d, 0xdf, 0x13, 0xb8 } }

/*
 * Get device UUIDs
 *
 * [out]     memref[0]        Array of device UUIDs
 *
 * Return codes:
 * TEE_SUCCESS - Invoke command success
 * TEE_ERROR_BAD_PARAMETERS - Incorrect input param
 * TEE_ERROR_SHORT_BUFFER - Output buffer size less than required
 */
#define PTA_CMD_GET_DEVICES		0x0 /* before tee-supplicant run */
#define PTA_CMD_GET_DEVICES_SUPP	0x1 /* after tee-supplicant run */
#define PTA_CMD_GET_DEVICES_RPMB	0x2 /* probe for RPMB */

/*
 * Get the RPMB device identity and key state OP-TEE is bound to
 *
 * [out]     memref[0]        struct tee_rpmb_info (16-byte CID, device kind,
 *                            key_verified flag, write counter)
 *
 * Return codes:
 * TEE_SUCCESS - Invoke command success
 * TEE_ERROR_STORAGE_NOT_AVAILABLE - no usable RPMB device
 * TEE_ERROR_NOT_IMPLEMENTED - RPMB support is disabled (CFG_RPMB_FS=n)
 * TEE_ERROR_SHORT_BUFFER - Output buffer size less than required
 * TEE_ERROR_BAD_PARAMETERS - Incorrect input param
 */
#define PTA_CMD_GET_RPMB_INFO		0x3

#endif /* __PTA_DEVICE_H */
