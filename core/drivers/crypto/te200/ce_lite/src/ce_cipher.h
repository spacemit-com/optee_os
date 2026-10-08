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
#ifndef CE_CIPHER_H
#define CE_CIPHER_H

#include "ce_lite_config.h"
#include "ce_lite_common.h"
#include "ce_lite_cipher.h"
#include "ce_config.h"
#include "ce_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CE_ALG_GET_MAIN_ALG(algo)	((algo) & 0xFFU)
#define CE_ALG_GET_CHAIN_MODE(algo)	(((algo) >> 8) & 0xFU)

#define CE_CHAIN_MODE_ECB_NOPAD		(0x00U)
#define CE_CHAIN_MODE_CBC_NOPAD		(0x01U)
#define CE_CHAIN_MODE_CTR		(0x02U)

/*
 * SCA registers
 */
#define SCA_QUE_REG_OFS			(SCA_OFS + 0x00U)
#define SCA_CTL_REG_OFS			(SCA_OFS + 0x04U)
#define SCA_STAT_REG_OFS		(SCA_OFS + 0x08U)
#define SCA_INTR_STAT_REG_OFS		(SCA_OFS + 0x0CU)

#define SCA_CTL_RUN			(0x01U)
#define SCA_CLK_EN			(0x01U << \
					 TOP_CTL_CLOCK_CTL_SCA_CLK_EN_SHIFT)
#define SCA_RESET			(0x01U << \
					 TOP_CTL_RESET_CTL_SCA_SRESET_SHIFT)

#define SCA_INIT			(0x80U << 24)
#define SCA_PROC			(0x40U << 24)
#define SCA_FINISH			(0x20U << 24)

#define SCA_ENG_WAIT_COMM		(0x01U)
#define SCA_ENG_STATE			(0x03U)

#define SCA_QUE_AVAIL_SLOTS_OFS		(0x02U)
#define SCA_QUEUE_DEPTH			(0x02U)

#define SCA_AES_ALG			(0x00U << 19)
#define SCA_SM4_ALG			(0x01U << 19)

#define SCA_ECB_MODE			(0x00U << 4)
#define SCA_CTR_MODE			(0x01U << 4)
#define SCA_CBC_MODE			(0x02U << 4)

#define SCA_KEY_128			(0x00U << 20)
#define SCA_KEY_256			(0x02U << 20)

#define SCA_EXT_KEY			(0x02U << 22)

#define SCA_KEY_ADDR_FORMAT		(0x01U << 18)
#define SCA_IV_ADDR_FORMAT		(0x01U << 14)

#define SCA_LOADIV			(0x01U << 15)

#define SCA_ENCRYPTION			(0x01U << 5)
#define SCA_DECRYPTION			(0x00U << 5)

/* Interrupt status bits that are normal completion notifications */
#define SCA_INTR_STAT_BENIGN		(0x11U)

#define CIPHER_KEY_READY_FLAG		(0x01U)
#define CIPHER_IV_READY_FLAG		(0x02U)
#define CIPHER_OP_READY_FLAG		(0x04U)

/*
 * Transaction state. A context is IDLE outside a transaction, RUNNING between
 * a successful start and its finish, and INVALID once hardware recovery could
 * not be proven.
 */
enum {
	CIPHER_STATE_IDLE = 0,
	CIPHER_STATE_RUNNING = 1,
	CIPHER_STATE_INVALID = 2,
};

typedef struct cipher_user_key {
	uint8_t key[CE_MAX_SCA_KEY_SIZE];
	uint32_t keybits;
} cipher_user_key_t;

typedef struct ce_sca_crypt {
	uint32_t flags;
	uint32_t state;
	ce_algo_t alg;
	uint32_t blksz;
	uint8_t iv[CE_MAX_SCA_BLOCK];
	ce_operation_t op;
	uint32_t key_type;		/* SCA_EXT_KEY, or a ladder class */
	cipher_user_key_t key;		/* key_type == SCA_EXT_KEY */
	uint32_t eks_pa;		/* key_type != SCA_EXT_KEY */
	uint32_t ek1bits;		/* key_type != SCA_EXT_KEY */
} ce_sca_crypt_t;

#ifdef __cplusplus
}
#endif

#endif /* !CE_CIPHER_H */
