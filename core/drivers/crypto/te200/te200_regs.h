/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 */

#ifndef TE200_REGS_H
#define TE200_REGS_H

#include <util.h>

#define TE200_TOP_CTL_OFS			U(0x0000)
#define TE200_TOP_STAT_OFS			U(0x0100)
#define TE200_TRNG_CTL_OFS			U(0x0200)
#define TE200_DBG_CTL_OFS			U(0x0300)
#define TE200_OTP_CTL_OFS			U(0x0400)
#define TE200_OTP_SPACE_OFS			U(0x1000)

#define TE200_HOST_IO_SIZE			U(0x0400)
#define TE200_ACA_OFS(host)			(U(0x3000) + \
						 TE200_HOST_IO_SIZE * (host))
#define TE200_SCA_OFS(host)			(U(0x3200) + \
						 TE200_HOST_IO_SIZE * (host))
#define TE200_HASH_OFS(host)			(U(0x3280) + \
						 TE200_HOST_IO_SIZE * (host))
/*
 * The RN pool has no per-host register window beyond host 0: host 0 uses the
 * dedicated 0x0280 block, while any host >= 1 shares the single 0x3800 pool.
 * The port runs with CFG_TE200_HOST_ID = 0, so only the 0x0280 case is live.
 */
#define TE200_RNP_OFS(host)			((host) ? U(0x3800) : U(0x0280))

#define TE200_TOP_CTL_CLOCK_CTL			(TE200_TOP_CTL_OFS + U(0x00))
#define TE200_TOP_CTL_RESET_CTL			(TE200_TOP_CTL_OFS + U(0x04))
#define TE200_TOP_CTL_TOP_CFG			(TE200_TOP_CTL_OFS + U(0x08))

/* Top-level block clocks. The OTP window is dead without its own. */
#define TE200_TOP_CLK_OTP_EN			BIT(3)

/*
 * Emulated OTP window, used when the part reports otp_exist=0. LOCK_EN commits
 * the ladder root source; the key words that follow it are written by whoever
 * provisions the root, never by this driver.
 */
#define TE200_OTP_DUMMY_CFG			(TE200_OTP_CTL_OFS + U(0x28))
#define TE200_OTP_DUMMY_LOCK_EN			BIT(4)

#define TE200_TOP_STAT_VER			(TE200_TOP_STAT_OFS + U(0x00))
#define TE200_TOP_STAT_CFG1			(TE200_TOP_STAT_OFS + U(0x04))
#define TE200_TOP_STAT_CFG2			(TE200_TOP_STAT_OFS + U(0x08))
/* Only hosts 0 and 1 have dedicated interrupt status registers. */
#define TE200_TOP_STAT_INTR_HOST0		(TE200_TOP_STAT_OFS + U(0x10))
#define TE200_TOP_STAT_INTR_HOST1		(TE200_TOP_STAT_OFS + U(0x14))

#define TE200_TOP_STAT_CFG1_OTP_TEST_WORD_SIZE_SHIFT	U(0)
#define TE200_TOP_STAT_CFG1_OTP_TEST_WORD_SIZE_MASK	GENMASK_32(10, 0)
#define TE200_TOP_STAT_CFG1_RN_POOL_HOST1_ATTR_SHIFT	U(15)
#define TE200_TOP_STAT_CFG1_RN_POOL_HOST1_ATTR_MASK	BIT(15)
#define TE200_TOP_STAT_CFG1_RN_POOL_HOST_NUM_SHIFT	U(16)
#define TE200_TOP_STAT_CFG1_RN_POOL_HOST_NUM_MASK	GENMASK_32(17, 16)
#define TE200_TOP_STAT_CFG1_TRNG_INTER_SRC_EXIST_SHIFT	U(18)
#define TE200_TOP_STAT_CFG1_TRNG_INTER_SRC_EXIST_MASK	BIT(18)
#define TE200_TOP_STAT_CFG1_OTP_INIT_VALUE_SHIFT	U(19)
#define TE200_TOP_STAT_CFG1_OTP_INIT_VALUE_MASK		BIT(19)
#define TE200_TOP_STAT_CFG1_OTP_EXIST_SHIFT		U(20)
#define TE200_TOP_STAT_CFG1_OTP_EXIST_MASK		BIT(20)
#define TE200_TOP_STAT_CFG1_ACA_HOST1_ATTR_SHIFT	U(21)
#define TE200_TOP_STAT_CFG1_ACA_HOST1_ATTR_MASK		BIT(21)
#define TE200_TOP_STAT_CFG1_ACA_SRAM_SIZE_SHIFT		U(22)
#define TE200_TOP_STAT_CFG1_ACA_SRAM_SIZE_MASK		GENMASK_32(23, 22)
#define TE200_TOP_STAT_CFG1_ACA_HOST_NUM_SHIFT		U(24)
#define TE200_TOP_STAT_CFG1_ACA_HOST_NUM_MASK		GENMASK_32(25, 24)
#define TE200_TOP_STAT_CFG1_HASH_HOST1_ATTR_SHIFT	U(26)
#define TE200_TOP_STAT_CFG1_HASH_HOST1_ATTR_MASK	BIT(26)
#define TE200_TOP_STAT_CFG1_HASH_HOST_NUM_SHIFT		U(27)
#define TE200_TOP_STAT_CFG1_HASH_HOST_NUM_MASK		GENMASK_32(28, 27)
#define TE200_TOP_STAT_CFG1_SCA_HOST1_ATTR_SHIFT	U(29)
#define TE200_TOP_STAT_CFG1_SCA_HOST1_ATTR_MASK		BIT(29)
#define TE200_TOP_STAT_CFG1_SCA_HOST_NUM_SHIFT		U(30)
#define TE200_TOP_STAT_CFG1_SCA_HOST_NUM_MASK		GENMASK_32(31, 30)

#endif /* TE200_REGS_H */
