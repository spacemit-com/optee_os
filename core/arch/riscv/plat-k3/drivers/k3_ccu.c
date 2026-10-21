/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 */

#include <io.h>
#include <mm/core_memprot.h>
#include <k3_ccu.h>
#include <k3_regmap.h>
#include <platform_config.h>
#include <util.h>

/* Register write settle: poll the readback until it matches the configured
 * value instead of trusting a single read, which may race the clock/reset
 * hardware latching the write and report a spurious failure. */
#define K3_CCU_UPDATE_POLL_DELAY_US	1
#define K3_CCU_UPDATE_POLL_TIMEOUT_US	1000

/*
 * APBC clock/reset control register bits, shared by every peripheral's
 * APBC_CLK_RST register:
 *   BIT(0) APBCLK_EN   bus clock gate
 *   BIT(1) FNCLK_EN    function clock gate
 *   BIT(2) RST_EN      reset (deasserted when cleared)
 * The secure RTC additionally gates its 32 kHz source through BIT(7).
 */
#define APBC_APBCLK_EN			BIT(0)
#define APBC_FNCLK_EN			BIT(1)
#define APBC_RST_EN			BIT(2)
#define APBC_FNCLKSEL_MASK		GENMASK_32(6, 4)
#define APBC_FNCLKSEL_SUART1		(0x1 << 4)
#define PM_RTC_32K_EN			BIT(7)

/* DCIU DMA system reset/clock controls. */
#define DCIU_CTRL_ENABLE		BIT(0)

static const struct k3_ccu_update sec_uart1_updates[] = {
	{ .reg = APBC_UART1_CLK_RST,
	  .val = APBC_APBCLK_EN | APBC_FNCLK_EN | APBC_FNCLKSEL_SUART1,
	  .mask = APBC_APBCLK_EN | APBC_FNCLK_EN | APBC_RST_EN |
		  APBC_FNCLKSEL_MASK },
};

static const struct k3_ccu_update sec_rtc_updates[] = {
	{ .reg = APBC_SEC_RTC_CLK_RST,
	  .val = APBC_APBCLK_EN | APBC_FNCLK_EN | PM_RTC_32K_EN,
	  .mask = APBC_APBCLK_EN | APBC_FNCLK_EN | APBC_RST_EN |
		  PM_RTC_32K_EN },
};

static const struct k3_ccu_update aib_updates[] = {
	{ .reg = APBC_AIB_CLK_RST, .val = APBC_APBCLK_EN | APBC_FNCLK_EN,
	  .mask = APBC_APBCLK_EN | APBC_FNCLK_EN | APBC_RST_EN },
};

static const struct k3_ccu_update gpio_updates[] = {
	{ .reg = APBC_GPIO_CLK_RST, .val = APBC_APBCLK_EN | APBC_FNCLK_EN,
	  .mask = APBC_APBCLK_EN | APBC_FNCLK_EN | APBC_RST_EN },
};

/*
 * CFG_TE200_PLATFORM_ENABLE_CLOCKS says whether this platform programmes the
 * TE200 clock. Compiling the table out instead of repeating the condition at
 * each caller keeps the decision here: with no entry k3_ccu_ensure() returns
 * TEE_ERROR_NOT_SUPPORTED, which callers read as "the clock is not ours".
 */
#ifdef CFG_TE200_PLATFORM_ENABLE_CLOCKS
static const struct k3_ccu_update te200_updates[] = {
	{ .reg = PMUMAIN_ACGR, .val = BIT(5), .mask = BIT(5) },
	/*
	 * APMU_AES_CLK_RES_CTRL is a vendor golden value: it programs the AES
	 * clock mux (BIT(6)), gate (BIT(5)) and the surrounding reset/divider
	 * fields in one write. The fields are not documented individually, so
	 * the whole 32-bit register is written wholesale rather than narrowing
	 * the mask to a guessed subset.
	 */
	{ .reg = PMU_AES_CLK_RES_CTRL, .val = 0x1cff003f,
	  .mask = GENMASK_32(31, 0) },
};
#endif

/*
 * HSDMA must be running before its IOPMP checker is initialized/enabled.
 * Keep the update order explicit: release the DMA system reset, ungate the
 * clocks, then release its individual interfaces.  k3_ccu_ensure() preserves
 * unrelated register bits
 * and polls each write until the hardware reflects the requested state.
 */
static const struct k3_ccu_update hsdma_updates[] = {
	{ .reg = K3_DCIU_DMASYS_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_SDMA_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_SDMA_CLK_EN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_CLK_EN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_S0_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_S1_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A0_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A1_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A2_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A3_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A4_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A5_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A6_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
	{ .reg = K3_DCIU_DMASYS_A7_RSTN,
	  .val = DCIU_CTRL_ENABLE, .mask = DCIU_CTRL_ENABLE },
};

static const struct k3_ccu_resource k3_ccu_resources[K3_CLK_COUNT] = {
	[K3_CLK_SEC_UART1] = {
		.updates = sec_uart1_updates,
		.num_updates = ARRAY_SIZE(sec_uart1_updates),
	},
	[K3_CLK_SEC_RTC] = {
		.updates = sec_rtc_updates,
		.num_updates = ARRAY_SIZE(sec_rtc_updates),
	},
	[K3_CLK_AIB] = {
		.updates = aib_updates,
		.num_updates = ARRAY_SIZE(aib_updates),
	},
	[K3_CLK_GPIO] = {
		.updates = gpio_updates,
		.num_updates = ARRAY_SIZE(gpio_updates),
	},
#ifdef CFG_TE200_PLATFORM_ENABLE_CLOCKS
	[K3_CLK_TE200] = {
		.updates = te200_updates,
		.num_updates = ARRAY_SIZE(te200_updates),
	},
#endif
	[K3_CLK_HSDMA] = {
		.updates = hsdma_updates,
		.num_updates = ARRAY_SIZE(hsdma_updates),
	},
};

TEE_Result k3_ccu_enable(enum k3_clk_id id)
{
	return k3_ccu_ensure(id, NULL);
}

TEE_Result k3_ccu_ensure(enum k3_clk_id id, bool *changed)
{
	const struct k3_ccu_resource *res;
	size_t n;

	if ((int)id < 0 || id >= K3_CLK_COUNT)
		return TEE_ERROR_BAD_PARAMETERS;

	if (changed)
		*changed = false;

	res = &k3_ccu_resources[id];
	if (!res->updates || !res->num_updates)
		return TEE_ERROR_NOT_SUPPORTED;

	for (n = 0; n < res->num_updates; n++) {
		struct io_pa_va base = { .pa = res->updates[n].reg };
		vaddr_t va = io_pa_or_va(&base, 4);
		uint32_t cur;

		if (!va)
			return TEE_ERROR_GENERIC;
		cur = io_read32(va);
		if ((cur & res->updates[n].mask) ==
		    (res->updates[n].val & res->updates[n].mask))
			continue;

		io_clrsetbits32(va, res->updates[n].mask, res->updates[n].val);
		if (changed)
			*changed = true;
		if (IO_READ32_POLL_TIMEOUT(va, cur,
			(cur & res->updates[n].mask) ==
			(res->updates[n].val & res->updates[n].mask),
			K3_CCU_UPDATE_POLL_DELAY_US,
			K3_CCU_UPDATE_POLL_TIMEOUT_US))
			return TEE_ERROR_GENERIC;
	}

	return TEE_SUCCESS;
}
