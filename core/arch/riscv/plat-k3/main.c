/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 */

#include <mm/core_mmu.h>
#include <mm/core_memprot.h>
#include <inttypes.h>
#include <platform_config.h>
#include <console.h>
#include <initcall.h>
#include <io.h>
#include <kernel/boot.h>
#include <kernel/panic.h>
#include <k3_ccu.h>
#include <k3_lcs.h>
#include <trace.h>
#ifdef CFG_RPMB_FS
#include <stdbool.h>
#include <tee/tee_fs.h>
#include "../../../drivers/crypto/te200/te200.h"
#endif
#include <util.h>

#ifdef CFG_MMP_RTC
#include <drivers/mmp_rtc.h>
#endif

#ifdef CFG_16550_UART
#include <drivers/ns16550.h>
#include <k3_pinctrl.h>
#endif
#define IO_PWR_DOMAIN_1V8EN	BIT(2)

void plat_primary_init_early(void)
{
	/* Restrict early boot logs until the LCS policy is available. */
	trace_set_level(TRACE_ERROR);
}

static uint32_t k3_lcs_trace_level(enum k3_lcs lcs)
{
	switch (lcs) {
	case K3_LCS_CM:
		return TRACE_FLOW;
	case K3_LCS_DM:
	case K3_LCS_SP: /* SP is the FA lifecycle state on K3. */
		return TRACE_INFO;
	case K3_LCS_RMA:
		return TRACE_FLOW;
	default:
		/* Unknown or malformed lifecycle data fails closed. */
		return TRACE_ERROR;
	}
}

static TEE_Result k3_init_runtime_trace_level(void)
{
	enum k3_lcs lcs = K3_LCS_UNKNOWN;
	uint32_t level = TRACE_ERROR;
	TEE_Result res = TEE_SUCCESS;

#ifdef CFG_K3_EFUSE
	res = k3_lcs_get(&lcs);
#endif
	if (!res)
		level = k3_lcs_trace_level(lcs);

	trace_set_level(level);

	if (res)
		EMSG("K3 LCS log policy: unable to read LCS (0x%08" PRIx32 ")",
		     res);

	return TEE_SUCCESS;
}
preinit_early(k3_init_runtime_trace_level);

/*
 * Static IO mappings. One place, deliberately.
 *
 * The registry has a compile-time cap (CFG_MMAP_REGIONS) and the entries are
 * collected at file scope, so a driver registering its own window couples that
 * driver's presence to the mapping budget with no visible link. Each window
 * therefore lives here, next to the config symbol that compiles it in.
 *
 * Overlapping ranges of the same type are coalesced; the same physical window
 * may legitimately appear as both SEC and NSEC.
 */
register_phys_mem(MEM_AREA_IO_SEC, APB2CLOCK_BASE, APB2CLOCK_SIZE);
register_phys_mem(MEM_AREA_IO_NSEC, APBCLOCK_BASE, APBCLOCK_SIZE);
register_phys_mem(MEM_AREA_IO_SEC, SEC_CIU_BASE, SEC_CIU_SIZE);
#if defined(CFG_TE200_CRYPTO_DRIVER) && defined(CFG_TE200_PLATFORM_ENABLE_CLOCKS)
register_phys_mem(MEM_AREA_IO_SEC, PMUMAIN_BASE, PMUMAIN_SIZE);
register_phys_mem(MEM_AREA_IO_SEC, PMUAP_BASE, PMUAP_SIZE);
#endif
#ifdef CFG_K3_EFUSE
register_phys_mem(MEM_AREA_IO_SEC, K3_EFUSE_MMIO_BASE, K3_EFUSE_MMIO_SIZE);
#endif
#ifdef CFG_K3_IOPMP
/*
 * DCIU is the DMA clock/reset block; the HSDMA IOPMP checker is only usable
 * once it is running, which is why k3_ccu_enable(K3_CLK_HSDMA) writes there.
 * Registered unconditionally because ccu may program it for HSDMA.
 */
register_phys_mem(MEM_AREA_IO_SEC, K3_DCIU_BASE, K3_DCIU_MAP_SIZE);
register_phys_mem(MEM_AREA_IO_SEC, K3_IOPMP_REGION_BASE, K3_IOPMP_REGION_SIZE);
#endif
#ifdef CFG_K3_PRNG
register_phys_mem(MEM_AREA_IO_SEC, K3_TRNG_MAP_BASE, K3_TRNG_MAP_SIZE);
#endif
/*
 * 16550/pinctrl windows are compiled out: CFG_16550_UART is forced off in
 * conf.mk, so the console runs over SBI and nothing touches MFPR or the IO
 * power domain.
 *
 * IOPWRDOM is deliberately absent: its base (0xd401e800) is not 4K-aligned and
 * it sits inside the MFPR page, so registering it here makes add_phys_mem()
 * merge the two into a 0x1800-sized IO_NSEC region and assign_mem_granularity()
 * panics on pa|size. It is reached through io_pa_or_va() at runtime instead.
 */
#ifdef CFG_16550_UART
register_phys_mem(MEM_AREA_IO_SEC, SEC_UART1_BASE, UART_SIZE);
register_phys_mem(MEM_AREA_IO_NSEC, MFPR_BASE, MFPR_SIZE);
#endif
#ifdef CFG_MMP_RTC
register_phys_mem(MEM_AREA_IO_SEC, SEC_RTC_BASE, SEC_RTC_SIZE);
#endif

static TEE_Result k3_cru_init(void)
{
	/*
	 * Platform-level clocks only. Console clocks (SEC_UART1/AIB/GPIO) are
	 * owned by plat_console_init(), which runs earlier and must not depend
	 * on this initcall; listing them here as well would just make the owner
	 * ambiguous.
	 */
	static const enum k3_clk_id init_clks[] = {
#ifdef CFG_MMP_RTC
		K3_CLK_SEC_RTC,
#endif
#if defined(CFG_TE200_CRYPTO_DRIVER) && defined(CFG_TE200_PLATFORM_ENABLE_CLOCKS)
		K3_CLK_TE200,
#endif
		K3_CLK_COUNT,
	};
	TEE_Result res = TEE_SUCCESS;
	size_t n = 0;

	for (n = 0; init_clks[n] != K3_CLK_COUNT; n++) {
		res = k3_ccu_enable(init_clks[n]);
		if (res)
			return res;
	}

	return TEE_SUCCESS;
}

/* Peripheral bring-up that must happen once, or not at all. */
static TEE_Result k3_peripherals_init(void)
{
	TEE_Result res = k3_cru_init();

	if (res)
		return res;

#ifdef CFG_MMP_RTC
	mmp_rtc_init(SEC_RTC_BASE);
#endif
	return TEE_SUCCESS;
}
driver_init(k3_peripherals_init);


#ifdef CFG_16550_UART
/**
 * k3_secure_uart1_init - Initialize secure UART1 for console output
 *
 * Since OP-TEE assume shared UART with non-secure world, we need to
 * configuration secure UART1 here.
 *
 */
static void k3_secure_uart1_init(void)
{
	struct io_pa_va base = { .pa = SEC_UART1_BASE };
	vaddr_t va;

	uint32_t bdiv = (SEC_UART1_FREQUENCY + 8 * SEC_UART1_BAUDARATE) /
			(16 * SEC_UART1_BAUDARATE);

	va = io_pa_or_va(&base, UART_SIZE);
	if (!va) {
		EMSG("UART1 IO mapping failed");
		return;
	}

	/* Disable all interrupts */
	io_write32(va + UART_IER_OFFSET, 0);

	/* Enable DLAB */
	io_write32(va + UART_LCR_OFFSET, 0x80);

	io_write32(va + UART_DLL_OFFSET, bdiv & 0xff);
	io_write32(va + UART_DLM_OFFSET, (bdiv >> 8) & 0xff);//DLM

	/* 8 bits, no parity, one stop bit */
	io_write32(va + UART_LCR_OFFSET, 0x3);//LCR

	/* Enable FIFO */
	io_write32(va + UART_FCR_OFFSET, 0x1);//FCR

	/* No modem control DTR RTS */
	io_write32(va + UART_MCR_OFFSET, 0x0);

	/* Clear line status */
	io_read32(va + UART_LSR_OFFSET);

	/* Read receive buffer */
	io_read32(va + UART_RBR_OFFSET);

	/* enable uart. */
	io_write32(va + UART_IER_OFFSET, 0x40);
}

static struct ns16550_data console_data;
static void k3_console_resources_init(void)
{
	TEE_Result res = TEE_SUCCESS;

	res = k3_ccu_enable(K3_CLK_SEC_UART1);
	if (res) {
		EMSG("Failed to enable UART1 clock: 0x%x", res);
		panic();
	}

	res = k3_ccu_enable(K3_CLK_AIB);
	if (res)
		EMSG("Warning: Failed to enable AIB clock: 0x%x", res);

	res = k3_ccu_enable(K3_CLK_GPIO);
	if (res)
		EMSG("Warning: Failed to enable GPIO clock: 0x%x", res);

	res = k3_iopwr_set(IOPRWDOM_AIB_GPIO5_IO_REG_K3, IO_PWR_DOMAIN_1V8EN);
	if (res)
		EMSG("Warning: Failed to set AIB GPIO5 IO power: 0x%x", res);

	res = k3_pinctrl_apply_state(K3_PINCTRL_STATE_SEC_UART1);
	if (res)
		EMSG("Warning: Failed to apply UART1 pin state: 0x%x", res);
}

void plat_console_init(void)
{
	k3_console_resources_init();
	k3_secure_uart1_init();

	ns16550_init(&console_data, CONSOLE_UART_BASE, IO_WIDTH_U32, 2);
	register_serial_console(&console_data.chip);
}
#endif /* CFG_16550_UART */

#ifdef CFG_RPMB_FS
/*
 * Gate the RPMB key write on a burnt HUK only. The HUK never enters software
 * (the SCA ladder consumes it inside the engine), so the fact is read from the
 * ladder-root fingerprint: UNKNOWN (probe failed, or no known-answer data) and
 * UNBURNED (zero root) both refuse, i.e. fail closed.
 */
bool plat_rpmb_key_is_ready(void)
{
#ifdef CFG_TE200_HUK_DERIVE
	return te200_plat_huk_root_state() == TE200_HUK_BURNED;
#else
	/*
	 * No ladder means no HUK-sourced RPMB key: report not-ready rather than
	 * referencing a probe this build does not contain.
	 */
	return false;
#endif
}
#endif /* CFG_RPMB_FS */
