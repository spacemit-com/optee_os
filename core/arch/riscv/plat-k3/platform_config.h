/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 *
 * Layout, top to bottom:
 *   1. memory and CPU parameters
 *   2. MMIO base addresses      (K3_<block>_BASE/_SIZE, one per window)
 *   3. register offsets         (block-local, added to the window base)
 *   4. board parameters
 *
 * Base addresses live only here; a driver must not define its own window.
 * Every window that a driver maps statically is registered in main.c.
 */

#ifndef PLATFORM_CONFIG_H
#define PLATFORM_CONFIG_H

#include <mm/generic_ram_layout.h>
#include <riscv.h>

/* The stack pointer is always kept 16-byte aligned */
#define STACK_ALIGNMENT		16

/* ------------------------------------------------------------------ */
/* 1. Memory and CPU                                                   */
/* ------------------------------------------------------------------ */

/* DRAM */
#ifndef DRAM_BASE
#define DRAM_BASE		0x102000000ULL
#define DRAM_SIZE		0x7e000000
#endif

/* CLINT */
#ifndef CLINT_BASE
#define CLINT_BASE		0xe081c000
#endif

#define PLAT_THREAD_EXCP_FOREIGN_INTR	\
	(CSR_XIE_EIE | CSR_XIE_TIE | CSR_XIE_SIE)
#define PLAT_THREAD_EXCP_NATIVE_INTR	(0)

/*
 * TE200 HASH DMA Address Constraint
 *
 * The TE200 HASH engine uses 32-bit queue entries for DMA addresses.
 * High address bits (pa >> 32) are routed through SEC_CIU_DDR_ACCESS_CTRL.
 *
 * CONSTRAINT: TDDRAM and SHMEM must be in the 4GB-8GB physical address range
 * (pa >> 32 == 1) for hardware acceleration. Other ranges will fall back to
 * software implementation with ~10x performance penalty.
 *
 * Current memory layout:
 *   DRAM_BASE        = 0x102000000 (4GB + 32MB)
 *   CFG_TDDRAM_START = 0x171000000 (5GB + 784MB)
 *   CFG_SHMEM_START  = 0x172000000 (5GB + 800MB)
 *
 * All addresses satisfy: (addr >> 32) == 1
 */

/* ------------------------------------------------------------------ */
/* 2. MMIO base addresses                                              */
/* ------------------------------------------------------------------ */

/* Secure UART1 (console when CFG_16550_UART is on; currently SBI console) */
#define SEC_UART1_BASE		0xf0612000
#define UART_SIZE		0x1000
#define CONSOLE_UART_BASE	SEC_UART1_BASE

/* Secure RTC (nonsecure world reaches it through the OP-TEE RTC PTA) */
#define SEC_RTC_BASE		0xf0615000
#define SEC_RTC_SIZE		0x1000

/* TE200 crypto engine */
#define TE200_BASE		0xf0718000
#define TE200_SIZE		0x4000

/* SEC_CIU: security control unit (DMA address high bits, IOPMP SID policy) */
#define SEC_CIU_BASE		0xf0580000
#define SEC_CIU_SIZE		0x1000

/*
 * PMUMAIN / PMUAP: clock, reset and power domains.
 *
 * Registered unconditionally: a registration only records a window in the MMU
 * table, it does not touch the hardware, and neither window falls outside the
 * CFG_MMAP_REGIONS budget. Gating them on a config is what made the mapping
 * disagree with its readers -- each one used a slightly different condition.
 * Whether this platform programmes the TE200 clock is decided in one place,
 * k3_ccu.c's resource table, and callers see it as TEE_ERROR_NOT_SUPPORTED.
 */
#define PMUMAIN_BASE		0xd4050000
#define PMUMAIN_SIZE		0x3000
#define PMUAP_BASE		0xd4282000
#define PMUAP_SIZE		0x1000

/* WTM random-number generator (the RNG registers start at +0x800). */
#define K3_TRNG_BASE		0xf0703800
#define K3_TRNG_MAP_BASE	0xf0703000
#define K3_TRNG_MAP_SIZE	0x1000

/*
 * GEU / eFuse
 *
 * The register window is 0xf0702800..0xf0702bff, which is neither page-aligned
 * nor a full page, so the mapping covers the containing 4K page instead.
 */
#define K3_EFUSE_MMIO_BASE	0xf0702000
#define K3_EFUSE_MMIO_SIZE	0x1000
#define K3_EFUSE_BASE		0xf0702800
#define K3_EFUSE_SIZE		0x400

/* Secure Domain CRU: APB2 clock/reset control (secure peripherals) */
#define APB2CLOCK_BASE		0xf0610000
#define APB2CLOCK_SIZE		0x2000

/* APBCLOCK: APB clock/reset control (nonsecure peripherals, AIB/pinctrl) */
#define APBCLOCK_BASE		0xd4015000
#define APBCLOCK_SIZE		0x1000

/* DCIU: DMA system clock and reset controls (HSDMA IOPMP needs it running) */
#define K3_DCIU_BASE		0xd8440000
#define K3_DCIU_MAP_SIZE	0x1000

/* PINCTRL: MFPR pad configuration, and the IO power domain behind it */
#define MFPR_BASE		0xd401e000
#define MFPR_SIZE		0x1000
#define IOPWRDOM_BASE		0xd401e800
#define IOPWRDOM_SIZE		0x1000

/* IOPMP: nine checker instances, one contiguous 0x10000 window each */
#define K3_IOPMP_REGION_BASE	0xf0800000
#define K3_IOPMP_REGION_SIZE	0x90000
#define K3_IOPMP_INSTANCE_SIZE	0x10000

/* ------------------------------------------------------------------ */
/* 3. Register offsets                                                 */
/* ------------------------------------------------------------------ */

/* UART (ns16550-compatible register file) */
#define UART_RBR_OFFSET		0x0
#define UART_DLL_OFFSET		0x0
#define UART_DLM_OFFSET		0x4
#define UART_IER_OFFSET		0x4
#define UART_FCR_OFFSET		0x8
#define UART_LCR_OFFSET		0xc
#define UART_MCR_OFFSET		0x10
#define UART_LSR_OFFSET		0x14
#define UART_MSR_OFFSET		0x18

/* APB2CLOCK */
#define APBC_UART1_CLK_RST	(APB2CLOCK_BASE + 0x0)
#define APBC_SEC_RTC_CLK_RST	(APB2CLOCK_BASE + 0xc)

/* APBCLOCK */
#define APBC_GPIO_CLK_RST	(APBCLOCK_BASE + 0x8)
#define APBC_AIB_CLK_RST	(APBCLOCK_BASE + 0x3c)	/* pinctrl */
#define APBC_ASFAR		(APBCLOCK_BASE + 0x50)
#define APBC_ASSAR		(APBCLOCK_BASE + 0x54)

/* PMUMAIN / PMUAP */
#define PMUMAIN_ACGR		(PMUMAIN_BASE + 0x1024)
#define PMU_AES_CLK_RES_CTRL	(PMUAP_BASE + 0x868)

/* SEC_CIU */
#define K3_SEC_CIU_MAS_SEC_CTRL		0x0008
#define K3_SEC_CIU_NSAID_CTRL0		0x0010
#define K3_SEC_CIU_NSAID_CTRL1		0x0014
#define K3_SEC_CIU_SID_CTRL		0x0074
#define K3_SEC_CIU_DDRPORT_USER_CTRL	0x007c

/* DCIU DMA system clock and reset controls */
#define K3_DCIU_DMASYS_S0_RSTN		(K3_DCIU_BASE + 0x204)
#define K3_DCIU_DMASYS_S1_RSTN		(K3_DCIU_BASE + 0x208)
#define K3_DCIU_DMASYS_A0_RSTN		(K3_DCIU_BASE + 0x20c)
#define K3_DCIU_DMASYS_A1_RSTN		(K3_DCIU_BASE + 0x210)
#define K3_DCIU_DMASYS_A2_RSTN		(K3_DCIU_BASE + 0x214)
#define K3_DCIU_DMASYS_A3_RSTN		(K3_DCIU_BASE + 0x218)
#define K3_DCIU_DMASYS_A4_RSTN		(K3_DCIU_BASE + 0x21c)
#define K3_DCIU_DMASYS_A5_RSTN		(K3_DCIU_BASE + 0x220)
#define K3_DCIU_DMASYS_A6_RSTN		(K3_DCIU_BASE + 0x224)
#define K3_DCIU_DMASYS_A7_RSTN		(K3_DCIU_BASE + 0x228)
#define K3_DCIU_DMASYS_RSTN		(K3_DCIU_BASE + 0x22c)
#define K3_DCIU_DMASYS_SDMA_RSTN	(K3_DCIU_BASE + 0x230)
#define K3_DCIU_DMASYS_CLK_EN		(K3_DCIU_BASE + 0x234)
#define K3_DCIU_DMASYS_SDMA_CLK_EN	(K3_DCIU_BASE + 0x238)

/* IO power domain, relative to IOPWRDOM_BASE */
#define IOPRWDOM_AIB_GPIO5_IO_REG_K3	0x10

/* ------------------------------------------------------------------ */
/* 4. Board parameters                                                 */
/* ------------------------------------------------------------------ */

#define SEC_UART1_BAUDARATE	115200
#define SEC_UART1_FREQUENCY	14745600

#endif /* PLATFORM_CONFIG_H */
