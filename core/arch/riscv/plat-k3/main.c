/* SPDX-License-Identifier: BSD-2-Clause */
/*
 *  Copyright (C) 2025 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Spacemit K3 platform configuration.
 */

#include <mm/core_mmu.h>
#include <platform_config.h>
#include <console.h>

#ifdef CFG_16550_UART
#include <drivers/ns16550.h>
static struct ns16550_data console_data;
register_phys_mem(MEM_AREA_IO_SEC, CONSOLE_UART_BASE, SMALL_PAGE_SIZE);

void plat_console_init(void)
{
	ns16550_init(&console_data, CONSOLE_UART_BASE, IO_WIDTH_U32, 2);
	register_serial_console(&console_data.chip);
}
#endif /* CFG_16550_UART */

