/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026 SpacemiT Tech. Co., Ltd.
 *
 * Brief   Read-only K3 GEU/eFuse driver.
 *
 * The burn path is deliberately absent: fuses are programmed once during
 * manufacturing, and secure world only consumes them.
 *
 * Bank offsets below are *register* offsets. The flat efuse_data offset space
 * used by the programming tool places bank N at N * 32, so the two must never
 * be mixed: flat 0x120 is bank9 while register 0x124 is bank1.
 */

#include <assert.h>
#include <inttypes.h>
#include <io.h>
#include <k3_ccu.h>
#include <k3_efuse.h>
#include <kernel/delay.h>
#include <kernel/mutex.h>
#include <mm/core_memprot.h>
#include <platform_config.h>
#include <string.h>
#include <string_ext.h>
#include <trace.h>

#define GEU_CONFIG		0x004
#define EFUSE_STATUS		0x184

#define FUSE_READY		BIT(1)

/* GEU_CONFIG values driving a fuse array reload. */
#define GEU_CONFIG_RELOAD_REQ	0x0c424000
#define GEU_CONFIG_RELOAD_GO	0x0c024000

/* Settling time between the two GEU_CONFIG writes. */
#define RELOAD_SETTLE_US	200000
/* Upper bound on the FUSE_READY poll. */
#define RELOAD_READY_US		3000000

/*
 * Per-bank register offsets. Note banks are not contiguous and not in index
 * order: bank6 (0x164) sits between bank2 and bank7.
 */
static const uint16_t bank_offset[K3_EFUSE_BANK_COUNT] = {
	0x104, 0x124, 0x144, 0x280, 0x2a0, 0x2c0,
	0x164, 0x190, 0x200, 0x220, 0x240, 0x260,
};

static struct mutex efuse_mu = MUTEX_INITIALIZER;

static uint8_t bank_cache[K3_EFUSE_BANK_COUNT][K3_EFUSE_BANK_BYTES];
static bool cache_valid;

static vaddr_t efuse_base(void)
{
	static struct io_pa_va base = { .pa = K3_EFUSE_BASE };

	return io_pa_or_va_secure(&base, K3_EFUSE_SIZE);
}

/*
 * The eFuse block leaves reset through APMU_AES_CLK_RES_CTRL BIT(4)
 * (RESET_AES_WTM), which is already covered by the single full-width TE200
 * writer in k3_ccu.c. Reuse it rather than adding a second owner for that
 * register: two writers would race by initcall order, and the TE200 entry
 * writes all 32 bits.
 */
static TEE_Result efuse_clock_on(void)
{
	TEE_Result res = k3_ccu_ensure(K3_CLK_TE200, NULL);

	/* The clock is not ours to programme; whoever owns it has run. */
	if (res == TEE_ERROR_NOT_SUPPORTED)
		return TEE_SUCCESS;

	return res;
}

static TEE_Result efuse_reload(vaddr_t va)
{
	uint64_t deadline = 0;

	io_write32(va + GEU_CONFIG, GEU_CONFIG_RELOAD_REQ);
	udelay(RELOAD_SETTLE_US);
	io_write32(va + GEU_CONFIG, GEU_CONFIG_RELOAD_GO);

	deadline = timeout_init_us(RELOAD_READY_US);
	while (!(io_read32(va + EFUSE_STATUS) & FUSE_READY))
		if (timeout_elapsed(deadline)) {
			if (io_read32(va + EFUSE_STATUS) & FUSE_READY)
				break;
			EMSG("eFuse reload timed out, status 0x%08"PRIx32,
			     io_read32(va + EFUSE_STATUS));
			return TEE_ERROR_BUSY;
		}

	return TEE_SUCCESS;
}

/* Caller holds efuse_mu. */
static TEE_Result efuse_load_all(void)
{
	TEE_Result res = TEE_SUCCESS;
	vaddr_t va = 0;
	unsigned int bank = 0;
	unsigned int word = 0;

	if (cache_valid)
		return TEE_SUCCESS;

	res = efuse_clock_on();
	if (res) {
		EMSG("eFuse clock enable failed: 0x%08"PRIx32, res);
		return res;
	}

	va = efuse_base();

	res = efuse_reload(va);
	if (res)
		return res;

	for (bank = 0; bank < K3_EFUSE_BANK_COUNT; bank++)
		for (word = 0; word < K3_EFUSE_BANK_BYTES / 4; word++) {
			uint32_t v = io_read32(va + bank_offset[bank] +
					       word * 4);

			/*
			 * Fuse words are little-endian on the bus; store the
			 * byte stream so a bank reads back in the same order
			 * it was burned.
			 */
			memcpy(&bank_cache[bank][word * 4], &v, sizeof(v));
		}

	cache_valid = true;

	return TEE_SUCCESS;
}

TEE_Result k3_efuse_read_bank(unsigned int bank,
			      uint8_t buf[K3_EFUSE_BANK_BYTES])
{
	TEE_Result res = TEE_SUCCESS;

	if (!buf)
		return TEE_ERROR_BAD_PARAMETERS;
	if (bank >= K3_EFUSE_BANK_COUNT)
		return TEE_ERROR_ITEM_NOT_FOUND;

	mutex_lock(&efuse_mu);
	res = efuse_load_all();
	if (!res)
		memcpy(buf, bank_cache[bank], K3_EFUSE_BANK_BYTES);
	mutex_unlock(&efuse_mu);

	return res;
}

TEE_Result k3_efuse_read_chip_id(uint8_t chip_id[K3_EFUSE_CHIP_ID_BYTES])
{
	uint8_t bank[K3_EFUSE_BANK_BYTES] = { };
	uint64_t id = 0;
	TEE_Result res = TEE_SUCCESS;

	static_assert(sizeof(id) == K3_EFUSE_CHIP_ID_BYTES);
	/* The ID spans bank bytes 23..31, so the bank must be that long. */
	static_assert(K3_EFUSE_BANK_BYTES >= 24 + K3_EFUSE_CHIP_ID_BYTES);

	if (!chip_id)
		return TEE_ERROR_BAD_PARAMETERS;

	res = k3_efuse_read_bank(K3_EFUSE_BANK_CHIP_ID, bank);
	if (res) {
		EMSG("chip id: bank%u read failed: 0x%08"PRIx32,
		     K3_EFUSE_BANK_CHIP_ID, res);
		goto out;
	}

	/*
	 * Fuse layout: the top bits sit in bytes 24..31 (little-endian) and
	 * the lowest bit is bit 7 of byte 23, so the byte range is shifted up
	 * by one. The programming scheme caps the ID at 61 bits.
	 */
	memcpy(&id, bank + 24, sizeof(id));
	id <<= 1;
	id |= (bank[23] & 0x80) >> 7;

	memcpy(chip_id, &id, sizeof(id));

out:
	memzero_explicit(&id, sizeof(id));
	memzero_explicit(bank, sizeof(bank));

	return res;
}

TEE_Result k3_efuse_read_lock_bits(uint16_t *mask)
{
	uint8_t bank[K3_EFUSE_BANK_BYTES] = { };
	TEE_Result res = TEE_SUCCESS;

	if (!mask)
		return TEE_ERROR_BAD_PARAMETERS;

	res = k3_efuse_read_bank(K3_EFUSE_BANK_LOCK, bank);
	if (res) {
		EMSG("lock bits: bank%u read failed: 0x%08"PRIx32,
		     K3_EFUSE_BANK_LOCK, res);
		return res;
	}

	/*
	 * hwlock[2] sits at bank6 bytes 0..1, little-endian, one bit per
	 * bank: bit i locks bank i.
	 */
	*mask = (uint16_t)(bank[0] | (bank[1] << 8));
	memzero_explicit(bank, sizeof(bank));

	return TEE_SUCCESS;
}

/*
 * Drop the cached fuse contents so the next read reloads them.
 *
 * The fuses themselves survive a reset, but the GEU reload state does not, so
 * a cache filled before a suspend may no longer describe what the hardware
 * returns. Loading stays lazy: efuse_load_all() pays a 200 ms settle plus up
 * to 3 s of ready polling, and doing that here would move that cost into the
 * boot path for no gain.
 *
 * On a cold boot cache_valid is already false, so this costs nothing.
 */
TEE_Result k3_efuse_init(void)
{
	mutex_lock(&efuse_mu);
	cache_valid = false;
	memzero_explicit(bank_cache, sizeof(bank_cache));
	mutex_unlock(&efuse_mu);

	return TEE_SUCCESS;
}