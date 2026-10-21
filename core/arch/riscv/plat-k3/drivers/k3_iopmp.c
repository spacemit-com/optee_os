// SPDX-License-Identifier: BSD-2-Clause

#include <initcall.h>
#include <io.h>
#include <kernel/panic.h>
#include <spacemit_iopmp.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <trace.h>
#include <util.h>
#include <k3_ccu.h>

#include <k3_iopmp.h>
#include <k3_iopmp_policy.h>
#include <platform_config.h>

struct k3_iopmp_instance {
	enum k3_iopmp_id id;
	paddr_t base;
	uint16_t expected_sid_num;
	enum k3_iopmp_policy_status policy_status;
	IOPMP_t iopmp;
};

static struct k3_iopmp_instance k3_iopmps[] = {
	{ K3_IOPMP_M2F, 0xf0800000, 1 },
	{ K3_IOPMP_INT0, 0xf0810000, 16 },
	{ K3_IOPMP_INT1, 0xf0820000, 16 },
	{ K3_IOPMP_INT2, 0xf0830000, 16 },
	{ K3_IOPMP_INT3, 0xf0840000, 16 },
	{ K3_IOPMP_F2M, 0xf0850000, 16 },
	{ K3_IOPMP_RISCV, 0xf0860000, 16 },
	{ K3_IOPMP_DMA, 0xf0870000, 1 },
	{ K3_IOPMP_HSDMA, 0xf0880000, 1 },
};

static_assert(ARRAY_SIZE(k3_iopmps) == K3_IOPMP_COUNT);
static_assert(K3_IOPMP_COUNT == 9);

static vaddr_t k3_iopmp_base(paddr_t pa)
{
	struct io_pa_va base = { .pa = pa };

	return io_pa_or_va(&base, K3_IOPMP_INSTANCE_SIZE);
}

static TEE_Result init_instance(struct k3_iopmp_instance *instance)
{
	TEE_Result ret = TEE_SUCCESS;

	instance->policy_status = K3_IOPMP_POLICY_NOT_DEFINED;

	/* HSDMA's checker registers are only usable after DCIU is running. */
	if (instance->id == K3_IOPMP_HSDMA) {
		ret = k3_ccu_enable(K3_CLK_HSDMA);
		if (ret)
			return ret;
	}

	ret = spacemit_iopmp_init(&instance->iopmp,
					     k3_iopmp_base(instance->base),
					     instance->expected_sid_num);
	if (ret) {
		EMSG("K3 IOPMP: instance id %u hardware init failed: 0x%08" PRIx32,
		     (unsigned int)instance->id, ret);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	ret = k3_iopmp_apply_policy(&instance->iopmp, instance->id,
					    &instance->policy_status);
	if (ret)
		EMSG("K3 IOPMP: instance id %u policy failed: 0x%08" PRIx32
		     " status %u", (unsigned int)instance->id, ret,
		     (unsigned int)instance->policy_status);
	return ret;
}

static TEE_Result enable_instance(struct k3_iopmp_instance *instance)
{
	TEE_Result ret = TEE_SUCCESS;

	/* The RISCV checker must remain disabled on K3. */
	if (instance->id == K3_IOPMP_RISCV)
		return TEE_SUCCESS;

	if (instance->policy_status != K3_IOPMP_POLICY_APPLIED)
		return TEE_ERROR_BAD_STATE;

	ret = iopmp_set_enable(&instance->iopmp);
	if (ret || !spacemit_iopmp_is_enabled(&instance->iopmp))
		return TEE_ERROR_GENERIC;
	return TEE_SUCCESS;
}

/*
 * Program every checker and apply its policy.
 *
 * Calling it a second time requires the checkers to have been reset first.
 * HWCFG0.enable is W1SS, so software cannot clear it, and
 * spacemit_iopmp_init() refuses a block that is still enabled -- this would
 * panic, not re-enter. A suspend that resets the peripherals provides the
 * condition; a partial reset that leaves a checker running does not.
 *
 * Clearing policy_status is what makes the repeat meaningful once the
 * hardware is back in its reset state; it is not what makes it safe.
 *
 * Panics if a checker cannot be programmed. A silently empty policy is a
 * fail-open memory isolation hole, which is worse than not running at all.
 */
TEE_Result k3_iopmp_init(void)
{
	const size_t instance_count = ARRAY_SIZE(k3_iopmps);
	size_t enabled_count = 0;
	size_t index = 0;

	for (index = 0; index < instance_count; index++) {
		TEE_Result res = init_instance(k3_iopmps + index);

		if (res) {
			EMSG("K3 IOPMP: failed to initialize instance %zu", index);
			panic("K3 IOPMP initialization failed");
		}
	}

	for (index = 0; index < instance_count; index++) {
		TEE_Result res = TEE_SUCCESS;

		res = enable_instance(k3_iopmps + index);

		if (res) {
			EMSG("K3 IOPMP: failed to enable instance %zu", index);
			panic("K3 IOPMP enable failed");
		}
		if (k3_iopmps[index].id != K3_IOPMP_RISCV)
			enabled_count++;
	}

	IMSG("K3 IOPMP: %zu instances enabled, RISCV checker disabled",
	     enabled_count);

	return TEE_SUCCESS;
}
