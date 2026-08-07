/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright 2022-2023 NXP
 */

#include <asm.S>
#include <riscv.h>
#include <config.h>

/*
 * Range-based cache maintenance uses:
 *   fence -> cbo.* loop -> fence
 * Fence is the ordering primitive. CBO performs the actual maintenance.
 */

#if defined(CFG_RISCV_ISA_ZICBOM)
#if defined(CFG_RISCV_CBOM_BLOCK_SIZE)
#define CBOM_BLOCK_SIZE		CFG_RISCV_CBOM_BLOCK_SIZE
#else
#define CBOM_BLOCK_SIZE		(1 << CFG_MAX_CACHE_LINE_SHIFT)
#endif
#if (CBOM_BLOCK_SIZE == 0) || (CBOM_BLOCK_SIZE & (CBOM_BLOCK_SIZE - 1))
#error CBOM_BLOCK_SIZE must be a non-zero power of two
#endif

	.macro cbo_range op
		beqz	a1, 3f
		fence
		addi	t0, a0, 0
		add	t1, a0, a1
		addi	t1, t1, -1
		li	t2, CBOM_BLOCK_SIZE
		addi	t3, t2, -1
		not	t3, t3
		and	t0, t0, t3
		and	t1, t1, t3
1:
		\op 0(t0)
		beq	t0, t1, 2f
		add	t0, t0, t2
		j	1b
2:
		fence
3:
	.endm
#endif

/* void dcache_cleaninv_range(void *addr, size_t size); */
FUNC dcache_cleaninv_range , :
#if defined(CFG_RISCV_ISA_ZICBOM)
	cbo_range cbo.flush
#else
	fence
#endif
	ret
END_FUNC dcache_cleaninv_range

/* void dcache_clean_range(void *addr, size_t size); */
FUNC dcache_clean_range , :
#if defined(CFG_RISCV_ISA_ZICBOM)
	cbo_range cbo.clean
#else
	fence
#endif
	ret
END_FUNC dcache_clean_range

/* void dcache_inv_range(void *addr, size_t size); */
FUNC dcache_inv_range , :
#if defined(CFG_RISCV_ISA_ZICBOM)
	cbo_range cbo.inval
#else
	fence
#endif
	ret
END_FUNC dcache_inv_range

/* void dcache_op_all(unsigned long op_type); */
FUNC dcache_op_all , :
	fence
	ret
END_FUNC dcache_op_all

/* void icache_inv_all(void); */
FUNC icache_inv_all , :
	/*
	 * FENCE.I instruction provides explicit synchronization
	 * between writes to instruction memory and instruction
	 * fetches on the same hart. This implies instruction cache
	 * management operations as result of executing this instruction.
	 */
	fence.i
	ret
END_FUNC icache_inv_all

/* void icache_inv_range(void *addr, size_t size); */
FUNC icache_inv_range , :
	/*
	 * RISC-V does not have an instruction to flush a range
	 * of the I$, therefore, flush it entirely as invoking
	 * icache_inv_all().
	 */
	fence.i
	ret
END_FUNC icache_inv_range
