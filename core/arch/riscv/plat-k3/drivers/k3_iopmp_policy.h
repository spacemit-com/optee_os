/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef K3_IOPMP_POLICY_H
#define K3_IOPMP_POLICY_H

#include <libiopmp.h>
#include <tee_api_types.h>

enum k3_iopmp_id {
	K3_IOPMP_M2F,
	K3_IOPMP_INT0,
	K3_IOPMP_INT1,
	K3_IOPMP_INT2,
	K3_IOPMP_INT3,
	K3_IOPMP_F2M,
	K3_IOPMP_RISCV,
	K3_IOPMP_DMA,
	K3_IOPMP_HSDMA,
	K3_IOPMP_COUNT,
};

enum k3_iopmp_policy_status {
	K3_IOPMP_POLICY_NOT_DEFINED,
	K3_IOPMP_POLICY_APPLIED,
	K3_IOPMP_POLICY_FAILED,
};

TEE_Result k3_iopmp_apply_policy(IOPMP_t *iopmp, enum k3_iopmp_id id,
				 enum k3_iopmp_policy_status *status);
#endif /* K3_IOPMP_POLICY_H */
