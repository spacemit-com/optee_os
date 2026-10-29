/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PTA_K3_DEBUG_H
#define PTA_K3_DEBUG_H

/* The PTA implementation also enforces the authorized caller identity. */
#define PTA_K3_DEBUG_UUID \
	{ 0xd6208c71, 0xccef, 0x41c8, \
	  { 0xa7, 0x4e, 0xf2, 0x83, 0x36, 0x99, 0x12, 0x42 } }
#define PTA_K3_DEBUG_INFO 0
#define PTA_K3_DEBUG_SET 1
#define PTA_K3_DEBUG_CLOSE 2
#define PTA_K3_DEBUG_GET_UUID 3
#define PTA_K3_DEBUG_UUID_SIZE 40U
/* plain ASR serial[40], CDPKH[32], minimum certificate version LE32[4]. */
#define PTA_K3_DEBUG_INFO_SIZE 76U
#endif
