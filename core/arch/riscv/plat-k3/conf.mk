$(call force,CFG_RV64_core,y)

# Enable the K3 hardware PRNG.  When enabled, select OP-TEE's hardware RNG
# backend instead of the software Fortuna implementation.
CFG_K3_PRNG ?= y
ifeq ($(CFG_K3_PRNG),y)
CFG_WITH_SOFTWARE_PRNG ?= n
endif

CFG_K3_IOPMP ?= y
$(call force,CFG_LIBIOPMP,y)
$(call force,CFG_IOPMP_DRV_SPACEMIT_K3,y)

# ISA extension flags
$(call force,CFG_RISCV_ISA_C,y)
$(call force,CFG_RISCV_ISA_ZICBOM,y)
$(call force,CFG_RISCV_FPU,y)

$(call force,CFG_CORE_LARGE_PHYS_ADDR,y)
$(call force,CFG_CORE_RESERVED_SHM,y)
$(call force,CFG_CORE_DYN_SHM,n)

CFG_DT ?= y

# Protection flags
$(call force,CFG_CORE_ASLR,n)
$(call force,CFG_WITH_STACK_CANARIES,n)
$(call force,CFG_CORE_SANITIZE_KADDRESS,n)

# Hart-related flags
CFG_TEE_CORE_NB_CORE ?= 16
CFG_NUM_THREADS ?= 16

$(call force,CFG_BOOT_SYNC_CPU,y)

$(call force,CFG_RISCV_M_MODE,n)
$(call force,CFG_RISCV_S_MODE,y)
$(call force,CFG_RISCV_PLIC,n)
$(call force,CFG_RISCV_SBI_CONSOLE,y)
$(call force,CFG_16550_UART,n)

CFG_RISCV_SBI ?= y
CFG_RISCV_WITH_M_MODE_SM ?= y

# Use REE timer
CFG_SECURE_TIME_SOURCE_REE ?= n
CFG_RISCV_MTIME_RATE ?= 24000000
CFG_RISCV_TIME_SOURCE_RDTIME=y


# K3 RTC is exposed to normal world through the OP-TEE RTC PTA.
CFG_MMP_RTC ?= y
CFG_DRIVERS_RTC ?= y
CFG_RTC_PTA ?= y

CFG_TE200_CRYPTO_DRIVER ?= y
CFG_TE200_PLATFORM_ENABLE_CLOCKS ?= y
CFG_TE200_HOST_ID ?= 0
# TE200 HASH engine disabled: board benchmark shows the hardware digest is
# slower than the software one (SHA-256 ~1.8-4.3x slower, SM3 ~1.1-1.5x
# slower; so every digest falls back to the software implementation.
# HAS_HASH / HASH_SHA* / HASH_SM3 / HASH_SELFTEST are all gated by this switch
# and have no effect while it is n; flip it back to y (and restore the
# per-algorithm switches) to re-enable the hardware HASH engine.
CFG_TE200_HASH_DRV ?= n
CFG_TE200_HAS_ACA ?= y
CFG_TE200_ACA_RSA ?= y
CFG_TE200_ACA_ECDSA ?= y
CFG_TE200_ACA_SM2DSA ?= y
CFG_TE200_ACA_CURVE_P192 ?= y
CFG_TE200_ACA_CURVE_P224 ?= y
CFG_TE200_ACA_CURVE_P256 ?= y
CFG_TE200_ACA_CURVE_P384 ?= y
CFG_TE200_ACA_CURVE_P521 ?= y
CFG_TE200_ACA_SELFTEST ?= n
CFG_TE200_HAS_TRNG ?= n
CFG_TE200_USE_DUMMY_OTP ?= y
CFG_TE200_USE_DUMMY_TRNG ?= y
CFG_TE200_CIPHER_DRV ?= y
CFG_TE200_HAS_SCA ?= y
CFG_TE200_CIPHER_AES ?= y
CFG_TE200_CIPHER_SM4 ?= y
CFG_TE200_CIPHER_ECB ?= y
CFG_TE200_CIPHER_CBC ?= y
CFG_TE200_CIPHER_CTR ?= y
CFG_TE200_CIPHER_SELFTEST ?= n

CFG_TEE_CODE_DEBUG ?= n
# Read-only GEU/eFuse access.
CFG_K3_EFUSE ?= y

# Boot with a public development HUK when the fuses are blank. Insecure: every
# subkey becomes reproducible from the source tree. Required for bring-up on
# unfused boards, since CFG_REE_FS_TA routes TA loading through the HUK.
CFG_K3_HUK_ALLOW_UNFUSED ?= y

CFG_TEE_CORE_LOG_LEVEL ?= 4

# TA-related flags
supported-ta-targets = ta_rv64
CFG_TEE_TA_LOG_LEVEL ?= 4
CFG_IN_TREE_EARLY_TAS += trusted_keys/f04a0fe7-1f5d-4b9b-abf7-619b85b4ce8c
CFG_TA_FLOAT_SUPPORT ?= n

# Cache maintenance syscall for TAs flagged TA_FLAG_CACHE_MAINTENANCE,
# backed by the Zicbom range helpers enabled above.
CFG_CACHE_API ?= y

CFG_TEE_CORE_EMBED_INTERNAL_TESTS ?= y

# Memory layout flags
CFG_TDDRAM_START ?= 0x171000000
CFG_TDDRAM_SIZE  ?= 0x01000000
CFG_TEE_RAM_VA_SIZE ?= 0x00400000
CFG_CORE_HEAP_SIZE ?= 0x30000
CFG_SHMEM_START ?= 0x172000000
CFG_SHMEM_SIZE ?= 0X1000000
CFG_DTB_MAX_SIZE ?= 0x11000
