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

CFG_OPTEE_REVISION_EXTRA ?= +k3-v1.0

# Identity strings reported through the GP properties.
CFG_TEE_MANUFACTURER ?= SpacemiT
# The trusted firmware underneath this TEE: M-mode OpenSBI.
CFG_TEE_FW_MANUFACTURER ?= OpenSBI
# Upstream OpenSBI baseline (opensbi/include/sbi/sbi_version.h), not the
# vendor release tag (k3-br-v1.0.7).
CFG_TEE_FW_IMPL_VERSION ?= v1.6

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

# TE200 platform binding and hardware capabilities - what the SoC provides.
CFG_TE200_HOST_ID ?= 0
CFG_TE200_PLATFORM_ENABLE_CLOCKS ?= y
CFG_TE200_HAS_ACA ?= y
CFG_TE200_HAS_SCA ?= y
CFG_TE200_HAS_TRNG ?= n
CFG_TE200_USE_DUMMY_OTP ?= y
CFG_TE200_USE_DUMMY_TRNG ?= y

# TE200 accelerators this platform enables.  The driver defaults each of these
# to n, so every line below is a deliberate opt-in and every axis left out
# stays off.
CFG_TE200_CRYPTO_DRIVER ?= y
CFG_TE200_ACA_RSA ?= y
CFG_TE200_ACA_ECDSA ?= y
CFG_TE200_ACA_SM2DSA ?= y
CFG_TE200_ACA_CURVE_P192 ?= y
CFG_TE200_ACA_CURVE_P224 ?= y
CFG_TE200_ACA_CURVE_P256 ?= y
CFG_TE200_ACA_CURVE_P384 ?= y
CFG_TE200_ACA_CURVE_P521 ?= y
CFG_TE200_CIPHER_DRV ?= y

# HASH stays off: board benchmark shows the hardware digest slower than the
# software one (SHA-256 ~1.8-4.3x, SM3 ~1.1-1.5x), so every digest falls back
# to software.  Re-enable it with CFG_TE200_HASH_DRV=y plus the per-algorithm
# switches (HAS_HASH / HASH_SHA* / HASH_SM3 / HASH_SELFTEST).

CFG_TEE_CORE_DEBUG ?= n
# Read-only GEU/eFuse access, for the boot-gate chip ID.
CFG_K3_EFUSE ?= y

# SP-only authenticated AP JTAG PTA support. The user TA is built and
# installed from humbird/package/optee-examples.
CFG_K3_DEBUG_AUTH ?= y
ifeq ($(CFG_K3_DEBUG_AUTH),y)
$(call force,CFG_K3_EFUSE,y)
$(call force,CFG_K3_PRNG,y)
$(call force,CFG_WITH_SOFTWARE_PRNG,n)
endif

# Derive every HUK subkey (secure storage, RPMB, die ID, TA encryption) inside
# the TE200 engine, keyed by the eFuse bank1 HUK through the SCA key ladder, so
# the HUK never enters software. Requires SCA, not the cipher backend.
CFG_TE200_HUK_DERIVE ?= y

CFG_TEE_CORE_LOG_LEVEL ?= 4

# TA-related flags
supported-ta-targets = ta_rv64
CFG_TEE_TA_LOG_LEVEL ?= 4
CFG_IN_TREE_EARLY_TAS += trusted_keys/f04a0fe7-1f5d-4b9b-abf7-619b85b4ce8c
CFG_PKCS11_TA ?= y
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
# Static mmap registry slots: riscv default 13 (+4 core entries) is
# exhausted once CFG_16550_UART adds two IO windows, failing TE200's
# late core_mmu_add_mapping() silently.
CFG_MMAP_REGIONS ?= 16
