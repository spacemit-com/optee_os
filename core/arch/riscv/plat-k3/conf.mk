$(call force,CFG_RV64_core,y)

# ISA extension flags
$(call force,CFG_RISCV_ISA_C,y)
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
CFG_NUM_THREADS ?= 8

$(call force,CFG_BOOT_SYNC_CPU,y)

$(call force,CFG_RISCV_M_MODE,n)
$(call force,CFG_RISCV_S_MODE,y)
$(call force,CFG_RISCV_PLIC,n)
$(call force,CFG_RISCV_SBI_CONSOLE,y)
$(call force,CFG_16550_UART,n)

CFG_RISCV_SBI ?= y
CFG_RISCV_WITH_M_MODE_SM ?= y

# Use REE timer
CFG_SECURE_TIME_SOURCE_REE ?= y
CFG_RISCV_MTIME_RATE ?= 10000000

# K3 RTC is exposed to normal world through the OP-TEE RTC PTA.
CFG_MMP_RTC ?= y
CFG_DRIVERS_RTC ?= y
CFG_RTC_PTA ?= y

CFG_TE200_CRYPTO_DRIVER ?= y
CFG_TE200_PLATFORM_ENABLE_CLOCKS ?= n
CFG_TE200_HOST_ID ?= 0
CFG_TE200_USE_DUMMY_OTP ?= y
CFG_TE200_USE_DUMMY_TRNG ?= y

CFG_TEE_CORE_LOG_LEVEL ?= 4

# TA-related flags
supported-ta-targets = ta_rv64
CFG_TEE_TA_LOG_LEVEL ?= 4
CFG_IN_TREE_EARLY_TAS += trusted_keys/f04a0fe7-1f5d-4b9b-abf7-619b85b4ce8c
CFG_TA_FLOAT_SUPPORT ?= n

# Memory layout flags
CFG_TDDRAM_START ?= 0x171000000
CFG_TDDRAM_SIZE  ?= 0x01000000
CFG_TEE_RAM_VA_SIZE ?= 0x00400000
CFG_CORE_HEAP_SIZE ?= 0x30000
CFG_SHMEM_START ?= 0x172000000
CFG_SHMEM_SIZE ?= 0X1000000