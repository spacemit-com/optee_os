ifeq ($(CFG_TE200_CRYPTO_DRIVER),y)
$(call force,CFG_CRYPTO_DRIVER,y)

CFG_TE200_CE_LITE_DEBUG ?= 0
CFG_CRYPTO_DRIVER_DEBUG ?= $(CFG_TE200_CE_LITE_DEBUG)

CFG_TE200_HASH_DRV ?= n
CFG_TE200_CIPHER_DRV ?= n
CFG_TE200_RSA_DRV ?= n
CFG_TE200_SM2_DRV ?= n
CFG_TE200_RNG_DRV ?= n

# Enable HASH crypto driver
ifeq ($(CFG_TE200_HASH_DRV),y)
$(call force,CFG_CRYPTO_DRV_HASH,y,Mandated by CFG_TE200_HASH_DRV)

# CFG_TE200_HAS_HASH stays a platform capability: without the HASH engine the
# vendor layer compiles to stubs and every algorithm maps to NOT_IMPLEMENTED.
CFG_TE200_HAS_HASH ?= n
endif
endif
