# CFG_TE200_HUK_DERIVE is served by te200_huk.c, which lives in this driver
# directory and is only compiled when the driver is. Its platform side, the
# ladder root in k3_te200.c, follows the same config. A build that asks for the
# ladder without the engine could only fail later, at link time, on
# te200_plat_huk_root_state(); refuse it here where the cause is visible.
ifneq ($(CFG_TE200_HUK_DERIVE),)
ifneq ($(CFG_TE200_HUK_DERIVE),n)
ifeq ($(CFG_TE200_CRYPTO_DRIVER),y)
else
$(error CFG_TE200_HUK_DERIVE requires CFG_TE200_CRYPTO_DRIVER)
endif
endif
endif

ifeq ($(CFG_TE200_CRYPTO_DRIVER),y)
$(call force,CFG_CRYPTO_DRIVER,y)

CFG_TE200_CE_LITE_DEBUG ?= 0
CFG_CRYPTO_DRIVER_DEBUG ?= $(CFG_TE200_CE_LITE_DEBUG)

CFG_TE200_HASH_DRV ?= n
CFG_TE200_CIPHER_DRV ?= n

# HUK subkey derivation through the SCA key ladder: overrides
# huk_subkey_derive() without registering a drvcrypt provider, so it needs the
# SCA capability but not the cipher backend.
CFG_TE200_HUK_DERIVE ?= n
ifeq ($(CFG_TE200_HUK_DERIVE),y)
$(call force,CFG_TE200_HAS_SCA,y,Mandated by CFG_TE200_HUK_DERIVE)
endif

# Boot self-test for the HUK path (RFC 4493 vectors, ladder and KDF known
# answers). Off means the software-keyed CMAC test back end and the platform
# KAT blobs that only serve the self-test are compiled out; the boot gate
# keeps its own zero-root probe either way.
CFG_TE200_HUK_SELFTEST ?= n
CFG_TE200_ACA_RSA ?= n
CFG_TE200_ACA_ECDSA ?= n
CFG_TE200_ACA_SM2DSA ?= n
CFG_TE200_ACA_CURVE_P192 ?= n
CFG_TE200_ACA_CURVE_P224 ?= n
CFG_TE200_ACA_CURVE_P256 ?= n
CFG_TE200_ACA_CURVE_P384 ?= n
CFG_TE200_ACA_CURVE_P521 ?= n
# Derived rather than defaulted to n: each is forced on below by a switch that
# implies it, and a `?= n` recorded first would turn that force into a
# conflicting-value error.
CFG_TE200_ACA_DRV ?= $(call cfg-one-enabled,CFG_TE200_ACA_RSA \
					    CFG_TE200_ACA_ECDSA \
					    CFG_TE200_ACA_SM2DSA)
CFG_TE200_ACA_CURVE_SM2P256 ?= $(CFG_TE200_ACA_SM2DSA)
CFG_TE200_ACA_SELFTEST ?= n
# Deliberately breaks ECDSA verify to prove the result came from the ACA
# engine. Never enable in a shipping build.
CFG_TE200_ACA_FAULT_INJECT ?= n
CFG_TE200_RNG_DRV ?= n

ifeq ($(call cfg-one-enabled,CFG_TE200_ACA_RSA CFG_TE200_ACA_ECDSA CFG_TE200_ACA_SM2DSA),y)
$(call force,CFG_TE200_ACA_DRV,y,Mandated by a TE200 ACA algorithm)
endif

# SM2-DSA is defined only over its own curve, so its switch implies it.
ifeq ($(CFG_TE200_ACA_SM2DSA),y)
$(call force,CFG_TE200_ACA_CURVE_SM2P256,y,Mandated by CFG_TE200_ACA_SM2DSA)
endif

# ECP without a curve would compile point arithmetic that no group can use.
ifeq ($(call cfg-one-enabled,CFG_TE200_ACA_ECDSA CFG_TE200_ACA_SM2DSA),y)
ifneq ($(call cfg-one-enabled,CFG_TE200_ACA_CURVE_P192 CFG_TE200_ACA_CURVE_P224 \
			      CFG_TE200_ACA_CURVE_P256 CFG_TE200_ACA_CURVE_P384 \
			      CFG_TE200_ACA_CURVE_P521 \
			      CFG_TE200_ACA_CURVE_SM2P256),y)
$(error TE200 ACA ECC enabled without any CFG_TE200_ACA_CURVE_* curve)
endif
endif

# Enable ECDSA acceleration.
#
# TE200 accelerates verify only: sign, key generation, shared secret and
# verify on unsupported curves are all delegated to the software ECC backend
# saved at probe time. Without that backend the registered driver would be
# incomplete, so require it at build time instead of discovering a NULL ops
# pointer at probe. CFG_CRYPTO_ECC is only defaulted to y by core/crypto.mk
# and is not implied by CFG_CRYPTO_DRV_ECC, so it must be forced explicitly.
ifeq ($(CFG_TE200_ACA_ECDSA),y)
$(call force,CFG_CRYPTO_ECC,y,Mandated by CFG_TE200_ACA_ECDSA)
$(call force,CFG_CRYPTO_DRV_ECC,y,Mandated by CFG_TE200_ACA_ECDSA)
$(call force,CFG_CRYPTO_DRV_ACIPHER,y,Mandated by CFG_TE200_ACA_ECDSA)
endif

# Enable SM2-DSA acceleration. Registering the ECC backend takes over every ECC
# algorithm, so SM2-DSA verify must be able to hand SM2 sign and the SM2 PKE/KEP
# operations back to software. CFG_CRYPTO_SM2_DSA is what makes
# crypto_asym_get_ecc_public_ops(TEE_TYPE_SM2_DSA_PUBLIC_KEY) return a usable
# backend, so require it here rather than registering a backend that cannot
# delegate.
ifeq ($(CFG_TE200_ACA_SM2DSA),y)
$(call force,CFG_CRYPTO_ECC,y,Mandated by CFG_TE200_ACA_SM2DSA)
$(call force,CFG_CRYPTO_DRV_ECC,y,Mandated by CFG_TE200_ACA_SM2DSA)
$(call force,CFG_CRYPTO_DRV_ACIPHER,y,Mandated by CFG_TE200_ACA_SM2DSA)
$(call force,CFG_CRYPTO_SM2_DSA,y,Mandated by CFG_TE200_ACA_SM2DSA)
endif

# Enable RSA public acceleration. OP-TEE keeps ownership of the RSASSA
# encoding layers, so only the generic RSA/ACIPHER driver hooks are needed.
ifeq ($(CFG_TE200_ACA_RSA),y)
$(call force,CFG_CRYPTO_DRV_RSA,y,Mandated by CFG_TE200_ACA_RSA)
$(call force,CFG_CRYPTO_DRV_ACIPHER,y,Mandated by CFG_TE200_ACA_RSA)
endif

# Enable HASH crypto driver
ifeq ($(CFG_TE200_HASH_DRV),y)
$(call force,CFG_CRYPTO_DRV_HASH,y,Mandated by CFG_TE200_HASH_DRV)

# CFG_TE200_HAS_HASH stays a platform capability: without the HASH engine the
# vendor layer compiles to stubs and every algorithm maps to NOT_IMPLEMENTED.
CFG_TE200_HAS_HASH ?= n
endif

# Enable CIPHER crypto driver
ifeq ($(CFG_TE200_CIPHER_DRV),y)
$(call force,CFG_CRYPTO_DRV_CIPHER,y,Mandated by CFG_TE200_CIPHER_DRV)

# CFG_TE200_HAS_SCA stays a platform capability: without SCA the vendor layer
# compiles to stubs and registration is skipped at runtime.
CFG_TE200_HAS_SCA ?= n
CFG_TE200_CIPHER_AES ?= y
CFG_TE200_CIPHER_SM4 ?= y
CFG_TE200_CIPHER_SELFTEST ?= n

ifeq (,$(filter y,$(CFG_TE200_CIPHER_AES) $(CFG_TE200_CIPHER_SM4)))
$(error CFG_TE200_CIPHER_DRV requires CFG_TE200_CIPHER_AES or CFG_TE200_CIPHER_SM4)
endif
endif

endif
