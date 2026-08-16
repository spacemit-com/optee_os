ifeq ($(CFG_WITH_USER_TA),y)
srcs-$(CFG_CACHE_API) += svc_cache.c
endif
srcs-y += entry_fast.c
cppflags-entry_fast.c-y += -DTEE_IMPL_GIT_SHA1=$(TEE_IMPL_GIT_SHA1)
srcs-y += cache.c
