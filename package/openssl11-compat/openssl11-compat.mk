################################################################################
#
# openssl11-compat
#
################################################################################

OPENSSL11_COMPAT_VERSION = 1.0
OPENSSL11_COMPAT_SITE = $(OPENSSL11_COMPAT_PKGDIR)/src
OPENSSL11_COMPAT_SITE_METHOD = local
OPENSSL11_COMPAT_LICENSE = MIT
OPENSSL11_COMPAT_DEPENDENCIES = libopenssl

ifeq ($(BR2_PACKAGE_LIBOPENSSL_ENGINES),y)
OPENSSL11_COMPAT_CFLAGS = -DOPENSSL11_COMPAT_HAVE_ENGINE
endif

define OPENSSL11_COMPAT_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) $(OPENSSL11_COMPAT_CFLAGS) -fPIC -shared \
		-fvisibility=hidden -Wl,-soname,libcrypto.so.1.1 -Wl,--no-as-needed \
		-o $(@D)/libcrypto.so.1.1 $(@D)/crypto11.c \
		-L$(STAGING_DIR)/usr/lib -lcrypto
	$(TARGET_CC) $(TARGET_CFLAGS) -fPIC -shared \
		-Wl,-soname,libssl.so.1.1 -Wl,--no-as-needed \
		-o $(@D)/libssl.so.1.1 $(@D)/ssl11.c \
		-L$(STAGING_DIR)/usr/lib -lssl -lcrypto
endef

define OPENSSL11_COMPAT_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/libcrypto.so.1.1 $(TARGET_DIR)/lib/libcrypto.so.1.1
	$(INSTALL) -D -m 0755 $(@D)/libssl.so.1.1 $(TARGET_DIR)/lib/libssl.so.1.1
endef

$(eval $(generic-package))
