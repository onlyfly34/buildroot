################################################################################
#
# aten-libtacplus
#
################################################################################

ATEN_LIBTACPLUS_VERSION = 1.0
ATEN_LIBTACPLUS_SITE = $(ATEN_LIBTACPLUS_PKGDIR)/src
ATEN_LIBTACPLUS_SITE_METHOD = local
ATEN_LIBTACPLUS_LICENSE = GPL-2.0+

# Drop-in for the vendor libtacplus.so.0.2: only the API the closed libtacpluscli.so
# imports is exported (tacplus-re.md); everything else stays hidden.
define ATEN_LIBTACPLUS_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -fPIC -shared -fvisibility=hidden \
		-Wall -Wextra -Wl,-soname,libtacplus.so.0.2 \
		-o $(@D)/libtacplus.so.0.2 $(@D)/tacplus.c $(@D)/md5.c
endef

define ATEN_LIBTACPLUS_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/libtacplus.so.0.2 $(TARGET_DIR)/usr/lib/libtacplus.so.0.2
endef

$(eval $(generic-package))
