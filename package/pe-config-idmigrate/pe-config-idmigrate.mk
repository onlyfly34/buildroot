################################################################################
#
# pe-config-idmigrate
#
################################################################################

PE_CONFIG_IDMIGRATE_VERSION = 1.0
PE_CONFIG_IDMIGRATE_SITE = $(PE_CONFIG_IDMIGRATE_PKGDIR)/src
PE_CONFIG_IDMIGRATE_SITE_METHOD = local
PE_CONFIG_IDMIGRATE_LICENSE = GPL-2.0+

# The boot script (/sbin/pe-config-idmigrate) and its rcS hook are installed by
# board/aten/pe4102aj/post-build.sh together with the id map.
define PE_CONFIG_IDMIGRATE_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) $(TARGET_LDFLAGS) -std=gnu99 -Wall -Wextra \
		-o $(@D)/pe-config-idmap $(@D)/pe-config-idmap.c
endef

define PE_CONFIG_IDMIGRATE_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/pe-config-idmap $(TARGET_DIR)/usr/sbin/pe-config-idmap
endef

$(eval $(generic-package))
