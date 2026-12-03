################################################################################
#
# aten-snmp-mib
#
################################################################################

ATEN_SNMP_MIB_VERSION = 0.5
ATEN_SNMP_MIB_SITE = $(ATEN_SNMP_MIB_PKGDIR)/src
ATEN_SNMP_MIB_SITE_METHOD = local
ATEN_SNMP_MIB_LICENSE = GPL-2.0+
ATEN_SNMP_MIB_DEPENDENCIES = netsnmp

# aten_tables.c is generated (gen-tables.py) and committed; the vendor API is dlopen()ed.
# The vendor descriptor tables differ per firmware family: src/aten_tables.c is PE4102
# (069), tables/aten_tables_pe8108.c the PE8108/PE8208 family (097).
ifeq ($(BR2_PACKAGE_ATEN_SNMP_MIB_PE8108),y)
define ATEN_SNMP_MIB_SELECT_TABLES
	cp $(ATEN_SNMP_MIB_PKGDIR)/tables/aten_tables_pe8108.c $(@D)/aten_tables.c
endef
ATEN_SNMP_MIB_PRE_BUILD_HOOKS += ATEN_SNMP_MIB_SELECT_TABLES
endif

define ATEN_SNMP_MIB_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -fPIC -shared -Wall -Wextra \
		-DATEN_FW_VERSION='"$(call qstrip,$(BR2_PACKAGE_ATEN_SNMP_MIB_FW_VERSION))"' \
		-Wno-missing-field-initializers -o $(@D)/aten_pdu.so $(@D)/*.c \
		-lnetsnmpagent -lnetsnmp -ldl
endef

define ATEN_SNMP_MIB_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/aten_pdu.so $(TARGET_DIR)/usr/lib/snmp/aten_pdu.so
	$(INSTALL) -D -m 0644 $(@D)/snmpd.conf $(TARGET_DIR)/etc/snmp/snmpd.conf
endef

$(eval $(generic-package))
