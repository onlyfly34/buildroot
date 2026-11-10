################################################################################
#
# aten-snmp-mib
#
################################################################################

ATEN_SNMP_MIB_VERSION = 0.2
ATEN_SNMP_MIB_SITE = $(ATEN_SNMP_MIB_PKGDIR)/src
ATEN_SNMP_MIB_SITE_METHOD = local
ATEN_SNMP_MIB_LICENSE = GPL-2.0+
ATEN_SNMP_MIB_DEPENDENCIES = netsnmp

# aten_tables.c is generated (gen-tables.py) and committed; the vendor API is dlopen()ed
define ATEN_SNMP_MIB_BUILD_CMDS
	$(TARGET_CC) $(TARGET_CFLAGS) -std=gnu99 -fPIC -shared -Wall -Wextra \
		-Wno-missing-field-initializers -o $(@D)/aten_pdu.so $(@D)/*.c \
		-lnetsnmpagent -lnetsnmp -ldl
endef

define ATEN_SNMP_MIB_INSTALL_TARGET_CMDS
	$(INSTALL) -D -m 0755 $(@D)/aten_pdu.so $(TARGET_DIR)/usr/lib/snmp/aten_pdu.so
	$(INSTALL) -D -m 0644 $(@D)/snmpd.conf $(TARGET_DIR)/etc/snmp/snmpd.conf
endef

$(eval $(generic-package))
