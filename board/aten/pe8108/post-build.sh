#!/bin/bash
# PE8108 hybrid rootfs post-build.
#
# The PE8108 vendor firmware (PE8208_NUC977 1.0.097, one image for the PE8108/PE8208/PE6x08/
# PE5x08 family) has the same uClibc ABI, open-source versions, init and web anchors as the
# PE4102G 1.0.069 the shared layers were written against. So board/aten/common/post-build.sh
# (vendor overlay, compat links, rcS hardening, wdt-guard, config-id fix, CORS, A7 gate)
# runs unchanged, only fed the PE8108 firmware; the PE8108-only steps follow.
set -euo pipefail
BOARD=$(cd "$(dirname "$0")" && pwd)
TARGET=$1

VENDOR_FW=${PE8108_VENDOR_FW:-$HOME/pe8108/vendor-fw/PE8208_NUC977_1.0.097.bin}
[ -f "$VENDOR_FW" ] || { echo "vendor firmware not found: $VENDOR_FW (set PE8108_VENDOR_FW)" >&2; exit 1; }

echo ">>> pe8108 post-build: vendor firmware $(basename "$VENDOR_FW")"
ATEN_BOARD=pe8108 ATEN_VENDOR_FW=$VENDOR_FW "$BOARD/../common/post-build.sh" "$@"

# ---------------------------------------------------------------- firmware version
# The vendor release (1.0.097) is compiled into a few closed binaries as a NUL-terminated
# string: REST fwVersion (restful.fcgi), web UI FWVersion (xmlRequest.cgi), self-diagnostic
# (selfDiagnostic.cgi) and storaged's "System version" used by the OTA version check. Our
# release goes out as PE8108_FW_VERSION (the OTA header is set to the same value by
# set_ota_version.py). aten-snmp-mib reports it via BR2_PACKAGE_ATEN_SNMP_MIB_FW_VERSION.
PE8108_FW_VERSION_VENDOR=1.0.097
PE8108_FW_VERSION=${PE8108_FW_VERSION:-1.0.098}
if [ "$PE8108_FW_VERSION" != "$PE8108_FW_VERSION_VENDOR" ]; then
	python3 "$BOARD/../common/vendor/replace-cstring.py" "$PE8108_FW_VERSION_VENDOR" "$PE8108_FW_VERSION" \
		"$TARGET/bin/storaged" "$TARGET/web/cgi/restful.fcgi" \
		"$TARGET/web/cgi/xmlRequest.cgi" "$TARGET/web/cgi/selfDiagnostic.cgi"
	# only present when net-snmp is not rebuilt from source (vendor plugin)
	if [ -e "$TARGET/lib/libnetsnmpmibs.so.35.0.0" ]; then
		python3 "$BOARD/../common/vendor/replace-cstring.py" "$PE8108_FW_VERSION_VENDOR" "$PE8108_FW_VERSION" \
			"$TARGET/lib/libnetsnmpmibs.so.35.0.0=2"
	fi
fi
snmpver=$(sed -n 's/^BR2_PACKAGE_ATEN_SNMP_MIB_FW_VERSION="\(.*\)"$/\1/p' "${BR2_CONFIG:-/dev/null}")
if [ -n "$snmpver" ] && [ "$snmpver" != "$PE8108_FW_VERSION" ]; then
	echo "pe8108: BR2_PACKAGE_ATEN_SNMP_MIB_FW_VERSION=$snmpver but PE8108_FW_VERSION=$PE8108_FW_VERSION" >&2
	exit 1
fi

# ---------------------------------------------------------------- OpenLDAP from source
# The vendor image ships OpenLDAP 2.4.53 (liblber/libldap/libldap_r-2.4.so.2, linked against
# OpenSSL 1.1). The only real user is the closed libldapcli.so (16 ldap_*/ber_* calls); the
# CGIs list the libraries as NEEDED without calling them, and nothing needs libldap_r.
# BR2_PACKAGE_OPENLDAP builds it from source (2.5: libldap-2.5.so.0 / liblber-2.5.so.0 with
# libldap_r merged into libldap; 2.6 and later: libldap.so.2 / liblber.so.2). The 16 calls stay
# API- and ABI-compatible. Swap the vendor copies for soname links, and fail the build if the
# libraries are missing or a symbol libldapcli needs is not defined by them.
if grep -q '^BR2_PACKAGE_OPENLDAP=y' "${BR2_CONFIG:-/dev/null}"; then
	cd "$TARGET"
	newlib() {	# <name>: soname of the from-source library in usr/lib
		for c in usr/lib/$1-2.[5-9].so.[0-9] usr/lib/$1.so.[2-9]; do
			[ -e "$c" ] && { echo "${c#usr/lib/}"; return; }
		done
	}
	LDAP=$(newlib libldap); LBER=$(newlib liblber)
	[ -n "$LDAP" ] && [ -n "$LBER" ] ||
		{ echo "pe8108: BR2_PACKAGE_OPENLDAP=y but no from-source libldap/liblber in usr/lib" >&2; exit 1; }
	rm -f lib/liblber-2.4.so.* lib/libldap-2.4.so.* lib/libldap_r-2.4.so.* 	      lib/liblber.so lib/libldap.so lib/libldap_r.so
	ln -sf "../usr/lib/$LBER" lib/liblber-2.4.so.2
	ln -sf "../usr/lib/$LDAP" lib/libldap-2.4.so.2
	ln -sf "../usr/lib/$LDAP" lib/libldap_r-2.4.so.2
	READELF=${TARGET_CROSS:-arm-buildroot-linux-uclibcgnueabi-}readelf
	command -v "$READELF" >/dev/null || READELF=readelf
	defs=$(for l in "usr/lib/$LDAP" "usr/lib/$LBER"; do
		"$READELF" -W --dyn-syms "$(readlink -f "$l")" | awk '$7 != "UND" && $8 != "" {sub(/@.*/, "", $8); print $8}'
	done | sort -u)
	missing=0
	for sym in $("$READELF" -W --dyn-syms lib/libldapcli.so | awk '$7 == "UND" {sub(/@.*/, "", $8); print $8}' | grep -E '^(ldap|ber)_'); do
		echo "$defs" | grep -qx "$sym" || { echo "  MISSING $sym (libldapcli.so)" >&2; missing=1; }
	done
	[ $missing -eq 0 ] || { echo "pe8108: OpenLDAP lacks symbols libldapcli.so needs" >&2; exit 1; }
	cd - >/dev/null
	echo ">>> pe8108 post-build: OpenLDAP from source ($LDAP, $LBER) replaces vendor 2.4.53 (libldapcli symbols OK)"
fi

# ---------------------------------------------------------------- TACACS+ client from source
# aten-libtacplus replaces the closed libtacplus.so.0.2. The only user is the closed
# libtacpluscli.so (TacplusCli_authenUser, web/SSH TACACS+ login). The CGIs NEED it as
# libtacplus.so. Fail if a tac_* symbol libtacpluscli imports is not exported.
if grep -q '^BR2_PACKAGE_ATEN_LIBTACPLUS=y' "${BR2_CONFIG:-/dev/null}"; then
	cd "$TARGET"
	[ -e usr/lib/libtacplus.so.0.2 ] || { echo "pe8108: aten-libtacplus not installed" >&2; exit 1; }
	rm -f lib/libtacplus.so lib/libtacplus.so.0.2
	ln -sf ../usr/lib/libtacplus.so.0.2 lib/libtacplus.so.0.2
	ln -sf ../usr/lib/libtacplus.so.0.2 lib/libtacplus.so
	READELF=${TARGET_CROSS:-arm-buildroot-linux-uclibcgnueabi-}readelf
	command -v "$READELF" >/dev/null || READELF=readelf
	defs=$("$READELF" -W --dyn-syms usr/lib/libtacplus.so.0.2 | awk '$7 != "UND" && $8 != "" {sub(/@.*/, "", $8); print $8}' | sort -u)
	missing=0
	for sym in $("$READELF" -W --dyn-syms lib/libtacpluscli.so | awk '$7 == "UND" {sub(/@.*/, "", $8); print $8}' | grep '^tac_'); do
		echo "$defs" | grep -qx "$sym" || { echo "  MISSING $sym (libtacpluscli.so)" >&2; missing=1; }
	done
	[ $missing -eq 0 ] || { echo "pe8108: aten-libtacplus lacks symbols libtacpluscli.so needs" >&2; exit 1; }
	cd - >/dev/null
	echo ">>> pe8108 post-build: TACACS+ client from source replaces vendor libtacplus.so.0.2 (libtacpluscli symbols OK)"
fi

# ---------------------------------------------------------------- dsPIC33 reflash deferral
# Off by default: the image ships the vendor ade_init, which reflashes the dsPIC33 meter MCU on
# the first boot after an upgrade. That needs a kernel whose nuc970 serial driver hands the
# vendor libuart_module complete replies, as the 3.10 BSP does: it pushes RX data on the RX
# timeout, not on every FIFO-threshold interrupt (6.18-for-Nuvoton 6af6338). With an older
# 6.18 the reflash fails and leaves the MCU stuck in its bootloader.
# PE8108_DSPIC_DEFER=1 builds the workaround instead: /sbin/ade_init becomes a wrapper
# (files/ade_init) around /sbin/ade_init.vendor that runs files/pe-dspic-defer, so the
# vendor ade_init stays on its "read version" path, plus the test-only trace and
# reflash-once switches. It runs from the wrapper because init_task mounts /nv/* itself.
SB=$TARGET/sbin
# Take the vendor binary from the pristine extracted vendor tree: in an incremental build,
# target/ copies were stripped by target-finalize on the previous make.
VADE=${BUILD_DIR:-$TARGET/../build}/aten-vendor/rootfs/sbin/ade_init
[ -f "$VADE" ] || { echo "pe8108: vendor ade_init not found at $VADE" >&2; exit 1; }
if [ "${PE8108_DSPIC_DEFER:-0}" = 1 ]; then
	install -m 0755 "$VADE" "$SB/ade_init.vendor"
	install -m 0755 "$BOARD/files/ade_init" "$SB/ade_init"
	install -m 0755 "$BOARD/files/pe-dspic-defer" "$SB/pe-dspic-defer"
	echo ">>> pe8108 post-build: dsPIC33 reflash deferral installed (PE8108_DSPIC_DEFER=1)"
else
	# vendor behaviour; also undoes a PE8108_DSPIC_DEFER=1 build in an incremental target/
	install -m 0755 "$VADE" "$SB/ade_init"
	rm -f "$SB/ade_init.vendor" "$SB/pe-dspic-defer"
fi
