#!/bin/bash
# ATEN PE-series hybrid rootfs post-build (shared by PE4102AJ and PE8108). Layers, bottom to top:
#   1. Buildroot userland (from source: busybox, OpenSSL 3, lighttpd, dnsmasq, wpa_supplicant, ...)
#   2. vendor overlay: closed ATEN daemons/libs/CGIs + init glue + web tree, extracted from the
#      user-supplied official firmware (ATEN_VENDOR_FW), minus every open-source component
#      Buildroot already provides
#   3. compat links: uClibc 0.9.33 sonames, absolute paths the blobs hard-code
#   4. CORS layer (board/aten/common/cors/apply-cors.sh) — always last
# then the A7 gate: every NEEDED library and ELF interpreter in the image must resolve.
#
# Called by the per-board wrapper (board/aten/<board>/post-build.sh), which sets
#   ATEN_VENDOR_FW  path of the official firmware image (required)
#   ATEN_BOARD      board name, for the log lines (optional)
set -euo pipefail
TARGET=$1
BOARD=$(cd "$(dirname "$0")" && pwd)
VENDOR_FW=${ATEN_VENDOR_FW:?set by board/aten/<board>/post-build.sh}
VWORK=${BUILD_DIR:-$TARGET/../build}/aten-vendor
VROOT=$VWORK/rootfs

log() { echo ">>> ${ATEN_BOARD:-aten} post-build: $*"; }

# ---------------------------------------------------------------- 2. vendor overlay
[ -f "$VENDOR_FW" ] || { echo "vendor firmware not found: $VENDOR_FW" >&2; exit 1; }
stamp=$(sha256sum "$VENDOR_FW" | cut -c1-16)
if [ ! -f "$VWORK/.stamp-$stamp" ]; then
	log "extracting vendor rootfs from $(basename "$VENDOR_FW")"
	rm -rf "$VWORK"; mkdir -p "$VWORK"
	python3 "$BOARD/vendor/extract-vendor-rootfs.py" "$VENDOR_FW" "$VWORK/vendor.cramfs"
	fsck.cramfs --extract="$VROOT" "$VWORK/vendor.cramfs" >/dev/null
	touch "$VWORK/.stamp-$stamp"
fi

# Open-source parts of the vendor image that Buildroot rebuilds (or that are dead weight).
EXCL=$VWORK/exclude.txt
{
	sed -e 's/#.*//' -e '/^[[:space:]]*$/d' "$BOARD/vendor/vendor-exclude.txt"
	# every busybox applet link (busybox itself is rebuilt)
	(cd "$VROOT" && find . -type l -lname '*busybox' | sed 's#^\./#/#')
	# net-snmp 5.8 (vendor, ATEN MIB compiled into libnetsnmpmibs) -> net-snmp from source +
	# package/aten-snmp-mib dlmod.  Both stacks do not fit in the cramfs, so it is either/or.
	if grep -q '^BR2_PACKAGE_NETSNMP=y' "${BR2_CONFIG:-/dev/null}"; then
		printf '%s\n' /sbin/snmpd /bin/snmptrap '/lib/libnetsnmp*'
	fi
} > "$EXCL"

# Buildroot skeleton/package files that conflict with the vendor init (vendor rcS owns boot).
rm -rf "$TARGET"/etc/init.d/S[0-9]* "$TARGET"/etc/init.d/rcK "$TARGET"/etc/lighttpd \
       "$TARGET"/var/www "$TARGET"/usr/share/udhcpc/default.script.d
rm -f "$TARGET"/etc/{resolv.conf,inittab,fstab}

# etc/{passwd,shadow,group} stay real files in target/: Buildroot's target-finalize
# rewrites etc/shadow on every make.  post-fakeroot.sh swaps them for the vendor's
# /tmp/etc symlinks in the per-image copy.
log "applying vendor overlay ($(wc -l < "$EXCL") exclusions)"
rsync -a --force --exclude-from="$EXCL" \
	--exclude=/etc/passwd --exclude=/etc/shadow --exclude=/etc/group \
	"$VROOT"/ "$TARGET"/

# ---------------------------------------------------------------- 3. compat links
cd "$TARGET"
# uClibc-0.9.33.2 sonames -> uClibc-ng (one merged libc)
ngc=; ngld=
for f in lib/libuClibc-*.so; do [ -e "$f" ] && ngc=${f#lib/}; done
for f in lib/ld-uClibc-*.so; do [ -e "$f" ] && ngld=${f#lib/}; done
if [ -z "$ngc" ] || [ -z "$ngld" ]; then
	echo "uClibc-ng libc not found in $TARGET/lib" >&2
	exit 1
fi
ln -sf "$ngld" lib/ld-uClibc.so.0
for l in c crypt dl m nsl pthread rt util; do
	[ -e "lib/lib$l.so.0" ] && [ ! -L "lib/lib$l.so.0" ] && continue   # real file installed by uClibc-ng
	ln -sf "$ngc" "lib/lib$l.so.0"
done
# unversioned / renamed sonames the blobs NEED
[ -e usr/lib/libfcgi.so ] || ln -sf libfcgi.so.0 usr/lib/libfcgi.so
if [ ! -e usr/lib/libxml2.so.2 ] && [ ! -e lib/libxml2.so.2 ]; then
	# libxml2 >= 2.15 bumped the SONAME (.so.16); blobs + vendor snmpd NEED libxml2.so.2
	for f in usr/lib/libxml2.so.[0-9]*; do
		case ${f#usr/lib/libxml2.so.} in *[!0-9]*) continue ;; esac
		ln -sf "${f#usr/lib/}" usr/lib/libxml2.so.2
	done
fi
# absolute paths hard-coded by blobs / vendor scripts
ln -sfn ../usr/lib/lighttpd lib/lighttpd          # init.d/httpd: lighttpd -m /lib/lighttpd
ln -sf ../usr/sbin/lighttpd sbin/lighttpd          # init.d/httpd EXEC=/sbin/lighttpd
ln -sf ../usr/sbin/dnsmasq sbin/dnsmasq            # dnsmasq_helper: /sbin/dnsmasq -u root -C %s
ln -sf ../usr/bin/openssl bin/openssl
ln -sf ../usr/bin/curl bin/curl                    # maintenance transfers (no wget/tftp on device)
ln -sf ../usr/sbin/wpa_supplicant bin/wpa_supplicant
ln -sf ../usr/sbin/wpa_cli bin/wpa_cli
ln -sf ../usr/sbin/fw_printenv sbin/fw_printenv
ln -sf fw_printenv sbin/fw_setenv
for t in iptables iptables-save iptables-restore ip6tables ip6tables-save ip6tables-restore; do
	[ -e "usr/sbin/$t" ] && ln -sf "../usr/sbin/$t" "sbin/$t"
done
# dropbear (from source, ATEN lockout hooks patched in): sysinit starts plain 'dropbear'
# from PATH.  The vendor shipped one static RSA/DSS host key in the image (identical on every
# unit); instead keep per-device keys on /nv/data, generated on first use (-R).
rm -rf etc/dropbear
ln -sfn /nv/data/dropbear etc/dropbear
cat > sbin/dropbear <<'EOF'
#!/bin/sh
# per-device SSH host keys on /nv/data (see board/aten/pe4102aj/post-build.sh)
mkdir -p /nv/data/dropbear
exec /usr/sbin/dropbear -R "$@"
EOF
chmod 0755 sbin/dropbear
# net-snmp from source: init.d/snmpd runs plain 'snmpd' from PATH, libtrap_api runs
# 'snmptrap' (v1/v2c/v3 MD5+AES); /usr/bin and /usr/sbin are on PATH already.  Keep only
# snmptrap of the clients (no MIB files are installed: OIDs are numeric).
if [ -e usr/sbin/snmpd ]; then
	# vendor copies left in an incremental target/ (the rsync exclude only stops new copies)
	rm -f sbin/snmpd bin/snmptrap lib/libnetsnmp*
	rm -f usr/sbin/snmptrapd usr/lib/libnetsnmptrapd.so*
	for c in usr/bin/snmp* usr/bin/encode_keychange usr/bin/agentxtrap usr/bin/net-snmp-*; do
		case ${c##*/} in snmptrap) ;; *) rm -f "$c" ;; esac
	done
	rm -rf usr/share/snmp
fi
# iptables 1.8 takes /run/xtables.lock; vendor has no /run tmpfs (cramfs is read-only)
rm -rf run; ln -sfn var/run run

# ---------------------------------------------------------------- vendor rcS hardening
# POSIX shm/semaphores (ConfigCache shm_open, sem_open in ~35 blobs) live in /dev/shm.  The
# vendor rcS only mkdir's it and relies on /dev being a writable devtmpfs; mount a tmpfs so
# it also works when devtmpfs is not auto-mounted (seen on HIL: shm_open ENOENT).
if ! grep -q 'tmpfs /dev/shm' etc/init.d/rcS; then
	sed -i 's#^mount -t devpts devpts /dev/pts$#&\ngrep -q " /dev/shm " /proc/mounts || mount -t tmpfs -o mode=1777 tmpfs /dev/shm#' etc/init.d/rcS
	grep -q 'tmpfs /dev/shm' etc/init.d/rcS || { echo "rcS: devpts anchor not found" >&2; exit 1; }
fi

# The blobs start helpers with execvp() (libuserio doExec: init_task -> model_init_task in
# /sbin), which needs an exported PATH.  busybox init exports one, but rcS run from
# init=/bin/sh (bring-up/HIL) inherits none: ash's default path is not exported, execvp
# falls back to /bin:/usr/bin, and init_task fails "error on model init".
if ! grep -q '^export PATH=' etc/init.d/rcS; then
	sed -i '1a export PATH=/sbin:/usr/sbin:/bin:/usr/bin' etc/init.d/rcS
fi

# SoC watchdog guard (files/wdt-guard): arms /dev/watchdog right after 'mount -a' and
# keeps kicking only while monitord/burnIn_mgr is up (boot deadline 600 s).  The
# external WDI is fed by the kernel and misses userspace hangs; this covers a hang
# before monitord is up, or monitord itself dying.
install -D -m 0755 "$BOARD/files/wdt-guard" sbin/wdt-guard
if ! grep -q 'wdt-guard' etc/init.d/rcS; then
	sed -i '/^mount -a$/a /sbin/wdt-guard </dev/null >/dev/null 2>\&1 \&' etc/init.d/rcS
	grep -q '^/sbin/wdt-guard </dev/null >/dev/null 2>&1 &$' etc/init.d/rcS || { echo "rcS: 'mount -a' anchor not found" >&2; exit 1; }
fi

# ---------------------------------------------------------------- size: drop what nothing uses
# lighttpd 1.4.82 builds mod_fastcgi/rewrite/redirect/setenv/access in; the vendor conf only
# loads mod_cgi + mod_openssl as plugins, and h2proto auto-loads mod_h2.
for m in usr/lib/lighttpd/mod_*.so; do
	case ${m##*/} in mod_cgi.so|mod_openssl.so|mod_h2.so) ;; *) rm -f "$m" ;; esac
done
# test/dev/example tools installed by library packages
rm -f usr/bin/pcretest usr/bin/pcregrep usr/bin/pcre2test usr/bin/pcre2grep \
      usr/bin/xmllint usr/bin/xmlcatalog usr/bin/iptables-xml usr/bin/wcurl \
      usr/bin/msgfmt usr/bin/msgmerge usr/bin/xgettext \
      usr/sbin/radexample usr/sbin/radembedded usr/sbin/radlogin usr/sbin/radstatus \
      usr/sbin/radacct usr/sbin/radiusclient usr/sbin/login.radius usr/sbin/lighttpd-angel

# ---------------------------------------------------------------- mountpoints (empty dirs)
mkdir -p dev proc sys tmp var factory lib/modules account.def \
         nv/config nv/config2 nv/data nv/data2 nv/event nv/event2

# ---------------------------------------------------------------- vendor bug fixes
# Closed binaries patched in place. Each step requires an exact match, so a different
# vendor build fails here instead of being patched in the wrong place. PE4102G 1.0.069
# and PE8208_NUC977 1.0.097 ship the same libfcgi_user.so; their logInfo.cgi builds
# differ but contain the same code.
VFIX=$BOARD/vendor
# libfcgi_user.so (restful.fcgi, every /api/ REST call) answered ANY request Origin with
# "Access-Control-Allow-Origin: <origin>" plus "Access-Control-Allow-Credentials: true",
# so any web site could drive the PDU with a logged-in browser's session. Replace the
# header format (used at 3 snprintf sites, same length) with a harmless security header.
# /api/ is then same-origin only. Cross-origin access goes through /cors-api/, which
# answers only the admin's Allowed-Origins list (cors layer below).
python3 "$VFIX/replace-cstring.py" "Access-Control-Allow-Origin: %s" "X-Content-Type-Options: nosniff" \
	"$TARGET/lib/libfcgi_user.so"
# logInfo.cgi printed an uninitialised stack word as allEventCount when a request lacked
# reNew/startIndex/eventsPerPage or failed validation. Zero it in the prologue: a
# redundant "mov r3, #0" (r3 is already 0) becomes "str r3, [fp, #-64]".
python3 "$VFIX/replace-bytes.py" "$TARGET/web/cgi/logInfo.cgi" \
	0030a0e32b304be50030a0e32a304be5 0030a0e32b304be540300be52a304be5
# Plaintext passwords in syslog (/var/log/messages, and any remote syslog server). Each
# call site keeps its argument list; the format consumes the secret with "%.0s", which
# prints nothing and never reads the string.
#  - Login_entry (liblogin_api.so: web login.cgi and every session check) logged every
#    wrong web password: "error@Login_entry: password(<typed password>) is not correct"
python3 "$VFIX/replace-cstring.py" "error@%s: password(%s) is not correct" \
	"error@%s: password%.0s is not correct" "$TARGET/lib/liblogin_api.so"
#  - RESTfulUser_checkUserNamePwd (REST /api/ auth; restful.fcgi carries its own copy of
#    librestful_user.so's code) logged every failed REST login as "Account_auth(user : password)"
python3 "$VFIX/replace-cstring.py" "%s %d: Account_auth(%s : %s)" "%s %d: Account_auth(%s:%.0s)" \
	"$TARGET/web/cgi/restful.fcgi" "$TARGET/lib/librestful_user.so"
#  - accounts.cgi logged the new user / SNMP password when the default-password check failed
python3 "$VFIX/replace-cstring.py" \
	"%s : User_checkDefaultPwdLock(check user pwd) error, index =%d, value = %s." \
	"%s : User_checkDefaultPwdLock(check user pwd) error, index =%d, hidden%.0s." \
	"$TARGET/web/cgi/accounts.cgi"
python3 "$VFIX/replace-cstring.py" \
	"%s : User_checkDefaultPwdLock(check snmp/telnet pwd) error, index =%d, value = %s." \
	"%s : User_checkDefaultPwdLock(check snmp/telnet pwd) error, index =%d, hidden%.0s." \
	"$TARGET/web/cgi/accounts.cgi"
#  - login.cgi logged name and password of every failed web login
python3 "$VFIX/replace-cstring.py" \
	"%s %d : Login_entry() error, name=%s, pwd=%s." \
	"%s %d : Login_entry() error, name=%s, pw%.0s." "$TARGET/web/cgi/login.cgi"
#  - restore.cgi logged the config-backup password when a restore failed (wrong password)
python3 "$VFIX/replace-cstring.py" \
	"%s %d : Config_unpack(File=%s, Pwd=%s) error." \
	"%s %d : Config_unpack(File=%s, Pw%.0s) error." "$TARGET/web/cgi/restore.cgi"
#  - ieee8021x.cgi logged the 802.1X private-key passphrase when the key did not verify
python3 "$VFIX/replace-cstring.py" \
	"%s %d : Certctrl_verifyPriCert(pwd=%s) respCode = %d" \
	"%s %d : Certctrl_verifyPriCert(pw%.0s) respCode = %d" "$TARGET/web/cgi/ieee8021x.cgi"
#  - device_lock.cgi logged the new password when storing it failed
python3 "$VFIX/replace-cstring.py" \
	"User_setStr(USER_PWD_STR) failed, pszPwd: %s" \
	"User_setStr(USER_PWD_STR) failed, pszPwd%.0s" "$TARGET/web/cgi/device_lock.cgi"
#  - mail_ctrl_mgr (mail control) logged the curl user:password on every mail-server error,
#    and the configured mail-command password when a mail carried a wrong one
python3 "$VFIX/replace-cstring.py" \
	"[error@%s]url(%s), cmd(%s), userpwd(%s),curl_easy_perform() failed: %s" \
	"[error@%s]url(%s), cmd(%s), userpwd%.0s,curl_easy_perform() failed: %s" \
	"$TARGET/bin/mail_ctrl_mgr"
python3 "$VFIX/replace-cstring.py" "[error@%s] Wrong password (%s)" "[error@%s] Wrong password %.0s" \
	"$TARGET/bin/mail_ctrl_mgr"
#  - TacplusCli_authenUser (libtacpluscli.so, PE8108 only) logged the password and the
#    TACACS+ shared secret at debug level on every TACACS+ web login
if [ -e "$TARGET/lib/libtacpluscli.so" ]; then
	python3 "$VFIX/replace-cstring.py" "%s: name:%s, pwd:%s, ip:%s, sharekey:%s" \
		"%s: name:%s, pwd:%.0s*, ip:%s,key:%.0s*" "$TARGET/lib/libtacpluscli.so"
fi

# ---------------------------------------------------------------- vendor schema fix
# unique ids for the vendor's copy-paste duplicates (merge key of saved config / backup restore).
# The FIX table in fix-config-ids.py matches the PE4102G 1.0.069 defconfig. The PE8208_NUC977
# 1.0.097 defconfig (PE8108) has the same 10 duplicate nodes and produces a byte-identical
# migration map. A firmware with different duplicates fails here (strict old-id check), and
# then needs its own table.
python3 "$BOARD/vendor/fix-config-ids.py" "$TARGET/etc/conf/defconfig.xml" \
	--map "$TARGET/etc/conf/config-id-migrate.map"
# settings saved under the old ids keep their values: migrate /nv before sysinit merges it
[ -x "$TARGET/usr/sbin/pe-config-idmap" ] || { echo "pe-config-idmap missing: enable BR2_PACKAGE_PE_CONFIG_IDMIGRATE" >&2; exit 1; }
install -D -m 0755 "$BOARD/files/pe-config-idmigrate" "$TARGET/sbin/pe-config-idmigrate"
if ! grep -q 'pe-config-idmigrate' "$TARGET/etc/init.d/rcS"; then
	sed -i 's#^init_task$#&\n/sbin/pe-config-idmigrate#' "$TARGET/etc/init.d/rcS"
	grep -q '^/sbin/pe-config-idmigrate$' "$TARGET/etc/init.d/rcS" || { echo "rcS: 'init_task' anchor not found" >&2; exit 1; }
fi

# ---------------------------------------------------------------- 4. CORS layer (last)
sh "$BOARD/cors/apply-cors.sh" "$TARGET"

# ---------------------------------------------------------------- A7 gate: NEEDED closure
log "A7: checking NEEDED/interpreter closure"
READELF=${TARGET_CROSS:-arm-buildroot-linux-uclibcgnueabi-}readelf
command -v "$READELF" >/dev/null || READELF=readelf
# in_target <path>: does <path> exist inside the image?  Symlinks are followed with the
# image as root (the vendor ships absolute links such as /lib/libcgic.so -> /web/cgi/...).
in_target() {
	local p=${1#/} l _
	for _ in 1 2 3 4 5 6 7 8; do
		[ -L "$TARGET/$p" ] || break
		l=$(readlink "$TARGET/$p")
		case $l in
		/*) p=${l#/} ;;
		*) p=$(dirname "$p")/$l ;;
		esac
	done
	[ -e "$TARGET/$p" ] && [ ! -L "$TARGET/$p" ]
}
missing=0
while IFS= read -r -d '' f; do
	head -c4 "$f" 2>/dev/null | grep -q 'ELF' || continue
	interp=$("$READELF" -lW "$f" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
	if [ -n "$interp" ] && ! in_target "$interp"; then echo "  MISSING interp $interp <- ${f#./}"; missing=1; fi
	for n in $("$READELF" -dW "$f" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p'); do
		in_target "lib/$n" || in_target "usr/lib/$n" || { echo "  MISSING $n <- ${f#./}"; missing=1; }
	done
done < <(find . -type f -print0)
[ $missing -eq 0 ] || { echo "A7 FAIL: unresolved libraries (see above)" >&2; exit 1; }
log "A7 PASS"
