/*
 * Hooks for the "users" area of the ATEN PE MIB: the user list table, the four device-lock
 * objects (SNMP communities / SNMPv3 passwords), and miscellaneous device objects (serial
 * number, firmware version, station count/state, reboot, web server ports, model detection).
 *
 * Ported from the vendor libnetsnmpmibs.so.35 (rootfs 1.0.069); each hook carries its vendor
 * address.  Vendor log lines that printed credentials (passwords, communities) are kept
 * without the secret.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "aten_engine.h"

/* The vendor plugin hard-codes its firmware release; set per board by
 * BR2_PACKAGE_ATEN_SNMP_MIB_FW_VERSION (aten-snmp-mib.mk). Format x.y.zzz. */
#ifndef ATEN_FW_VERSION
#define ATEN_FW_VERSION "1.0.069"
#endif
_Static_assert(sizeof(ATEN_FW_VERSION) == 8, "ATEN_FW_VERSION must be x.y.zzz");

#define LOG(prio, ...) syslog(prio, "aten_pdu: " __VA_ARGS__)

/* ------------------------------------------------------------------ vendor API */

/* libuser_info.so (prototypes from the call sites) */
VAPI(int, User_getInt, (int key, int uid, int *out))
VAPI(int, User_getBool, (int key, int uid, vbool *out))
VAPI(int, User_getStr, (int key, int uid, char *out, size_t size))
VAPI(int, User_setStr, (int key, int uid, const char *s, size_t len, int flag))	/* flag: guess, always 0 */
VAPI(int, User_setBool, (int key, int uid, vbool v))
VAPI(int, User_setDefaultPwdLock, (int type, vbool locked))
/* libsession_api.so */
VAPI(int, Session_renameOwner, (int type, const char *oldName, const char *newName))
/* libwebsrv_config_api.so */
VAPI(int, Websrv_changePorts, (int http, int https))
VAPI(int, Websrv_restart, (void))
VAPI(int, Websrv_setOnlyHttps, (vbool on))
/* libuserio.so */
VAPI(int, doSystem, (const char *fmt, ...))
VAPI(vbool, isFileExist, (const char *path))
/* libfile_lock_critical_api.so */
VAPI(int, FileLock_getLock, (const char *path, int *fd, int mode))
VAPI(int, FileLock_releaseLock, (const char *path, int *fd))

/* libxmlconfig.so: xmlConfig_fillElement() writes { type, name[0x65] } */
typedef struct XmlElement {
	int  type;
	char name[0x65];
} XmlElement;
VAPI(int, xmlConfig_fillElement, (XmlElement *e, const char *name, int type))
VAPI(int, xmlFile_get, (const char *file, const char *root, XmlElement *e, char *out, size_t size))

/* User_* keys */
enum { USER_ENABLE = 0, USER_NAME = 1, USER_PASSWORD = 2, USER_TYPE = 3, USER_PRIVATE_STR = 5 };
/* User_{check,set}DefaultPwdLock types */
enum { LOCK_V1_READ = 3, LOCK_V1_WRITE = 4, LOCK_V3_AUTH = 5, LOCK_V3_PRIV = 6 };
/* ConfigCache ids */
enum {
	CC_PWD_UPPER = 0x08, CC_PWD_LOWER = 0x09, CC_PWD_DIGIT = 0x0a,
	CC_V1_READ_COMMUNITY = 0x1a, CC_V1_WRITE_COMMUNITY = 0x1b,
	CC_V3_AUTH_PWD = 0x1d, CC_V3_PRIV_PWD = 0x1e,
	CC_USR_NAME_MINLEN = 0x2c, CC_USR_PWD_MINLEN = 0x2d,
	CC_HTTP_PORT = 0x2f, CC_HTTPS_PORT = 0x30,
};

#define NUSERS		9
#define PA_STAS		16
#define PA_PORTS	42	/* port-auth characters per station */
#define SNMPD_RELOAD	"delaycmd -c \"/etc/init.d/snmpd reload\" -d 1"

/* ------------------------------------------------------------------ shared vendor helpers */

/* validateParameters (vendor 0x31f40) */
static int
vp(const char *fn, const SubDesc *s, const HandlerInfo *hi)
{
	if (!s || !hi || !hi->internal || !hi->external) {
		LOG(LOG_ERR, "%s: NULL input", fn);
		return -1;
	}
	if (hi->sta > 15) {
		LOG(LOG_ERR, "%s: Error station ID = %u", fn, hi->sta);
		return -1;
	}
	if (s->id < -1) {
		LOG(LOG_ERR, "%s: Error key = %d", fn, s->id);
		return -1;
	}
	if (s->itype == IT_STR && hi->internalSize == 0) {
		LOG(LOG_ERR, "%s: Error type = ASN_STR and internalSize = 0", fn);
		return -1;
	}
	if ((s->asn == AT_STR || s->asn == AT_MAC) && hi->externalSize == 0) {
		LOG(LOG_ERR, "%s: Error type = ASN_STR/MAC and externalSize = 0", fn);
		return -1;
	}
	return 0;
}

/* table row (0-based) -> user index: row 9 (idx 8) is the administrator, uid 0 (vendor 0x3ead4) */
static int
row_to_uid(int idx, int *uid)
{
	if (!uid)
		return -1;
	if (idx == 8)
		*uid = 0;
	else if ((unsigned)idx < 8)
		*uid = idx + 1;
	else
		return -1;
	return 0;
}

/* getSNMPPortAuth (vendor 0x3e938): '0'..'3' -> 1..4 */
static int
port_auth_to_snmp(char c, int32_t *out)
{
	if (!out)
		return -1;
	if (c < '0' || c > '3') {
		LOG(LOG_ERR, "getSNMPPortAuth: Unknown user port auth = %d", (unsigned char)c);
		return -1;
	}
	*out = c - '0' + 1;
	return 0;
}

/* getInternalPortAuth (vendor 0x3ea14): 1..3 -> '0'..'2' (4 is not settable) */
static int
port_auth_from_snmp(int v, char *out)
{
	if (!out)
		return -1;
	if (v < 1 || v > 3) {
		LOG(LOG_ERR, "getInternalPortAuth: Unknown user port auth = %d", v);
		return -1;
	}
	*out = (char)('0' + v - 1);
	return 0;
}

/* vendor 0x3eb58: does s contain a character in [lo, hi] */
static int
has_char_in(const char *s, unsigned char lo, unsigned char hi)
{
	if (!s)
		return 0;
	for (; *s; s++)
		if ((unsigned char)*s >= lo && (unsigned char)*s <= hi)
			return 1;
	return 0;
}

/* isPwdValid (vendor 0x3ec04): password policy from ConfigCache; 1 = valid */
static int
pwd_valid(uint8_t sta, const char *pw)
{
	vbool b;

	if (!pw)
		return 0;
	if (p_ConfigCache_getBool(sta, CC_PWD_UPPER, 0, &b))
		return 0;
	if (b && !has_char_in(pw, 'A', 'Z')) {
		LOG(LOG_ERR, "isPwdValid: password must contain one upper case");
		return 0;
	}
	if (p_ConfigCache_getBool(sta, CC_PWD_LOWER, 0, &b))
		return 0;
	if (b && !has_char_in(pw, 'a', 'z')) {
		LOG(LOG_ERR, "isPwdValid: password must contain one lower case");
		return 0;
	}
	if (p_ConfigCache_getBool(sta, CC_PWD_DIGIT, 0, &b))
		return 0;
	if (b && !has_char_in(pw, '0', '9')) {
		LOG(LOG_ERR, "isPwdValid: password must contain one number");
		return 0;
	}
	return 1;
}

/* per-user port authorisation: USER_PRIVATE_STR = up to 16 "-"-separated 42-char strings */
typedef struct PortAuth {
	int  uid;
	char auth[PA_STAS][PA_PORTS];
} PortAuth;

/* getPortAuthInfoFromConfigs (vendor 0x3edec) */
static int
port_auth_load(int uid, PortAuth *pa)
{
	char str[0x2b0], *save = NULL, *tok, *p = str;
	unsigned i = 0;
	size_t n;

	if (!pa)
		return -1;
	if (VCALL(User_getStr, USER_PRIVATE_STR, uid, str, sizeof(str)))
		return -1;
	str[sizeof(str) - 1] = 0;	/* the vendor trusted User_getStr to terminate */
	/* the administrator defaults to '2', everybody else to '0' */
	memset(pa->auth, uid == 0 ? '2' : '0', sizeof(pa->auth));
	while ((tok = strtok_r(p, "-", &save))) {
		p = NULL;
		if (i > 15) {
			LOG(LOG_ERR, "getPortAuthInfoFromConfigs: Error staId = %u", i);
			return -1;
		}
		n = strlen(tok);
		if (n > PA_PORTS)
			n = PA_PORTS;
		memcpy(pa->auth[i], tok, n);
		i++;
	}
	pa->uid = uid;
	return 0;
}

/* setPortAuthInfoArrayToConfig (vendor 0x3ef6c) */
static int
port_auth_save(const PortAuth *pa)
{
	char str[PA_STAS * (PA_PORTS + 1)];
	unsigned i, nsta;
	size_t pos = 0;
	int n = 0;

	if (p_Model_getInt(0x45 /* PON_SUPPORT_NUM */, 0, &n)) {
		LOG(LOG_ERR, "setPortAuthInfoArrayToConfig: Model_getStaInt(MODEL_INT_PON_SUPPORT_NUM) error.");
		return -1;
	}
	if (!pa)
		return -1;
	nsta = (unsigned)n;
	if (nsta > PA_STAS)	/* the vendor did not bound this (stack overflow) */
		nsta = PA_STAS;
	for (i = 0; i < nsta; i++) {
		memcpy(str + pos, pa->auth[i], PA_PORTS);
		pos += PA_PORTS;
		if (i < PA_STAS - 1)
			str[pos++] = '-';
	}
	str[pos] = 0;
	if (VCALL(User_setStr, USER_PRIVATE_STR, pa->uid, str, pos, 0)) {
		LOG(LOG_ERR, "setPortAuthInfoArrayToConfig: User_setStr() failed, key = USER_PRIVATE_STR, idx = %d",
		    pa->uid);
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ user list table */

/* vendor 0x3f134 */
int
getUsrType(const SubDesc *s, HandlerInfo *hi)
{
	int uid, t;

	if (vp("getUsrType", s, hi) || row_to_uid(hi->idx, &uid) || VCALL(User_getInt, USER_TYPE, uid, &t))
		return -1;
	if (t == 0 || t == 1)
		*(int32_t *)hi->external = 1;
	else if (t == 2)
		*(int32_t *)hi->external = 2;
	else {
		LOG(LOG_ERR, "getUsrType: Error usrType = %d", t);
		return -1;
	}
	return 0;
}

/* vendor 0x3f26c: a disabled user reads as "" */
int
getUsrName(const SubDesc *s, HandlerInfo *hi)
{
	int uid;
	vbool en;

	if (vp("getUsrName", s, hi) || row_to_uid(hi->idx, &uid) || VCALL(User_getBool, USER_ENABLE, uid, &en))
		return -1;
	if (!en) {
		*(char *)hi->external = 0;
		return 0;
	}
	return VCALL(User_getStr, USER_NAME, uid, hi->external, hi->externalSize) ? -1 : 0;
}

/* vendor 0x3f368 */
int
setUsrName(const SubDesc *s, HandlerInfo *hi)
{
	char cur[0x11];
	const char *name;
	int uid, minlen, len, ret = -1;
	unsigned i;

	if (vp("setUsrName", s, hi) || row_to_uid(hi->idx, &uid) ||
	    p_ConfigCache_getInt(hi->sta, CC_USR_NAME_MINLEN, 0, &minlen))
		return -1;
	name = hi->external;
	len = (int)strlen(name);
	if (len < minlen) {
		LOG(LOG_ERR, "setUsrName: The length(%d) of data(%s) must be bigger or equal than %d",
		    len, name, minlen);
		return -1;
	}
	for (i = 0; i < NUSERS; i++) {
		if ((int)i == uid)
			continue;
		if (VCALL(User_getStr, USER_NAME, (int)i, cur, sizeof(cur)))
			break;
		if (!strcmp(cur, name)) {
			LOG(LOG_ERR, "setUsrName: The same user name = %s with idx = %u", name, i);
			break;
		}
	}
	if (i == NUSERS && !VCALL(User_getStr, USER_NAME, uid, cur, sizeof(cur)) &&
	    !VCALL(User_setStr, USER_NAME, uid, name, (size_t)len, 0))
		ret = 0;
	if (ret == 0 && VCALL(Session_renameOwner, 1, cur, name))	/* failure is only logged */
		LOG(LOG_ERR, "setUsrName: User old name = %s, new name = %s", cur, name);
	return ret;
}

/* vendor 0x3f618: never reveals the password */
int
getUsrPassword(const SubDesc *s, HandlerInfo *hi)
{
	int uid;

	if (vp("getUsrPassword", s, hi) || row_to_uid(hi->idx, &uid))
		return -1;
	if (hi->externalSize <= 6) {
		LOG(LOG_ERR, "getUsrPassword: externalSize(%u) must >= 7", hi->externalSize);
		return -1;
	}
	snprintf(hi->external, hi->externalSize, "******");
	return 0;
}

/* vendor 0x3f70c */
int
setUsrPassword(const SubDesc *s, HandlerInfo *hi)
{
	const char *pw;
	int uid, minlen, len;

	if (vp("setUsrPassword", s, hi) || row_to_uid(hi->idx, &uid) ||
	    p_ConfigCache_getInt(hi->sta, CC_USR_PWD_MINLEN, 0, &minlen))
		return -1;
	pw = hi->external;
	len = (int)strlen(pw);
	if (len < minlen) {
		/* the vendor also printed the password here */
		LOG(LOG_ERR, "setUsrPassword: The length(%d) of the password must be bigger or equal than %d",
		    len, minlen);
		return -1;
	}
	if (!pwd_valid((uint8_t)hi->sta, pw))
		return -1;
	return VCALL(User_setStr, USER_PASSWORD, uid, pw, (size_t)len, 0) ? -1 : 0;
}

/*
 * vendor 0x3f888: one column per outlet (s->fixidx); 1..3 from the user's port-auth string,
 * 4 when the outlet does not exist or the model has no per-port metering.
 */
int
getUsrPortAuth(const SubDesc *s, HandlerInfo *hi)
{
	PortAuth pa;
	int outlets, uid;
	vbool perport;

	if (vp("getUsrPortAuth", s, hi) ||
	    aten_getPartModelInfo(hi->sta & 0xff, PM_OUTLETS, &outlets) ||
	    aten_getPartModelInfo(hi->sta & 0xff, PM_PERPORT_METER, &perport) ||
	    row_to_uid(hi->idx, &uid))
		return -1;
	if (!perport || (int)s->fixidx >= outlets) {
		*(int32_t *)hi->external = 4;
		return 0;
	}
	if (s->fixidx >= PA_PORTS || port_auth_load(uid, &pa))	/* fixidx bound: not in the vendor */
		return -1;
	return port_auth_to_snmp(pa.auth[hi->sta][s->fixidx], hi->external) ? -1 : 0;
}

/* vendor 0x3fa30 */
int
setUsrPortAuth(const SubDesc *s, HandlerInfo *hi)
{
	PortAuth pa;
	int outlets, uid;
	vbool perport;

	if (vp("setUsrPortAuth", s, hi) ||
	    aten_getPartModelInfo(hi->sta & 0xff, PM_OUTLETS, &outlets) ||
	    aten_getPartModelInfo(hi->sta & 0xff, PM_PERPORT_METER, &perport) ||
	    row_to_uid(hi->idx, &uid))
		return -1;
	if (uid == 0) {
		LOG(LOG_ERR, "setUsrPortAuth: It can't be set with idx = %d", uid);
		return -1;
	}
	if (!perport) {
		LOG(LOG_ERR, "setUsrPortAuth: Outlet doesn't have per port reading");
		return -1;
	}
	if ((int)s->fixidx >= outlets) {
		LOG(LOG_ERR, "setUsrPortAuth: portIdx >= outletNum (%u >= %d)", s->fixidx, outlets);
		return -1;
	}
	if (s->fixidx >= PA_PORTS || port_auth_load(uid, &pa) ||
	    port_auth_from_snmp(*(int32_t *)hi->external, &pa.auth[hi->sta][s->fixidx]) ||
	    port_auth_save(&pa))
		return -1;
	return 0;
}

/* vendor 0x3fc90 */
int
getUsrEnable(const SubDesc *s, HandlerInfo *hi)
{
	int uid;
	vbool en;

	if (vp("getUsrEnable", s, hi) || row_to_uid(hi->idx, &uid) || VCALL(User_getBool, USER_ENABLE, uid, &en))
		return -1;
	*(int32_t *)hi->external = en ? 2 : 1;
	return 0;
}

/*
 * vendor 0x3fd60: enabling needs a name and a password; disabling wipes name, password and
 * sets the port-auth string to 42 '0' (one station).
 */
int
setUsrEnable(const SubDesc *s, HandlerInfo *hi)
{
	char buf[0x32];
	int uid, v, ret = -1;
	vbool en;

	if (vp("setUsrEnable", s, hi) || row_to_uid(hi->idx, &uid))
		return -1;
	if (uid == 0) {
		LOG(LOG_ERR, "setUsrEnable: It can't be set with idx = %d", uid);
		return -1;
	}
	v = *(int32_t *)hi->external;
	if (v == 2)
		en = 1;
	else if (v == 1)
		en = 0;
	else {
		LOG(LOG_ERR, "setUsrEnable: error value = %d", v);
		return -1;
	}
	if (en) {
		if (VCALL(User_getStr, USER_NAME, uid, buf, sizeof(buf)))
			goto out;
		if (!buf[0]) {
			LOG(LOG_ERR, "setUsrEnable: user name mustn't be NULL, idx = %d", uid);
			goto out;
		}
		if (VCALL(User_getStr, USER_PASSWORD, uid, buf, sizeof(buf)))
			goto out;
		if (!buf[0]) {
			LOG(LOG_ERR, "setUsrEnable: password mustn't be NULL, idx = %d", uid);
			goto out;
		}
		if (!VCALL(User_setBool, USER_ENABLE, uid, en))
			ret = 0;
		goto out;
	}
	buf[0] = 0;
	if (VCALL(User_setBool, USER_ENABLE, uid, en) ||
	    VCALL(User_setStr, USER_NAME, uid, buf, 0, 0) ||
	    VCALL(User_setStr, USER_PASSWORD, uid, buf, 0, 0))
		goto out;
	memset(buf, '0', PA_PORTS);
	buf[PA_PORTS] = 0;
	if (VCALL(User_setStr, USER_PRIVATE_STR, uid, buf, strlen(buf), 0)) {
		LOG(LOG_ERR, "setUsrEnable: User_setStr() failed, key = USER_PRIVATE_STR, idx = %d", uid);
		goto out;
	}
	ret = 0;
out:
	memset(buf, 0, sizeof(buf));	/* may hold the password */
	return ret;
}

/* ------------------------------------------------------------------ device locks */

/* all four read back masked */
static int
get_lock_mask(const char *fn, const SubDesc *s, HandlerInfo *hi)
{
	if (vp(fn, s, hi))
		return -1;
	snprintf(hi->external, hi->externalSize, "********||********");
	return 0;
}

/*
 * "first||second" (strtok semantics: any run of '|' separates).  While the default-password
 * lock (lockA or lockB) is set, neither new value may equal the stored one.  Then both are
 * stored, the locks cleared and snmpd reloaded.
 */
static int
set_lock_pair(const char *fn, const SubDesc *s, HandlerInfo *hi, int lockA, int lockB,
	      int idA, int idB, int pctu)
{
	char curA[0x14], curB[0x14], *save = NULL, *a, *b;
	vbool la = 1, lb = 1;
	int ret = -1;

	if (vp(fn, s, hi)) {
		if (pctu < 0)	/* setStaReadWriteCommunity logs this one */
			LOG(LOG_ERR, "%s: validateParameters fail", fn);
		return -1;
	}
	a = strtok_r(hi->external, "||", &save);
	b = strtok_r(NULL, "||", &save);
	if (!a || !b) {
		LOG(LOG_ERR, "%s: Not found seperator '||' error.", fn);
		return -1;
	}
	if (p_User_checkDefaultPwdLock(lockA, &la) || p_User_checkDefaultPwdLock(lockB, &lb)) {
		LOG(LOG_ERR, "%s: User_checkDefaultPwdLock() error.", fn);
		return -1;
	}
	if (la || lb) {
		if (p_ConfigCache_getStr(0, idA, 0, curA, sizeof(curA)) ||
		    p_ConfigCache_getStr(0, idB, 0, curB, sizeof(curB))) {
			LOG(LOG_ERR, "%s: ConfigCache_getStr() error.", fn);
			goto out;
		}
		if (!strcmp(a, curA) || !strcmp(b, curB)) {
			LOG(LOG_ERR, "%s: New password is same as default password.", fn);
			goto out;
		}
	}
	if (p_ConfigCache_setStr(0, idA, 0, a, strlen(a)) || p_ConfigCache_setStr(0, idB, 0, b, strlen(b))) {
		LOG(LOG_ERR, "%s: ConfigCache_setStr() error.", fn);
		goto out;
	}
	if (VCALL(User_setDefaultPwdLock, lockA, 0) || VCALL(User_setDefaultPwdLock, lockB, 0)) {
		LOG(LOG_ERR, "%s: User_setDefaultPwdLock() error.", fn);
		goto out;
	}
	if (pctu > 0)
		(void)VCALL(doSystem, "delaycmd -c \"/etc/init.d/snmpd reload\" -d %u", 1u);
	else
		(void)VCALL(doSystem, SNMPD_RELOAD);
	ret = 0;
out:
	memset(curA, 0, sizeof(curA));
	memset(curB, 0, sizeof(curB));
	return ret;
}

/* vendor 0x3c218 */
int
getReadWriteCommunity(const SubDesc *s, HandlerInfo *hi)
{
	return get_lock_mask("getReadWriteCommunity", s, hi);
}

/* vendor 0x3c298 */
int
setReadWriteCommunity(const SubDesc *s, HandlerInfo *hi)
{
	return set_lock_pair("setReadWriteCommunity", s, hi, LOCK_V1_READ, LOCK_V1_WRITE,
			     CC_V1_READ_COMMUNITY, CC_V1_WRITE_COMMUNITY, 0);
}

/* vendor 0x3c6f4 */
int
getAuthPrivPwd(const SubDesc *s, HandlerInfo *hi)
{
	return get_lock_mask("getAuthPrivPwd", s, hi);
}

/* vendor 0x3c774 */
int
setAuthPrivPwd(const SubDesc *s, HandlerInfo *hi)
{
	return set_lock_pair("setAuthPrivPwd", s, hi, LOCK_V3_AUTH, LOCK_V3_PRIV,
			     CC_V3_AUTH_PWD, CC_V3_PRIV_PWD, 1);
}

/* vendor 0x401b0 */
int
getStaReadWriteCommunity(const SubDesc *s, HandlerInfo *hi)
{
	return get_lock_mask("getStaReadWriteCommunity", s, hi);
}

/* vendor 0x40230: same as setReadWriteCommunity (always station 0's config) */
int
setStaReadWriteCommunity(const SubDesc *s, HandlerInfo *hi)
{
	return set_lock_pair("setStaReadWriteCommunity", s, hi, LOCK_V1_READ, LOCK_V1_WRITE,
			     CC_V1_READ_COMMUNITY, CC_V1_WRITE_COMMUNITY, -1);
}

/* vendor 0x406bc */
int
getStaAuthPrivPwd(const SubDesc *s, HandlerInfo *hi)
{
	return get_lock_mask("getStaAuthPrivPwd", s, hi);
}

/* vendor 0x4080c: same as setAuthPrivPwd */
int
setStaAuthPrivPwd(const SubDesc *s, HandlerInfo *hi)
{
	return set_lock_pair("setStaAuthPrivPwd", s, hi, LOCK_V3_AUTH, LOCK_V3_PRIV,
			     CC_V3_AUTH_PWD, CC_V3_PRIV_PWD, 0);
}

/* ------------------------------------------------------------------ misc */

/* vendor 0x34888: <sn> of /factory/factory.xml under the factory file lock */
int
getSerialNumber(const SubDesc *s, HandlerInfo *hi)
{
	static const char file[] = "/factory/factory.xml", lock[] = "/tmp/factoryLock";
	XmlElement e;
	char sn[0x40];
	int fd = 0;

	if (vp("getSerialNumber", s, hi))
		return -1;
	if (!vapi_isFileExist() || !vapi_isFileExist()(file))
		return -1;
	memset(&e, 0, sizeof(e));
	memset(sn, 0, sizeof(sn));
	(void)VCALL(FileLock_getLock, lock, &fd, 2);
	(void)VCALL(xmlConfig_fillElement, &e, "sn", 0);
	if (VCALL(xmlFile_get, file, "factory", &e, sn, sizeof(sn))) {
		LOG(LOG_NOTICE, "getSerialNumber: get factory SN failed, get default SN");
		strcpy(sn, "xxxx-aaa-bbbb");
	}
	(void)VCALL(FileLock_releaseLock, lock, &fd);
	sn[sizeof(sn) - 1] = 0;
	if (hi->sta != 0)
		return -1;
	snprintf(hi->external, hi->externalSize, "%s", sn);	/* vendor: sn was the format */
	return 0;
}

/* vendor 0x39ef4: hard-coded by the vendor */
int
getDevFWVer(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("getDevFWVer", s, hi) || hi->sta != 0)
		return -1;
	snprintf(hi->external, hi->externalSize, "%s", ATEN_FW_VERSION);
	return 0;
}

/* vendor 0x42cec; CommonSta_getNowStaCnt (vendor 0x40134) is a constant 1 */
int
getStaCnt(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("getStaCnt", s, hi))
		return -1;
	*(int32_t *)hi->external = 1;
	return 0;
}

/* vendor 0x42d54 (sic: "Sate") */
int
getStaSate(const SubDesc *s, HandlerInfo *hi)
{
	char st[0x10 + 1];

	if (vp("getStaSate", s, hi))
		return -1;
	/* vendor: st[0] = '1', st[16] = 0 and st[1..15] left uninitialised; zeroed here */
	memset(st, 0, sizeof(st));
	st[0] = '1';
	snprintf(hi->external, hi->externalSize, "%s", st);
	return 0;
}

/* vendor 0x39de8 */
int
getRebootDev(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("getRebootDev", s, hi))
		return -1;
	*(int32_t *)hi->external = 1;
	return 0;
}

/* vendor 0x39e54: 2 reboots station 0 */
int
setRebootDev(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("setRebootDev", s, hi) || *(int32_t *)hi->external != 2 || hi->sta != 0)
		return -1;
	return system("delaycmd -c \"reboot.sh\" -d 2") ? -1 : 0;
}

/* set hooks run before the generic ConfigCache_setInt of the new port */
static int
set_web_ports(const char *fn, HandlerInfo *hi, int https)
{
	int other;

	if (p_ConfigCache_getInt(hi->sta, https ? CC_HTTP_PORT : CC_HTTPS_PORT, hi->idx, &other)) {
		LOG(LOG_ERR, "%s failed @ ConfigCache_getInt", fn);
		return -1;
	}
	if (https ? VCALL(Websrv_changePorts, other, *(int *)hi->internal)
		  : VCALL(Websrv_changePorts, *(int *)hi->internal, other)) {
		LOG(LOG_ERR, "%s failed @ Websrv_changePorts", fn);
		return -1;
	}
	if (VCALL(Websrv_restart)) {
		LOG(LOG_ERR, "%s failed @ Websrv_restart", fn);
		return -1;
	}
	return 0;
}

/* vendor 0x3a624 */
int
setHttpPort(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("setHttpPort", s, hi))
		return -1;
	return set_web_ports("setHttpPort", hi, 0);
}

/* vendor 0x3a78c */
int
setHttpsPort(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("setHttpsPort", s, hi))
		return -1;
	return set_web_ports("setHttpsPort", hi, 1);
}

/* vendor 0x42e14: ConfigCache 21 true -> 2 */
int
getHttpsOnlyEn(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("getHttpsOnlyEn", s, hi))
		return -1;
	*(int32_t *)hi->external = *(vbool *)hi->internal ? 2 : 1;
	return 0;
}

/* vendor 0x42e9c: the web server is only touched for station 0 */
int
setHttpsOnlyEn(const SubDesc *s, HandlerInfo *hi)
{
	int v;

	if (vp("setHttpsOnlyEn", s, hi))
		return -1;
	v = *(int32_t *)hi->external;
	LOG(LOG_INFO, "setHttpsOnlyEn pHandlerInfo->pExternalData: %d", v);
	if (v == 2)
		*(vbool *)hi->internal = 1;
	else if (v == 1)
		*(vbool *)hi->internal = 0;
	else {
		LOG(LOG_ERR, "setHttpsOnlyEn: Error snmp val = %d", v);
		return -1;
	}
	if (hi->sta != 0)
		return 0;
	if (VCALL(Websrv_setOnlyHttps, *(vbool *)hi->internal)) {
		LOG(LOG_ERR, "setHttpsOnlyEn failed @ Websrv_setOnlyHttps");
		return -1;
	}
	if (VCALL(Websrv_restart)) {
		LOG(LOG_ERR, "setHttpsOnlyEn failed @ Websrv_restart");
		return -1;
	}
	return 0;
}

/* vendor 0x3a8f4: the scalar shows ConfigCache 21 inverted (true -> 1) */
int
getHttpsOnlyRevEn(const SubDesc *s, HandlerInfo *hi)
{
	if (vp("getHttpsOnlyRevEn", s, hi))
		return -1;
	*(int32_t *)hi->external = *(vbool *)hi->internal ? 1 : 2;
	return 0;
}

/* vendor 0x3a97c: 2 stores false and turns https-only on; no station check */
int
setHttpsOnlyRevEn(const SubDesc *s, HandlerInfo *hi)
{
	int v;

	if (vp("setHttpsOnlyRevEn", s, hi))
		return -1;
	v = *(int32_t *)hi->external;
	LOG(LOG_INFO, "setHttpsOnlyRevEn pHandlerInfo->pExternalData: %d", v);
	if (v == 2)
		*(vbool *)hi->internal = 0;
	else if (v == 1)
		*(vbool *)hi->internal = 1;
	else {
		LOG(LOG_ERR, "setHttpsOnlyRevEn: Error snmp val = %d", v);
		return -1;
	}
	if (VCALL(Websrv_setOnlyHttps, v == 2)) {
		LOG(LOG_ERR, "setHttpsOnlyRevEn failed @ Websrv_setOnlyHttps");
		return -1;
	}
	if (VCALL(Websrv_restart)) {
		LOG(LOG_ERR, "setHttpsOnlyRevEn failed @ Websrv_restart");
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ model detection */

/* vendor model-detection context (0x40 bytes) */
typedef struct MdCtx {
	uint32_t sta;
	char    *out;
	int      size;
	int      len;
	int      outlets;	/* Model 0x2c */
	int      banks;		/* Model 0x22 */
	int      sensors;	/* Model 0x32 */
	int      drycontacts;	/* Model 0x35 */
	vbool    b5d;		/* Model 0x5d */
	vbool    b5c;		/* Model 0x5c */
	vbool    switchable;	/* Model 0x31 */
	vbool    perport;	/* Model 0x3a */
	vbool    b28;		/* Model 0x28 */
	vbool    cap;		/* Model 0x29 */
	vbool    b58;		/* Model 0x58 */
	vbool    str11;		/* Model str 0x11 != "none" */
	char     fw[12];
	int      i5b;		/* Model 0x5b */
	int      phases;	/* Model 0x20 */
	int      i34;		/* Model 0x34 */
} MdCtx;

/* vendor 0x3cbd4 */
static int
md_check(const MdCtx *c)
{
	return c && c->out && c->size > 0 && c->len >= 0 && c->sta <= 15 ? 0 : -1;
}

/* vendor 0x3cc4c */
static int
md_init(MdCtx *c)
{
	char s11[0x1e];
	uint32_t st;

	if (md_check(c))
		return -1;
	st = c->sta;
	if (p_Model_getStaInt(st, 0x2c, 0, &c->outlets) || p_Model_getStaInt(st, 0x22, 0, &c->banks) ||
	    p_Model_getStaInt(st, 0x32, 0, &c->sensors) || p_Model_getStaInt(st, 0x35, 0, &c->drycontacts) ||
	    p_Model_getStaBool(st, 0x31, 0, &c->switchable) || p_Model_getStaBool(st, 0x3a, 0, &c->perport) ||
	    p_Model_getStaBool(st, 0x28, 0, &c->b28) || p_Model_getStaBool(st, 0x29, 0, &c->cap) ||
	    p_Model_getStaBool(st, 0x58, 0, &c->b58) || p_Model_getStaStr(st, 0x11, 0, s11, sizeof(s11)) ||
	    p_Model_getStaBool(st, 0x5d, 0, &c->b5d) || p_Model_getStaBool(st, 0x5c, 0, &c->b5c) ||
	    p_Model_getStaInt(st, 0x5b, 0, &c->i5b) || p_Model_getStaInt(st, 0x20, 0, &c->phases) ||
	    p_Model_getStaInt(st, 0x34, 0, &c->i34))
		return -1;
	s11[sizeof(s11) - 1] = 0;
	c->str11 = strcmp("none", s11) != 0;
	if (c->sta != 0)
		return -1;
	memcpy(c->fw, ATEN_FW_VERSION, sizeof(ATEN_FW_VERSION));
	return 0;
}

/* vendor 0x3cfdc: append; a truncated write leaves len past size, so later appends fail */
static int __attribute__((format(printf, 2, 3)))
md_add(MdCtx *c, const char *fmt, ...)
{
	va_list ap;
	int avail, n;

	if (md_check(c) || !fmt)
		return -1;
	avail = c->size - c->len;
	if (avail <= 1)
		return -1;
	va_start(ap, fmt);
	n = vsnprintf(c->out + c->len, avail, fmt, ap);
	va_end(ap);
	if (n <= 0)
		return -1;
	c->len += n;
	return 0;
}

/* vendor 0x3d0b0: tenths -> "[-]I[.F]" */
static int
md_tenths(int v, char *buf, int size)
{
	int f = abs(v % 10);

	if (!buf || size <= 1)
		return -1;
	if (f)
		snprintf(buf, size, "%s%d.%d", v < 0 ? "-" : "", abs(v / 10), f);
	else
		snprintf(buf, size, "%s%d", v < 0 ? "-" : "", abs(v / 10));
	return 0;
}

static unsigned
md_dmask(const MdCtx *c, unsigned v)
{
	if (!c->b5c)
		v &= ~1u;
	if (!c->b5d)
		v &= ~2u;
	if (c->phases != 3)
		v &= ~0x10u;
	return v;
}

/* vendor 0x3d214 (the vendor skips md_check here) */
static int
md_masks(MdCtx *c)
{
	if (md_add(c, "DMA=%02x;", md_dmask(c, c->str11 ? 0x1f : 0)) ||
	    md_add(c, "BMA=%02x;", c->banks > 1 ? 0xf : 0) ||
	    md_add(c, "OMA=%02x;", c->perport ? 0xf : 0) ||
	    md_add(c, "IMA=%02x;", c->i34 > 1 ? 0xf : 0))
		return -1;
	return 0;
}

/* vendor 0x3d3f8 */
static int
md_thresholds(MdCtx *c)
{
	if (md_check(c) ||
	    md_add(c, "DNTH=%02x;", md_dmask(c, c->str11 ? 0x13 : 0)) ||
	    md_add(c, "DXTH=%02x;", md_dmask(c, c->str11 ? 0x1f : 0)) ||
	    md_add(c, "BNTH=%02x;", c->banks > 1 && c->str11 ? 3 : 0) ||
	    md_add(c, "BXTH=%02x;", c->banks > 1 && c->str11 ? 0xf : 0) ||
	    md_add(c, "ONTH=%02x;", c->perport ? 3 : 0) ||
	    md_add(c, "OXTH=%02x;", c->perport ? 0xf : 0) ||
	    md_add(c, "INTH=%02x;", c->i34 > 1 ? 3 : 0) ||
	    md_add(c, "IXTH=%02x;", c->i34 > 1 ? 0xf : 0))
		return -1;
	return 0;
}

/* vendor 0x3d80c */
static int
md_misc(MdCtx *c)
{
	unsigned v = 0;

	if (md_check(c))
		return -1;
	if (c->drycontacts > 0)
		v |= 1;
	if (c->b28)
		v |= 2;
	if (c->switchable)
		v |= 4;
	if (!c->cap)
		v |= 0x10;
	if (c->switchable)
		v |= 0x40;
	v |= 0x80 | 0x100 | 0x200 | 0x1000;
	if (c->b58)
		v |= 0x2000;
	v |= 0x4000 | 0x8000 | 0x10000 | 0x20000;
	if (c->phases == 3)
		v |= 0x40000;
	if (c->i34 == 1)
		v |= 0x80000;
	return md_add(c, "MISC=%03x;", v);
}

/* vendor 0x3d9c8: per-bank outlet ranges (Model 0x38 / 0x39) */
static int
md_outlet_banks(MdCtx *c)
{
	int i, a, b;

	if (md_check(c) || md_add(c, "OLB="))
		return -1;
	for (i = 0; i < c->banks; i++) {
		if (p_Model_getStaInt(c->sta, 0x38, i, &a) || p_Model_getStaInt(c->sta, 0x39, i, &b) ||
		    md_add(c, "%d~%d", a, b))
			return -1;
		if (c->banks - 1 != i && md_add(c, "#"))
			return -1;
	}
	return md_add(c, ";");
}

/* vendor 0x3db64 */
static int
md_ctrl(MdCtx *c)
{
	unsigned long long m = 0;
	int i;

	if (md_check(c) || md_add(c, "DRA=%d;", c->switchable))
		return -1;
	if (c->banks > 1)
		for (i = 0; i < c->banks && i < 64; i++)
			if (c->switchable)
				m |= 1ULL << i;
	/* vendor passed the 64-bit mask to "%02x": the low word is printed */
	if (md_add(c, "BRA=%02x;", (unsigned)m))
		return -1;
	m = 0;
	for (i = 0; i < c->outlets && i < 64; i++)
		if (c->switchable)
			m |= 1ULL << i;
	return md_add(c, "ORA=%08llx;", m);
}

/* vendor 0x3dd40: ratings in tenths */
static int
md_ratings(MdCtx *c)
{
	static const struct { const char *name; int id; } tbl[] = {
		{ "DPC", 0x3e }, { "DAC", 0x3b }, { "BAC", 0x3f }, { "IAC", 0x62 },
	};
	char buf[0x14];
	unsigned i;
	int v;

	if (md_check(c))
		return -1;
	for (i = 0; i < 4; i++)
		if (p_Model_getStaInt(c->sta, tbl[i].id, 0, &v) || md_tenths(v, buf, sizeof(buf)) ||
		    md_add(c, "%s=%s;", tbl[i].name, buf))
			return -1;
	return 0;
}

/* vendor 0x3de88: threshold ranges */
static int
md_ranges(MdCtx *c)
{
	enum { D, B, O, I };
	static const struct { const char *name; int id; } lvl[] = {
		[D] = { "D", 0x3c }, [B] = { "B", 0x40 }, [O] = { "O", 0x42 }, [I] = { "I", 0x63 },
	};
	static const struct { const char *name; int lo, hi; } env[] = {
		{ "STTR", -200, 600 }, { "SHTR", 100, 950 }, { "SPTR", -2500, 2500 },
	};
	static const struct { const char *name; int id; } pth[] = {
		{ "PTHM", 0x3c }, { "PTHD", 0x3b },
	};
	char lo[0x14], hi[0x14];
	unsigned i;
	int v, i_off;

	if (md_check(c))
		return -1;
	i_off = c->i34 <= 1;
	for (i = 0; i < 4; i++) {
		const char *n = lvl[i].name;

		if (p_Model_getStaInt(c->sta, lvl[i].id, 0, &v) || md_tenths(v, hi, sizeof(hi)) ||
		    md_add(c, "%sCTR=0~%s;", n, hi))
			return -1;
		if (md_tenths(0, lo, sizeof(lo)) || md_tenths(0, hi, sizeof(hi)))
			return -1;
		if ((i == D && !c->b5d) || (i == I && i_off)) {
			strcpy(lo, "0.0");
			strcpy(hi, "0.0");
		}
		if (md_add(c, "%sVTR=%s~%s;", n, lo, hi) || md_tenths(0, hi, sizeof(hi)))
			return -1;
		if (i == I && i_off)
			strcpy(hi, "0.0");
		if (md_add(c, "%sPTR=0~%s;", n, hi) || md_tenths(0, hi, sizeof(hi)))
			return -1;
		if (i == I && i_off)
			strcpy(hi, "0.0");
		if (md_add(c, "%sPDTR=0~%s;", n, hi))
			return -1;
		if (i == D && md_add(c, "DUCTR=0~%s;", c->phases == 3 ? "200" : "0.0"))
			return -1;
	}
	for (i = 0; i < 3; i++)
		if (md_tenths(env[i].lo, lo, sizeof(lo)) || md_tenths(env[i].hi, hi, sizeof(hi)) ||
		    md_add(c, "%s=%s~%s;", env[i].name, lo, hi))
			return -1;
	for (i = 0; i < 2; i++)
		if (p_Model_getStaInt(c->sta, pth[i].id, 0, &v) || md_tenths(v, hi, sizeof(hi)) ||
		    md_add(c, "%s=%s;", pth[i].name, hi))
			return -1;
	return 0;
}

static void
md_start(MdCtx *c, HandlerInfo *hi)
{
	memset(c, 0, sizeof(*c));
	c->out = hi->external;
	c->out[0] = 0;
	c->size = (int)hi->externalSize;
	c->sta = hi->sta;
	c->len = 0;
}

/* vendor 0x3e598 */
int
getModelDetectionBasic(const SubDesc *s, HandlerInfo *hi)
{
	char mn[0x200];
	MdCtx c;

	if (vp("getModelDetectionBasic", s, hi))
		return -1;
	md_start(&c, hi);
	if (md_init(&c) || p_Model_getStaStr(c.sta, 1, 0, mn, sizeof(mn)))
		return -1;
	mn[sizeof(mn) - 1] = 0;
	if (md_add(&c, "MN=%s;", mn) || md_add(&c, "FV=%s;", c.fw) ||
	    md_add(&c, "BN=%d;", c.banks > 1 ? c.banks : 0) || md_add(&c, "ON=%d;", c.outlets) ||
	    md_add(&c, "SN=%d;", c.sensors) || md_add(&c, "DN=%d;", c.drycontacts) ||
	    md_add(&c, "IN=%d;", c.phases) ||
	    md_masks(&c) || md_thresholds(&c) || md_misc(&c) || md_outlet_banks(&c) || md_ctrl(&c))
		return -1;
	return 0;
}

/* vendor 0x3e85c */
int
getModelDetectionRating(const SubDesc *s, HandlerInfo *hi)
{
	MdCtx c;

	if (vp("getModelDetectionRating", s, hi))
		return -1;
	md_start(&c, hi);
	if (md_init(&c) || md_ratings(&c) || md_ranges(&c))
		return -1;
	return 0;
}
