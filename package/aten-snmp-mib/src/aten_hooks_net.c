/*
 * Network area hooks of the vendor ATEN plugin: network config, time/NTP, IP/MAC filters,
 * SNMP traps, and the MAC string helpers shared with the outlet hooks.
 *
 * Ported from the disassembly of the vendor libnetsnmpmibs.so.35 (addresses in the
 * comments).  Return codes, log strings, call order and shell commands are the vendor's.
 * Vendor prototypes not in aten_api.h are inferred from the call sites (register usage) and
 * marked "inferred".
 */
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/socket.h>

#include "aten_engine.h"

/* ------------------------------------------------------------------ vendor API (inferred) */

/* libsys_time_api: type 0 = date, 1 = time */
VAPI(int, SysTime_getByStr, (int type, int a, int b, char *out, size_t size))
VAPI(int, SysTime_setByStr, (int type, int a, const char *in))
VAPI(int, SysTime_syncTzDstEnvToCrond, (void))
/* libntp_api / libcrontab_maint_api */
VAPI(int, Ntp_sync, (int now))
VAPI(int, Crontab_refactor, (void))
/* libmodel_info_api: >= 0 ok */
VAPI(int, Model_getStr, (int id, int idx, char *out, size_t size))
/* libifnet */
VAPI(int, IPv4_getIP, (const char *ifname, char *out, size_t size))
VAPI(int, IPv4_getNetmask, (const char *ifname, char *out, size_t size))
VAPI(int, IPv4_getGateway, (const char *ifname, char *out, size_t size))
VAPI(int, IPv4_getDNS, (const char *ifname, char (*dns)[16], uint8_t *count))
/* libsession_api: 1 = SESS_TYPE_WEB */
VAPI(int, Session_destroyByType, (int type))
/* libuserio */
VAPI(int, doSystem, (const char *fmt, ...))
/* libipmac_filter_api */
#define IPF_RULE_LEN	0x5e	/* "from-to" rule string */
#define IPF_IP_LEN	0x2e	/* one side of a range */
#define IPF_MAC_LEN	0x12	/* "aa:bb:cc:dd:ee:ff" + NUL */
VAPI(int, IPFilter_enterCritical, (int *lock))
VAPI(int, IPFilter_leaveCritical, (int *lock))
VAPI(int, IPFilter_getIPRuleFromCfg, (char *out, size_t size, uint16_t idx))
VAPI(int, IPFilter_setIPRuleToCfg, (const char *rule, uint16_t idx))	/* NULL clears */
/* 0 "from-to", 1 single IP, -1 empty, -2 "-to", -3 "from-", -4 invalid */
VAPI(int, IPFilter_getRangeByRule, (const char *rule, char (*range)[IPF_IP_LEN]))
VAPI(int, IPFilter_getMACLimitFromCfg, (char *out, size_t size, uint16_t idx))
VAPI(int, IPFilter_setMACLimitToCfg, (const char *mac, uint16_t idx))	/* NULL clears */
VAPI(vbool, IPFilter_isIPEnable, (void))
VAPI(vbool, IPFilter_isIPExclude, (void))
VAPI(vbool, IPFilter_isMACEnable, (void))
VAPI(vbool, IPFilter_isMACExclude, (void))
VAPI(int, IPFilter_setIPEnable, (vbool v))
VAPI(int, IPFilter_setIPExclude, (vbool v))
VAPI(int, IPFilter_setMACEnable, (vbool v))
VAPI(int, IPFilter_setMACExclude, (vbool v))

/* bool-returning vendor call; a missing symbol reads as false */
#define BCALL(name) \
	(vapi_##name() ? vapi_##name()() : (aten_api_missing(#name), (vbool)0))

#define IPMAC_INIT_CMD	"ipmac_filter init noshow &"

/* ------------------------------------------------------------------ internal helpers */

/* vendor validateParameters 0x31f40 */
static int
net_validate(const char *fn, const SubDesc *s, const HandlerInfo *hi)
{
	if (!fn) {
		syslog(LOG_ERR, "%s %d: NULL pFuncName\n", "validateParameters", 0x282);
		return -1;
	}
	if (!s || !hi || !hi->internal || !hi->external) {
		syslog(LOG_ERR, "%s %d: NULL ipnut\n", fn, 0x285);
		return -1;
	}
	if (hi->sta > 15) {
		syslog(LOG_ERR, "%s %d: Error station ID = %d\n", fn, 0x288, hi->sta);
		return -1;
	}
	if (s->id < 0 && s->id != -1) {
		syslog(LOG_ERR, "%s %d: Error key = %d\n", fn, 0x28b, s->id);
		return -1;
	}
	if (s->itype == IT_STR && hi->internalSize == 0) {
		syslog(LOG_ERR, "%s %d: Error type = ASN_STR and internalSize = %d\n", fn, 0x28e,
		       hi->internalSize);
		return -1;
	}
	if (s->asn == AT_STR && hi->externalSize == 0) {
		syslog(LOG_ERR, "%s %d: Error type = ASN_STR and externalSize = %d\n", fn, 0x291,
		       hi->externalSize);
		return -1;
	}
	if (s->asn == AT_MAC && hi->externalSize == 0) {
		syslog(LOG_ERR, "%s %d: Error type = ASN_MAC and externalSize = %d\n", fn, 0x294,
		       hi->externalSize);
		return -1;
	}
	return 0;
}

/* vendor isMACWithColonValid 0x31718 */
static vbool
isMACWithColonValid(const char *mac)
{
	regex_t re;
	vbool ok = 0;

	if (!mac || !*mac)
		return 0;
	if (regcomp(&re, "^[0-9A-Za-z]\\{2\\}:[0-9A-Za-z]\\{2\\}:[0-9A-Za-z]\\{2\\}:"
		    "[0-9A-Za-z]\\{2\\}:[0-9A-Za-z]\\{2\\}:[0-9A-Za-z]\\{2\\}$", 0)) {
		syslog(LOG_ERR, "%s %d: regcomp() failed, MAC = %s\n", "isMACWithColonValid", 0x1b6, mac);
		return 0;
	}
	if (regexec(&re, mac, 0, NULL, 0) == 0)
		ok = 1;
	else
		syslog(LOG_ERR, "%s %d: Illigal MAC = %s\n", "isMACWithColonValid", 0x1bd, mac);
	regfree(&re);
	return ok;
}

/* vendor isMACWithoutColonValid 0x31840 */
static vbool
isMACWithoutColonValid(const char *mac)
{
	regex_t re;
	vbool ok = 0;

	if (!mac || !*mac)
		return 0;
	if (regcomp(&re, "^[0-9A-Za-z]\\{12\\}$", 0)) {
		syslog(LOG_ERR, "%s %d: regcomp() failed\n", "isMACWithoutColonValid", 0x1d8);
		return 0;
	}
	if (regexec(&re, mac, 0, NULL, 0) == 0)
		ok = 1;
	else
		syslog(LOG_ERR, "%s %d: Illigal MAC = %s\n", "isMACWithoutColonValid", 0x1df, mac);
	regfree(&re);
	return ok;
}

/*
 * vendor getMACWithoutColon 0x3195c: "aa:bb:cc:dd:ee:ff" -> "AABBCCDDEEFF" (a-f upper-cased),
 * "" -> "000000000000".  outsz must be > 12.  in may equal out (the engine passes one
 * buffer): memmove instead of the vendor's memcpy, which overlapped on the first pair.
 */
int
getMACWithoutColon(const char *in, char *out, size_t outsz)
{
	int i, j;

	if (!in || !out || outsz <= 12)
		return -1;
	if (!in[0]) {
		snprintf(out, outsz, "%s", "000000000000");
		return 0;
	}
	if (!isMACWithColonValid(in))
		return -1;
	for (i = 0; i <= 5; i++) {
		memmove(out + i * 2, in + i * 3, 2);
		for (j = i * 2; j < (i + 1) * 2; j++)
			if (out[j] >= 'a' && out[j] <= 'f')
				out[j] -= 0x20;
	}
	out[12] = 0;
	return 0;
}

/*
 * vendor getMACWithColon 0x31b10: "AABBCCDDEEFF" -> "aa:bb:cc:dd:ee:ff" (A-F lower-cased).
 * outsz must be > 17.  The input is copied first, so in may equal out.
 */
int
getMACWithColon(const char *in, char *out, size_t outsz)
{
	char tmp[13];
	int i, j;

	if (!in || !out || outsz <= 0x11)
		return -1;
	if (!isMACWithoutColonValid(in))
		return -1;
	snprintf(tmp, sizeof(tmp), "%s", in);
	for (i = 0; i <= 5; i++) {
		memcpy(out + i * 3, tmp + i * 2, 2);
		if (i <= 4)
			out[i * 3 + 2] = ':';
		for (j = i * 3; j < i * 3 + 2; j++)
			if (out[j] >= 'A' && out[j] <= 'F')
				out[j] += 0x20;
	}
	out[0x11] = 0;
	return 0;
}

/*
 * vendor setSNMPTrapEn (static, two copies: 0x39318 for PE1, 0x423c8 for PE2; they differ
 * only in the syslog line numbers).  Enabling needs a usable receiver credential set for the
 * configured trap version; on success CONFIG_NET_PROTO_SNMP_TRAP_PE2_FLAG (bool 0x1f) is set
 * to `pe2` and the engine then stores the enable flag (ConfigCache bool 30).
 */
static int
setSNMPTrapEn(const SubDesc *s, HandlerInfo *hi, vbool pe2, const int line[3])
{
	static const int v3keys[3] = { 0x21, 0x22, 0x23 };	/* user, auth pwd, priv pwd */
	char buf[0x5dc];
	vbool en = 0;
	int ver = 0, i, j;

	if (net_validate("setSNMPTrapEn", s, hi))
		return -1;
	if (aten_bool_from_snmp(*(int32_t *)hi->external, &en))
		return -1;
	if (en) {
		if (p_ConfigCache_getInt(hi->sta, 0x3a, 0, &ver))
			return -1;
		if (ver == 1 || ver == 2) {
			for (i = 0; i <= 1; i++) {
				if (p_ConfigCache_getStr(hi->sta, 0x20, i, buf, sizeof(buf)))
					return -1;
				if (buf[0])
					break;
			}
			if (i == 2) {
				syslog(LOG_ERR, "%s %d: Empty SNMP trap receiver community\n",
				       "setSNMPTrapEn", line[0]);
				return -1;
			}
		} else if (ver == 3) {
			for (i = 0; i <= 1; i++) {
				for (j = 0; j < 3; j++) {
					if (p_ConfigCache_getStr(hi->sta, v3keys[j], i, buf, sizeof(buf)))
						return -1;
					if (!buf[0])
						break;
				}
				if (j == 3)
					break;
			}
			if (i == 2) {
				syslog(LOG_ERR, "%s %d: Empty SNMP trap receiver user name, auth password or priv password\n",
				       "setSNMPTrapEn", line[1]);
				return -1;
			}
		} else
			return -1;
		if (p_ConfigCache_setBool(0, 0x1f, 0, pe2)) {
			syslog(LOG_ERR, "%s %d: ConfigCache_setBool(CONFIG_NET_PROTO_SNMP_TRAP_PE2_FLAG) fail.",
			       "setSNMPTrapEn", line[2]);
			return -1;
		}
	}
	*(vbool *)hi->internal = en;
	return 0;
}

/* vendor getIPMACFilterBool 0x3b314: fn() -> 2 (true) / 1 (false) */
static int
getIPMACFilterBool(vbool (*fn)(void), int32_t *out)
{
	int lock = 0;

	if (!fn || !out)
		return -1;
	if (VCALL(IPFilter_enterCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_enterCritical() failed.\n", "getIPMACFilterBool", 0xe7);
		return -1;
	}
	*out = fn() ? 2 : 1;
	if (VCALL(IPFilter_leaveCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_leaveCritical() failed.\n", "getIPMACFilterBool", 0xed);
		return -1;
	}
	return 0;
}

/*
 * vendor setIPMACFilterBool 0x3b420: write the bool only if it changes; then rebuild the
 * filter if `enfn` is NULL or reports the filter enabled.  A failing rebuild is only logged.
 */
static int
setIPMACFilterBool(int32_t snmpval, vbool (*isfn)(void), int (*setfn)(vbool), vbool (*enfn)(void),
		   const char *enname)
{
	int ret = -1, lock = 0;
	vbool v = 0, restart = 0;

	if (!isfn || !setfn)
		return -1;
	if (aten_bool_from_snmp(snmpval, &v))
		return -1;
	if (VCALL(IPFilter_enterCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_enterCritical() failed.\n", "setIPMACFilterBool", 0x10f);
		return -1;
	}
	if (isfn() != v) {
		if (setfn(v)) {
			syslog(LOG_ERR, "%s %d: Set bool failed.\n", "setIPMACFilterBool", 0x114);
			goto leave;
		}
		if (!enname)
			restart = 1;
		else if (enfn)
			restart = enfn() ? 1 : 0;
		else
			aten_api_missing(enname);
		ret = 0;
	} else
		ret = 0;
leave:
	if (VCALL(IPFilter_leaveCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_leaveCritical() failed.\n", "setIPMACFilterBool", 0x11f);
		ret = -1;
	}
	if (ret == 0 && restart && VCALL(doSystem, IPMAC_INIT_CMD))
		syslog(LOG_ERR, "%s %d: %s failed.\n", "setIPMACFilterBool", 0x125, IPMAC_INIT_CMD);
	return ret;
}

/* vendor getIPByDir 0x3ab34: dir 0 = from, 1 = to; a missing side reads "0.0.0.0" */
static int
getIPByDir(uint32_t idx, int dir, char *out, size_t size)
{
	char rule[IPF_RULE_LEN], range[2][IPF_IP_LEN];
	int ret = -1, lock = 0, r;

	if ((dir != 0 && dir != 1) || !out || !size)
		return -1;
	if (VCALL(IPFilter_enterCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_enterCritical() failed.\n", "getIPByDir", 0x2d);
		return -1;
	}
	memset(range, 0, sizeof(range));	/* vendor: uninitialised */
	if (VCALL(IPFilter_getIPRuleFromCfg, rule, IPF_RULE_LEN, (uint16_t)idx)) {
		syslog(LOG_ERR, "%s %d: IPFilter_getIPRuleFromCfg() failed.\n", "getIPByDir", 0x31);
		goto leave;
	}
	ret = 0;
	r = VCALL(IPFilter_getRangeByRule, rule, range);
	if (r == -3)
		snprintf(out, size, "%s", dir == 0 ? range[0] : "0.0.0.0");
	else if (r == -2)
		snprintf(out, size, "%s", dir == 1 ? range[1] : "0.0.0.0");
	else if (r == -1)
		snprintf(out, size, "%s", "0.0.0.0");
	else if (r == 0)
		snprintf(out, size, "%s", dir == 0 ? range[0] : range[1]);
	else if (r == 1)
		snprintf(out, size, "%s", range[0]);
	else
		ret = -1;
leave:
	if (VCALL(IPFilter_leaveCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_leaveCritical() failed.\n", "getIPByDir", 0x4b);
		ret = -1;
	}
	return ret;
}

/*
 * vendor setIPByDir 0x3adf8: replace one side of rule `idx` ("0.0.0.0" clears it), store
 * the rule if it changed and rebuild the filter when the filter is on and the rule went
 * from/to a usable range.  A failing rebuild fails the SET.
 */
static int
setIPByDir(uint32_t idx, int dir, char *ip)
{
	char rule[IPF_RULE_LEN], range[2][IPF_IP_LEN];
	char nrule[IPF_RULE_LEN], nrange[2][IPF_IP_LEN];
	int ret = -1, lock = 0, r, nr;
	vbool restart = 0;

	if ((dir != 0 && dir != 1) || !ip)
		return -1;
	if (!strcmp(ip, "0.0.0.0"))
		ip[0] = 0;
	else if (!(vbool)p_IPv4_isValidIP(ip))
		return -1;
	if (VCALL(IPFilter_enterCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_enterCritical() failed.\n", "setIPByDir", 0x73);
		return -1;
	}
	memset(range, 0, sizeof(range));	/* vendor: uninitialised */
	memset(nrange, 0, sizeof(nrange));
	if (VCALL(IPFilter_getIPRuleFromCfg, rule, IPF_RULE_LEN, (uint16_t)idx)) {
		syslog(LOG_ERR, "%s %d: IPFilter_getIPRuleFromCfg() failed.\n", "setIPByDir", 0x77);
		goto leave;
	}
	r = VCALL(IPFilter_getRangeByRule, rule, range);
	if (r == -3)
		range[1][0] = 0;
	else if (r == -2)
		range[0][0] = 0;
	else if (r == -1)
		range[0][0] = range[1][0] = 0;
	else if (r != 0 && r != 1) {
		syslog(LOG_ERR, "%s %d: IPFilter_getRangeByRule() failed., IP range = %s\n",
		       "setIPByDir", 0x89, rule);
		goto leave;
	}
	if (dir == 0)
		snprintf(nrule, sizeof(nrule), "%s-%s", ip, range[1]);
	else
		snprintf(nrule, sizeof(nrule), "%s-%s", range[0], ip);
	if (!strcmp("-", nrule))
		nrule[0] = 0;
	nr = VCALL(IPFilter_getRangeByRule, nrule, nrange);
	if (nr == -4) {
		syslog(LOG_ERR, "%s %d: IPFilter_getRangeByRule() failed., IP range = %s\n",
		       "setIPByDir", 0xaf, nrule);
		goto leave;
	}
	if (strcmp(rule, nrule)) {
		if (BCALL(IPFilter_isIPEnable)) {
			if (nr == -3 || nr == -2) {
				if (r == 0 || nr == 1)	/* vendor: nr == 1 can't hold here */
					restart = 1;
			} else if (nr == 0 || nr == 1) {
				if (r == 0 || r == 1 || r == -3 || r == -2)
					restart = 1;
			}
		}
		if (VCALL(IPFilter_setIPRuleToCfg, nrule[0] ? nrule : NULL, (uint16_t)idx)) {
			syslog(LOG_ERR, "%s %d: IPFilter_setIPRuleToCfg() failed.\n", "setIPByDir", 0xc1);
			goto leave;
		}
	}
	ret = 0;
leave:
	if (VCALL(IPFilter_leaveCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_leaveCritical() failed.\n", "setIPByDir", 0xca);
		return -1;
	}
	if (ret == 0 && restart && VCALL(doSystem, IPMAC_INIT_CMD)) {
		syslog(LOG_ERR, "%s %d: %s failed.\n", "setIPByDir", 0xce, IPMAC_INIT_CMD);
		ret = -1;
	}
	return ret;
}

/* ------------------------------------------------------------------ SNMP traps */

/* vendor 0x39674 */
int
setSNMPTrapPE1En(const SubDesc *s, HandlerInfo *hi)
{
	static const int line[3] = { 0x46, 0x59, 0x62 };

	return setSNMPTrapEn(s, hi, 0, line);
}

/* vendor 0x42724 */
int
setSNMPTrapPE2En(const SubDesc *s, HandlerInfo *hi)
{
	static const int line[3] = { 0x3c, 0x4f, 0x58 };

	return setSNMPTrapEn(s, hi, 1, line);
}

/*
 * vendor 0x42758.  The vendor tests a local "station available" flag that is always 1;
 * its dead else-branches (VAL_STA_NA / "0.0.0.0" / "not-support") are left out.
 */
int
getTrapRecvConf(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getTrapRecvConf", s, hi))
		return -1;
	if (hi->sta != 0) {
		syslog(LOG_ERR, "%s %d: Invalid staId = %u", "getTrapRecvConf", 0x8b, hi->sta);
		return -1;
	}
	if (s->itype == IT_INT && s->asn == AT_INT)
		return p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->external) ? -1 : 0;
	if (s->itype == IT_STR && (s->asn == AT_STR || s->asn == AT_IPADDR || s->asn == AT_IPBYTES))
		return p_ConfigCache_getStr(hi->sta, s->id, hi->idx, hi->external,
					    hi->externalSize) ? -1 : 0;
	return -1;
}

/* vendor 0x4297c; unknown type combinations succeed without writing (vendor) */
int
setTrapRecvConf(const SubDesc *s, HandlerInfo *hi)
{
	const char *v;

	if (net_validate("setTrapRecvConf", s, hi))
		return -1;
	if (hi->sta != 0) {
		syslog(LOG_ERR, "%s %d: Invalid staId = %u", "setTrapRecvConf", 0xc6, hi->sta);
		return -1;
	}
	if (s->itype == IT_INT && s->asn == AT_INT)
		return p_ConfigCache_setInt(hi->sta, s->id, hi->idx, *(int *)hi->internal) ? -1 : 0;
	if (s->itype == IT_STR && s->asn == AT_STR)
		return aten_set_config_str(s, hi) ? -1 : 0;
	if (s->itype == IT_STR && (s->asn == AT_IPADDR || s->asn == AT_IPBYTES)) {
		v = hi->internal;
		return p_ConfigCache_setStr(hi->sta, s->id, hi->idx, v, strlen(v)) ? -1 : 0;
	}
	return 0;
}

/* vendor 0x42b58: receiver IP (config str 0x1f) family -> 1 IPv4, 2 otherwise */
int
getTrapReceiverIpFormat(const SubDesc *s, HandlerInfo *hi)
{
	char ip[IPF_IP_LEN];
	int fam = 0;

	if (net_validate("getTrapReceiverIpFormat", s, hi))
		return -1;
	if (hi->sta != 0) {
		syslog(LOG_ERR, "%s %d: Invalid staId = %u", "getTrapReceiverIpFormat", 0xf1, hi->sta);
		return -1;
	}
	if (p_ConfigCache_getStr(hi->sta, 0x1f, hi->idx, ip, sizeof(ip)))
		return -1;
	if (p_Ifnet_getAddrFamily(ip, &fam)) {
		syslog(LOG_ERR, "%s %d: Ifnet_getAddrFamily() failed, szData = %s",
		       "getTrapReceiverIpFormat", 0xfa, ip);
		return -1;
	}
	*(int32_t *)hi->external = fam == AF_INET ? 1 : 2;
	return 0;
}

/* ------------------------------------------------------------------ date / time / NTP */

/* vendor 0x396a8 */
int
getDateSetting(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getDateSetting", s, hi))
		return -1;
	return VCALL(SysTime_getByStr, 0, 0, 0, hi->external, hi->externalSize) ? -1 : 0;
}

/* NTP auto-adjust (config bool 0x17) on: manual date/time is refused */
static int
set_systime(const char *fn, int line, int type, const SubDesc *s, HandlerInfo *hi)
{
	vbool ntp = 0;

	if (net_validate(fn, s, hi))
		return -1;
	if (p_ConfigCache_getBool(hi->sta, 0x17, hi->idx, &ntp))
		return -1;
	if (ntp) {
		syslog(LOG_ERR, "%s %d: It can't be set manullay because NTP is auto\n", fn, line);
		return -1;
	}
	return VCALL(SysTime_setByStr, type, 0, hi->external) ? -1 : 0;
}

/* vendor 0x39734 */
int
setDateSetting(const SubDesc *s, HandlerInfo *hi)
{
	return set_systime("setDateSetting", 0xa4, 0, s, hi);
}

/* vendor 0x39824 */
int
getTimeSetting(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getTimeSetting", s, hi))
		return -1;
	return VCALL(SysTime_getByStr, 1, 0, 0, hi->external, hi->externalSize) ? -1 : 0;
}

/* vendor 0x398b0 */
int
setTimeSetting(const SubDesc *s, HandlerInfo *hi)
{
	return set_systime("setTimeSetting", 0xd7, 1, s, hi);
}

/* vendor 0x399a0 */
int
getTimeAutoConf(const SubDesc *s, HandlerInfo *hi)
{
	vbool b = 0;

	if (net_validate("getTimeAutoConf", s, hi))
		return -1;
	if (s->asn == AT_INT) {
		if (s->itype == IT_INT)
			return p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->external) ? -1 : 0;
		if (s->itype == IT_BOOL) {
			if (p_ConfigCache_getBool(hi->sta, s->id, hi->idx, &b))
				return -1;
			*(int32_t *)hi->external = b ? 2 : 1;
			return 0;
		}
		return -1;
	}
	if ((s->asn == AT_STR || s->asn == AT_IPADDR) && s->itype == IT_STR)
		return p_ConfigCache_getStr(hi->sta, s->id, hi->idx, hi->external,
					    hi->externalSize) ? -1 : 0;
	return -1;
}

/*
 * vendor 0x39b40: store, push TZ (0x29) / DST (bool 7) changes to crond, then either sync
 * NTP now (auto-adjust on) or rebuild the crontab.
 */
int
setTimeAutoConf(const SubDesc *s, HandlerInfo *hi)
{
	const char *v;
	vbool b = 0;

	if (net_validate("setTimeAutoConf", s, hi))
		return -1;
	if (s->asn == AT_INT) {
		if (s->itype == IT_INT) {
			if (p_ConfigCache_setInt(hi->sta, s->id, hi->idx, *(int32_t *)hi->external))
				return -1;
			if (hi->sta == 0 && s->id == 0x29 && VCALL(SysTime_syncTzDstEnvToCrond))
				return -1;
		} else if (s->itype == IT_BOOL) {
			if (aten_bool_from_snmp(*(int32_t *)hi->external, &b))
				return -1;
			if (p_ConfigCache_setBool(hi->sta, s->id, hi->idx, b))
				return -1;
			if (hi->sta == 0 && s->id == 7 && VCALL(SysTime_syncTzDstEnvToCrond))
				return -1;
		} else
			return -1;
	} else if ((s->asn == AT_STR || s->asn == AT_IPADDR) && s->itype == IT_STR) {
		v = hi->external;
		if (p_ConfigCache_setStr(hi->sta, s->id, hi->idx, v, strlen(v)))
			return -1;
	} else
		return -1;

	if (p_ConfigCache_getBool(hi->sta, 0x17, hi->idx, &b))
		return -1;
	if (b)
		return VCALL(Ntp_sync, 1) ? -1 : 0;
	return VCALL(Crontab_refactor) ? -1 : 0;
}

/* ------------------------------------------------------------------ network config */

/*
 * vendor 0x39f84.  Bools 0xd (static IP) / 0xe (static DNS) are stored inverted (the config
 * holds "DHCP").  Addresses are read live from the interface (Model str 0x1c = ifname) and
 * fall back to the stored config for IP/mask/gateway.
 */
int
getNetworkConf(const SubDesc *s, HandlerInfo *hi)
{
	char ifname[16], dns[3][16];
	uint8_t cnt = 0;
	vbool b = 0;

	if (net_validate("getNetworkConf", s, hi))
		return -1;
	if (s->itype == IT_BOOL && s->asn == AT_INT) {
		if (p_ConfigCache_getBool(hi->sta, s->id, 0, &b))
			return -1;
		if (s->id == 0xd || s->id == 0xe)
			*(int32_t *)hi->external = b ? 1 : 2;
		else
			*(int32_t *)hi->external = b ? 2 : 1;
		return 0;
	}
	if (s->itype != IT_STR || s->asn != AT_IPADDR)
		return -1;
	if (VCALL(Model_getStr, 0x1c, 0, ifname, sizeof(ifname)) < 0) {
		syslog(LOG_ERR, "error@%s: can't get network interface0 name", "getNetworkConf");
		return -1;
	}
	memset(dns, 0, sizeof(dns));	/* vendor: uninitialised */
	switch (s->id) {
	case 5:
		if (VCALL(IPv4_getIP, ifname, hi->external, hi->externalSize) &&
		    p_ConfigCache_getStr(0, 5, 0, hi->external, hi->externalSize))
			return -1;
		break;
	case 6:
		if (VCALL(IPv4_getNetmask, ifname, hi->external, hi->externalSize) &&
		    p_ConfigCache_getStr(0, 6, 0, hi->external, hi->externalSize))
			return -1;
		break;
	case 7:
		if (VCALL(IPv4_getGateway, ifname, hi->external, hi->externalSize) &&
		    p_ConfigCache_getStr(0, 7, 0, hi->external, hi->externalSize))
			return -1;
		break;
	case 8:
		if (VCALL(IPv4_getDNS, ifname, dns, &cnt))
			cnt = 0;
		snprintf(hi->external, hi->externalSize, "%s", cnt ? dns[0] : "0.0.0.0");
		break;
	case 9:
		if (VCALL(IPv4_getDNS, ifname, dns, &cnt))
			cnt = 0;
		snprintf(hi->external, hi->externalSize, "%s", cnt > 1 ? dns[1] : "0.0.0.0");
		break;
	default:
		syslog(LOG_ERR, "%s %d: Undefined key : %d\n", "getNetworkConf", 0x1f9, s->id);
		return -1;
	}
	return 0;
}

/*
 * vendor 0x3a3d0: store, drop all web sessions and restart the network (asynchronously,
 * through delaycmd).  Every successful SET restarts the network.
 */
int
setNetworkConf(const SubDesc *s, HandlerInfo *hi)
{
	const char *v;
	vbool b = 0;

	if (net_validate("setNetworkConf", s, hi))
		return -1;
	if (s->itype == IT_BOOL && s->asn == AT_INT) {
		if (aten_bool_from_snmp(*(int32_t *)hi->external, &b))
			return -1;
		if (s->id == 0xd || s->id == 0xe)
			b = b ? 0 : 1;
		if (p_ConfigCache_setBool(hi->sta, s->id, 0, b))
			return -1;
	} else if (s->itype == IT_STR && s->asn == AT_IPADDR) {
		hi->internal = hi->external;
		v = hi->internal;
		if (p_ConfigCache_setStr(hi->sta, s->id, 0, v, strlen(v)))
			return -1;
	} else
		return -1;
	if (VCALL(Session_destroyByType, 1)) {
		syslog(LOG_ERR, "%s %d: Session_destroyByType(SESS_TYPE_WEB) failed\n", "setNetworkConf", 0x22a);
		return -1;
	}
	if (system("delaycmd -c \"network_cli -o restart -p 0\" -d 0")) {
		syslog(LOG_ERR, "%s %d: Restart network failed\n", "setNetworkConf", 0x22e);
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ IP / MAC filter */

/* vendor 0x3b658 */
int
getIPFilterEn(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getIPFilterEn", s, hi))
		return -1;
	return getIPMACFilterBool(vapi_IPFilter_isIPEnable(), hi->external) ? -1 : 0;
}

/* vendor 0x3b6e4 */
int
setIPFilterEn(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("setIPFilterEn", s, hi))
		return -1;
	return setIPMACFilterBool(*(int32_t *)hi->external, vapi_IPFilter_isIPEnable(),
				  vapi_IPFilter_setIPEnable(), NULL, NULL) ? -1 : 0;
}

/* vendor 0x3b788 */
int
getIPFilterRule(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getIPFilterRule", s, hi))
		return -1;
	return getIPMACFilterBool(vapi_IPFilter_isIPExclude(), hi->external) ? -1 : 0;
}

/* vendor 0x3b814 */
int
setIPFilterRule(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("setIPFilterRule", s, hi))
		return -1;
	return setIPMACFilterBool(*(int32_t *)hi->external, vapi_IPFilter_isIPExclude(),
				  vapi_IPFilter_setIPExclude(), vapi_IPFilter_isIPEnable(),
				  "IPFilter_isIPEnable") ? -1 : 0;
}

/* vendor 0x3b8c0 */
int
getIPFilterFrom(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getIPFilterFrom", s, hi))
		return -1;
	return getIPByDir(hi->idx, 0, hi->external, hi->externalSize) ? -1 : 0;
}

/* vendor 0x3b94c */
int
setIPFilterFrom(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("setIPFilterFrom", s, hi))
		return -1;
	return setIPByDir(hi->idx, 0, hi->external) ? -1 : 0;
}

/* vendor 0x3b9dc */
int
getIPFilterTo(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getIPFilterTo", s, hi))
		return -1;
	return getIPByDir(hi->idx, 1, hi->external, hi->externalSize) ? -1 : 0;
}

/* vendor 0x3ba68 */
int
setIPFilterTo(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("setIPFilterTo", s, hi))
		return -1;
	return setIPByDir(hi->idx, 1, hi->external) ? -1 : 0;
}

/* vendor 0x3baf8 */
int
getMACFilterEn(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getMACFilterEn", s, hi))
		return -1;
	return getIPMACFilterBool(vapi_IPFilter_isMACEnable(), hi->external) ? -1 : 0;
}

/* vendor 0x3bb84 */
int
setMACFilterEn(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("setMACFilterEn", s, hi))
		return -1;
	return setIPMACFilterBool(*(int32_t *)hi->external, vapi_IPFilter_isMACEnable(),
				  vapi_IPFilter_setMACEnable(), NULL, NULL) ? -1 : 0;
}

/* vendor 0x3bc28 */
int
getMACFilterRule(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("getMACFilterRule", s, hi))
		return -1;
	return getIPMACFilterBool(vapi_IPFilter_isMACExclude(), hi->external) ? -1 : 0;
}

/* vendor 0x3bcb4 */
int
setMACFilterRule(const SubDesc *s, HandlerInfo *hi)
{
	if (net_validate("setMACFilterRule", s, hi))
		return -1;
	return setIPMACFilterBool(*(int32_t *)hi->external, vapi_IPFilter_isMACExclude(),
				  vapi_IPFilter_setMACExclude(), vapi_IPFilter_isMACEnable(),
				  "IPFilter_isMACEnable") ? -1 : 0;
}

/* vendor 0x3bd60: stored "aa:bb:.." -> "AABBCCDDEEFF" ("" -> "000000000000") */
int
getMACFilterSet(const SubDesc *s, HandlerInfo *hi)
{
	int ret = -1, lock = 0;

	if (net_validate("getMACFilterSet", s, hi))
		return -1;
	if (VCALL(IPFilter_enterCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_enterCritical() failed.\n", "getMACFilterSet", 0x24f);
		return -1;
	}
	if (VCALL(IPFilter_getMACLimitFromCfg, hi->internal, hi->internalSize, (uint16_t)hi->idx))
		syslog(LOG_ERR, "%s %d: IPFilter_getMACLimitFromCfg() failed.\n", "getMACFilterSet", 0x253);
	else if (!getMACWithoutColon(hi->internal, hi->external, hi->externalSize))
		ret = 0;
	if (VCALL(IPFilter_leaveCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_leaveCritical() failed.\n", "getMACFilterSet", 0x25c);
		ret = -1;
	}
	return ret;
}

/*
 * vendor 0x3bf0c: 12 hex digits in, "000000000000" clears the entry.  Rebuilds the filter
 * if the entry changed while the MAC filter is on; a failing rebuild is only logged.
 */
int
setMACFilterSet(const SubDesc *s, HandlerInfo *hi)
{
	char cur[IPF_MAC_LEN];
	char *mac;
	int ret = -1, lock = 0;
	vbool restart = 0;

	if (net_validate("setMACFilterSet", s, hi))
		return -1;
	mac = hi->internal;
	if (getMACWithColon(hi->external, mac, hi->internalSize))
		return -1;
	if (VCALL(IPFilter_enterCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_enterCritical() failed.\n", "setMACFilterSet", 0x27a);
		return -1;
	}
	if (VCALL(IPFilter_getMACLimitFromCfg, cur, sizeof(cur), (uint16_t)hi->idx)) {
		syslog(LOG_ERR, "%s %d: IPFilter_getMACLimitFromCfg() failed.\n", "setMACFilterSet", 0x27e);
		goto leave;
	}
	if (!strcmp(mac, "00:00:00:00:00:00"))
		mac[0] = 0;
	if (strcmp(cur, mac)) {
		if (BCALL(IPFilter_isMACEnable))
			restart = 1;
		if (VCALL(IPFilter_setMACLimitToCfg, mac[0] ? mac : NULL, (uint16_t)hi->idx)) {
			syslog(LOG_ERR, "%s %d: IPFilter_setMACLimitToCfg() failed.\n", "setMACFilterSet", 0x289);
			goto leave;
		}
	}
	ret = 0;
leave:
	if (VCALL(IPFilter_leaveCritical, &lock)) {
		syslog(LOG_ERR, "%s %d: IPFilter_leaveCritical() failed.\n", "setMACFilterSet", 0x295);
		return -1;
	}
	if (ret == 0 && restart && VCALL(doSystem, IPMAC_INIT_CMD))
		syslog(LOG_ERR, "%s %d: %s failed.\n", "setMACFilterSet", 0x299, IPMAC_INIT_CMD);
	return ret;
}
