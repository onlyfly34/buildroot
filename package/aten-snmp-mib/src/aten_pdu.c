/*
 * ATEN PE-series PDU MIB (enterprise 21317: .1.3.2.2 "pe" and .1.3.2.3 station module) for
 * net-snmp 5.9, loaded by snmpd as a dlmod.
 *
 * A reimplementation of the plugin the vendor compiled into its net-snmp 5.8
 * libnetsnmpmibs.so.35 (init_snmpAgentPluginObject).  Same registration (instances for
 * scalars, table_data_set tables with pre-created rows), same request handling
 * (handleCommonScalar/Tbl -> getSNMPVal/setSNMPVal -> getInternalVal/setInternalVal), same
 * value conversions, sentinels, error codes and event-log entries.  Vendor quirks that a
 * client can observe are kept and marked "vendor quirk".
 */
#include <arpa/inet.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>

#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>
#include <net-snmp/agent/net-snmp-agent-includes.h>

#include "aten_engine.h"

void init_aten_pdu(void);
void deinit_aten_pdu(void);

#define LOG(prio, ...) syslog(prio, "aten_pdu: " __VA_ARGS__)

/* ------------------------------------------------------------------ small helpers */

static int
set_err(netsnmp_request_info *r, int err)
{
	if (!r)
		return SNMP_ERR_GENERR;
	if (netsnmp_request_set_error_idx(r, err, r->index))
		return SNMP_ERR_GENERR;
	return err;
}

/* the vendor has one station on this model: station 0 is always there */
static int
sta_available(uint32_t sta, unsigned cat, int *avail)
{
	(void)cat;
	if (sta != 0)
		return -1;
	*avail = 1;
	return 0;
}

/* vendor arrPartModelMap: key -> Model_getSta{Int,Bool}(sta, modelId, 0, out) */
static const struct { uint8_t is_bool; uint8_t id; } part_model[] = {
	{ 0, 0x22 }, { 0, 0x2c }, { 0, 0x32 }, { 0, 0x35 }, { 0, 0x26 }, { 1, 0x31 },
	{ 1, 0x3a }, { 1, 0x29 }, { 1, 0x2a }, { 1, 0x58 }, { 0, 0x20 }, { 1, 0x79 },
};

int
aten_getPartModelInfo(uint32_t sta, unsigned key, void *out)
{
	if (!out || key >= sizeof(part_model) / sizeof(part_model[0]))
		return -1;
	if (part_model[key].is_bool)
		return p_Model_getStaBool(sta, part_model[key].id, 0, out) ? -1 : 0;
	return p_Model_getStaInt(sta, part_model[key].id, 0, out) ? -1 : 0;
}

/* Common_getArrayTypeMac: "N/A" -> zeros; "aa:bb:.." or "aabb.." */
int
aten_mac_from_str(const char *s, uint8_t *out, size_t n)
{
	unsigned b[6];
	int k;

	if (!s || !out || n < 6)
		return -1;
	if (!strcmp(s, "N/A")) {
		memset(out, 0, 6);
		return 0;
	}
	if (strchr(s, ':'))
		k = sscanf(s, "%02x:%02x:%02x:%02x:%02x:%02x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]);
	else
		k = sscanf(s, "%02x%02x%02x%02x%02x%02x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]);
	if (k != 6)
		return -1;
	for (k = 0; k < 6; k++)
		out[k] = (uint8_t)b[k];
	return 0;
}

/* Common_getArrayTypeIpAddr: IPv4 -> 4 bytes, else IPv6 -> 16 bytes */
int
aten_ip_from_str(const char *s, uint8_t *out, size_t n, uint8_t *len)
{
	int fam = 0;
	unsigned a[4];

	if (!s || !out || !len || n < 16)
		return -1;
	if (p_Ifnet_getAddrFamily(s, &fam))
		return -1;
	if (fam == AF_INET) {
		if (sscanf(s, "%u.%u.%u.%u", &a[0], &a[1], &a[2], &a[3]) != 4)
			return -1;
		for (int i = 0; i < 4; i++)
			out[i] = (uint8_t)a[i];
		*len = 4;
		return 0;
	}
	if (inet_pton(AF_INET6, s, out) != 1)
		return -1;
	*len = 16;
	return 0;
}

static int
validate(const SubDesc *s, const HandlerInfo *hi)
{
	if (!s || !hi || !hi->internal || !hi->external)
		return -1;
	if (hi->sta > 15 || s->id < -1)
		return -1;
	if (s->itype == IT_STR && hi->internalSize == 0)
		return -1;
	if ((s->asn == AT_STR || s->asn == AT_MAC) && hi->externalSize == 0)
		return -1;
	return 0;
}

/*
 * The vendor IPv4_isValidIP() is a host-address check: it rejects every netmask
 * (255.x.x.x), so on the vendor firmware subnetMask always reads 0.0.0.0.  Let a
 * contiguous, non-zero mask through instead.
 */
static int
is_netmask(const char *s)
{
	struct in_addr in;
	uint32_t m, inv;

	if (!inet_aton(s, &in))
		return 0;
	m = ntohl(in.s_addr);
	inv = ~m;
	return m && !(inv & (inv + 1));
}

static int
is_sentinel(int v)
{
	return v == VAL_NA || v == VAL_ERR || v == VAL_THR_OFF;
}

/* ------------------------------------------------------------------ internal (vendor API) */

static int
sensor_dual_idx(const HandlerInfo *hi, int *a, int *b)
{
	if (hi->idxMode == 1)
		return p_Model_transSensorToDualIdx(hi->sta, hi->idx, a, b) ? 1 : 0;
	if (hi->idxMode == 2) {
		*a = hi->idx;
		*b = hi->idx2;
		return 0;
	}
	return -1;
}

/* getInternalVal: 0 ok; 1 = meter N/A (not logged); else error */
static int
get_internal(const SubDesc *s, HandlerInfo *hi)
{
	int ret = -1, a, b, r;

	if (validate(s, hi))
		goto out;
	if (s->src == SRC_SPECIAL)
		return s->get ? 0 : -1;
	switch (s->itype) {
	case IT_BOOL:
		if (s->src == SRC_MODEL)
			ret = p_Model_getStaBool(hi->sta, s->id, hi->idx, hi->internal);
		else if (s->src == SRC_CONFIG)
			ret = p_ConfigCache_getBool(hi->sta, s->id, hi->idx, hi->internal);
		break;
	case IT_INT:
		if (s->src == SRC_MODEL)
			ret = p_Model_getStaInt(hi->sta, s->id, hi->idx, hi->internal);
		else if (s->src == SRC_CONFIG)
			ret = p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->internal);
		else if (s->src == SRC_SENSOR) {
			r = sensor_dual_idx(hi, &a, &b);
			if (r == 1) {
				*(int *)hi->internal = VAL_NA;
				ret = 0;
				break;
			}
			if (r < 0)
				break;
			ret = p_Sensor_getStaReading(hi->sta, s->id, a, b, hi->internal);
			if (ret == 1) {
				*(int *)hi->internal = VAL_NA;
				ret = 0;
			} else if (ret == 2 || ret == 3) {
				*(int *)hi->internal = VAL_ERR;
				ret = 0;
			}
		}
		break;
	case IT_METER64:
		if (s->src == SRC_METER) {
			ret = p_Meter_getStaReading(hi->sta, s->id >> 16, s->id & 0xffff, hi->idx, hi->internal);
			if (ret == 1)
				return 1;
		}
		break;
	case IT_STR:
		if (s->src == SRC_MODEL)
			ret = p_Model_getStaStr(hi->sta, s->id, hi->idx, hi->internal, hi->internalSize);
		else if (s->src == SRC_CONFIG)
			ret = p_ConfigCache_getStr(hi->sta, s->id, hi->idx, hi->internal, hi->internalSize);
		else if (s->src == SRC_METER)
			ret = p_Meter_getStaReadingString(hi->sta, s->id >> 16, s->id & 0xffff, hi->idx,
							  hi->internal, hi->internalSize);
		else if (s->src == SRC_SENSOR) {
			r = sensor_dual_idx(hi, &a, &b);
			if (r == 1) {
				snprintf(hi->internal, hi->internalSize, "not-support");
				ret = 0;
				break;
			}
			if (r < 0)
				break;
			ret = p_Sensor_getStaReadingString(hi->sta, s->id, a, b, hi->internal, hi->internalSize);
		}
		break;
	}
out:
	if (ret)
		LOG(LOG_ERR, "getInternalVal: internalType = %d, funcType = %d, ret = %d, idx = %d",
		    s ? s->itype : -1, s ? s->src : -1, ret, hi ? hi->idx : -1);
	return ret;
}

void
aten_api_missing(const char *name)
{
	LOG(LOG_ERR, "vendor symbol %s not found", name);
}

/* setConfigCacheStrAllowEmpty: "/empty" stores an empty string */
#define set_config_str aten_set_config_str
int
aten_set_config_str(const SubDesc *s, HandlerInfo *hi)
{
	const char *v = hi->internal;

	if (!strcmp(v, "/empty"))
		v = "";
	return p_ConfigCache_setStr(hi->sta, s->id, hi->idx, v, strlen(v));
}

static int
set_internal(const SubDesc *s, HandlerInfo *hi)
{
	int ret = -1;

	if (validate(s, hi))
		goto out;
	if (s->src == SRC_SPECIAL) {
		ret = s->set ? 0 : -1;
		goto out;
	}
	if (s->src != SRC_CONFIG)
		goto out;
	if (s->itype == IT_BOOL)
		ret = p_ConfigCache_setBool(hi->sta, s->id, hi->idx, *(vbool *)hi->internal);
	else if (s->itype == IT_INT)
		ret = p_ConfigCache_setInt(hi->sta, s->id, hi->idx, *(int *)hi->internal);
	else if (s->itype == IT_STR)
		ret = set_config_str(s, hi);
out:
	if (ret)
		LOG(LOG_ERR, "setInternalVal: internalType = %d, funcType = %d, ret = %d, idx = %d",
		    s ? s->itype : -1, s ? s->src : -1, ret, hi ? hi->idx : -1);
	return ret;
}

/* ------------------------------------------------------------------ event log */

static const struct { uint8_t code, kind; } event_map[] = {
	{ 137, 0 }, { 138, 0 },
	{ 20, 1 }, { 28, 1 }, { 29, 1 }, { 30, 1 }, { 31, 1 }, { 32, 1 }, { 33, 1 },
	{ 178, 1 }, { 179, 1 }, { 126, 1 }, { 127, 1 },
	{ 14, 2 }, { 21, 2 }, { 22, 2 }, { 34, 2 }, { 35, 2 }, { 36, 2 }, { 37, 2 }, { 38, 2 },
	{ 39, 2 }, { 40, 2 }, { 41, 2 }, { 42, 2 }, { 43, 2 }, { 44, 2 }, { 45, 2 }, { 46, 2 },
	{ 47, 2 }, { 48, 2 }, { 49, 2 }, { 50, 2 }, { 51, 2 }, { 151, 2 }, { 152, 2 }, { 153, 2 },
	{ 154, 2 }, { 155, 2 }, { 156, 2 }, { 157, 2 }, { 186, 2 },
	{ 145, 3 },
};

static int
add_event(const SubDesc *s, const HandlerInfo *hi)
{
	unsigned i;
	int ret = -1;
	vbool pop, cap;

	if (s->evt > 0xc2)
		return -1;
	if (s->evt == 0)
		return 0;
	for (i = 0; i < sizeof(event_map) / sizeof(event_map[0]); i++)
		if (event_map[i].code == s->evt)
			break;
	if (i == sizeof(event_map) / sizeof(event_map[0])) {
		LOG(LOG_ERR, "unknown event code %d", s->evt);
		return -1;
	}
	switch (event_map[i].kind) {
	case 0:
		ret = p_Event_add(s->evt, "SNMP");
		break;
	case 1:
		ret = p_Event_add(s->evt, "SNMP", "SNMP");
		break;
	case 2:
		if (s->evt >= 0x2e && s->evt <= 0x33)
			ret = p_Event_add(s->evt, "SNMP", hi->idx + 1, hi->idx2 + 1, "SNMP");
		else
			ret = p_Event_add(s->evt, "SNMP", hi->idx + 1, "SNMP");
		break;
	case 3:
		if (!aten_getPartModelInfo(hi->sta, 8, &pop) && !aten_getPartModelInfo(hi->sta, 7, &cap)) {
			if (pop == cap)
				LOG(LOG_ERR, "POP and CAP can't be open together");
			else
				ret = p_Event_add(s->evt, "SNMP", pop ? "POP" : "CAP", "SNMP");
		}
		break;
	}
	if (ret)
		LOG(LOG_ERR, "Event_add() failed, EventCode = %d", s->evt);
	return ret;
}

/* ------------------------------------------------------------------ SNMP <-> internal */

static int
get_snmp_val(netsnmp_agent_request_info *ri, netsnmp_request_info *req, const SubDesc *s,
	     HandlerInfo *hi)
{
	netsnmp_variable_list *vb = req->requestvb;
	char buf[ATEN_BUF];
	int32_t v = 0;
	int64_t v64 = 0;
	vbool bv = 0;
	int avail = 0, r;
	uint8_t bytes[16], blen = 0;
	struct in_addr in;

	if (s->pending & 1) {	/* vendor hook not ported yet */
		netsnmp_set_request_error(ri, req, SNMP_NOSUCHINSTANCE);
		return 0;
	}
	if (sta_available(hi->sta, s->cat, &avail))
		return set_err(req, SNMP_ERR_GENERR);
	buf[0] = 0;

	switch (s->asn) {
	case AT_STR:
		if (avail) {
			if (s->itype != IT_STR)
				return set_err(req, SNMP_ERR_WRONGTYPE);
			hi->external = hi->internal = buf;
			hi->externalSize = hi->internalSize = sizeof(buf);
			if (get_internal(s, hi) || (s->get && s->get(s, hi)))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			buf[sizeof(buf) - 1] = 0;
		} else
			strcpy(buf, "station N/A");
		/* vendor quirk: an empty string goes out as one NUL byte */
		snmp_set_var_typed_value(vb, ASN_OCTET_STR, buf, buf[0] ? strlen(buf) : 1);
		break;

	case AT_INT:
		if (!avail) {
			v = VAL_STA_NA;
		} else if (s->itype == IT_BOOL) {
			hi->external = &v;
			hi->internal = &bv;
			if (get_internal(s, hi))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			if (s->get) {
				if (s->get(s, hi))
					return set_err(req, SNMP_ERR_WRONGVALUE);
			} else
				v = bv ? 2 : 1;
		} else if (s->itype == IT_INT) {
			hi->external = hi->internal = &v;
			if (get_internal(s, hi))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			if (!is_sentinel(v) && s->scale)
				v = s->scale > 0 ? v * s->scale : v / -s->scale;
			if (s->get && s->get(s, hi))
				return set_err(req, SNMP_ERR_WRONGVALUE);
		} else if (s->itype == IT_METER64) {
			hi->external = &v;
			hi->internal = &v64;
			r = get_internal(s, hi);
			if (r == 1 && s->src == SRC_METER) {
				v = VAL_NA;
			} else if (r) {
				return set_err(req, SNMP_ERR_WRONGVALUE);
			} else {
				if (s->scale)
					v64 = s->scale > 0 ? v64 * s->scale : v64 / -s->scale;
				if (s->get) {
					if (s->get(s, hi))
						return set_err(req, SNMP_ERR_WRONGVALUE);
				} else
					v = (int32_t)v64 & 0x7fffffff;
			}
		} else if (s->itype == IT_STR) {
			hi->external = &v;
			hi->internal = buf;
			hi->internalSize = sizeof(buf);
			if (get_internal(s, hi) || !s->get || s->get(s, hi))
				return set_err(req, SNMP_ERR_WRONGVALUE);
		} else
			return set_err(req, SNMP_ERR_WRONGTYPE);
		snmp_set_var_typed_value(vb, ASN_INTEGER, &v, sizeof(v));
		break;

	case AT_IPADDR:
	case AT_MAC:
	case AT_IPBYTES:
		if (avail) {
			if (s->itype != IT_STR)
				return set_err(req, SNMP_ERR_WRONGTYPE);
			hi->external = hi->internal = buf;
			hi->externalSize = hi->internalSize = sizeof(buf);
			if (get_internal(s, hi) || (s->get && s->get(s, hi)))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			buf[sizeof(buf) - 1] = 0;
		}
		if (s->asn == AT_IPADDR) {
			if (!avail || (!p_IPv4_isValidIP(buf) && !is_netmask(buf))) {
				if (avail)
					LOG(LOG_WARNING, "invalid IPv4 address \"%s\"", buf);
				strcpy(buf, "0.0.0.0");
			}
			if (!inet_aton(buf, &in))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			snmp_set_var_typed_value(vb, ASN_IPADDRESS, &in, 4);
		} else if (s->asn == AT_MAC) {
			if (!avail)
				memset(bytes, 0, 6);
			else if (aten_mac_from_str(buf, bytes, sizeof(bytes)))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			snmp_set_var_typed_value(vb, ASN_OCTET_STR, bytes, 6);
		} else {
			if (!avail) {
				memset(bytes, 0, 4);
				blen = 4;
			} else if (aten_ip_from_str(buf, bytes, sizeof(bytes), &blen))
				return set_err(req, SNMP_ERR_WRONGVALUE);
			snmp_set_var_typed_value(vb, ASN_OCTET_STR, bytes, blen);
		}
		break;

	default:
		LOG(LOG_ERR, "unknown SNMP type 0x%02x in get", s->asn);
		return set_err(req, SNMP_ERR_WRONGTYPE);
	}
	if (access("/tmp/enSNMPLog", F_OK) == 0)
		LOG(LOG_INFO, "Receive SNMP Get Request(func_type:%d, ex_type:%d, in_type:%d, key:%d)",
		    s->src, s->asn, s->itype, s->id);
	return 0;
}

#define get_bool_from_snmp aten_bool_from_snmp
int
aten_bool_from_snmp(int v, vbool *b)
{
	if (v == 2)
		*b = 1;
	else if (v == 1)
		*b = 0;
	else
		return -1;
	return 0;
}

static int
set_snmp_val(netsnmp_request_info *req, const SubDesc *s, HandlerInfo *hi)
{
	netsnmp_variable_list *vb = req->requestvb;
	const uint8_t *p = vb->val.string;
	char buf[ATEN_BUF];
	int32_t v;
	vbool bv = 0;
	int avail = 0;

	if (s->pending & 2)	/* vendor hook not ported yet */
		return set_err(req, SNMP_ERR_NOTWRITABLE);
	if (sta_available(hi->sta, s->cat, &avail))
		return set_err(req, SNMP_ERR_GENERR);
	if (!avail)
		return set_err(req, SNMP_ERR_WRONGTYPE);

	switch (s->asn) {
	case AT_STR:
	case AT_IPADDR:
	case AT_MAC:
	case AT_IPBYTES:
		hi->external = buf;
		hi->externalSize = sizeof(buf);
		if (s->asn == AT_IPADDR) {
			if (vb->type != ASN_IPADDRESS)
				return set_err(req, SNMP_ERR_WRONGTYPE);
			if (vb->val_len != 4)	/* the vendor read 4 bytes unchecked */
				return set_err(req, SNMP_ERR_WRONGLENGTH);
			snprintf(buf, sizeof(buf), "%d.%d.%d.%d", p[0], p[1], p[2], p[3]);
		} else {
			if (vb->type != ASN_OCTET_STR)
				return set_err(req, SNMP_ERR_WRONGTYPE);
			if (s->asn == AT_STR) {
				if (vb->val_len >= sizeof(buf))
					return set_err(req, SNMP_ERR_WRONGVALUE);
				memcpy(buf, p, vb->val_len);
				buf[vb->val_len] = 0;
			} else if (s->asn == AT_MAC) {
				if (vb->val_len != 6)
					return set_err(req, SNMP_ERR_WRONGVALUE);
				/* no colons (vendor format) */
				snprintf(buf, sizeof(buf), "%02x%02x%02x%02x%02x%02x",
					 p[0], p[1], p[2], p[3], p[4], p[5]);
			} else if (vb->val_len == 4) {
				snprintf(buf, sizeof(buf), "%d.%d.%d.%d", p[0], p[1], p[2], p[3]);
			} else if (vb->val_len == 16) {
				snprintf(buf, sizeof(buf),
					 "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
					 p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10],
					 p[11], p[12], p[13], p[14], p[15]);
			} else
				return set_err(req, SNMP_ERR_WRONGVALUE);
		}
		if (s->itype != IT_STR)
			return set_err(req, SNMP_ERR_WRONGTYPE);
		hi->internal = buf;
		hi->internalSize = sizeof(buf);
		if (s->set && s->set(s, hi))
			return set_err(req, SNMP_ERR_WRONGVALUE);
		if (set_internal(s, hi))
			return set_err(req, SNMP_ERR_WRONGVALUE);
		return 0;

	case AT_INT:
		if (vb->type != ASN_INTEGER)
			return set_err(req, SNMP_ERR_WRONGTYPE);
		v = (int32_t)*vb->val.integer;
		hi->external = &v;
		if (s->itype == IT_INT) {
			hi->internal = &v;
			if (!is_sentinel(v) && s->scale)	/* vendor: same direction as GET */
				v = s->scale > 0 ? v * s->scale : v / -s->scale;
			if (s->set && s->set(s, hi))
				return set_err(req, SNMP_ERR_WRONGVALUE);
		} else if (s->itype == IT_STR) {
			hi->internal = buf;
			hi->internalSize = sizeof(buf);
			buf[0] = 0;
			if (!s->set || s->set(s, hi))
				return set_err(req, SNMP_ERR_WRONGVALUE);
		} else if (s->itype == IT_BOOL) {
			hi->internal = &bv;
			if (s->set) {
				if (s->set(s, hi))
					return set_err(req, SNMP_ERR_WRONGVALUE);
			} else if (get_bool_from_snmp(v, &bv))
				return set_err(req, SNMP_ERR_WRONGVALUE);
		} else
			return set_err(req, SNMP_ERR_WRONGTYPE);
		if (set_internal(s, hi))
			return set_err(req, SNMP_ERR_WRONGVALUE);
		return 0;

	default:
		return set_err(req, SNMP_ERR_WRONGTYPE);
	}
}

/* ------------------------------------------------------------------ handlers */

/* User_checkDefaultPwdLock: v1/v2c look at the community locks, v3 at the password locks */
static int
device_locked(netsnmp_agent_request_info *ri, int *locked)
{
	vbool a = 1, b = 1;
	long ver = ri->asp && ri->asp->pdu ? ri->asp->pdu->version : -1;

	*locked = 1;
	if (ver == SNMP_VERSION_1 || ver == SNMP_VERSION_2c) {
		if (p_User_checkDefaultPwdLock(3, &a) || p_User_checkDefaultPwdLock(4, &b))
			return SNMP_ERR_GENERR;
	} else if (ver == SNMP_VERSION_3) {
		if (p_User_checkDefaultPwdLock(5, &a) || p_User_checkDefaultPwdLock(6, &b))
			return SNMP_ERR_GENERR;
	} else {
		LOG(LOG_ERR, "unsupported SNMP version %ld", ver);
		return SNMP_ERR_GENERR;
	}
	*locked = a || b;
	return 0;
}

static const Desc *
find_desc(const netsnmp_handler_registration *reg, int table)
{
	unsigned i;

	for (i = 0; i < aten_ndesc; i++) {
		const Desc *d = &aten_desc[i];
		int is_tbl = d->kind == H_THRCONF_TBL || d->kind == H_STA_TBL;

		if (is_tbl == table &&
		    !netsnmp_oid_equals(d->oid, d->oid_len, reg->rootoid, reg->rootoid_len))
			return d;
	}
	return NULL;
}

static int
handle_scalar(netsnmp_mib_handler *h, netsnmp_handler_registration *reg,
	      netsnmp_agent_request_info *ri, netsnmp_request_info *req)
{
	HandlerInfo hi;
	const Desc *d;
	int locked = 1, ret;

	(void)h;
	if (!reg || !ri || !req)
		return SNMP_ERR_GENERR;
	if (ri->mode != MODE_GET && ri->mode != MODE_SET_ACTION)
		return SNMP_ERR_NOERROR;	/* RESERVE1/2, COMMIT, FREE, UNDO: no-ops (vendor) */
	d = find_desc(reg, 0);
	if (!d) {
		LOG(LOG_ERR, "can not find the mapping scalar in register tables");
		set_err(req, SNMP_ERR_NOSUCHNAME);
		return SNMP_ERR_NOERROR;
	}
	if ((ret = device_locked(ri, &locked))) {
		netsnmp_set_request_error(ri, req, ret);
		return SNMP_ERR_NOERROR;
	}
	if (locked && d->kind != H_DEVICE_LOCK) {
		netsnmp_set_request_error(ri, req, SNMP_ERR_AUTHORIZATIONERROR);
		return SNMP_ERR_NOERROR;
	}
	memset(&hi, 0, sizeof(hi));
	hi.idx = d->sub->fixidx;
	if (ri->mode == MODE_GET)
		get_snmp_val(ri, req, d->sub, &hi);
	else if (!set_snmp_val(req, d->sub, &hi) && add_event(d->sub, &hi))
		set_err(req, SNMP_ERR_GENERR);
	return SNMP_ERR_NOERROR;
}

static int
handle_table(netsnmp_mib_handler *h, netsnmp_handler_registration *reg,
	     netsnmp_agent_request_info *ri, netsnmp_request_info *requests)
{
	netsnmp_request_info *r;
	HandlerInfo hi;
	const Desc *d;
	int locked = 1, ret, rowval;

	(void)h;
	if (!reg || !ri || !requests)
		return SNMP_ERR_GENERR;
	if (ri->mode != MODE_GET && ri->mode != MODE_SET_ACTION)
		return SNMP_ERR_NOERROR;
	d = find_desc(reg, 1);
	if (!d) {
		LOG(LOG_ERR, "can not find the mapping table in register tables");
		for (r = requests; r; r = r->next)
			if (!r->processed)
				set_err(r, SNMP_ERR_NOSUCHNAME);
		return SNMP_ERR_NOERROR;
	}
	if ((ret = device_locked(ri, &locked)) || locked) {
		for (r = requests; r; r = r->next)
			if (!r->processed)
				netsnmp_set_request_error(ri, r, ret ? ret : SNMP_ERR_AUTHORIZATIONERROR);
		return SNMP_ERR_NOERROR;
	}

	for (r = requests; r; r = r->next) {
		netsnmp_table_request_info *ti;
		netsnmp_table_row *row;
		const SubDesc *s;
		oid *ix;
		size_t il;

		if (r->processed)
			continue;
		ti = netsnmp_extract_table_info(r);
		row = netsnmp_extract_table_row(r);
		if (!ti || ti->colnum == 0 || ti->colnum > d->ncols || !row) {
			set_err(r, SNMP_ERR_WRONGVALUE);
			continue;
		}
		ix = row->index_oid;
		il = row->index_oid_len;
		memset(&hi, 0, sizeof(hi));
		if (d->kind == H_STA_TBL) {
			if (d->dim1 == 1) {		/* INDEX { sta } */
				if (il != 1 || !ix[0])
					goto bad;
				hi.sta = ix[0] - 1;
				rowval = ix[0];
			} else if (d->dim2 != 1) {	/* INDEX { sta, i, j } */
				if (il != 3 || !ix[0] || !ix[1] || !ix[2])
					goto bad;
				hi.sta = ix[0] - 1;
				hi.idx = ix[1] - 1;
				hi.idx2 = ix[2] - 1;
				hi.idxMode = 2;
				rowval = hi.idx * 31 + hi.idx2;		/* vendor quirk */
			} else {			/* INDEX { sta, i } */
				if (il != 2 || !ix[0] || !ix[1])
					goto bad;
				hi.sta = ix[0] - 1;
				hi.idx = ix[1] - 1;
				hi.idxMode = 1;
				rowval = ix[1];
			}
		} else {				/* INDEX { i }, station 0 */
			if (il != 1 || !ix[0])
				goto bad;
			hi.idx = ix[0] - 1;
			hi.idxMode = 1;
			rowval = ix[0];
		}
		s = &d->sub[ti->colnum - 1];
		if (ri->mode == MODE_GET) {
			if (s->asn == AT_INT && s->itype == IT_INT && s->id == -1 && !s->get && !s->pending)
				snmp_set_var_typed_value(r->requestvb, ASN_INTEGER, &rowval, sizeof(rowval));
			else
				get_snmp_val(ri, r, s, &hi);
		} else if (!set_snmp_val(r, s, &hi) && add_event(s, &hi)) {
			set_err(r, SNMP_ERR_GENERR);
		}
		continue;
bad:
		set_err(r, SNMP_ERR_WRONGVALUE);
	}
	return SNMP_ERR_NOERROR;
}

/* ------------------------------------------------------------------ registration */

static netsnmp_handler_registration *regs[256];
static unsigned nregs;

static u_char
column_type(uint8_t asn)
{
	return asn == AT_MAC || asn == AT_IPBYTES ? ASN_OCTET_STR : asn;
}

static void
fill_row(netsnmp_table_row *row, const Desc *d)
{
	static const uint8_t zeros[4];
	int32_t zero = 0;

	for (unsigned c = 0; c < d->ncols; c++) {
		const SubDesc *s = &d->sub[c];

		if (d->kind == H_STA_TBL && s->access == -1)
			continue;
		switch (column_type(s->asn)) {
		case ASN_INTEGER:
			netsnmp_set_row_column(row, c + 1, ASN_INTEGER, &zero, sizeof(zero));
			break;
		case ASN_IPADDRESS:
			netsnmp_set_row_column(row, c + 1, ASN_IPADDRESS, zeros, 4);
			break;
		default:
			netsnmp_set_row_column(row, c + 1, ASN_OCTET_STR, "", 0);
			break;
		}
		if (s->access == 3)
			netsnmp_mark_row_column_writable(row, c + 1, 1);
	}
}

static void
add_row(netsnmp_table_data_set *set, const Desc *d, int n, const int *idx)
{
	netsnmp_table_row *row = netsnmp_create_table_data_row();

	if (!row)
		return;
	for (int k = 0; k < n; k++)
		netsnmp_table_row_add_index(row, ASN_INTEGER, &idx[k], sizeof(idx[k]));
	fill_row(row, d);
	netsnmp_table_dataset_add_row(set, row);
}

static int
register_table(const Desc *d, int nsta)
{
	netsnmp_table_data_set *set = netsnmp_create_table_data_set(d->name);
	netsnmp_handler_registration *reg;
	int nidx = 1, idx[3];

	if (!set)
		return -1;
	set->allow_creation = 0;
	netsnmp_table_dataset_add_index(set, ASN_INTEGER);
	if (d->kind == H_STA_TBL && d->dim1 > 1) {
		netsnmp_table_dataset_add_index(set, ASN_INTEGER);
		nidx++;
		if (d->dim2 > 1) {
			netsnmp_table_dataset_add_index(set, ASN_INTEGER);
			nidx++;
		}
	}
	for (unsigned c = 0; c < d->ncols; c++) {
		const SubDesc *s = &d->sub[c];

		if (d->kind == H_STA_TBL && s->access == -1)
			continue;
		netsnmp_table_set_add_default_row(set, c + 1, column_type(s->asn), s->access == 3, NULL, 0);
	}
	if (d->kind == H_STA_TBL) {
		for (idx[0] = 1; idx[0] <= nsta; idx[0]++)
			for (idx[1] = 1; idx[1] <= (nidx > 1 ? d->dim1 : 1); idx[1]++)
				for (idx[2] = 1; idx[2] <= (nidx > 2 ? d->dim2 : 1); idx[2]++)
					add_row(set, d, nidx, idx);
	} else {
		for (idx[0] = 1; idx[0] <= d->dim1; idx[0]++)
			add_row(set, d, 1, idx);
	}
	reg = netsnmp_create_handler_registration(d->name, handle_table, d->oid, d->oid_len,
						  HANDLER_CAN_RWRITE);
	if (!reg || netsnmp_register_table_data_set(reg, set, NULL) != MIB_REGISTERED_OK)
		return -1;
	if (nregs < sizeof(regs) / sizeof(regs[0]))
		regs[nregs++] = reg;
	return 0;
}

static int
register_scalar(const Desc *d)
{
	netsnmp_handler_registration *reg;
	int modes = d->sub->access == 3 ? HANDLER_CAN_RWRITE : HANDLER_CAN_RONLY;

	reg = netsnmp_create_handler_registration(d->name, handle_scalar, d->oid, d->oid_len, modes);
	if (!reg || netsnmp_register_instance(reg) != MIB_REGISTERED_OK)
		return -1;
	if (nregs < sizeof(regs) / sizeof(regs[0]))
		regs[nregs++] = reg;
	return 0;
}

void
init_aten_pdu(void)
{
	int nsta = 0, fails = 0;
	unsigned i, pending = 0;

	if (aten_api_load()) {
		snmp_log(LOG_ERR, "aten_pdu: vendor API unavailable, ATEN MIB not registered\n");
		return;
	}
	if (p_Model_getInt(0x45 /* PON_SUPPORT_NUM */, 0, &nsta) || nsta < 1 || nsta > 16) {
		snmp_log(LOG_WARNING, "aten_pdu: station count unavailable (%d), using 1\n", nsta);
		nsta = 1;
	}
	for (i = 0; i < aten_ndesc; i++) {
		const Desc *d = &aten_desc[i];

		for (unsigned c = 0; c < d->ncols; c++)
			pending += d->sub[c].pending != 0;
		if (d->kind == H_THRCONF_TBL || d->kind == H_STA_TBL)
			fails += register_table(d, nsta) != 0;
		else
			fails += register_scalar(d) != 0;
	}
	snmp_log(LOG_INFO, "aten_pdu: %u objects registered (%d failed), %d stations, %u columns pending\n",
		 aten_ndesc - fails, fails, nsta, pending);
}

void
deinit_aten_pdu(void)
{
	while (nregs)
		netsnmp_unregister_handler(regs[--nregs]);
}
