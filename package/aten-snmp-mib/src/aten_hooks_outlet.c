/*
 * Outlet hooks: outlet status/control, device/bank/group control, outlet configuration
 * (name, confirmation, delays, shutdown method, MAC, thresholds, local lock, auto-ping,
 * init mode, sequential reboot) and POP/CAP (modes, CAP priority, POP priority list).
 *
 * Ported from the vendor libnetsnmpmibs.so.35 (net-snmp 5.8 plugin); each hook carries the
 * vendor address.  Log strings and their line numbers are the vendor's.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

#include "aten_engine.h"

/* vendor syslog style: "<func> <line>: ..." at LOG_ERR */
#define VLOG(line, fmt, ...) syslog(LOG_ERR, "%s %d: " fmt, __func__, line, ##__VA_ARGS__)

#define MAX_OUTLETS 42		/* vendor arrays and the size argument it checks */

/*
 * Vendor API beyond aten_api.h (prototypes from the call sites; all return 0 on success).
 * liboutlet_ctrl_api.so: Outlet_*; libnetwork_api.so: Network_getOutletPingStatus.
 */
VAPI(int, Outlet_getStaStatus, (uint32_t sta, int idx, int *status))	/* status read as a word */
VAPI(int, Outlet_registerControl, (int idx, int type, const char *who))
VAPI(int, Outlet_registerControlToStation, (uint32_t sta, int idx, int type, const char *who))
VAPI(int, Outlet_registerDevSimulControl, (uint32_t sta, int type, const char *who, int zero))	/* 4th arg: vendor passes 0 */
VAPI(int, Outlet_registerbankSimulControl,
     (uint32_t sta, int bank, int type, const char *who, int zero))	/* 5th arg (stack): vendor passes 0 */
VAPI(int, Outlet_setFastOpenOltFlag, (vbool flag))
VAPI(int, Network_getOutletPingStatus, (uint32_t sta, int idx, uint8_t *status))	/* status read as a byte */

/* outlet control types (Outlet_registerControl*) */
enum { CTL_OFF = 0, CTL_ON = 1, CTL_REBOOT = 2, CTL_SIM_ON = 0x13, CTL_SIM_OFF = 0x14, CTL_SIM_REBOOT = 0x15 };

/* vendor ConfigCache / Model keys used directly by the hooks */
#define CFG_CAP_ENABLE		2
#define CFG_OUTLET_POP_PRIO	0x22	/* CONFIG_OULTET_POP_PRIORITY (also the CAP priority) */
#define CFG_AUTOPING_IP		0x2b
#define MDL_OUTLET_PHASE	0x2d
#define MDL_OUTLET_BANK		0x2e
#define MDL_BANK_START		0x38	/* MODEL_INT_BANK_OUTLET_START_IDX (1-based) */
#define MDL_BANK_END		0x39	/* MODEL_INT_BANK_OUTLET_END_IDX */

/* ------------------------------------------------------------------ vendor internals */

/* vendor validateParameters 0x31f40 (the hooks call it with their own name) */
static int
validate_params(const char *fn, const SubDesc *s, const HandlerInfo *hi)
{
	if (!s || !hi || !hi->internal || !hi->external) {
		syslog(LOG_ERR, "%s %d: NULL ipnut\n", fn, 645);
		return -1;
	}
	if (hi->sta > 15) {
		syslog(LOG_ERR, "%s %d: Error station ID = %d\n", fn, 648, (int)hi->sta);
		return -1;
	}
	if (s->id < 0 && s->id != -1) {
		syslog(LOG_ERR, "%s %d: Error key = %d\n", fn, 651, s->id);
		return -1;
	}
	if (s->itype == IT_STR && hi->internalSize == 0) {
		syslog(LOG_ERR, "%s %d: Error type = ASN_STR and internalSize = %d\n", fn, 654,
		       (int)hi->internalSize);
		return -1;
	}
	if (s->asn == AT_STR && hi->externalSize == 0) {
		syslog(LOG_ERR, "%s %d: Error type = ASN_STR and externalSize = %d\n", fn, 657,
		       (int)hi->externalSize);
		return -1;
	}
	if (s->asn == AT_MAC && hi->externalSize == 0) {
		syslog(LOG_ERR, "%s %d: Error type = ASN_MAC and externalSize = %d\n", fn, 660,
		       (int)hi->externalSize);
		return -1;
	}
	return 0;
}

#define VALIDATE(s, hi) validate_params(__func__, s, hi)

/* vendor getPartModelInfo is called with the station truncated to a byte */
static int
part_info(const HandlerInfo *hi, unsigned key, void *out)
{
	return aten_getPartModelInfo(hi->sta & 0xff, key, out);
}

/* vendor appendStr 0x30efc */
static int
appendStr(char *buf, int size, int *off, const char *fmt, ...)
{
	va_list ap;
	int room, n;

	if (!buf || size <= 0 || !off || !fmt)
		return -1;
	room = size - *off;
	if (room <= 1)
		return -1;
	va_start(ap, fmt);
	n = vsnprintf(buf + *off, room, fmt, ap);
	va_end(ap);
	if (n <= 0)
		return -1;
	*off += n;
	return 0;
}

typedef struct { int start, end; } OutletRange;	/* 1-based outlet numbers of one bank */

/* vendor getOutletInfoOfBank 0x33d6c */
static int
getOutletInfoOfBank(const HandlerInfo *hi, OutletRange *r, int bank)
{
	int start, end;

	if (!hi || !r)
		return -1;
	if (p_Model_getStaInt(hi->sta, MDL_BANK_START, bank, &start)) {
		VLOG(317, "Model_getStaInt() failed, staId = %d, key = MODEL_INT_BANK_OUTLET_START_IDX\n",
		     (int)hi->sta);
		return -1;
	}
	if (p_Model_getStaInt(hi->sta, MDL_BANK_END, bank, &end)) {
		VLOG(320, "Model_getStaInt() failed, staId = %d, key = MODEL_INT_BANK_OUTLET_END_IDX\n",
		     (int)hi->sta);
		return -1;
	}
	if (start <= 0 || start > end) {
		VLOG(323, "Error outlet startIdx = %d or endIdx = %d\n", start, end);
		return -1;
	}
	r->start = start;
	r->end = end;
	return 0;
}

/* vendor 0x3379c: non-empty and all decimal digits */
static int
isAllDigits(const char *s)
{
	int n, i;

	if (!s || (n = strlen(s)) <= 0)
		return 0;
	for (i = 0; i < n; i++)
		if (s[i] < '0' || s[i] > '9')
			return 0;
	return 1;
}

/*
 * vendor addOutletIdxToPriArray 0x3384c: the token is the outlet (1-based, 0 = empty slot)
 * that gets the next priority position *n; the position must lie inside the bank's range.
 */
static int
addOutletIdxToPriArray(const OutletRange *r, int *pri, int *n, const char *tok, int *base, int size)
{
	int v, cur, i;

	if (!r || !pri || !n || !tok || !base || size != MAX_OUTLETS)
		return -1;
	if (!isAllDigits(tok))
		return -1;
	v = atoi(tok);
	cur = *n;
	if (r->start > cur + 1 || r->end < cur + 1) {
		VLOG(220, "Error priority idx = %d\n", v);
		return -1;
	}
	if (cur >= size)	/* not in the vendor: model ranges beyond 42 outlets would overflow */
		return -1;
	if (v != 0) {
		if (r->start > v || r->end < v) {
			VLOG(226, "Error outlet idx = %d\n", v);
			return -1;
		}
		for (i = r->start - 1; i < cur; i++)
			if (pri[i] == v)
				return -1;
	}
	pri[cur] = v;
	base[cur] = r->start - 1;
	*n = cur + 1;
	return 0;
}

/*
 * vendor setEveryOutletPOPPriority 0x33a78: pri[i] is the outlet holding list position i,
 * base[i] the 0-based first outlet of its bank, so the stored priority is i - base[i] + 1;
 * every outlet not in the list gets dflt (99 with CAP, else 0).
 */
static int
setEveryOutletPOPPriority(uint8_t sta, const int *pri, int n, const int *base, int size, int dflt)
{
	vbool seen[MAX_OUTLETS];
	int outlets, i;

	memset(seen, 0, sizeof(seen));
	if (!pri || n <= 0 || !base || size != MAX_OUTLETS)
		return -1;
	if (aten_getPartModelInfo(sta, PM_OUTLETS, &outlets))
		return -1;
	if (outlets > MAX_OUTLETS)	/* not in the vendor: seen[] would overflow */
		return -1;
	for (i = 0; i < n; i++) {
		if (!pri[i])
			continue;
		if (pri[i] > outlets || pri[i] <= 0) {
			VLOG(276, "Error outletIdx = %d\n", pri[i]);
			return -1;
		}
		seen[pri[i] - 1] = 1;
		if (p_ConfigCache_setInt(sta, CFG_OUTLET_POP_PRIO, pri[i] - 1, i - base[i] + 1)) {
			VLOG(284, "ConfigCache_setInt() failed, key = CONFIG_OULTET_POP_PRIORITY, staId = %u\n",
			     sta);
			return -1;
		}
	}
	for (i = 0; i < outlets; i++) {
		if (seen[i])
			continue;
		if (p_ConfigCache_setInt(sta, CFG_OUTLET_POP_PRIO, i, dflt)) {
			VLOG(292, "ConfigCache_setInt() failed, key = CONFIG_OULTET_POP_PRIORITY, staId = %u\n",
			     sta);
			return -1;
		}
	}
	return 0;
}

/* switchable flag and outlet count, the pair most hooks start with */
static int
sw_outlets(const HandlerInfo *hi, vbool *sw, int *outlets)
{
	if (part_info(hi, PM_SWITCHABLE, sw))
		return -1;
	if (part_info(hi, PM_OUTLETS, outlets))
		return -1;
	return 0;
}

/* auto-ping support flag and outlet count */
static int
ap_outlets(const HandlerInfo *hi, vbool *ap, int *outlets)
{
	if (part_info(hi, PM_AUTOPING, ap))
		return -1;
	if (part_info(hi, PM_OUTLETS, outlets))
		return -1;
	return 0;
}

/* SNMP 1/2 -> internal bool 0/1 into hi->internal; anything else fails */
static int
snmp_to_bool(const HandlerInfo *hi, int v)
{
	if (v == 2)
		*(vbool *)hi->internal = 1;
	else if (v == 1)
		*(vbool *)hi->internal = 0;
	else
		return -1;
	return 0;
}

#define EXT(hi) (*(int32_t *)(hi)->external)
#define INT(hi) (*(int32_t *)(hi)->internal)

/* ------------------------------------------------------------------ bank / device / group control */

/* vendor 0x32b70 */
int
getBankCtrlStatus(const SubDesc *s, HandlerInfo *hi)
{
	int bank = hi->idx, banks;
	vbool sw;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_SWITCHABLE, &sw) || part_info(hi, PM_BANKS, &banks))
		return -1;
	EXT(hi) = sw && banks > bank ? 4 : 5;
	return 0;
}

/* vendor 0x32c78 */
int
setBankCtrlStatus(const SubDesc *s, HandlerInfo *hi)
{
	int bank = hi->idx, banks, start, end, ctl, i;
	vbool sw, simul = 0;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_SWITCHABLE, &sw) || part_info(hi, PM_BANKS, &banks))
		return -1;
	if (!sw || banks <= bank) {
		VLOG(222, "outlet isn't switchable or error idx = %u\n", bank);
		return -1;
	}
	if (p_Model_getStaInt(hi->sta, MDL_BANK_START, bank, &start)) {
		VLOG(225, "Model_getStaInt() failed, staId = %d, key = MODEL_INT_BANK_OUTLET_START_IDX\n",
		     (int)hi->sta);
		return -1;
	}
	if (p_Model_getStaInt(hi->sta, MDL_BANK_END, bank, &end)) {
		VLOG(228, "Model_getStaInt() failed, staId = %d, key = MODEL_INT_BANK_OUTLET_END_IDX\n",
		     (int)hi->sta);
		return -1;
	}
	if (start <= 0 || end <= 0) {
		VLOG(231, "Error outletStartIdx = %d or outletEndIdx = %d\n", start, end);
		return -1;
	}
	switch (EXT(hi)) {
	case 1: ctl = CTL_OFF; break;
	case 2: ctl = CTL_ON; break;
	case 3: ctl = CTL_REBOOT; break;
	case 6: ctl = CTL_SIM_OFF; simul = 1; break;
	case 7: ctl = CTL_SIM_ON; simul = 1; break;
	case 8: ctl = CTL_SIM_REBOOT; simul = 1; break;
	default:
		VLOG(259, "Error bank ctrl status = %d\n", EXT(hi));
		return -1;
	}
	/* vendor: control failures are logged only, the SET still succeeds */
	if (simul) {
		if (VCALL(Outlet_registerbankSimulControl, hi->sta, bank, ctl, "SNMP", 0))
			syslog(LOG_ERR, "%s: Outlet_registerbankSimulControl(bank=%d, type=%d)",
			       __func__, bank, ctl);
		return 0;
	}
	for (i = start; i <= end; i++)
		if (VCALL(Outlet_registerControlToStation, hi->sta, i - 1, ctl, "SNMP"))
			syslog(LOG_ERR, "%s : Outlet_registerControlToStation() error for bank, sta idx = %u,  "
			       "outlet idx = %d, ctrl type = %d.\n", __func__, hi->sta, i - 1, ctl);
	return 0;
}

/* vendor 0x40d20 */
int
getDevCtrlOp(const SubDesc *s, HandlerInfo *hi)
{
	vbool sw;

	if (VALIDATE(s, hi) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	EXT(hi) = sw ? 4 : 5;
	return 0;
}

/* vendor 0x40dd8 */
int
setDevCtrlOp(const SubDesc *s, HandlerInfo *hi)
{
	int outlets, ctl, i;
	vbool sw, simul = 0;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	if (!sw) {
		VLOG(71, "outlet isn't switchable\n");
		return -1;
	}
	switch (EXT(hi)) {
	case 1: ctl = CTL_OFF; break;
	case 2: ctl = CTL_ON; break;
	case 3: ctl = CTL_REBOOT; break;
	case 6: ctl = CTL_SIM_OFF; simul = 1; break;
	case 7: ctl = CTL_SIM_ON; simul = 1; break;
	case 8: ctl = CTL_SIM_REBOOT; simul = 1; break;
	default:
		VLOG(98, "Error dev op status = %d\n", EXT(hi));
		return -1;
	}
	/* vendor: control failures are logged only */
	if (simul) {
		if (VCALL(Outlet_registerDevSimulControl, hi->sta, ctl, "SNMP", 0))
			syslog(LOG_ERR, "%s: Outlet_registerDevSimulControl(type=%d) error", __func__, ctl);
		return 0;
	}
	for (i = 0; i < outlets; i++)
		if (VCALL(Outlet_registerControlToStation, hi->sta, i, ctl, "SNMP"))
			syslog(LOG_ERR, "%s : Outlet_registerControlToStation() error, sta idx = %u,  "
			       "outlet idx = %d, ctrl type = %d.\n", __func__, hi->sta, i, ctl);
	return 0;
}

/* vendor 0x410ec */
int
getGroupCtrlOp(const SubDesc *s, HandlerInfo *hi)
{
	if (VALIDATE(s, hi))
		return -1;
	if (hi->idx > 31)
		return -1;
	EXT(hi) = 8;	/* vendor: 8 on every station */
	return 0;
}

/* vendor 0x41194: validates the value but controls nothing (vendor stub) */
int
setGroupCtrlOp(const SubDesc *s, HandlerInfo *hi)
{
	vbool sw;

	if (VALIDATE(s, hi) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	if (!sw) {
		VLOG(53, "outlet isn't switchable\n");
		return -1;
	}
	if (EXT(hi) < 1 || EXT(hi) > 6)
		return -1;
	return 0;
}

/* vendor 0x340f8 */
int
getDevOutletCtrl(const SubDesc *s, HandlerInfo *hi)
{
	vbool sw;

	if (VALIDATE(s, hi) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	EXT(hi) = sw ? 3 : 4;
	return 0;
}

/* vendor 0x341b0 */
int
setDevOutletCtrl(const SubDesc *s, HandlerInfo *hi)
{
	int outlets, ctl, i;
	vbool sw;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	if (!sw)
		return -1;
	if (EXT(hi) == 1)
		ctl = CTL_OFF;
	else if (EXT(hi) == 2)
		ctl = CTL_ON;
	else
		return -1;
	for (i = 0; i < outlets; i++)
		if (VCALL(Outlet_registerControl, i, ctl, "SNMP"))
			VLOG(463, "Outlet_registerControl() failed, staId = %d, idx = %d, ctrl type = %d\n",
			     (int)hi->sta, i, ctl);
	return 0;
}

/* vendor 0x34370 */
int
getDevOutletReboot(const SubDesc *s, HandlerInfo *hi)
{
	vbool sw;

	if (VALIDATE(s, hi) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	EXT(hi) = sw ? 1 : 4;
	return 0;
}

/* vendor 0x34428 */
int
setDevOutletReboot(const SubDesc *s, HandlerInfo *hi)
{
	int outlets, i;
	vbool sw;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	if (!sw || EXT(hi) != 2)
		return -1;
	for (i = 0; i < outlets; i++)
		if (VCALL(Outlet_registerControl, i, CTL_REBOOT, "SNMP"))
			VLOG(541, "Outlet_registerControl() failed, staId = %d, idx = %d, ctrl type = %d\n",
			     (int)hi->sta, i, CTL_REBOOT);
	return 0;
}

/* ------------------------------------------------------------------ outlet status / control */

/* vendor 0x37084 */
int
getOutletStatus(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets, st;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (!sw || outlets <= idx) {
		EXT(hi) = 7;
		return 0;
	}
	if (VCALL(Outlet_getStaStatus, hi->sta, idx, &st))
		return -1;
	switch (st) {
	case 0: EXT(hi) = 1; break;
	case 1: EXT(hi) = 2; break;
	case 2: EXT(hi) = 3; break;
	case 4: EXT(hi) = 5; break;
	case 3: EXT(hi) = 8; break;
	default: return -1;
	}
	return 0;
}

/* vendor 0x3727c */
int
setOutletStatus(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets, ctl;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (!sw || outlets <= idx)
		return -1;
	switch (EXT(hi)) {
	case 1: ctl = CTL_OFF; break;
	case 2: ctl = CTL_ON; break;
	case 4: ctl = CTL_REBOOT; break;
	default: return -1;
	}
	if (VCALL(Outlet_registerControlToStation, hi->sta, idx, ctl, "SNMP")) {
		VLOG(126, "Outlet_registerControl() failed, staId = %d, idx = %d, ctrl type = %d\n",
		     (int)hi->sta, idx, ctl);
		return -1;
	}
	return 0;
}

/* vendor 0x33f00 */
int
getDisplayOutletStatus(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets, st;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (!sw || outlets <= idx) {
		EXT(hi) = 6;
		return 0;
	}
	if (VCALL(Outlet_getStaStatus, hi->sta, idx, &st))
		return -1;
	switch (st) {
	case 0: EXT(hi) = 1; break;
	case 1: EXT(hi) = 2; break;
	case 2: EXT(hi) = 3; break;
	case 4: EXT(hi) = 4; break;
	case 3: EXT(hi) = 7; break;
	default: return -1;
	}
	return 0;
}

/* vendor 0x38148 */
int
getOutletSwitchableStatus(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw = 0;

	if (VALIDATE(s, hi) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets > hi->idx && part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	EXT(hi) = sw ? 2 : 1;
	return 0;
}

/* vendor 0x413f0 */
int
getOutletStatusSwitchable(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw = 0;

	if (VALIDATE(s, hi) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets <= hi->idx) {
		EXT(hi) = VAL_NA;
		return 0;
	}
	if (part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	EXT(hi) = sw ? 2 : 1;
	return 0;
}

/* vendor 0x41338: column read Model 66 (scaled) already; N/A past the last outlet */
int
getOutletStatusRatedCur(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;

	if (VALIDATE(s, hi) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets <= hi->idx)
		EXT(hi) = VAL_NA;
	return 0;
}

/* vendor 0x37458 */
int
getOutletMaxCurrent(const SubDesc *s, HandlerInfo *hi)
{
	vbool pm;

	if (VALIDATE(s, hi) || part_info(hi, PM_PERPORT_METER, &pm))
		return -1;
	EXT(hi) = pm ? INT(hi) : 0;
	return 0;
}

/* vendor 0x391fc: fixed Model key 0x2d whatever the column id; returns the API's code */
int
getOutletPhaseLayout(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets, phases;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_PHASES, &phases))
		return -1;
	if (phases > 1 && outlets > idx)
		return p_Model_getStaInt(hi->sta, MDL_OUTLET_PHASE, idx, hi->external);
	EXT(hi) = VAL_NA;
	return 0;
}

/* ------------------------------------------------------------------ outlet configuration */

/* vendor 0x3824c */
int
getOutletName(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets;

	if (VALIDATE(s, hi) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets > idx) {
		if (p_ConfigCache_getStr(hi->sta, s->id, idx, hi->external, hi->externalSize))
			return -1;
	} else
		snprintf(hi->external, hi->externalSize, "%s", "N/A");
	return 0;
}

/* vendor 0x38368 */
int
setOutletName(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;

	if (VALIDATE(s, hi) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets <= hi->idx)
		return -1;
	hi->internal = hi->external;
	return aten_set_config_str(s, hi);
}

/* vendor 0x3750c (column reads ConfigCache bool 6 first) */
int
getOutletConfirmation(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets > hi->idx && sw)
		EXT(hi) = *(vbool *)hi->internal ? 2 : 1;
	else
		EXT(hi) = 4;
	return 0;
}

/* vendor 0x37630 (the engine then writes ConfigCache bool 6) */
int
setOutletConfirmation(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets <= hi->idx || !sw)
		return -1;
	return snmp_to_bool(hi, EXT(hi));
}

/* vendor 0x37778 (on and off delay columns) */
int
getOutletOnOffDelayTime(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	EXT(hi) = outlets > hi->idx && sw ? INT(hi) : -1;
	return 0;
}

/* vendor 0x37888 */
int
setOutletOnOffDelayTime(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets <= hi->idx || !sw)
		return -1;
	INT(hi) = EXT(hi);
	return 0;
}

/* vendor 0x3798c */
int
getOutletShutdownMethod(const SubDesc *s, HandlerInfo *hi)
{
	int outlets, v;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets <= hi->idx || !sw) {
		EXT(hi) = 4;
		return 0;
	}
	v = INT(hi);
	if (v < 0 || v > 2) {
		VLOG(352, "Error value = %d\n", v);
		return -1;
	}
	EXT(hi) = v + 1;
	return 0;
}

/* vendor 0x37b30 */
int
setOutletShutdownMethod(const SubDesc *s, HandlerInfo *hi)
{
	int outlets, v;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets <= hi->idx || !sw)
		return -1;
	v = EXT(hi);
	if (v < 1 || v > 3)
		return -1;
	INT(hi) = v - 1;
	return 0;
}

/*
 * vendor 0x37ca0.  The engine hands the same buffer as internal and external; the vendor
 * passed them straight to getMACWithoutColon(in, out, outsz).  The input is copied first so
 * the shared helper never sees overlapping buffers.
 */
int
getOutletMAC(const SubDesc *s, HandlerInfo *hi)
{
	char in[ATEN_BUF];
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets > hi->idx && sw) {
		snprintf(in, sizeof(in), "%s", (const char *)hi->internal);
		if (getMACWithoutColon(in, hi->external, hi->externalSize))
			return -1;
	} else
		snprintf(hi->external, hi->externalSize, "%s", "N/A");
	return 0;
}

/* vendor 0x37dfc: external (no colons) -> internal "aa:bb:..", engine then stores it */
int
setOutletMAC(const SubDesc *s, HandlerInfo *hi)
{
	char in[ATEN_BUF];
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (outlets <= hi->idx || !sw)
		return -1;
	snprintf(in, sizeof(in), "%s", (const char *)hi->external);	/* see getOutletMAC */
	return getMACWithColon(in, hi->internal, hi->internalSize) ? -1 : 0;
}

/* vendor 0x37f1c */
int
getOutletRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool pm;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_PERPORT_METER, &pm) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	EXT(hi) = outlets > hi->idx && pm ? INT(hi) : VAL_NA;
	return 0;
}

/* vendor 0x38030 */
int
setOutletRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int outlets, v;
	vbool pm;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_PERPORT_METER, &pm) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets <= hi->idx || !pm)
		return -1;
	v = EXT(hi);
	if (!isThrValid(s, hi, v))
		return -1;
	INT(hi) = v;
	return 0;
}

/* vendor 0x38424 */
int
getOutletLocalAccessLock(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool lock = 0, b;

	if (VALIDATE(s, hi))
		return -1;
	EXT(hi) = 3;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_LOCAL_LOCK, &lock))
		return -1;
	if (outlets > hi->idx && lock) {
		if (p_ConfigCache_getBool(hi->sta, s->id, hi->idx, &b))
			return -1;
		EXT(hi) = b ? 2 : 1;
	}
	return 0;
}

/* vendor 0x38574 (writes itself; the engine then writes the same value again) */
int
setOutletLocalAccessLock(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool lock = 0;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_LOCAL_LOCK, &lock))
		return -1;
	if (!lock || outlets <= hi->idx)
		return -1;
	if (snmp_to_bool(hi, EXT(hi)))
		return -1;
	return p_ConfigCache_setBool(hi->sta, s->id, hi->idx, *(vbool *)hi->internal) ? -1 : 0;
}

/* ------------------------------------------------------------------ always-on (PE8108) */

VAPI(int, Outlet_setAlwaysOnConfig, (uint32_t sta, int idx, vbool on, const char *who))

/* vendor 097 0x3884c: 3 (not applicable) for rows past the outlet count */
int
getOutletAlwaysOn(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool b = 0;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (outlets <= hi->idx) {
		EXT(hi) = 3;
		return 0;
	}
	if (p_ConfigCache_getBool(hi->sta, s->id, hi->idx, &b))
		return -1;
	EXT(hi) = b ? 2 : 1;
	return 0;
}

/* vendor 097 0x38960: applies through liboutlet_always_on_ctrl_api, then the engine writes
 * the same value to ConfigCache (as the vendor engine does) */
int
setOutletAlwaysOn(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool b;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || outlets <= hi->idx)
		return -1;
	if (EXT(hi) == 1)
		b = 0;
	else if (EXT(hi) == 2)
		b = 1;
	else
		return -1;
	if (VCALL(Outlet_setAlwaysOnConfig, hi->sta, hi->idx, b, "SNMP"))
		return -1;
	*(vbool *)hi->internal = b;
	return 0;
}

/* ------------------------------------------------------------------ auto-ping */

/* vendor 0x388c0 */
int
getOutletAutoPingConfigBool(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool ap, b;

	if (VALIDATE(s, hi) || ap_outlets(hi, &ap, &outlets))
		return -1;
	if (!ap || outlets <= hi->idx) {
		EXT(hi) = VAL_NA;
		return 0;
	}
	if (p_ConfigCache_getBool(hi->sta, s->id, hi->idx, &b))
		return -1;
	EXT(hi) = b ? 2 : 1;
	return 0;
}

/* vendor 0x38a30: gated on the switchable flag, not on auto-ping support (vendor) */
int
setOutletAutoPingConfigBool(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (!sw || outlets <= hi->idx)
		return -1;
	if (snmp_to_bool(hi, EXT(hi)))
		return -1;
	return p_ConfigCache_setBool(hi->sta, s->id, hi->idx, *(vbool *)hi->internal) ? -1 : 0;
}

/* vendor 0x38bb4 */
int
getOutletAutoPingConfigInt(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool ap;

	if (VALIDATE(s, hi) || ap_outlets(hi, &ap, &outlets))
		return -1;
	if (!ap || outlets <= hi->idx) {
		EXT(hi) = VAL_NA;
		return 0;
	}
	return p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->external) ? -1 : 0;
}

/* vendor 0x38d00: range table copied from the vendor .rodata (0xf9500) */
int
setOutletAutoPingConfigInt(const SubDesc *s, HandlerInfo *hi)
{
	static const struct { int id, min, max; } range[4] = {
		{ 64, 0, 5 }, { 65, 10, 600 }, { 66, 0, 5 }, { 67, 10, 600 },
	};
	int outlets;
	unsigned i;
	vbool sw;

	if (VALIDATE(s, hi) || sw_outlets(hi, &sw, &outlets))
		return -1;
	if (!sw || outlets <= hi->idx)
		return -1;
	for (i = 0; i < 4; i++) {
		if (range[i].id != s->id)
			continue;
		if (range[i].max < INT(hi) || range[i].min > INT(hi))
			return -1;
		break;
	}
	/* the engine then writes the same value again (column source is ConfigCache) */
	return p_ConfigCache_setInt(hi->sta, s->id, hi->idx, INT(hi)) ? -1 : 0;
}

/* vendor 0x38f38 (IpAddress and InetAddress columns) */
int
getOutletAutoPingRemoteIp(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool ap;

	if (VALIDATE(s, hi) || ap_outlets(hi, &ap, &outlets))
		return -1;
	if (!ap || outlets <= hi->idx) {
		snprintf(hi->external, hi->externalSize, "%s", "0.0.0.0");
		return 0;
	}
	return p_ConfigCache_getStr(hi->sta, CFG_AUTOPING_IP, hi->idx, hi->external,
				    hi->externalSize) ? -1 : 0;
}

/* vendor 0x390b4 */
int
setOutletAutoPingRemoteIp(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	vbool ap;

	if (VALIDATE(s, hi) || ap_outlets(hi, &ap, &outlets))
		return -1;
	if (!ap || outlets <= hi->idx)
		return -1;
	return p_ConfigCache_setStr(hi->sta, CFG_AUTOPING_IP, hi->idx, hi->internal,
				    strlen(hi->internal)) ? -1 : 0;
}

/* vendor 0x4150c: 1 = IPv4, 2 = other */
int
getOutletAutoPingIpFormat(const SubDesc *s, HandlerInfo *hi)
{
	char ip[0x30];
	int outlets, fam;
	vbool ap;

	if (VALIDATE(s, hi) || ap_outlets(hi, &ap, &outlets))
		return -1;
	if (!ap || outlets <= hi->idx) {
		EXT(hi) = VAL_NA;
		return 0;
	}
	if (p_ConfigCache_getStr(hi->sta, CFG_AUTOPING_IP, hi->idx, ip, 0x2e))
		return -1;
	if (p_Ifnet_getAddrFamily(ip, &fam))
		return -1;
	EXT(hi) = fam == 2 ? 1 : 2;	/* 2 = AF_INET */
	return 0;
}

/* vendor 0x38700 */
int
getOutletAutoPingStatus(const SubDesc *s, HandlerInfo *hi)
{
	int outlets;
	uint8_t st;
	vbool ap;

	if (VALIDATE(s, hi) || ap_outlets(hi, &ap, &outlets))
		return -1;
	if (!ap || outlets <= hi->idx) {
		EXT(hi) = VAL_NA;
		return 0;
	}
	if (VCALL(Network_getOutletPingStatus, hi->sta, hi->idx, &st))
		return -1;
	if (st == 0)
		EXT(hi) = 1;
	else if (st == 1)
		EXT(hi) = 2;
	else if (st <= 5)
		EXT(hi) = 3;
	else
		return -1;
	return 0;
}

/* ------------------------------------------------------------------ device-wide outlet config */

/* vendor 0x345cc (column reads ConfigCache bool 1 first) */
int
getOutletInitMode(const SubDesc *s, HandlerInfo *hi)
{
	vbool sw;

	if (VALIDATE(s, hi) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	EXT(hi) = !sw ? 3 : *(vbool *)hi->internal ? 2 : 1;
	return 0;
}

/* vendor 0x346b4 (the engine then writes ConfigCache bool 1) */
int
setOutletInitMode(const SubDesc *s, HandlerInfo *hi)
{
	vbool sw;
	int v;

	if (VALIDATE(s, hi) || part_info(hi, PM_SWITCHABLE, &sw))
		return -1;
	v = EXT(hi);
	if (!sw) {
		syslog(LOG_ERR, "%s: Oulet switch is FALSE\n", __func__);
		return -1;
	}
	if (snmp_to_bool(hi, v)) {
		syslog(LOG_ERR, "%s: error source data = %d\n", __func__, v);
		return -1;
	}
	return VCALL(Outlet_setFastOpenOltFlag, *(vbool *)hi->internal) ? -1 : 0;
}

/* vendor 0x34824: read-only constant (the column has no SET hook) */
int
getOutletSeqReboot(const SubDesc *s, HandlerInfo *hi)
{
	if (VALIDATE(s, hi))
		return -1;
	EXT(hi) = 3;
	return 0;
}

/* ------------------------------------------------------------------ POP / CAP */

/* vendor 0x35958 */
int
getEnPOPMode(const SubDesc *s, HandlerInfo *hi)
{
	if (VALIDATE(s, hi))
		return -1;
	EXT(hi) = 1;
	return 0;
}

/* vendor 0x359bc */
int
getPOPThr(const SubDesc *s, HandlerInfo *hi)
{
	if (VALIDATE(s, hi))
		return -1;
	EXT(hi) = -1;
	return 0;
}

/* vendor 0x34ec0 (outlet / LIFO POP switches, ConfigCache bool s->id) */
int
getPOPOltLIFOSwitch(const SubDesc *s, HandlerInfo *hi)
{
	vbool pm, b;

	if (VALIDATE(s, hi) || part_info(hi, PM_PERPORT_METER, &pm))
		return -1;
	if (!pm) {
		EXT(hi) = 3;
		return 0;
	}
	if (p_ConfigCache_getBool(hi->sta, s->id, 0, &b))
		return -1;
	EXT(hi) = b ? 2 : 1;
	return 0;
}

/* vendor 0x34fc4 */
int
setPOPOltLIFOSwitch(const SubDesc *s, HandlerInfo *hi)
{
	vbool pm, b;

	if (VALIDATE(s, hi) || part_info(hi, PM_PERPORT_METER, &pm))
		return -1;
	if (!pm || aten_bool_from_snmp(EXT(hi), &b))
		return -1;
	return p_ConfigCache_setBool(hi->sta, s->id, 0, b) ? -1 : 0;
}

/* vendor 0x350b8 */
int
getPOPPriSwitch(const SubDesc *s, HandlerInfo *hi)
{
	vbool pp, b;

	if (VALIDATE(s, hi) || part_info(hi, PM_POP_PRIO, &pp))
		return -1;
	if (!pp) {
		EXT(hi) = 3;
		return 0;
	}
	if (p_ConfigCache_getBool(hi->sta, s->id, 0, &b))
		return -1;
	EXT(hi) = b ? 2 : 1;
	return 0;
}

/* vendor 0x351bc */
int
setPOPPriSwitch(const SubDesc *s, HandlerInfo *hi)
{
	vbool pp, b;

	if (VALIDATE(s, hi) || part_info(hi, PM_POP_PRIO, &pp))
		return -1;
	if (!pp || aten_bool_from_snmp(EXT(hi), &b))
		return -1;
	return p_ConfigCache_setBool(hi->sta, s->id, 0, b) ? -1 : 0;
}

/* vendor 0x352b0 */
int
getEnCAPMode(const SubDesc *s, HandlerInfo *hi)
{
	vbool cap, b = 0;

	if (VALIDATE(s, hi) || part_info(hi, PM_CAP, &cap))
		return -1;
	if (!cap) {
		EXT(hi) = 3;
		return 0;
	}
	if (p_ConfigCache_getBool(hi->sta, CFG_CAP_ENABLE, 0, &b))
		return -1;
	EXT(hi) = b ? 2 : 1;
	return 0;
}

/* vendor 0x353b4 */
int
setEnCAPMode(const SubDesc *s, HandlerInfo *hi)
{
	vbool cap, b;

	if (VALIDATE(s, hi) || part_info(hi, PM_CAP, &cap))
		return -1;
	if (!cap || aten_bool_from_snmp(EXT(hi), &b))
		return -1;
	return p_ConfigCache_setBool(hi->sta, CFG_CAP_ENABLE, 0, b) ? -1 : 0;
}

/* vendor 0x354a0: 0 when CAP is unsupported or past the last outlet */
int
getOutletCAPPriority(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets, pri = 0;
	vbool cap;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_CAP, &cap) || part_info(hi, PM_OUTLETS, &outlets))
		return -1;
	if (cap && idx < outlets && p_ConfigCache_getInt(hi->sta, CFG_OUTLET_POP_PRIO, idx, &pri))
		return -1;
	EXT(hi) = pri;
	return 0;
}

/*
 * vendor 0x355c0: 99 = no priority; otherwise 1..(outlets in the bank) and unique inside
 * the bank.  Vendor quirk: the outlet's own current value counts too, so re-setting the
 * same priority fails.
 */
int
setOutletCAPPriority(const SubDesc *s, HandlerInfo *hi)
{
	int idx = hi->idx, outlets, banks, bank, v, cur, i;
	OutletRange r;
	vbool cap;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_CAP, &cap) || part_info(hi, PM_OUTLETS, &outlets) ||
	    part_info(hi, PM_BANKS, &banks))	/* vendor reads the bank count but does not use it */
		return -1;
	if (!cap || idx >= outlets)
		return -1;
	if (p_Model_getStaInt(hi->sta, MDL_OUTLET_BANK, idx, &bank))
		return -1;
	if (getOutletInfoOfBank(hi, &r, bank - 1))
		return -1;
	v = EXT(hi);
	if (v != 99) {
		if (v <= 0 || r.end - r.start + 1 < v) {
			VLOG(1126, "Error priority, %d shoule be between 1 and %d\n", v, r.end - r.start + 1);
			return -1;
		}
		for (i = r.start; i <= r.end; i++) {
			if (p_ConfigCache_getInt(hi->sta, CFG_OUTLET_POP_PRIO, i - 1, &cur)) {
				VLOG(1131, "ConfigCache_getInt() failed, key = CONFIG_OULTET_POP_PRIORITY\n");
				return -1;
			}
			if (cur == v) {
				VLOG(1135, "Same priority = %d with outlet idx is %d and %d\n", v, idx, i - 1);
				return -1;
			}
		}
	}
	if (p_ConfigCache_setInt(hi->sta, CFG_OUTLET_POP_PRIO, idx, v)) {
		VLOG(1142, "ConfigCache_setInt() failed, key = CONFIG_OULTET_POP_PRIORITY, staId = %u, "
		     "idx = %d, val = %d\n", hi->sta, idx, v);
		return -1;
	}
	return 0;
}

/*
 * vendor 0x35a20: "o,o,o#o,o" -- per bank, the outlet number holding each priority
 * position (0 = none), banks separated by '#'.
 */
int
getPOPPriorityLst(const SubDesc *s, HandlerInfo *hi)
{
	int byPri[MAX_OUTLETS];
	int banks, off = 0, b, i, n, pri;
	OutletRange r;
	char *out;
	vbool pp;

	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (part_info(hi, PM_POP_PRIO, &pp))	/* vendor reads the flag but does not use it */
		return -1;
	out = hi->external;
	out[off] = 0;
	for (b = 0; b < banks; b++) {
		if (getOutletInfoOfBank(hi, &r, b))
			return -1;
		memset(byPri, 0, sizeof(byPri));
		for (i = r.start; i <= r.end; i++) {
			if (p_ConfigCache_getInt(hi->sta, CFG_OUTLET_POP_PRIO, i - 1, &pri)) {
				VLOG(1229, "ConfigCache_getInt() failed, key = CONFIG_OULTET_POP_PRIORITY\n");
				return -1;
			}
			if (pri > 0 && pri <= MAX_OUTLETS)
				byPri[pri - 1] = i;
		}
		n = r.end - r.start + 1;
		if (n > MAX_OUTLETS)	/* not in the vendor: would read past byPri[] */
			return -1;
		for (i = 0; i < n; i++)
			if (appendStr(out, hi->externalSize, &off, "%d%s", byPri[i], i < n - 1 ? "," : ""))
				return -1;
		if (b < banks - 1 && appendStr(out, hi->externalSize, &off, "%s", "#"))
			return -1;
	}
	return 0;
}

/* vendor 0x35d60: parses "o,o#o,o" (see getPOPPriorityLst) and stores every outlet's priority */
int
setPOPPriorityLst(const SubDesc *s, HandlerInfo *hi)
{
	OutletRange ranges[MAX_OUTLETS];	/* vendor: 6 entries, unchecked against the bank count */
	int pri[MAX_OUTLETS], base[MAX_OUTLETS];
	int outlets, banks, nbank = 0, nout = 0, n = 0, dflt, b, len;
	char *str, *btok, *otok, *bsave, *osave, *p;
	vbool cap;

	memset(pri, 0, sizeof(pri));
	memset(base, 0, sizeof(base));
	if (VALIDATE(s, hi))
		return -1;
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_BANKS, &banks) ||
	    part_info(hi, PM_CAP, &cap))
		return -1;
	dflt = cap ? 99 : 0;
	if (banks > MAX_OUTLETS)	/* not in the vendor: ranges[] overflow */
		return -1;
	for (b = 0; b < banks; b++)
		if (getOutletInfoOfBank(hi, &ranges[b], b))
			return -1;

	str = hi->external;
	len = strlen(str);
	if (len == 0 || str[0] == ',' || str[0] == '#' || str[len - 1] == ',' || str[len - 1] == '#')
		return -1;
	if (strstr(str, "##") || strstr(str, ",,") || strstr(str, ",#") || strstr(str, "#,"))
		return -1;

	for (p = str; (btok = strtok_r(p, "#", &bsave)); p = NULL) {
		if (banks <= nbank) {
			VLOG(1307, "bank num(%d) <= cur bank num(%d)\n", banks, nbank);
			return -1;
		}
		for (char *q = btok; (otok = strtok_r(q, ",", &osave)); q = NULL) {
			if (outlets <= nout) {
				VLOG(1313, "outlet num(%d) <= cur outlet num(%d)\n", outlets, nout);
				return -1;
			}
			if (addOutletIdxToPriArray(&ranges[nbank], pri, &n, otok, base, MAX_OUTLETS))
				return -1;
			nout++;
		}
		nbank++;
	}
	if (banks != nbank) {
		VLOG(1329, "Error bank num, %d != %d\n", banks, nbank);
		return -1;
	}
	if (outlets != nout) {
		VLOG(1333, "Error outlet num, %d != %d\n", outlets, nout);
		return -1;
	}
	return setEveryOutletPOPPriority(hi->sta & 0xff, pri, n, base, MAX_OUTLETS, dflt) ? -1 : 0;
}
