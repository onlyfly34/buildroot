/*
 * ATEN PE MIB engine: descriptor model shared by the engine (aten_pdu.c), the generated
 * tables (aten_tables.c) and the per-object hooks (aten_hooks_*.c).
 *
 * The vendor plugin is data-driven: every registered scalar/table is a Desc, every column
 * a SubDesc saying where the value lives (Model / Meter / Sensor / ConfigCache, by id) and
 * how it maps to SNMP.  Columns whose value needs code ("source 0", or post-processing)
 * carry a get and/or set hook.
 */
#ifndef ATEN_ENGINE_H
#define ATEN_ENGINE_H

#include <stdint.h>
#include <stddef.h>
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/types.h>
#include "aten_api.h"

/* SubDesc.src */
enum { SRC_SPECIAL = 0, SRC_MODEL = 1, SRC_METER = 2, SRC_SENSOR = 3, SRC_CONFIG = 4 };
/* SubDesc.itype (vendor-internal value type) */
enum { IT_BOOL = 0x01, IT_INT = 0x02, IT_STR = 0x04, IT_METER64 = 0x90 };
/* SubDesc.asn (SNMP side); 0x91/0x92 are registered as OCTET STRING */
enum { AT_INT = 0x02, AT_STR = 0x04, AT_IPADDR = 0x40, AT_MAC = 0x91, AT_IPBYTES = 0x92 };
/* Desc.kind: which vendor handler the object was registered with */
enum { H_SCALAR, H_STA_SCALAR, H_DEVICE_LOCK, H_THRCONF_TBL, H_STA_TBL };

/* vendor sentinels */
#define VAL_NA        (-2000000)	/* not available / not supported */
#define VAL_ERR       (-1000000)	/* sensor fault */
#define VAL_THR_OFF   (-3000)	/* threshold disabled */
#define VAL_STA_NA    (-3000000)	/* station not available */

#define ATEN_BUF 0x200

/* call context ("pHandlerInfo") */
typedef struct HandlerInfo {
	int32_t  idxMode;	/* 0 station only, 1 sta+idx, 2 sta+idx+idx2 */
	uint32_t sta;		/* 0-based station (<= 15) */
	int32_t  idx;		/* 0-based row index */
	int32_t  idx2;		/* 0-based 2nd index */
	void    *internal;	/* buffer the vendor API reads/writes */
	void    *external;	/* SNMP-side value: int32 * or char[ATEN_BUF] */
	uint32_t internalSize;
	uint32_t externalSize;
} HandlerInfo;

struct SubDesc;
typedef int (*aten_hook)(const struct SubDesc *s, HandlerInfo *hi);

typedef struct SubDesc {
	uint8_t  cat;		/* station availability category */
	uint8_t  src;		/* SRC_* */
	uint8_t  itype;		/* IT_* */
	uint8_t  asn;		/* AT_* */
	int32_t  id;		/* API key; -1 none; Meter: level << 16 | item */
	uint16_t evt;		/* event-log code on successful SET (0 none) */
	int8_t   access;	/* 1 RO, 3 RW, -1 not-accessible */
	uint8_t  pending;	/* bit0: vendor GET hook not ported yet, bit1: SET hook */
	int32_t  scale;		/* >0 multiply, <0 divide by -scale */
	uint32_t fixidx;	/* fixed index (scalars: becomes hi->idx; hooks may use it) */
	aten_hook get;		/* runs after the generic read */
	aten_hook set;		/* runs before the generic write */
} SubDesc;

typedef struct Desc {
	const char    *name;
	const oid     *oid;
	uint8_t        oid_len;
	uint8_t        kind;	/* H_* */
	uint16_t       dim1;	/* rows (per station) */
	uint16_t       dim2;	/* 3rd-index extent (T2 tables) */
	uint16_t       ncols;
	const SubDesc *sub;
} Desc;

extern const Desc aten_desc[];
extern const unsigned aten_ndesc;

/* engine services for hooks */
int aten_getPartModelInfo(uint32_t sta, unsigned key, void *out);
int aten_mac_from_str(const char *s, uint8_t *out, size_t n);
int aten_ip_from_str(const char *s, uint8_t *out, size_t n, uint8_t *len);
int aten_bool_from_snmp(int v, vbool *b);	/* getInternalBoolFromSNMP: 2 -> 1, 1 -> 0, else -1 */
int aten_set_config_str(const SubDesc *s, HandlerInfo *hi);	/* setConfigCacheStrAllowEmpty */

/* getPartModelInfo keys */
enum { PM_BANKS, PM_OUTLETS, PM_SENSORS, PM_DRYCONTACTS, PM_BREAKERS, PM_SWITCHABLE,
       PM_PERPORT_METER, PM_CAP, PM_POP_PRIO, PM_AUTOPING, PM_PHASES, PM_LOCAL_LOCK };

/*
 * Vendor API beyond aten_api.h, bound lazily by name from the dlopen()ed vendor libraries:
 *   VAPI(int, User_getStr, (int key, int uid, char *out, size_t n))   at file scope, then
 *   VCALL(User_getStr, key, uid, buf, sizeof buf)   -> -1 (and a log line) if the symbol is missing.
 * VCALL is only for functions returning int; use vapi_<name>() directly otherwise.
 */
void aten_api_missing(const char *name);
#define VAPI(ret, name, args) \
	static ret (*name##_fp) args; \
	static ret (*vapi_##name(void)) args \
	{ \
		if (!name##_fp) \
			*(void **)&name##_fp = aten_api_sym(#name); \
		return name##_fp; \
	}
#define VCALL(name, ...) \
	(vapi_##name() ? vapi_##name()(__VA_ARGS__) : (aten_api_missing(#name), -1))

/* helpers that the vendor kept inside libnetsnmpmibs and several hook groups share */
int isThrValid(const SubDesc *s, HandlerInfo *hi, int value);	/* aten_hooks_sensor.c; 1 = valid */
int getMACWithColon(const char *in, char *out, size_t outsz);	/* aten_hooks_net.c */
int getMACWithoutColon(const char *in, char *out, size_t outsz);	/* aten_hooks_net.c */

#endif
