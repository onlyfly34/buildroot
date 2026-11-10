/*
 * Sensor / dry contact / sensor hub / bank-inlet-breaker / alarm-status hooks, ported from the
 * vendor libnetsnmpmibs.so.35 (ATEN PE4102, net-snmp 5.8 plugin).  Every hook keeps the vendor
 * name, return codes, sentinels and vendor API calls; "vendor quirk" marks behaviour that looks
 * wrong but is visible to an SNMP client and therefore kept.
 *
 * Also the shared helper isThrValid() (declared in aten_engine.h).
 */
#include <stdio.h>
#include <string.h>
#include <syslog.h>
#include "aten_engine.h"

#define LOG(prio, ...) syslog(prio, "aten_pdu: " __VA_ARGS__)

/*
 * Vendor API not in aten_api.h; prototypes from the call sites (register usage), checked
 * against the exporting library where noted.
 */
/* libalarm_status_api.so: (sta, level, type, idx, &count); count > 0 = alarm active */
VAPI(int, Alarm_getStaStatus, (uint32_t sta, int level, int type, int idx, int *out))
/* libsensor_reading_api.so: wrapper of Sensor_getStaPortType(0, port, type) */
VAPI(int, Sensor_getPortType, (int port, int *type))
/* libsensor_reading_api.so: returns the sensor count (< 0 = error) */
VAPI(int, Sensor_getStaSensorNum, (uint32_t sta))
VAPI(int, Sensor_getStaDeviceName, (uint32_t sta, int a, int b, char *out, size_t size))
VAPI(int, Sensor_setStaDeviceName, (uint32_t sta, int a, int b, const char *v, size_t len))
VAPI(int, Sensor_getStaModelName, (uint32_t sta, int a, int b, char *out, size_t size))
VAPI(int, Sensor_getStaModelType, (uint32_t sta, int a, int b, int *type))
/* libsensor_hub_api.so: *num is one byte (strb in the library) */
VAPI(int, SensorHub_getSensorHubNum, (uint32_t sta, int idx, uint8_t *num))
VAPI(int, SensorHub_getStaSensorHubModelType, (uint32_t sta, int idx, int idx2, char *out, size_t size))
/* libmodel_info_api.so: the *ToSingleIdx functions return the index (< 0 = none) */
VAPI(int, Model_transSensorToSingleIdx, (uint32_t sta, int a, int b))
VAPI(int, Model_transDryContactToDualIdx, (uint32_t sta, int idx, int *a, int *b))
VAPI(int, Model_transDryContactToSingleIdx, (uint32_t sta, int a, int b))
/* libdry_contact.so: getStatus returns the status value itself */
VAPI(int, DryContact_getStatus, (uint32_t sta, int idx))
VAPI(int, DryContact_getModelName, (uint32_t sta, int idx, char *out, size_t size))

/* ------------------------------------------------------------------ local helpers */

/* vendor validateParameters (0x31f40): 0 ok, -1 bad */
static int
check_params(const char *fn, const SubDesc *s, const HandlerInfo *hi)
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
	if (s->asn == AT_STR && hi->externalSize == 0) {
		LOG(LOG_ERR, "%s: Error type = ASN_STR and externalSize = 0", fn);
		return -1;
	}
	if (s->asn == AT_MAC && hi->externalSize == 0) {
		LOG(LOG_ERR, "%s: Error type = ASN_MAC and externalSize = 0", fn);
		return -1;
	}
	return 0;
}

/* the vendor passes the station truncated to a byte to getPartModelInfo */
static int
part_info(const HandlerInfo *hi, unsigned key, int *out)
{
	return aten_getPartModelInfo(hi->sta & 0xff, key, out);
}

static void
ext_str(HandlerInfo *hi, const char *str)
{
	snprintf(hi->external, hi->externalSize, "%s", str);
}

static int *
ext_int(HandlerInfo *hi)
{
	return hi->external;
}

/* ------------------------------------------------------------------ isThrValid */

/*
 * vendor 0x31060.  Threshold keys come in (low, high) pairs: a low key must stay below its
 * high neighbour and vice versa.  The neighbour is read with ConfigCache_getInt(sta, nb, hi->idx)
 * -- always hi->idx, also for the 2-D sensor tables (vendor quirk).  Keys 7, 19, 27 are always
 * valid; keys without a case are always invalid.
 */
enum { THR_NONE, THR_LOW, THR_HIGH, THR_ANY };
static const struct { uint8_t kind, nb; } thr_pair[0x58] = {
	[0x00] = { THR_LOW, 0x01 }, [0x01] = { THR_HIGH, 0x00 },
	[0x02] = { THR_LOW, 0x03 }, [0x03] = { THR_HIGH, 0x02 },
	[0x04] = { THR_LOW, 0x05 }, [0x05] = { THR_HIGH, 0x04 },
	[0x07] = { THR_ANY, 0 },
	[0x08] = { THR_LOW, 0x09 }, [0x09] = { THR_HIGH, 0x08 },
	[0x0c] = { THR_LOW, 0x0d }, [0x0d] = { THR_HIGH, 0x0c },
	[0x0e] = { THR_LOW, 0x0f }, [0x0f] = { THR_HIGH, 0x0e },
	[0x10] = { THR_LOW, 0x11 }, [0x11] = { THR_HIGH, 0x10 },
	[0x13] = { THR_ANY, 0 },
	[0x14] = { THR_LOW, 0x15 }, [0x15] = { THR_HIGH, 0x14 },
	[0x16] = { THR_LOW, 0x17 }, [0x17] = { THR_HIGH, 0x16 },
	[0x18] = { THR_LOW, 0x19 }, [0x19] = { THR_HIGH, 0x18 },
	[0x1b] = { THR_ANY, 0 },
	[0x1c] = { THR_LOW, 0x1d }, [0x1d] = { THR_HIGH, 0x1c },
	[0x1e] = { THR_LOW, 0x1f }, [0x1f] = { THR_HIGH, 0x1e },
	[0x20] = { THR_LOW, 0x21 }, [0x21] = { THR_HIGH, 0x20 },
	[0x50] = { THR_LOW, 0x51 }, [0x51] = { THR_HIGH, 0x50 },
	[0x52] = { THR_LOW, 0x53 }, [0x53] = { THR_HIGH, 0x52 },
	[0x54] = { THR_LOW, 0x55 }, [0x55] = { THR_HIGH, 0x54 },
	[0x56] = { THR_LOW, 0x57 }, [0x57] = { THR_HIGH, 0x56 },
};

int
isThrValid(const SubDesc *s, HandlerInfo *hi, int value)
{
	int cur = 0;

	if (!s || !hi)
		return 0;
	if (value == VAL_THR_OFF)
		return 1;
	if (value == VAL_NA || value == VAL_ERR)
		return 0;
	if (s->id < 0 || s->id >= 0x58 || thr_pair[s->id].kind == THR_NONE)
		return 0;
	if (thr_pair[s->id].kind == THR_ANY)
		return 1;
	if (p_ConfigCache_getInt(hi->sta, thr_pair[s->id].nb, hi->idx, &cur)) {
		LOG(LOG_ERR, "isThrValid: ConfigCache_getInt() failed, key = %d", thr_pair[s->id].nb);
		return 0;
	}
	if (cur == VAL_THR_OFF)
		return 1;
	if (cur == VAL_NA || cur == VAL_ERR) {
		LOG(LOG_ERR, "isThrValid: Unexpected value = %d, key = %d", cur, s->id);
		return 0;
	}
	if (thr_pair[s->id].kind == THR_HIGH) {
		if (value > cur)
			return 1;
		LOG(LOG_ERR, "isThrValid: Error value, expect %d > %d, key = %d", value, cur, s->id);
	} else {
		if (value < cur)
			return 1;
		LOG(LOG_ERR, "isThrValid: Error value, expect %d < %d, key = %d", value, cur, s->id);
	}
	return 0;
}

/* ------------------------------------------------------------------ bank / inlet / device */

/* vendor 0x32900 */
int
getBankAttachStatus(const SubDesc *s, HandlerInfo *hi)
{
	if (check_params("getBankAttachStatus", s, hi))
		return -1;
	*ext_int(hi) = 4;
	return 0;
}

/* vendor 0x330e4: ConfigCache string if the model has several banks, else "N/A" */
int
getBankName(const SubDesc *s, HandlerInfo *hi)
{
	int banks;

	if (check_params("getBankName", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (banks > hi->idx && banks > 1) {
		if (p_ConfigCache_getStr(hi->sta, s->id, hi->idx, hi->external, hi->externalSize))
			return -1;
	} else
		ext_str(hi, "N/A");
	return 0;
}

/* vendor 0x33210 */
int
setBankName(const SubDesc *s, HandlerInfo *hi)
{
	int banks;

	if (check_params("setBankName", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (banks <= hi->idx || banks <= 1)
		return -1;
	hi->internal = hi->external;
	return aten_set_config_str(s, hi);	/* setConfigCacheStrAllowEmpty */
}

/* vendor 0x332d8: Model int 0x25 when there are several phases, else N/A */
int
getBankPhaseLayout(const SubDesc *s, HandlerInfo *hi)
{
	int banks, phases;

	if (check_params("getBankPhaseLayout", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks) || part_info(hi, PM_PHASES, &phases))
		return -1;
	if (phases > 1 && banks > hi->idx)
		return p_Model_getStaInt(hi->sta, 0x25, hi->idx, hi->external);	/* raw ret */
	*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x32964 */
int
getBankRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int banks;

	if (check_params("getBankRatingThr", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (banks > hi->idx && banks > 1) {
		if (p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->external))
			return -1;
	} else
		*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x32a60 */
int
setBankRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int banks, v;

	if (check_params("setBankRatingThr", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (banks <= hi->idx || banks <= 1)
		return -1;
	v = *ext_int(hi);
	if (!isThrValid(s, hi, v))
		return -1;
	return p_ConfigCache_setInt(hi->sta, s->id, hi->idx, v) ? -1 : 0;
}

/* vendor 0x40c70: generic Model read, N/A for a bank the model does not have */
int
getBankStatusRatedCur(const SubDesc *s, HandlerInfo *hi)
{
	int banks;

	if (check_params("getBankStatusRatedCur", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (banks <= hi->idx)
		*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x41684 */
int
getPhaseStatusRatedCur(const SubDesc *s, HandlerInfo *hi)
{
	int phases;

	if (check_params("getPhaseStatusRatedCur", s, hi))
		return -1;
	if (part_info(hi, PM_PHASES, &phases))
		return -1;
	if (phases <= hi->idx)
		*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x41734 */
int
getPhaseRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int phases;

	if (check_params("getPhaseRatingThr", s, hi))
		return -1;
	if (part_info(hi, PM_PHASES, &phases))
		return -1;
	if (phases > hi->idx && phases > 1) {
		if (p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->external))
			return -1;
	} else
		*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x41830 */
int
setPhaseRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int phases, v;

	if (check_params("setPhaseRatingThr", s, hi))
		return -1;
	if (part_info(hi, PM_PHASES, &phases))
		return -1;
	if (phases <= hi->idx || phases <= 1)
		return -1;
	v = *ext_int(hi);
	if (!isThrValid(s, hi, v))
		return -1;
	return p_ConfigCache_setInt(hi->sta, s->id, hi->idx, v) ? -1 : 0;
}

/* vendor 0x34a38: device thresholds only on single-phase models (row 1) */
int
getDevRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int phases;

	if (check_params("getDevRatingThr", s, hi))
		return -1;
	if (part_info(hi, PM_PHASES, &phases))
		return -1;
	if (hi->idx == 0 && phases == 1) {
		if (p_ConfigCache_getInt(hi->sta, s->id, hi->idx, hi->external))
			return -1;
	} else
		*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x34b30: validates, the engine then writes ConfigCache (src 4) */
int
setDevRatingThr(const SubDesc *s, HandlerInfo *hi)
{
	int v;

	if (check_params("setDevRatingThr", s, hi))
		return -1;
	if (hi->idx != 0)
		return -1;
	v = *ext_int(hi);
	if (!isThrValid(s, hi, v))
		return -1;
	*(int *)hi->internal = v;
	return 0;
}

/*
 * vendor 0x326fc: 3 when the breaker has no status (bank out of range, Model bool 0x27 false,
 * or the meter reading is N/A), else 1 (reading 0 = tripped) / 2.
 */
int
getBreakerStatus(const SubDesc *s, HandlerInfo *hi)
{
	int banks, level, ret, val = 3;
	vbool has = 0;
	int64_t rd = 0;

	if (check_params("getBreakerStatus", s, hi))
		return -1;
	if (part_info(hi, PM_BANKS, &banks))
		return -1;
	if (hi->idx < banks) {
		if (p_Model_getStaBool(hi->sta, 0x27, hi->idx, &has))
			return -1;
		if (has) {
			level = banks == 1 ? 0 : 1;
			ret = p_Meter_getStaReading(hi->sta, level, 1, hi->idx, &rd);
			if (ret == 0) {
				val = rd == 0 ? 1 : 2;
			} else if (ret != 1) {
				LOG(LOG_ERR, "getBreakerStatus: Meter_getStaReading() failed, ret = %d, "
				    "staId = %u, target = %d, type = METER_CURRENT, idx = %d",
				    ret, hi->sta, level, hi->idx);
				return -1;
			}
		}
	}
	*ext_int(hi) = val;
	return 0;
}

/* ------------------------------------------------------------------ sensors */

/* vendor 0x34be0 */
int
getSensorThr(const SubDesc *s, HandlerInfo *hi)
{
	int single, num;

	if (check_params("getSensorThr", s, hi))
		return -1;
	if (hi->idxMode == 2) {
		single = VCALL(Model_transSensorToSingleIdx, hi->sta, hi->idx, hi->idx2);
		if (single < 0 && hi->idx <= 3 && hi->idx2 <= 15) {
			*ext_int(hi) = VAL_NA;
			return 0;
		}
	} else if (hi->idxMode == 1) {
		single = hi->idx;
	} else
		return -1;
	num = VCALL(Sensor_getStaSensorNum, hi->sta);
	if (num < 0)
		return -1;
	/* vendor quirk: a negative single index (out-of-range 2-D index) is passed on */
	if (single < num) {
		if (p_ConfigCache_getInt(hi->sta, s->id, single, hi->external))
			return -1;
	} else
		*ext_int(hi) = VAL_NA;
	return 0;
}

/* vendor 0x34d5c */
int
setSensorThr(const SubDesc *s, HandlerInfo *hi)
{
	int single, num, v;

	if (check_params("setSensorThr", s, hi))
		return -1;
	if (hi->idxMode == 2)
		single = VCALL(Model_transSensorToSingleIdx, hi->sta, hi->idx, hi->idx2);
	else if (hi->idxMode == 1)
		single = hi->idx;
	else
		return -1;
	num = VCALL(Sensor_getStaSensorNum, hi->sta);
	if (num < 0 || single >= num)
		return -1;
	v = *ext_int(hi);
	if (!isThrValid(s, hi, v))	/* neighbour read at hi->idx, see isThrValid */
		return -1;
	return p_ConfigCache_setInt(hi->sta, s->id, single, v) ? -1 : 0;
}

/* vendor 0x36a90: writes hi->internal (== external for INT/INT columns) */
int
getSensorModelType(const SubDesc *s, HandlerInfo *hi)
{
	int a, b, type = 0;

	if (check_params("getSensorModelType", s, hi))
		return -1;
	if (hi->idx > 0x3f) {
		LOG(LOG_ERR, "getSensorModelType: idx %d exceeds MAX sensor number", hi->idx);
		return -1;
	}
	if (hi->idxMode == 1) {
		if (p_Model_transSensorToDualIdx(hi->sta, hi->idx, &a, &b)) {
			*(int *)hi->internal = VAL_NA;
			return 0;
		}
	} else if (hi->idxMode == 2) {
		a = hi->idx;
		b = hi->idx2;
	} else {
		*(int *)hi->internal = VAL_NA;
		return 0;
	}
	if (VCALL(Sensor_getStaModelType, hi->sta, a, b, &type))
		return -1;
	*(int *)hi->internal = type ? type : VAL_ERR;
	return 0;
}

/* vendor 0x36c44 */
int
getSensorModelName(const SubDesc *s, HandlerInfo *hi)
{
	int a, b;

	if (check_params("getSensorModelName", s, hi))
		return -1;
	if (hi->idx > 3) {
		ext_str(hi, "N/A");
		return 0;
	}
	if (hi->idxMode == 1) {
		if (p_Model_transSensorToDualIdx(hi->sta, hi->idx, &a, &b)) {
			ext_str(hi, "not-support");
			return 0;
		}
	} else if (hi->idxMode == 2) {
		a = hi->idx;
		b = hi->idx2;
	} else {
		ext_str(hi, "not-support");
		return 0;
	}
	if (VCALL(Sensor_getStaModelName, hi->sta, a, b, hi->external, hi->externalSize)) {
		ext_str(hi, "N/A");
		return -1;
	}
	return 0;
}

/* vendor 0x41940 */
int
getSensorDeviceName(const SubDesc *s, HandlerInfo *hi)
{
	int a, b;

	if (check_params("getSensorDeviceName", s, hi))
		return -1;
	if (hi->idx > 3) {
		ext_str(hi, "N/A");
		return 0;
	}
	if (hi->idxMode == 1) {
		if (p_Model_transSensorToDualIdx(hi->sta, hi->idx, &a, &b)) {
			ext_str(hi, "not-support");
			return 0;
		}
	} else if (hi->idxMode == 2) {
		a = hi->idx;
		b = hi->idx2;
	} else {
		ext_str(hi, "not-support");
		return 0;
	}
	if (VCALL(Sensor_getStaDeviceName, hi->sta, a, b, hi->external, hi->externalSize)) {
		ext_str(hi, "not-support");
		return -1;
	}
	return 0;
}

/* vendor 0x41b54 */
int
setSensorDeviceName(const SubDesc *s, HandlerInfo *hi)
{
	const char *v;
	int a, b;

	if (check_params("setSensorDeviceName", s, hi))
		return -1;
	/* vendor quirk: the out-of-range / unsupported cases report success without writing */
	if (hi->idx > 3) {
		ext_str(hi, "N/A");
		return 0;
	}
	if (hi->idxMode == 1) {
		if (p_Model_transSensorToDualIdx(hi->sta, hi->idx, &a, &b)) {
			ext_str(hi, "not-support");
			return 0;
		}
	} else if (hi->idxMode == 2) {
		a = hi->idx;
		b = hi->idx2;
	} else {
		ext_str(hi, "not-support");
		return 0;
	}
	v = hi->internal;
	if (!strcmp(v, "/empty"))
		v = "";
	return VCALL(Sensor_setStaDeviceName, hi->sta, a, b, v, strlen(v)) ? -1 : 0;
}

/* vendor getSensorLocType (0x333f4): sensor count -> row of sensor_prop[] */
static int
sensor_loc_type(int n, int *type)
{
	if (!type)
		return -1;
	switch (n) {
	case 1: *type = 0; return 0;
	case 2: *type = 1; return 0;
	case 4: *type = 2; return 0;
	case 6: *type = 3; return 0;
	}
	LOG(LOG_ERR, "getSensorLocType: Sensor number = %d don't correspond sensor loc type", n);
	return -1;
}

/* vendor table @0xf87c0 [loc type][sensor] */
static const int sensor_prop[4][64] = {
	{ 2 },
	{ 1, 2 },
	{ 1, 1, 2, 2 },
	{ 1, 1, 1, 2, 2, 2 },
};

/*
 * vendor getIsLastSensorFloor (0x334e4): the last sensor counts as "floor" if it has a
 * pressure reading, or if its temperature is below any type-1 sensor's temperature.
 */
static int
last_sensor_is_floor(uint32_t sta, int n, vbool *out)
{
	int last = n - 1, type, r, tlast = 0, t = 0;

	if (!out)
		return -1;
	if (sensor_loc_type(n, &type))
		return -1;
	r = p_Sensor_getStaReading(sta, 2, last, 0, &tlast);
	if (r == 0) {
		*out = 1;
		return 0;
	}
	if (r != 2) {
		LOG(LOG_ERR, "getIsLastSensorFloor: Sensor_getStaReading() failed, staId = %u, "
		    "type = SENSOR_PRESSURE, idx = %d, ret = %d", sta, last, r);
		return -1;
	}
	r = p_Sensor_getStaReading(sta, 0, last, 0, &tlast);
	if (r == 2) {
		*out = 0;
		return 0;
	}
	if (r != 0) {
		LOG(LOG_ERR, "getIsLastSensorFloor: Sensor_getStaReading() failed, staId = %u, "
		    "type = SENSOR_TEMPERATURE, idx = %d, ret = %d", sta, last, r);
		return -1;
	}
	for (int i = 0; i < last; i++) {
		if (sensor_prop[type][i] != 1)
			continue;
		r = p_Sensor_getStaReading(sta, 0, i, 0, &t);
		if (r == 0) {
			if (tlast < t) {
				*out = 1;
				return 0;
			}
		} else if (r != 2) {
			LOG(LOG_ERR, "getIsLastSensorFloor: Sensor_getStaReading() failed, staId = %u, "
			    "type = SENSOR_TEMPERATURE, idx = %d, ret = %d", sta, i, r);
			return -1;
		}
	}
	*out = 0;
	return 0;
}

/* vendor 0x36878 */
int
getSensorProperty(const SubDesc *s, HandlerInfo *hi)
{
	int n = 0, type, a, b;
	vbool floor = 0;

	if (check_params("getSensorProperty", s, hi))
		return -1;
	if (p_Model_getInt(0x32, 0, &n))
		return -1;
	if (sensor_loc_type(n, &type))
		return -1;
	if (hi->idx > 0x3f) {
		LOG(LOG_ERR, "getSensorProperty: idx %d exceeds MAX sensor number", hi->idx);
		return -1;
	}
	if (p_Model_transSensorToDualIdx(hi->sta, hi->idx, &a, &b) || n <= a) {
		*ext_int(hi) = 0;
		return 0;
	}
	if (n - 1 == a) {
		if (last_sensor_is_floor(hi->sta, n, &floor))
			return -1;
		/* vendor quirk: this branch indexes the table by the row index, not a */
		*ext_int(hi) = floor ? 3 : sensor_prop[type][hi->idx];
	} else
		*ext_int(hi) = sensor_prop[type][a];
	return 0;
}

/* ------------------------------------------------------------------ sensor hub */

/* vendor 0x421b4 */
int
getSensorHubCount(const SubDesc *s, HandlerInfo *hi)
{
	uint8_t num = 0;

	if (check_params("getSensorHubCount", s, hi))
		return -1;
	if (hi->idx > 3)
		*ext_int(hi) = VAL_NA;
	else if (VCALL(SensorHub_getSensorHubNum, hi->sta, hi->idx, &num))
		*ext_int(hi) = VAL_ERR;
	else
		*ext_int(hi) = num;
	return 0;
}

/* vendor 0x42298 */
int
getSensorHubModelName(const SubDesc *s, HandlerInfo *hi)
{
	if (check_params("getSensorHubModelName", s, hi))
		return -1;
	if (hi->idx > 3)
		ext_str(hi, "not-support");
	else if (VCALL(SensorHub_getStaSensorHubModelType, hi->sta, hi->idx, hi->idx2,
		       hi->external, hi->externalSize))
		ext_str(hi, "N/A");
	return 0;
}

/* ------------------------------------------------------------------ dry contacts */

/*
 * Common front of the dry-contact hooks: row -> single dry-contact index.
 * 0 = *single valid (may still be >= count), 1 = no index (mode/translation failure).
 */
static int
dc_single(const HandlerInfo *hi, int *single)
{
	int a, b;

	if (hi->idxMode == 1) {
		if (VCALL(Model_transDryContactToDualIdx, hi->sta, hi->idx, &a, &b))
			return 1;
	} else if (hi->idxMode == 2) {
		a = hi->idx;
		b = hi->idx2;
	} else
		return 1;
	*single = VCALL(Model_transDryContactToSingleIdx, hi->sta, a, b);
	return 0;
}

/* vendor 0x36310: 10 when there is no such contact */
int
getDryContactStatus(const SubDesc *s, HandlerInfo *hi)
{
	int n, single;

	if (check_params("getDryContactStatus", s, hi))
		return -1;
	*ext_int(hi) = 10;
	if (part_info(hi, PM_DRYCONTACTS, &n) || dc_single(hi, &single))
		return 0;
	if (single >= 0 && single < n)
		*ext_int(hi) = VCALL(DryContact_getStatus, hi->sta, single);
	return 0;
}

/* vendor 0x362b0 */
int
getDryContactStatusFixIdx(const SubDesc *s, HandlerInfo *hi)
{
	hi->idx += s->fixidx;
	return getDryContactStatus(s, hi) ? -1 : 0;
}

/* vendor 0x364f8: ConfigCache int 0x3f per contact, 10 when there is no such contact */
int
getDryContactType(const SubDesc *s, HandlerInfo *hi)
{
	int n, single;

	if (check_params("getDryContactType", s, hi))
		return -1;
	*ext_int(hi) = 10;
	if (part_info(hi, PM_DRYCONTACTS, &n) || dc_single(hi, &single))
		return 0;
	if (single >= 0 && single < n)
		p_ConfigCache_getInt(hi->sta, 0x3f, single, hi->external);	/* ret ignored */
	return 0;
}

/* vendor 0x36498 */
int
getDryContactTypeFixIdx(const SubDesc *s, HandlerInfo *hi)
{
	hi->idx += s->fixidx;
	return getDryContactType(s, hi) ? -1 : 0;
}

/* vendor 0x366dc */
int
setDryContactType(const SubDesc *s, HandlerInfo *hi)
{
	int n, single;

	if (check_params("setDryContactType", s, hi))
		return -1;
	if (part_info(hi, PM_DRYCONTACTS, &n))
		return 0;	/* vendor quirk: success without writing */
	if (dc_single(hi, &single) || single < 0)
		return -1;
	if (single < n && p_ConfigCache_setInt(hi->sta, 0x3f, single, *ext_int(hi)))
		return -1;
	return 0;	/* vendor quirk: single >= n also succeeds without writing */
}

/* vendor 0x3667c */
int
setDryContactTypeFixIdx(const SubDesc *s, HandlerInfo *hi)
{
	hi->idx += s->fixidx;
	return setDryContactType(s, hi) ? -1 : 0;
}

/* vendor 0x36e58 */
int
getDryContactModelName(const SubDesc *s, HandlerInfo *hi)
{
	int n, a = -1, b = -1, single;

	if (check_params("getDryContactModelName", s, hi))
		return -1;
	/* (the vendor writes "not-support" before validating; same result for valid input) */
	ext_str(hi, "not-support");
	if (part_info(hi, PM_DRYCONTACTS, &n))
		return 0;
	if (hi->idxMode == 1) {
		/*
		 * The vendor ignores this return value and goes on with uninitialised a/b;
		 * here they start at -1 (memory-bug fix), which normally yields single < 0.
		 */
		VCALL(Model_transDryContactToDualIdx, hi->sta, hi->idx, &a, &b);
	} else if (hi->idxMode == 2) {
		a = hi->idx;
		b = hi->idx2;
	} else
		return 0;
	single = VCALL(Model_transDryContactToSingleIdx, hi->sta, a, b);
	if (single < 0)
		return 0;
	if (single >= n || VCALL(DryContact_getModelName, hi->sta, single, hi->external, hi->externalSize))
		ext_str(hi, "N/A");
	return 0;
}

/* vendor 0x41d7c */
int
getDryContactDeviceName(const SubDesc *s, HandlerInfo *hi)
{
	int n, single;

	if (check_params("getDryContactDeviceName", s, hi))
		return -1;
	ext_str(hi, "not-support");
	if (hi->idx > 3) {
		ext_str(hi, "N/A");
		return 0;
	}
	if (part_info(hi, PM_DRYCONTACTS, &n) || dc_single(hi, &single))
		return 0;
	if (single >= 0 && single < n)
		p_ConfigCache_getStr(hi->sta, s->id, single, hi->external, hi->externalSize);	/* ret ignored */
	return 0;
}

/* vendor 0x41f80 */
int
setDryContactDeviceName(const SubDesc *s, HandlerInfo *hi)
{
	const char *v;
	int n, single;

	if (check_params("setDryContactDeviceName", s, hi))
		return -1;
	if (hi->idx > 3)
		return -1;
	if (part_info(hi, PM_DRYCONTACTS, &n))
		return -1;
	if (dc_single(hi, &single) || single < 0)
		return -1;
	/*
	 * vendor quirk: for a contact the model does not have it writes "N/A" to the external
	 * buffer and still stores the internal one (the same buffer for string columns, so
	 * "N/A" is what gets stored).
	 */
	if (single >= n)
		ext_str(hi, "N/A");
	v = hi->internal;
	if (!strcmp(v, "/empty"))
		v = "";
	return p_ConfigCache_setStr(hi->sta, s->id, single, v, strlen(v)) ? -1 : 0;
}

/* ------------------------------------------------------------------ trapNotifAlarmTable */

/*
 * vendor getAlarmStatus (0x4318c): 1 if any device (level 0, 1 row), bank (level 2) or outlet
 * (level 3) has an active alarm of the given type (0 current, 1 voltage, 2 power), else 0.
 */
static int
alarm_status(const SubDesc *s, HandlerInfo *hi, unsigned type)
{
	int banks, outlets, cnt = 0;

	if (check_params("getAlarmStatus", s, hi))
		return -1;
	if (type > 2) {
		LOG(LOG_ERR, "getAlarmStatus: type(%u) was out of the range.", type);
		return -1;
	}
	if (part_info(hi, PM_OUTLETS, &outlets) || part_info(hi, PM_BANKS, &banks))
		return -1;

	const struct { int level, n; } lv[3] = { { 0, 1 }, { 2, banks }, { 3, outlets } };

	for (unsigned i = 0; i < 3; i++)
		for (int j = 0; j < lv[i].n && j < 256; j++) {	/* vendor: byte counter */
			if (VCALL(Alarm_getStaStatus, hi->sta, lv[i].level, (int)type, j, &cnt))
				return -1;
			if (cnt > 0) {
				*ext_int(hi) = 1;
				return 0;
			}
		}
	*ext_int(hi) = 0;
	return 0;
}

/* vendor 0x433c0 */
int
getCurrentAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	return alarm_status(s, hi, 0) ? -1 : 0;
}

/* vendor 0x43408 */
int
getVoltageAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	return alarm_status(s, hi, 1) ? -1 : 0;
}

/* vendor 0x43450 */
int
getPowerAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	return alarm_status(s, hi, 2) ? -1 : 0;
}

/* vendor 0x43050: Alarm level 1, type 0 over every breaker */
int
getBreakerAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	int n, cnt = 0;

	if (check_params("getBreakerAlarmStatus", s, hi))
		return -1;
	if (part_info(hi, PM_BREAKERS, &n))
		return -1;
	for (int i = 0; i < n; i++) {
		if (VCALL(Alarm_getStaStatus, hi->sta, 1, 0, i, &cnt))
			return -1;
		if (cnt > 0) {
			*ext_int(hi) = 1;
			return 0;
		}
	}
	*ext_int(hi) = 0;
	return 0;
}

/*
 * vendor 0x43498: Alarm level 4, types 5..7, over every sensor port (1 sensor for port type
 * 0, else 16) translated with Model_transSensorToSingleIdx.
 */
int
getSensorAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	int n, ptype, cnt = 0;

	if (check_params("getSensorAlarmStatus", s, hi))
		return -1;
	if (part_info(hi, PM_SENSORS, &n))
		return -1;
	/*
	 * The vendor keeps the port types in an int[4] indexed by port (overflowing it for
	 * more than 4 ports); each entry is only used in its own iteration, so one int suffices.
	 */
	for (int i = 0; i < n && i < 256; i++) {	/* vendor: byte counter */
		if (VCALL(Sensor_getPortType, i, &ptype))
			return -1;
		int per = ptype == 0 ? 1 : 16;

		for (int j = 0; j < per; j++)
			for (int type = 5; type <= 7; type++) {
				int single = VCALL(Model_transSensorToSingleIdx, hi->sta, i, j);

				if (VCALL(Alarm_getStaStatus, hi->sta, 4, type, single, &cnt))
					return -1;
				if (cnt > 0) {
					*ext_int(hi) = 1;
					return 0;
				}
			}
	}
	*ext_int(hi) = 0;
	return 0;
}

/* vendor 0x43690: Alarm level 5, type 0 over every dry contact */
int
getDryContactAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	int n, cnt = 0;

	if (check_params("getDryContactAlarmStatus", s, hi))
		return -1;
	if (part_info(hi, PM_DRYCONTACTS, &n))
		return -1;
	for (int i = 0; i < n && i < 256; i++) {	/* vendor: byte counter */
		if (VCALL(Alarm_getStaStatus, hi->sta, 5, 0, i, &cnt))
			return -1;
		if (cnt > 0) {
			*ext_int(hi) = 1;
			return 0;
		}
	}
	*ext_int(hi) = 0;
	return 0;
}

/* vendor 0x437b0: Alarm level 0, type 4, idx 0 (dry-contact count is read but only checked) */
int
getUnbalCurrAlarmStatus(const SubDesc *s, HandlerInfo *hi)
{
	int n, cnt = 0;

	if (check_params("getUnbalCurrAlarmStatus", s, hi))
		return -1;
	if (part_info(hi, PM_DRYCONTACTS, &n))
		return -1;
	if (VCALL(Alarm_getStaStatus, hi->sta, 0, 4, 0, &cnt))
		return -1;
	*ext_int(hi) = cnt > 0 ? 1 : 0;
	return 0;
}
