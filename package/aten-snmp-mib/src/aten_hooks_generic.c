/*
 * Generic value hooks shared by many columns (vendor getMeterIntVal / getSensorIntVal).
 * Hook contract: int hook(const SubDesc *s, HandlerInfo *hi), 0 = ok.  A get hook runs
 * after the generic read and writes the SNMP-side value to hi->external; a set hook runs
 * before the generic write and leaves the vendor-side value in hi->internal.
 */
#include <syslog.h>
#include "aten_engine.h"

/* int64 meter reading -> INTEGER in the reading's own unit scale */
int
getMeterIntVal(const SubDesc *s, HandlerInfo *hi)
{
	int64_t scale = 0;

	if (!hi->internal || !hi->external)
		return -1;
	if (p_Meter_getStaReadingScale(hi->sta, s->id & 0xffff, &scale) || scale == 0) {
		syslog(LOG_ERR, "aten_pdu: Meter_getStaReadingScale failed, item = %d", s->id & 0xffff);
		return -1;
	}
	*(int32_t *)hi->external = (int32_t)(*(int64_t *)hi->internal / scale) & 0x7fffffff;
	return 0;
}

/* sensor reading -> INTEGER divided by the sensor's scale; sentinels pass through */
int
getSensorIntVal(const SubDesc *s, HandlerInfo *hi)
{
	int v, scale = 0;

	if (!hi->internal || !hi->external)
		return -1;
	v = *(int *)hi->internal;
	if (v == VAL_NA || v == VAL_ERR || v == VAL_THR_OFF) {
		*(int32_t *)hi->external = v;
		return 0;
	}
	if (p_Sensor_getStaReadingScale(hi->sta, 0, s->id, &scale) || scale == 0) {
		syslog(LOG_ERR, "aten_pdu: Sensor_getStaReadingScale failed, id = %d", s->id);
		return -1;
	}
	*(int32_t *)hi->external = v / scale;
	return 0;
}
