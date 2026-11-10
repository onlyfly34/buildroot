/*
 * Vendor ATEN API, resolved at run time with dlopen() from the closed libraries the image
 * carries (see aten_api.c).  Prototypes are from the vendor call sites; 0 = success unless
 * noted.  "bool" in the vendor ABI is one byte.
 */
#ifndef ATEN_API_H
#define ATEN_API_H

#include <stdint.h>
#include <stddef.h>

typedef uint8_t vbool;

#define ATEN_API_LIST(X) \
	X(int, Model_getInt, (int id, int idx, int *out)) \
	X(int, Model_getStaBool, (uint32_t sta, int id, int idx, vbool *out)) \
	X(int, Model_getStaInt, (uint32_t sta, int id, int idx, int *out)) \
	X(int, Model_getStaStr, (uint32_t sta, int id, int idx, char *out, size_t size)) \
	X(int, Model_transSensorToDualIdx, (uint32_t sta, int idx, int *a, int *b)) \
	X(int, ConfigCache_getBool, (uint32_t sta, int id, int idx, vbool *out)) \
	X(int, ConfigCache_getInt, (uint32_t sta, int id, int idx, int *out)) \
	X(int, ConfigCache_getStr, (uint32_t sta, int id, int idx, char *out, size_t size)) \
	X(int, ConfigCache_setBool, (uint32_t sta, int id, int idx, int v)) \
	X(int, ConfigCache_setInt, (uint32_t sta, int id, int idx, int v)) \
	X(int, ConfigCache_setStr, (uint32_t sta, int id, int idx, const char *v, size_t len)) \
	X(int, Sensor_getStaReading, (uint32_t sta, int id, int a, int b, int *out)) \
	X(int, Sensor_getStaReadingString, (uint32_t sta, int id, int a, int b, char *out, size_t size)) \
	X(int, Sensor_getStaReadingScale, (uint32_t sta, int zero, int id, int *scale)) \
	X(int, Meter_getStaReading, (uint32_t sta, int level, int item, int idx, int64_t *out)) \
	X(int, Meter_getStaReadingString, (uint32_t sta, int level, int item, int idx, char *out, size_t size)) \
	X(int, Meter_getStaReadingScale, (uint32_t sta, int item, int64_t *scale)) \
	X(int, User_checkDefaultPwdLock, (int type, vbool *locked)) \
	X(int, Event_add, (int code, ...)) \
	X(int, IPv4_isValidIP, (const char *s)) \
	X(int, Ifnet_getAddrFamily, (const char *s, int *family))

#define ATEN_API_DECL(ret, name, args) extern ret (*p_##name) args;
ATEN_API_LIST(ATEN_API_DECL)
#undef ATEN_API_DECL

/* Load the vendor libraries and resolve every ATEN_API_LIST symbol.  0 ok, -1 failed
 * (the reason is logged; the module then registers nothing). */
int aten_api_load(void);
/* Resolve an extra symbol (used by the per-object helpers). NULL if absent. */
void *aten_api_sym(const char *name);

#endif
