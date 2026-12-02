/*
 * dlopen() glue for the closed ATEN libraries.
 *
 * The vendor libraries are underlinked (no DT_NEEDED for the Timer_/ShareRes_/Sockipc_/
 * Model_ helpers they call), so they are loaded RTLD_GLOBAL in dependency order: this is
 * the DT_NEEDED list of the vendor libnetsnmpmibs.so.35 that this module replaces, minus
 * the C library, net-snmp itself and the open-source libraries.
 */
#include <dlfcn.h>
#include <net-snmp/net-snmp-config.h>
#include <net-snmp/net-snmp-includes.h>

#include "aten_api.h"

#define ATEN_API_DEF(ret, name, args) ret (*p_##name) args;
ATEN_API_LIST(ATEN_API_DEF)
#undef ATEN_API_DEF

static const char *const aten_libs[] = {
	"libsystemlog.so", "libtimer_helper.so", "libshare_res_helper.so",
	"libsocket_ipc.so", "libuserio.so", "libreader_writer_solver.so",
	"libfile_lock_critical_api.so", "libmmap_file_api.so", "libback_up_file.so",
	"libxmlconfig.so", "libconfig_api.so", "libconfig_cache_base.so",
	"libconfig_cache_get_api.so", "libconfig_cache_set_api.so", "libmodel_info_api.so",
	"libifnet.so", "libsocket_udp.so", "libevent_api.so", "libstorage_api.so",
	"libserial_id_api.so", "libsysfs_gpio_helper.so", "libbuzzer_api.so",
	"libsys_time_api.so", "libntp_api.so", "libsched_api.so", "libsched_action_api.so",
	"libcrontab_maint_api.so", "libsession_api.so", "libaccount_api.so",
	"libuser_info.so", "libiptables_api.so", "libipmac_filter_api.so",
	"libnetwork_api.so", "libwebsrv_config_api.so", "libtrap_api.so",
	"libsensor_hub_api.so", "libsensor_select.so", "libsensor_reading_api.so",
	"libmeter_reading_api.so", "libalarm_status_api.so", "libpop_info_api.so",
	"liboutlet_ctrl_api.so", "libdry_contact.so",
	/* optional from here on: not every model's firmware ships them */
	"libecoTCP_api.so",			/* PE4102 (069); gone in PE8108 (097) */
	"liboutlet_always_on_ctrl_api.so",	/* PE8108 (097): Outlet_setAlwaysOnConfig */
};
#define NLIBS (sizeof(aten_libs) / sizeof(aten_libs[0]))
#define NREQUIRED (NLIBS - 2)

static void *handles[NLIBS];

void *
aten_api_sym(const char *name)
{
	size_t i;
	void *p;

	for (i = 0; i < NLIBS; i++)
		if (handles[i] && (p = dlsym(handles[i], name)))
			return p;
	return NULL;
}

int
aten_api_load(void)
{
	size_t i;
	int missing = 0;

	/* Two passes: underlinked libraries may need a later one to be global first. */
	for (int pass = 0; pass < 2; pass++)
		for (i = 0; i < NLIBS; i++)
			if (!handles[i])
				handles[i] = dlopen(aten_libs[i], RTLD_LAZY | RTLD_GLOBAL);
	for (i = 0; i < NREQUIRED; i++)
		if (!handles[i])
			snmp_log(LOG_WARNING, "aten_pdu: cannot load %s: %s\n", aten_libs[i], dlerror());

#define ATEN_API_RESOLVE(ret, name, args) \
	if (!(*(void **)&p_##name = aten_api_sym(#name))) { \
		snmp_log(LOG_ERR, "aten_pdu: vendor symbol %s not found\n", #name); \
		missing++; \
	}
	ATEN_API_LIST(ATEN_API_RESOLVE)
#undef ATEN_API_RESOLVE
	return missing ? -1 : 0;
}
