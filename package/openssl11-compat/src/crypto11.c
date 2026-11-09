/*
 * libcrypto.so.1.1 compatibility shim for the closed ATEN PE4102 daemons.
 *
 * The vendor blobs were linked against OpenSSL 1.1.1w (EOL).  This library carries
 * SONAME libcrypto.so.1.1 and NEEDED libcrypto.so.3, so the blobs resolve every
 * OpenSSL symbol from the single Buildroot OpenSSL 3.x instance (shared with lighttpd,
 * libcurl, wpa_supplicant) and no OpenSSL 1.1 code remains in the image.
 * uClibc-ng's ld.so does not enforce DT_VERNEED, so the blobs' OPENSSL_1_1_0
 * version requirements are not an obstacle (validated by test/r2-libc-sweep.sh with
 * LD_BIND_NOW=1).
 *
 * Of the 52 OpenSSL symbols imported by closed blobs (ecoTCP_mgr, libssl_user_api.so,
 * libMaintenanceID_api.so, plus DES_* from the vendor net-snmp), only these are not
 * exported by libcrypto.so.3:
 *   - EVP_CIPHER_CTX_block_size: a macro for EVP_CIPHER_CTX_get_block_size since 3.0
 *   - ENGINE_* (7): absent because Buildroot builds OpenSSL with no-engine.  The vendor
 *     1.1.1w only had the 'dynamic' engine, so ENGINE_by_id() already returned NULL and
 *     libssl_user_api fell back to the default implementation.  The stubs keep that
 *     failure mode.
 */
#include <stddef.h>

typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct engine_st ENGINE;

#define EXPORT __attribute__((visibility("default")))

extern int EVP_CIPHER_CTX_get_block_size(const EVP_CIPHER_CTX *ctx);

EXPORT int EVP_CIPHER_CTX_block_size(const EVP_CIPHER_CTX *ctx)
{
	return EVP_CIPHER_CTX_get_block_size(ctx);
}

#ifndef OPENSSL11_COMPAT_HAVE_ENGINE
EXPORT void ENGINE_load_builtin_engines(void) { }
EXPORT int ENGINE_register_all_complete(void) { return 1; }
EXPORT ENGINE *ENGINE_by_id(const char *id) { (void)id; return NULL; }
EXPORT int ENGINE_init(ENGINE *e) { (void)e; return 0; }
EXPORT int ENGINE_finish(ENGINE *e) { (void)e; return 1; }
EXPORT int ENGINE_free(ENGINE *e) { (void)e; return 1; }
EXPORT int ENGINE_set_default_ciphers(ENGINE *e) { (void)e; return 0; }
#endif
