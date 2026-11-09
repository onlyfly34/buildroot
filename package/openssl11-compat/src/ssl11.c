/*
 * libssl.so.1.1 compatibility shim: SONAME libssl.so.1.1, NEEDED libssl.so.3.
 * All 12 libssl symbols the vendor blobs import (TLS_client_method, SSL_CTX_new, ...)
 * are still exported by libssl.so.3, so this library only forwards via NEEDED.
 */
