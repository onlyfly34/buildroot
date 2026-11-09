#!/bin/sh
# CORS layer — the FINAL rootfs layer (applied after the vendor blob overlay).
# Reproduces exactly the delta that ships on-device in rootfs_069mods.cramfs / PE4102G_1.0.069_cors.bin
# (verified by diff against stock 1.0.069):
#   1. web/cgi/cors_{gate,config,rest}.cgi (0755) + web/cors_settings.html
#   2. web/device_management/security.html  +=  "\n" + cors_inject.html  (admin "Allowed Origins" UI)
#   3. etc/lighttpd.conf: 3 url.rewrite routes right after "url.rewrite = (" (before the ^/api/ catch-all)
#   4. etc/conf/defconfig.xml: <corsAllowedOrigins type="str" id="261101001"></corsAllowedOrigins>
#      after <buzzerEn> (schema node, EMPTY default = CORS off; configd merges it at boot)
# Spec + API: pe4102aj-hack/docs/cors-api-contract.md. Idempotent.
set -eu
T=${1:?usage: apply-cors.sh <target-dir>}
F=$(cd "$(dirname "$0")" && pwd)/files

for f in cors_gate.cgi cors_config.cgi cors_rest.cgi; do
	install -D -m 0755 "$F/web/cgi/$f" "$T/web/cgi/$f"
done
install -D -m 0644 "$F/web/cors_settings.html" "$T/web/cors_settings.html"

SEC=$T/web/device_management/security.html
[ -f "$SEC" ] || { echo "apply-cors: missing $SEC (vendor overlay not applied?)" >&2; exit 1; }
if ! grep -q 'CORS Allowed-Origins feature' "$SEC"; then
	printf '\n' >> "$SEC"
	cat "$F/web/device_management/cors_inject.html" >> "$SEC"
fi

LC=$T/etc/lighttpd.conf
[ -f "$LC" ] || { echo "apply-cors: missing $LC" >&2; exit 1; }
if ! grep -q 'cors_rest.cgi' "$LC"; then
	grep -q '^url.rewrite = ($' "$LC" || { echo "apply-cors: 'url.rewrite = (' anchor not found" >&2; exit 1; }
	# shellcheck disable=SC2016 # the literal $1 is lighttpd's capture group
	sed -i '/^url.rewrite = ($/a\
 "^/api/cors-test(\\?.*)?$" => "/cgi/cors_gate.cgi$1",\
 "^/api/cors-config(\\?.*)?$" => "/cgi/cors_config.cgi$1",\
 "^/cors-api/.+$" => "/cgi/cors_rest.cgi",' "$LC"
fi

DC=$T/etc/conf/defconfig.xml
[ -f "$DC" ] || { echo "apply-cors: missing $DC" >&2; exit 1; }
if ! grep -q 'corsAllowedOrigins' "$DC"; then
	grep -q '<buzzerEn type="bool" id="151022008">' "$DC" || { echo "apply-cors: <buzzerEn> anchor not found" >&2; exit 1; }
	sed -i '/<buzzerEn type="bool" id="151022008">/a\
    <corsAllowedOrigins type="str" id="261101001"></corsAllowedOrigins>' "$DC"
fi

# self-check
grep -q '"^/cors-api/.+$" => "/cgi/cors_rest.cgi"' "$LC"
grep -q 'id="261101001"></corsAllowedOrigins>' "$DC"
echo "apply-cors: CORS layer applied to $T"
