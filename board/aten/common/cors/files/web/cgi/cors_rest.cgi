#!/bin/sh
# cors_rest.cgi - CORS reverse-proxy for the ATEN RESTful API (restful.fcgi).
#
# Reached via the  /cors-api/<ver>/<path>  route. It:
#   1. matches the request Origin against the admin allow-list (shared matcher
#      from cors_gate.cgi -> the device_corsAllowedOrigins config node),
#   2. answers the CORS preflight (OPTIONS) directly, and
#   3. otherwise bridges the request to restful.fcgi over its FastCGI socket
#      with cgi-fcgi (no HTTP, no loopback TLS -- which hangs on this device),
#      adding Access-Control-Allow-Origin + Vary when the Origin matched.
#
# restful.fcgi, lighttpd and the vendor pages are untouched; a new route and
# this thin wrapper are all that is added. Spec honoured: never "*", never
# reflect an unmatched Origin, empty allow-list => no CORS headers.

CORS_LIB=1 . /web/cgi/cors_gate.cgi 2>/dev/null   # exposes cors_origin_allowed()

# FastCGI socket (lighttpd appends the proc index, e.g. ...socket-0).
FCGI_SOCK=$(ls /var/socket/restful.fcgi.socket* 2>/dev/null | sed -n '1p')
: "${FCGI_SOCK:=/var/socket/restful.fcgi.socket-0}"
CGI_FCGI="${CORS_CGI_FCGI:-cgi-fcgi}"

origin=$HTTP_ORIGIN
method=${REQUEST_METHOD:-GET}

if cors_origin_allowed "$origin"; then allowed=1; else allowed=0; fi

emit_cors() {
    printf 'Access-Control-Allow-Origin: %s\r\n' "$1"
    printf 'Vary: Origin\r\n'
    printf 'Access-Control-Allow-Credentials: true\r\n'
}

# ---- CORS preflight -------------------------------------------------------
if [ "$method" = "OPTIONS" ]; then
    printf 'Status: 204 No Content\r\n'
    if [ "$allowed" = 1 ]; then
        emit_cors "$origin"
        printf 'Access-Control-Allow-Methods: GET, POST, PATCH, DELETE, OPTIONS\r\n'
        printf 'Access-Control-Allow-Headers: Authorization, Content-Type, X-Requested-With\r\n'
        printf 'Access-Control-Max-Age: 600\r\n'
    fi
    printf '\r\n'
    exit 0
fi

# ---- map /cors-api/<...> -> /api/<...> ------------------------------------
uri=${REQUEST_URI:-/cors-api/}
path=${uri%%\?*}                       # drop any query string
target="/api${path#/cors-api}"         # /cors-api/v4.0/x -> /api/v4.0/x
case $target in
    /api/*) ;;
    *) printf 'Status: 404 Not Found\r\nContent-Type: application/json\r\n\r\n{"code":40400,"message":"not a cors-api path"}\n'; exit 0 ;;
esac

# ---- bridge to restful.fcgi, sanitising the backend's CORS -----------------
# REQUEST_URI carries the real path for restful.fcgi's router; method, query,
# body size/type and the bearer token are forwarded; stdin (the request body)
# flows through cgi-fcgi to the backend unchanged.
REQUEST_METHOD="$method"
REQUEST_URI="$target"
SCRIPT_NAME="/restful.cgi"
# cgi-fcgi does NOT forward the Authorization HTTP header (web servers strip it),
# so libfcgi_user reads the token from CUSTOM_AUTHORIZATION, which IS forwarded.
CUSTOM_AUTHORIZATION="${HTTP_AUTHORIZATION}"
# The vendor restful.fcgi BLINDLY reflects any request Origin as
# Access-Control-Allow-Origin + Access-Control-Allow-Credentials:true, with NO
# Vary (verified: GET /api/.. with Origin: https://evil.com -> ACAO: evil.com).
# cgi-fcgi forwards HTTP_ORIGIN to it regardless of unsetting it here, so we must
# instead SANITISE the response: drop the backend's Access-Control-* / Vary:Origin
# header lines and emit exactly our own allow-list CORS. Result: one ACAO, never a
# reflected unlisted origin, no duplicate header (which browsers reject).
unset HTTP_ORIGIN HTTP_ACCESS_CONTROL_REQUEST_METHOD HTTP_ACCESS_CONTROL_REQUEST_HEADERS
# REMOTE_ADDR/PORT + HTTPS matter: restful.fcgi binds the auth token/session to
# the client address, so they must be forwarded or token creation returns 500.
export REQUEST_METHOD REQUEST_URI SCRIPT_NAME QUERY_STRING \
       CONTENT_LENGTH CONTENT_TYPE HTTP_AUTHORIZATION CUSTOM_AUTHORIZATION \
       REMOTE_ADDR REMOTE_PORT HTTPS SERVER_NAME SERVER_PORT SERVER_ADDR

# Pipe the backend response through a header filter. `read` consumes ONLY the
# header block (text, up to the blank line); at the boundary we inject our CORS
# (if the origin is allowed); then `cat` streams the body byte-exact (binary
# safe, Content-Length untouched). cgi-fcgi still reads the request body from
# our stdin -- only its stdout is piped.
CR=$(printf '\r')
"$CGI_FCGI" -bind -connect "$FCGI_SOCK" | {
    while IFS= read -r line; do
        line=${line%"$CR"}
        case $line in
            "")
                if [ "$allowed" = 1 ]; then
                    printf 'Access-Control-Allow-Origin: %s\r\n' "$origin"
                    printf 'Vary: Origin\r\n'
                    printf 'Access-Control-Allow-Credentials: true\r\n'
                fi
                printf '\r\n'
                break ;;
            [Aa]ccess-[Cc]ontrol-*) : ;;          # drop backend CORS headers
            [Vv]ary:*[Oo]rigin*)    : ;;           # drop backend's Vary: Origin
            *) printf '%s\r\n' "$line" ;;          # keep Status/Content-Type/...
        esac
    done
    cat                                            # body, byte-for-byte
}
