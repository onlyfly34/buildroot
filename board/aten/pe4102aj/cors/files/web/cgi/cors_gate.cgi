#!/bin/sh
# cors_gate.cgi - Allowed-Origins CORS handler for the PE4102 web UI.
#
# Spec:
#  - Admin-configured allow list (config file), default empty => no CORS.
#  - Single-label wildcard: "https://*.rebb.mediatek.inc" matches
#    "https://abc.rebb.mediatek.inc" but NOT "https://a.b.rebb.mediatek.inc".
#  - On a request whose Origin matches, emit:
#        Access-Control-Allow-Origin: <the exact Origin value>
#        Vary: Origin
#  - No match => emit no Access-Control-* header.
#  - Never "*", never reflect an unmatched Origin.
#
# This file is both the matcher library and a self-contained test endpoint.
# Sourcing it (CORS_LIB=1) exposes cors_origin_allowed() without running main.
#
# Storage (Approach A): the allow list lives in the vendor config tree as the
# single string node CORS_NODE (default device_corsAllowedOrigins), set by the
# admin via cors_config.cgi (configc -s + flush_data) and shipped empty in
# defconfig.xml. Entries are whitespace/newline separated. For unit tests, set
# CORS_CONF to a file path to override the config-node source.

CORS_NODE="${CORS_NODE:-device_corsAllowedOrigins}"
CORS_CONF="${CORS_CONF:-}"   # optional file override (testing); empty => config node
CONFIGC="${CONFIGC:-configc}"

# cors_match_one ORIGIN PATTERN -> rc 0 if the origin matches the pattern.
# Supports at most one '*', which matches exactly one DNS label ([^.]+).
cors_match_one() {
    o=$1; p=$2
    case $p in
        *'*'*)
            pre=${p%%'*'*}      # text before the '*'
            suf=${p#*'*'}       # text after the '*'
            case $o in "$pre"*) ;; *) return 1 ;; esac
            case $o in *"$suf") ;; *) return 1 ;; esac
            mid=${o#"$pre"}; mid=${mid%"$suf"}
            [ -n "$mid" ] || return 1          # label must be non-empty
            case $mid in *.*) return 1 ;; esac # and contain no dot (single label)
            return 0 ;;
        *)
            [ "$o" = "$p" ] && return 0 || return 1 ;;
    esac
}

# cors_get_list -> prints the configured allow list (entries separated by
# whitespace/newlines). Source: a file when CORS_CONF is set (testing), else
# the vendor config node via `configc -g` (strip the "get [name]=[value]" wrap).
cors_get_list() {
    if [ -n "$CORS_CONF" ] && [ -f "$CORS_CONF" ]; then
        cat "$CORS_CONF"
        return 0
    fi
    # configc prints:  get [<node>]=[<value>]  -- extract <value> with sed.
    # (A ${v%']'*} parameter expansion is NOT portable: busybox ash leaves the
    # trailing ']' in place, which corrupted the last entry.)
    "$CONFIGC" -g "$CORS_NODE" 2>/dev/null | \
        sed -n 's/^get \[[^]]*\]=\[\(.*\)\]$/\1/p'
}

# cors_origin_allowed ORIGIN -> rc 0 if any configured pattern matches.
# Entries may be '#' comments or blank (ignored). set -f keeps a literal '*' in
# a pattern from being glob-expanded when the list is word-split by `set --`.
cors_origin_allowed() {
    o=$1
    [ -n "$o" ] || return 1
    # nl must be a LITERAL newline ($(printf '\n') is stripped to "").
    nl='
'
    _tab=$(printf '\t'); _cr=$(printf '\r')
    oldifs=$IFS; IFS=" $_tab$_cr$nl"; set -f
    set -- $(cors_get_list)
    set +f; IFS=$oldifs
    for p in "$@"; do
        case $p in ''|\#*) continue ;; esac
        if cors_match_one "$o" "$p"; then
            return 0
        fi
    done
    return 1
}

[ "${CORS_LIB:-0}" = "1" ] && return 0 2>/dev/null

# ---- self-contained test endpoint (also serves as preflight handler) ----
origin=$HTTP_ORIGIN
method=${REQUEST_METHOD:-GET}

emit_cors() {
    # $1 = the exact origin to reflect
    printf 'Access-Control-Allow-Origin: %s\r\n' "$1"
    printf 'Vary: Origin\r\n'
    printf 'Access-Control-Allow-Credentials: true\r\n'
}

if cors_origin_allowed "$origin"; then allowed=1; else allowed=0; fi

if [ "$method" = "OPTIONS" ]; then
    # CORS preflight
    printf 'Status: 204 No Content\r\n'
    if [ "$allowed" = 1 ]; then
        emit_cors "$origin"
        printf 'Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n'
        printf 'Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With\r\n'
        printf 'Access-Control-Max-Age: 600\r\n'
    fi
    printf '\r\n'
    exit 0
fi

printf 'Content-Type: application/json\r\n'
[ "$allowed" = 1 ] && emit_cors "$origin"
printf '\r\n'
printf '{"endpoint":"cors_gate","origin":%s,"allowed":%s}\n' \
    "$( [ -n "$origin" ] && printf '"%s"' "$origin" || printf 'null' )" \
    "$( [ "$allowed" = 1 ] && printf 'true' || printf 'false' )"
