#!/bin/sh
# cors_config.cgi - admin-only read/write of the CORS "Allowed Origins" list.
#
# Storage (Approach A): a single string node in the vendor config tree,
#   device_corsAllowedOrigins  (declared empty in defconfig.xml, merged by
#   configd at boot). Entries are stored space-separated on one line and
#   persisted with flush_data so they survive reboot and go into backups.
#
# Auth: reuses the vendor session. The caller's cookie is forwarded to the
# authenticated endpoint /api/v4.0/account/users/me; only an administrator
# (privilege 1) may read or write. No bespoke session parsing.
#
# API:
#   GET  -> {"allowedOrigins":["https://*.a.inc", ...]}
#   POST (text body, one origin/pattern per line or whitespace separated)
#        -> validates every entry, stores them, returns the stored list.
#        Empty body clears the list (disables CORS).
#
# Security: every entry must match a strict origin shape (scheme://host[:port]
# with at most one single-label '*'); anything else is rejected, so the value
# handed to `configc -s` can never contain shell metacharacters or spaces.

NODE="${CORS_NODE:-device_corsAllowedOrigins}"
CONFIGC="${CONFIGC:-configc}"
FLUSH="${CORS_FLUSH:-flush_data}"
# Vendor "who am I" CGI: returns <UserType>1</UserType> for an admin given a
# valid session id, or <status>01</status> for an invalid one. We exec it
# DIRECTLY (as a CGI, via env) instead of over HTTP: this device's curl to its
# own loopback TLS hangs, and a direct exec needs no network and is instant.
XMLREQ_CGI="${CORS_XMLREQ:-/web/cgi/xmlRequest.cgi}"
MAX_ENTRIES="${CORS_MAX_ENTRIES:-32}"

resp() {  # resp STATUS JSON
    printf 'Status: %s\r\n' "$1"
    printf 'Content-Type: application/json\r\n'
    printf 'Cache-Control: no-store\r\n\r\n'
    printf '%s\n' "$2"
}

# ---- authentication: administrator only -----------------------------------
# The web UI passes the vendor session id as the SID query parameter (the same
# mechanism every settings page uses). We validate it by asking the vendor's
# own authenticated endpoint who the caller is; only UserType 1 (administrator)
# may read or write. No cookie, no bespoke session parsing, no re-implementation.
if [ "${CORS_SKIP_AUTH:-0}" != "1" ]; then
    q="&${QUERY_STRING}"
    sid=${q##*&SID=}
    case "$sid" in "$q") sid="" ;; *) sid=${sid%%&*} ;; esac
    # keep only safe token characters (defence against injection into the URL)
    case $sid in ''|*[!A-Za-z0-9]*) sid="" ;; esac
    me=""
    [ -n "$sid" ] && me=$(QUERY_STRING="XML=userInfo.xml&SID=${sid}&stationIndex=0" \
        REQUEST_METHOD=GET "$XMLREQ_CGI" 2>/dev/null)
    case $me in
        *"<UserType>1</UserType>"*) ;;   # administrator -> allowed
        *)
            resp "403 Forbidden" '{"error":"administrator privilege required"}'
            exit 0 ;;
    esac
fi

# ---- strict per-entry validator -------------------------------------------
# Accept: scheme://host[:port], host may contain exactly one '*' that stands
# for a single DNS label. Reject everything else (incl. spaces / metachars).
valid_origin() {
    e=$1
    # overall safe charset only
    case $e in *[!A-Za-z0-9.:/*-]*) return 1 ;; esac
    # must be scheme://rest
    case $e in *://*) ;; *) return 1 ;; esac
    scheme=${e%%://*}; rest=${e#*://}
    case $scheme in *[!A-Za-z0-9.+-]*|'') return 1 ;; esac
    # host[:port] - no slash/path allowed
    case $rest in */*|'') return 1 ;; esac
    host=${rest%%:*}
    case $rest in *:*) port=${rest#*:}; case $port in ''|*[!0-9]*) return 1 ;; esac ;; esac
    [ -n "$host" ] || return 1
    # at most one '*'
    case $host in *'*'*'*'*) return 1 ;; esac
    # if there is a '*', it must be a whole label: '*' or '*.rest'
    case $host in
        *'*'*)
            case $host in
                '*'|'*.'*) ;;            # leading single-label wildcard
                *) return 1 ;;
            esac ;;
    esac
    return 0
}

method=${REQUEST_METHOD:-GET}

read_list() {  # prints current stored entries, space separated
    # configc prints "get [<node>]=[<value>]"; extract <value> with sed (the
    # ${v%']'*} form is not portable -- busybox ash leaves the trailing ']').
    "$CONFIGC" -g "$NODE" 2>/dev/null | sed -n 's/^get \[[^]]*\]=\[\(.*\)\]$/\1/p'
}

json_array() {  # json_array entries... -> ["a","b"]
    out='['; first=1
    for e in "$@"; do
        [ -n "$e" ] || continue
        if [ "$first" = 1 ]; then first=0; else out="$out,"; fi
        out="$out\"$e\""
    done
    printf '%s]' "$out"
}

if [ "$method" = "GET" ]; then
    # shellcheck disable=SC2046
    set -f; set -- $(read_list); set +f
    resp "200 OK" "{\"allowedOrigins\":$(json_array "$@")}"
    exit 0
fi

if [ "$method" = "POST" ]; then
    body=$(cat)                      # CGI stdin = request body (EOF-terminated)
    # split body into entries on whitespace/newlines (noglob so '*' survives).
    # nl must be a LITERAL newline: $(printf '\n') is stripped to "" by command
    # substitution, which would make a multi-line body one un-splittable token.
    nl='
'
    _tab=$(printf '\t'); _cr=$(printf '\r')
    oldifs=$IFS; IFS=" $_tab$_cr$nl"; set -f
    set -- $body
    set +f; IFS=$oldifs

    n=0; clean=
    for e in "$@"; do
        [ -n "$e" ] || continue
        case $e in \#*) continue ;; esac
        if ! valid_origin "$e"; then
            resp "400 Bad Request" "{\"error\":\"invalid origin\",\"entry\":\"$e\"}"
            exit 0
        fi
        n=$((n+1))
        if [ "$n" -gt "$MAX_ENTRIES" ]; then
            resp "400 Bad Request" "{\"error\":\"too many entries (max $MAX_ENTRIES)\"}"
            exit 0
        fi
        clean="$clean${clean:+ }$e"
    done

    # store (clean contains only validated, space-separated tokens)
    "$CONFIGC" -s "$NODE" "$clean" >/dev/null 2>&1
    "$FLUSH" >/dev/null 2>&1

    set -f; set -- $clean; set +f
    resp "200 OK" "{\"allowedOrigins\":$(json_array "$@"),\"saved\":true}"
    exit 0
fi

resp "405 Method Not Allowed" '{"error":"use GET or POST"}'
