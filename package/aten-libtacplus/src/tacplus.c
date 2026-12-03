/*
 * libtacplus.so.0.2 replacement for the ATEN PE-series PDUs.
 *
 * TACACS+ (RFC 8907) client calls with the ABI of the closed vendor library, which only
 * the closed libtacpluscli.so (TacplusCli_authenUser) calls. It keeps the calling
 * conventions, return codes, wire format and the leniency the caller depends on. The
 * vendor's memory-safety bugs are not copied. pe8108-hack/docs/tacplus-re.md has the full
 * reverse-engineered spec this follows; section numbers below refer to it.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "md5.h"

#define API __attribute__((visibility("default")))

#define TAC_PORT          49
#define TAC_HDR_LEN       12
#define TAC_IO_TIMEOUT    180		/* seconds per read/write call, as the vendor (2.11) */
#define TAC_MAX_BODY      65536		/* the vendor had no limit (5) */
#define TAC_STR_MAX       254		/* caller buffers are 255 bytes; keep room for the NUL */
#define TAC_MAX_AVS       254		/* caller AV arrays have 255 slots incl. the terminator */

#define TAC_VER_DEFAULT   0xc0
#define TAC_VER_ONE       0xc1
#define TAC_TYPE_AUTHEN   1
#define TAC_TYPE_AUTHOR   2
#define TAC_UNENCRYPTED   0x01

struct tac_session {
	uint32_t session_id;	/* host order; htonl() on the wire */
	int      seq_no;	/* last sequence number sent or received */
	int      fd;
	char    *key;		/* NULL: no obfuscation; "" still obfuscates (3.3) */
};

static void __attribute__((format(printf, 1, 2)))
tac_error(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}

/* ------------------------------------------------------------------ obfuscation (3.3) */

static void
tac_crypt(const struct tac_session *s, uint8_t *pkt, size_t body_len)
{
	uint8_t pad[16];
	size_t klen = strlen(s->key), off = 0, i;
	struct tacp_md5 c;

	while (off < body_len) {
		tacp_md5_init(&c);
		tacp_md5_update(&c, pkt + 4, 4);	/* session_id, wire order */
		tacp_md5_update(&c, s->key, klen);
		tacp_md5_update(&c, pkt + 0, 1);	/* version */
		tacp_md5_update(&c, pkt + 2, 1);	/* seq_no */
		if (off)
			tacp_md5_update(&c, pad, sizeof(pad));
		tacp_md5_final(&c, pad);
		for (i = 0; i < sizeof(pad) && off < body_len; i++, off++)
			pkt[TAC_HDR_LEN + off] ^= pad[i];
	}
}

/* ------------------------------------------------------------------ socket I/O (2.11) */

static int
tac_wait(int fd, int for_write, struct timeval *tv)
{
	fd_set rw, ex;
	int r;

	for (;;) {
		FD_ZERO(&rw);
		FD_ZERO(&ex);
		FD_SET(fd, &rw);
		FD_SET(fd, &ex);
		r = select(fd + 1, for_write ? NULL : &rw, for_write ? &rw : NULL, &ex, tv);
		if (r < 0 && errno == EINTR)
			continue;
		if (r == 0) {
			tac_error("timeout %s fd %d\n", for_write ? "writing" : "reading", fd);
			return -1;
		}
		if (r < 0) {
			tac_error("select on fd %d: %s\n", fd, strerror(errno));
			return -1;
		}
		if (FD_ISSET(fd, &ex)) {
			tac_error("exception on fd %d\n", fd);
			return -1;
		}
		return 0;
	}
}

static int
tac_read_full(int fd, void *buf, size_t n)
{
	struct timeval tv = { TAC_IO_TIMEOUT, 0 };	/* one budget per call, as the vendor */
	uint8_t *p = buf;
	ssize_t r;

	while (n) {
		if (tac_wait(fd, 0, &tv))
			return -1;
		r = read(fd, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r == 0) {
			tac_error("fd %d: eof (connection closed)\n", fd);
			return -1;
		}
		if (r < 0) {
			tac_error("read fd %d: %s\n", fd, strerror(errno));
			return -1;
		}
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

static int
tac_write_full(int fd, const void *buf, size_t n)
{
	struct timeval tv = { TAC_IO_TIMEOUT, 0 };
	const uint8_t *p = buf;
	ssize_t r;

	while (n) {
		if (tac_wait(fd, 1, &tv))
			return -1;
		r = write(fd, p, n);
		if (r < 0 && errno == EINTR)
			continue;
		if (r <= 0)
			return -1;
		p += r;
		n -= (size_t)r;
	}
	return 0;
}

/* ------------------------------------------------------------------ packets */

/* pkt = 12-byte header + body; fills the header, obfuscates and sends. 1 ok, 0 error */
static int
tac_send(struct tac_session *s, uint8_t *pkt, uint8_t version, uint8_t type, size_t body_len)
{
	uint32_t v;

	if (!s) {
		tac_error("session = NULL\n");
		return 0;
	}
	pkt[0] = version;
	pkt[1] = type;
	pkt[2] = (uint8_t)++s->seq_no;
	pkt[3] = s->key ? 0 : TAC_UNENCRYPTED;
	v = htonl(s->session_id);
	memcpy(pkt + 4, &v, 4);
	v = htonl((uint32_t)body_len);
	memcpy(pkt + 8, &v, 4);
	if (s->key)
		tac_crypt(s, pkt, body_len);
	return tac_write_full(s->fd, pkt, TAC_HDR_LEN + body_len) ? 0 : 1;
}

/* reads one packet; returns a malloc'd header+body (caller frees) or NULL */
static uint8_t *
tac_recv(struct tac_session *s, size_t *body_len)
{
	uint8_t hdr[TAC_HDR_LEN], *pkt;
	uint32_t len;

	if (!s)
		return NULL;
	if (tac_read_full(s->fd, hdr, sizeof(hdr)))
		return NULL;
	if ((hdr[0] & 0xf0) != TAC_VER_DEFAULT) {	/* major version only, minor is not checked */
		tac_error("Illegal major version specified: found %d wanted %d\n",
			  hdr[0] >> 4, TAC_VER_DEFAULT >> 4);
		return NULL;
	}
	memcpy(&len, hdr + 8, 4);
	len = ntohl(len);
	if (len > TAC_MAX_BODY) {
		tac_error("packet body of %u bytes is too large\n", (unsigned)len);
		return NULL;
	}
	pkt = malloc(TAC_HDR_LEN + len);
	if (!pkt)
		return NULL;
	memcpy(pkt, hdr, sizeof(hdr));
	if (len && tac_read_full(s->fd, pkt + TAC_HDR_LEN, len)) {
		tac_error("start_session: bad socket read\n");
		free(pkt);
		return NULL;
	}
	if ((uint8_t)++s->seq_no != hdr[2]) {
		tac_error("Illegal session seq # %d != packet seq # %d\n", s->seq_no & 0xff, hdr[2]);
		free(pkt);
		return NULL;
	}
	/* like the vendor: de-obfuscate whenever there is a key, whatever the flag says */
	if (s->key)
		tac_crypt(s, pkt, len);
	*body_len = len;
	return pkt;
}

static void
tac_copy_str(char *dst, const uint8_t *src, size_t n)
{
	if (!dst)
		return;
	if (n > TAC_STR_MAX)
		n = TAC_STR_MAX;
	memcpy(dst, src, n);
	dst[n] = 0;
}

static uint32_t
tac_new_session_id(void)
{
	uint32_t id = 0;
	int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		if (read(fd, &id, sizeof(id)) != (ssize_t)sizeof(id))
			id = 0;
		close(fd);
	}
	if (!id)
		id = (uint32_t)getpid() ^ (uint32_t)time(NULL);
	return id;
}

/* ------------------------------------------------------------------ API (section 2) */

API void
tac_close(struct tac_session *s)
{
	if (!s)
		return;
	if (s->fd >= 0) {
		shutdown(s->fd, SHUT_RDWR);
		close(s->fd);
	}
	free(s->key);
	free(s);
}

/* 2.1: numeric server address only; timeout bounds connect(); NULL on any error */
API struct tac_session *
tac_connect(const char *server, int timeout, const char *key, int port)
{
	struct tac_session *s;
	struct addrinfo hints, *res = NULL;
	struct timeval tv;
	char host[64], service[8], *scope;
	int fd, err;

	if (!server)
		return NULL;
	if (port == 0)
		port = TAC_PORT;
	if (port < 0 || port > 65535 || strlen(server) >= sizeof(host))
		return NULL;
	strcpy(host, server);
	scope = strchr(host, '%');
	if (scope)
		*scope++ = 0;

	s = calloc(1, sizeof(*s));
	if (!s) {
		tac_error("tac_connect: Can't allocate memory\n");
		return NULL;
	}
	s->fd = -1;
	if (key && !(s->key = strdup(key))) {
		free(s);
		return NULL;
	}

	memset(&hints, 0, sizeof(hints));
	hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
	hints.ai_socktype = SOCK_STREAM;
	snprintf(service, sizeof(service), "%d", port);
	err = getaddrinfo(host, service, &hints, &res);
	if (err || !res) {
		tac_error("aborted tac_connect on getaddrinfo operation: %s\n", gai_strerror(err));
		goto fail;
	}
	if (res->ai_family == AF_INET6 && scope)
		((struct sockaddr_in6 *)res->ai_addr)->sin6_scope_id = (uint32_t)atoi(scope);

	fd = socket(res->ai_family, SOCK_STREAM, 0);
	if (fd < 0) {
		tac_error("aborted tac_connect on socket operation: %s\n", strerror(errno));
		goto fail;
	}
	s->fd = fd;
	fcntl(fd, F_SETFD, FD_CLOEXEC);
	tv.tv_sec = timeout > 0 ? timeout : 0;
	tv.tv_usec = 0;
	if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
		tac_error("aborted tac_connect on setsockopt operation: %s\n", strerror(errno));
		goto fail;
	}
	while ((err = connect(fd, res->ai_addr, res->ai_addrlen)) < 0 && errno == EINTR)
		;
	if (err < 0) {
		tac_error("tac_connect: error %s\n", strerror(errno));
		goto fail;
	}
	freeaddrinfo(res);
	s->session_id = tac_new_session_id();
	s->seq_no = 0;
	return s;
fail:
	err = errno;
	if (res)
		freeaddrinfo(res);
	tac_close(s);
	errno = err;
	return NULL;
}

/* 2.2: (s, port, user, type, data, rem_addr); type 2 = ASCII login. 1 ok, 0 error */
API int
tac_authen_send_start(struct tac_session *s, const char *port, const char *user, int type,
		      const char *data, const char *rem_addr)
{
	static const struct { uint8_t action, authen_type, service, has_data; } t[14] = {
		[1]  = { 1, 0, 2, 0 },	[2]  = { 1, 1, 1, 0 },	[3]  = { 1, 2, 0, 1 },
		[4]  = { 1, 3, 0, 2 },	[5]  = { 1, 4, 0, 1 },	[6]  = { 4, 2, 0, 0 },
		[7]  = { 4, 3, 0, 0 },	[9]  = { 2, 1, 0, 0 },	[12] = { 1, 5, 0, 2 },
		[13] = { 4, 5, 0, 0 },
	};
	size_t ul, pl, rl, dl, body;
	uint8_t *pkt, *b;
	int ok;

	if (!s || !port || !user || !data || !rem_addr)
		return 0;
	ul = strlen(user);
	pl = strlen(port);
	rl = strlen(rem_addr);
	dl = 0;
	if (type >= 0 && type < 14 && t[type].has_data)
		dl = strlen(data) + (t[type].has_data == 2);	/* CHAP/MS-CHAP: id byte + data */
	if (ul > 128 || pl > 255 || rl > 255 || dl > 255)
		return 0;

	body = 8 + ul + pl + rl + dl;
	pkt = calloc(1, TAC_HDR_LEN + body);
	if (!pkt)
		return 0;
	b = pkt + TAC_HDR_LEN;
	if (type >= 0 && type < 14) {
		b[0] = t[type].action;
		b[2] = t[type].authen_type;
		b[3] = t[type].service;
	}
	b[1] = 0;		/* priv_lvl */
	b[4] = (uint8_t)ul;
	b[5] = (uint8_t)pl;
	b[6] = (uint8_t)rl;
	b[7] = (uint8_t)dl;
	b += 8;
	memcpy(b, user, ul);
	b += ul;
	memcpy(b, port, pl);
	b += pl;
	memcpy(b, rem_addr, rl);
	b += rl;
	if (dl) {
		if (t[type].has_data == 2)
			*b++ = 1;	/* CHAP id, as the vendor */
		memcpy(b, data, strlen(data));
	}
	ok = tac_send(s, pkt, (type == 1 || type == 2) ? TAC_VER_DEFAULT : TAC_VER_ONE,
		      TAC_TYPE_AUTHEN, body);
	free(pkt);
	return ok;
}

/* 2.3: status (1 PASS, 2 FAIL, 4 GETUSER, 5 GETPASS, ...), 0 bad packet, -1 I/O error */
API int
tac_authen_get_reply(struct tac_session *s, char *server_msg, char *data)
{
	uint8_t *pkt, *b;
	size_t len, ml, dl;
	uint32_t id;
	int status;

	pkt = tac_recv(s, &len);
	if (!pkt)
		return -1;
	if (server_msg)
		server_msg[0] = 0;
	if (data)
		data[0] = 0;
	b = pkt + TAC_HDR_LEN;
	if (len < 6 || len != 6 + ((size_t)b[2] << 8 | b[3]) + ((size_t)b[4] << 8 | b[5])) {
		tac_error("Invalid AUTHEN/REPLY packet, check keys.\n");
		free(pkt);
		return 0;
	}
	memcpy(&id, pkt + 4, 4);
	s->session_id = ntohl(id);	/* adopted, not compared (2.3) */
	ml = (size_t)b[2] << 8 | b[3];
	dl = (size_t)b[4] << 8 | b[5];
	tac_copy_str(server_msg, b + 6, ml);
	tac_copy_str(data, b + 6 + ml, dl);
	status = b[0];
	free(pkt);
	return status;
}

/* 2.4: 1 ok, 0 error */
API int
tac_authen_send_cont(struct tac_session *s, const char *user_msg, const char *data)
{
	size_t ul, dl, body;
	uint8_t *pkt, *b;
	int ok;

	if (!s || !user_msg || !data)
		return 0;
	ul = strlen(user_msg);
	dl = strlen(data);
	if (ul > 0xffff || dl > 0xffff)
		return 0;
	body = 5 + ul + dl;
	pkt = calloc(1, TAC_HDR_LEN + body);
	if (!pkt)
		return 0;
	b = pkt + TAC_HDR_LEN;
	b[0] = (uint8_t)(ul >> 8);
	b[1] = (uint8_t)ul;
	b[2] = (uint8_t)(dl >> 8);
	b[3] = (uint8_t)dl;
	b[4] = 0;		/* flags: never ABORT */
	memcpy(b + 5, user_msg, ul);
	memcpy(b + 5 + ul, data, dl);
	ok = tac_send(s, pkt, TAC_VER_DEFAULT, TAC_TYPE_AUTHEN, body);
	free(pkt);
	return ok;
}

/* 2.5: avpairs is a NULL-terminated list; ARGs longer than 255 are sent truncated. 1 ok, 0 error */
API int
tac_author_send_request(struct tac_session *s, int authen_method, int priv_lvl, int authen_type,
			int authen_service, const char *user, const char *port, char **avpairs,
			const char *rem_addr)
{
	size_t ul, pl, rl, n = 0, sum = 0, body, i, al;
	uint8_t *pkt, *b;
	int ok;

	if (!s || !user || !port || !avpairs || !rem_addr)
		return 0;
	ul = strlen(user);
	pl = strlen(port);
	rl = strlen(rem_addr);
	if (ul > 255 || pl > 255 || rl > 255)
		return 0;
	for (n = 0; avpairs[n]; n++) {
		if (n == 255)
			return 0;
		al = strlen(avpairs[n]);
		sum += al > 255 ? 255 : al;
	}
	body = 8 + n + ul + pl + rl + sum;
	pkt = calloc(1, TAC_HDR_LEN + body);
	if (!pkt)
		return 0;
	b = pkt + TAC_HDR_LEN;
	b[0] = (uint8_t)authen_method;
	b[1] = (uint8_t)priv_lvl;
	b[2] = (uint8_t)authen_type;
	b[3] = (uint8_t)authen_service;
	b[4] = (uint8_t)ul;
	b[5] = (uint8_t)pl;
	b[6] = (uint8_t)rl;
	b[7] = (uint8_t)n;
	b += 8;
	for (i = 0; i < n; i++) {
		al = strlen(avpairs[i]);
		*b++ = (uint8_t)(al > 255 ? 255 : al);
	}
	memcpy(b, user, ul);
	b += ul;
	memcpy(b, port, pl);
	b += pl;
	memcpy(b, rem_addr, rl);
	b += rl;
	for (i = 0; i < n; i++) {
		al = strlen(avpairs[i]);
		if (al > 255)
			al = 255;
		memcpy(b, avpairs[i], al);
		b += al;
	}
	ok = tac_send(s, pkt, TAC_VER_DEFAULT, TAC_TYPE_AUTHOR, body);
	free(pkt);
	return ok;
}

/*
 * 2.6: status (1 PASS_ADD, 2 PASS_REPL, 0x10 FAIL, 0x11 ERROR, ...), 0 on I/O, type or
 * sequence errors. avpairs[] gets malloc'd strings, NULL-terminated (at most 254). Unlike
 * the vendor, server_msg/data lengths are read in network byte order, so a response that
 * carries a server message no longer loses its AVs.
 */
API int
tac_author_get_response(struct tac_session *s, char *server_msg, char *data, char **avpairs)
{
	uint8_t *pkt, *b, *p;
	size_t len, cnt, ml, dl, sum = 0, i, n;
	uint32_t id;
	int status;

	if (avpairs)
		avpairs[0] = NULL;
	pkt = tac_recv(s, &len);
	if (!pkt)
		return 0;
	if (pkt[1] != TAC_TYPE_AUTHOR) {
		tac_error("This is not AUTHOR request\n");
		free(pkt);
		return 0;
	}
	memcpy(&id, pkt + 4, 4);
	s->session_id = ntohl(id);
	b = pkt + TAC_HDR_LEN;
	if (len < 6) {
		tac_error("Error in AUTHOR/RESPONSE packet, check keys\n");
		free(pkt);
		return 0;
	}
	status = b[0];
	if (status == 0x11) {	/* ERROR: returned before parsing, as the vendor */
		free(pkt);
		return status;
	}
	cnt = b[1];
	ml = (size_t)b[2] << 8 | b[3];
	dl = (size_t)b[4] << 8 | b[5];
	if (len < 6 + cnt) {
		tac_error("Error in AUTHOR/RESPONSE packet, check keys\n");
		free(pkt);
		return status;
	}
	for (i = 0; i < cnt; i++)
		sum += b[6 + i];
	if (len != 6 + cnt + ml + dl + sum) {
		tac_error("Error in AUTHOR/RESPONSE packet, check keys\n");
		free(pkt);
		return status;
	}
	p = b + 6 + cnt;
	tac_copy_str(server_msg, p, ml);
	p += ml;
	tac_copy_str(data, p, dl);
	p += dl;
	for (i = 0, n = 0; i < cnt; i++) {
		size_t al = b[6 + i];

		if (avpairs && n < TAC_MAX_AVS) {
			char *a = malloc(al + 1);

			if (a) {
				memcpy(a, p, al);
				a[al] = 0;
				avpairs[n++] = a;
				avpairs[n] = NULL;
			}
		}
		p += al;
	}
	free(pkt);
	return status;
}

/* 2.7: frees the strings, not the array; the slots are cleared */
API void
tac_free_avpairs(char **avpairs)
{
	int i;

	if (!avpairs)
		return;
	for (i = 0; avpairs[i]; i++) {
		free(avpairs[i]);
		avpairs[i] = NULL;
	}
}

/* 2.8 */
API const char *
tac_print_authen_status(int status)
{
	switch (status) {
	case 1:    return "TAC_PLUS_AUTHEN_STATUS_PASS";
	case 2:    return "TAC_PLUS_AUTHEN_STATUS_FAIL";
	case 3:    return "TAC_PLUS_AUTHEN_STATUS_GETDATA";
	case 4:    return "TAC_PLUS_AUTHEN_STATUS_GETUSER";
	case 5:    return "TAC_PLUS_AUTHEN_STATUS_GETPASS";
	case 6:    return "TAC_PLUS_AUTHEN_STATUS_RESTART";
	case 7:    return "TAC_PLUS_AUTHEN_STATUS_ERROR";
	case 0x21: return "TAC_PLUS_AUTHEN_STATUS_FOLLOW";
	default:   return "Unknown status";
	}
}
