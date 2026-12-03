/*
 * Test harness for libtacplus. Two builds:
 *   -DUSE_CLI : calls the closed TacplusCli_authenUser (link libtacpluscli + libtacplus);
 *               used under qemu to compare the vendor libtacplus with the replacement.
 *   default   : re-creates TacplusCli_authenUser's call sequence (tacplus-re.md 1.3/1.4)
 *               directly against the libtacplus API, for a quick native test.
 * usage: tacplus-harness <server-ip> <port> <secret> <timeout> <user> <password>
 * prints: ret=<int> err=<u8> out=<escaped> out_len=<int>
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
	char user[32];
	char password[256];
	char secret[64];
	char server_ip[64];
	int  port;
	int  timeout;
} tacplus_srv_cfg_t;	/* 424 bytes, as liblogin_api fills it */

#ifdef USE_CLI
int TacplusCli_authenUser(const tacplus_srv_cfg_t *, char *, unsigned, int *, unsigned char *);
#else
struct tac_session;
struct tac_session *tac_connect(const char *, int, const char *, int);
int tac_authen_send_start(struct tac_session *, const char *, const char *, int, const char *, const char *);
int tac_authen_get_reply(struct tac_session *, char *, char *);
int tac_authen_send_cont(struct tac_session *, const char *, const char *);
int tac_author_send_request(struct tac_session *, int, int, int, int, const char *, const char *, char **, const char *);
int tac_author_get_response(struct tac_session *, char *, char *, char **);
void tac_free_avpairs(char **);
const char *tac_print_authen_status(int);
void tac_close(struct tac_session *);

static int
emu_authen(const tacplus_srv_cfg_t *c, unsigned char *err)
{
	char msg[255], data[255], port[8];
	struct tac_session *s = tac_connect(c->server_ip, c->timeout, c->secret, c->port);
	int rc, ret = -1;

	if (!s) { *err = 1; return -1; }
	snprintf(port, sizeof(port), "%d", c->port);
	if (!tac_authen_send_start(s, port, "", 2, "", c->server_ip)) { *err = 2; goto out; }
	if ((rc = tac_authen_get_reply(s, msg, data)) != 4) { *err = 3; goto rc; }
	if (!tac_authen_send_cont(s, c->user, "")) { *err = 4; goto out; }
	if ((rc = tac_authen_get_reply(s, msg, data)) != 5) { *err = 5; goto rc; }
	if (!tac_authen_send_cont(s, c->password, "")) { *err = 4; goto out; }
	if ((rc = tac_authen_get_reply(s, msg, data)) != 1) { *err = 6; goto rc; }
	*err = 0;
	ret = 0;
	goto out;
rc:
	fprintf(stderr, "authen rc %d (%s) msg '%s'\n", rc, tac_print_authen_status(rc), msg);
out:
	tac_close(s);
	return ret;
}

static int
emu_author(const tacplus_srv_cfg_t *c, char *group, unsigned char *err)
{
	char *av[255] = { 0 }, msg[255], data[255], port[8];
	struct tac_session *s = tac_connect(c->server_ip, c->timeout, c->secret, c->port);
	int ret = -1, i;

	if (!s) { *err = 1; return -1; }
	snprintf(port, sizeof(port), "%d", c->port);
	av[0] = strdup("service=groupinfo");
	if (!tac_author_send_request(s, 6, 0, 1, 1, c->user, port, av, c->server_ip)) { *err = 7; goto out; }
	tac_free_avpairs(av);
	if (tac_author_get_response(s, msg, data, av) != 1) { *err = 8; goto out; }
	for (i = 0; av[i]; i++) {
		char *eq;
		if (strstr(av[i], "groupinfo") && (eq = strchr(av[i], '='))) {
			strncpy(group, eq + 1, 254);
			break;
		}
	}
	tac_free_avpairs(av);
	*err = 0;
	ret = 0;
out:
	tac_close(s);
	return ret;
}

static int
TacplusCli_authenUser(const tacplus_srv_cfg_t *c, char *out, unsigned size, int *len, unsigned char *err)
{
	char group[255] = { 0 };
	size_t n;

	if (emu_authen(c, err) || emu_author(c, group, err))
		return -1;
	n = strlen(group);
	if (size < n + 1) { *err = 9; return -1; }
	memcpy(out, group, n);
	out[n] = '\n';
	*len = (int)n + 1;
	return 0;
}
#endif

int
main(int argc, char **argv)
{
	tacplus_srv_cfg_t c;
	char out[256];
	int len = 0, ret, i;
	unsigned char err = 0xff;

	if (argc != 7) {
		fprintf(stderr, "usage: %s ip port secret timeout user password\n", argv[0]);
		return 2;
	}
	memset(&c, 0, sizeof(c));
	snprintf(c.server_ip, sizeof(c.server_ip), "%s", argv[1]);
	c.port = atoi(argv[2]);
	snprintf(c.secret, sizeof(c.secret), "%s", argv[3]);
	c.timeout = atoi(argv[4]);
	snprintf(c.user, sizeof(c.user), "%s", argv[5]);
	snprintf(c.password, sizeof(c.password), "%s", argv[6]);
	memset(out, 0, sizeof(out));
	ret = TacplusCli_authenUser(&c, out, sizeof(out), &len, &err);
	printf("ret=%d err=%u out=", ret, err);
	for (i = 0; i < len && i < (int)sizeof(out); i++)
		printf(out[i] == '\n' ? "\\n" : "%c", out[i]);
	printf(" out_len=%d\n", len);
	return 0;
}
