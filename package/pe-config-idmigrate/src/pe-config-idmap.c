/*
 * pe-config-idmap MAP IN OUT
 *
 * Renames config ids in a vendor actconfig.xml by element path. MAP has one rule per line,
 * "config/<element path> <old id> <new id>". A start tag whose path matches a rule and
 * which carries ` id="<old id>"` gets the new id; every other byte is copied unchanged.
 *
 * Exit status: 0 = OUT written with at least one change, 1 = nothing to change (OUT is
 * removed), 2 = error.
 *
 * Replaces a busybox awk walk that took about 50 s per file on the ARM926.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXRULES 64
#define MAXDEPTH 64
#define MAXPATH 1024

struct rule { char *path, *oldattr, *newattr; };

static struct rule rules[MAXRULES];
static int nrules;

static char *slurp(const char *fn, size_t *len)
{
	FILE *f = fopen(fn, "rb");
	char *buf = NULL;
	long n;

	if (!f)
		return NULL;
	if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0) {
		buf = malloc(n + 1);
		if (buf && fread(buf, 1, n, f) == (size_t)n) {
			buf[n] = 0;
			*len = n;
		} else {
			free(buf);
			buf = NULL;
		}
	}
	fclose(f);
	return buf;
}

static char *mkattr(const char *id)
{
	char *s = malloc(strlen(id) + 7);

	if (s)
		sprintf(s, " id=\"%s\"", id);
	return s;
}

static int load_map(const char *fn)
{
	FILE *f = fopen(fn, "r");
	char line[MAXPATH + 64], p[MAXPATH], o[32], n[32];

	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%1023s %31s %31s", p, o, n) != 3)
			continue;
		if (nrules == MAXRULES)
			break;
		rules[nrules].path = strdup(p);
		rules[nrules].oldattr = mkattr(o);
		rules[nrules].newattr = mkattr(n);
		if (!rules[nrules].path || !rules[nrules].oldattr || !rules[nrules].newattr)
			break;
		nrules++;
	}
	fclose(f);
	return 0;
}

/* first occurrence of needle in [s, end) */
static const char *memfind(const char *s, const char *end, const char *needle)
{
	size_t nl = strlen(needle);

	for (; s + nl <= end; s++)
		if (*s == *needle && !memcmp(s, needle, nl))
			return s;
	return NULL;
}

int main(int argc, char **argv)
{
	char path[MAXPATH];
	size_t plen[MAXDEPTH], len, cur = 0;
	const char *p, *end, *copied;
	char *buf;
	int depth = 0, changes = 0, i;
	FILE *out;

	if (argc != 4) {
		fprintf(stderr, "usage: %s MAP IN OUT\n", argv[0]);
		return 2;
	}
	if (load_map(argv[1]) < 0 || !(buf = slurp(argv[2], &len))) {
		perror(argv[0]);
		return 2;
	}
	out = fopen(argv[3], "wb");
	if (!out) {
		perror(argv[3]);
		return 2;
	}

	path[0] = 0;
	p = copied = buf;
	end = buf + len;
	while ((p = memchr(p, '<', end - p))) {
		const char *gt, *name, *ne;

		if (end - p >= 4 && !memcmp(p, "<!--", 4)) {
			const char *c = memfind(p + 4, end, "-->");
			if (!c)
				break;
			p = c + 3;
			continue;
		}
		gt = memchr(p, '>', end - p);
		if (!gt)
			break;
		if (p[1] == '?' || p[1] == '!') {
			p = gt + 1;
			continue;
		}
		if (p[1] == '/') {
			if (depth > 0)
				cur = plen[--depth];
			path[cur] = 0;
			p = gt + 1;
			continue;
		}

		/* start tag: path = path "/" name */
		name = p + 1;
		for (ne = name; ne < gt && *ne != ' ' && *ne != '/' && *ne != '\t' && *ne != '\n' && *ne != '\r'; ne++)
			;
		{
			size_t nl = ne - name, sl = cur ? cur + 1 : 0;

			if (depth == MAXDEPTH || sl + nl >= MAXPATH) {
				fprintf(stderr, "%s: element nesting too deep\n", argv[2]);
				fclose(out);
				remove(argv[3]);
				return 2;
			}
			plen[depth++] = cur;
			if (cur)
				path[cur] = '/';
			memcpy(path + sl, name, nl);
			cur = sl + nl;
			path[cur] = 0;
		}

		for (i = 0; i < nrules; i++) {
			const char *a;

			if (strcmp(path, rules[i].path))
				continue;
			a = memfind(p, gt, rules[i].oldattr);
			if (a) {
				fwrite(copied, 1, a - copied, out);
				fputs(rules[i].newattr, out);
				copied = a + strlen(rules[i].oldattr);
				changes++;
			}
			break;
		}

		if (gt[-1] == '/') {	/* self-closing */
			cur = plen[--depth];
			path[cur] = 0;
		}
		p = gt + 1;
	}
	fwrite(copied, 1, end - copied, out);

	if (fclose(out) != 0) {
		perror(argv[3]);
		remove(argv[3]);
		return 2;
	}
	if (!changes) {
		remove(argv[3]);
		return 1;
	}
	return 0;
}
