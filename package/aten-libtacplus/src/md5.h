/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef TACP_MD5_H
#define TACP_MD5_H

#include <stddef.h>
#include <stdint.h>

struct tacp_md5 {
	uint32_t st[4];
	uint64_t len;
	uint8_t  buf[64];
};

void tacp_md5_init(struct tacp_md5 *c);
void tacp_md5_update(struct tacp_md5 *c, const void *data, size_t n);
void tacp_md5_final(struct tacp_md5 *c, uint8_t out[16]);

#endif
