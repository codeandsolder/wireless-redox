/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef WIRELESS_REDOX_QRTR_HELPER_H
#define WIRELESS_REDOX_QRTR_HELPER_H
#include <linux/types.h>

int wireless_redox_qrtr_create(void **handle, u32 *node);
int wireless_redox_qrtr_attach(void *handle, void *cookie, void (*wake)(void *));
int wireless_redox_qrtr_send(void *handle, u32 node, u32 port,
			    const u8 *bytes, size_t len);
int wireless_redox_qrtr_receive(void *handle, u8 *bytes, size_t capacity,
			       u32 *node, u32 *port);
int wireless_redox_qrtr_wait(void *handle, u32 timeout_ms);
void wireless_redox_qrtr_detach(void *handle);
void wireless_redox_qrtr_destroy(void *handle);

#endif
