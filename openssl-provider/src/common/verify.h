/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: declared the zeroization helper and the declassification
 * marker used by the constant-time test.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#ifndef VERIFY_H
#define VERIFY_H

#include <stddef.h>
#include <stdint.h>
#include "params.h"

#define verify KYBER_NAMESPACE(verify)
int verify(const uint8_t *a, const uint8_t *b, size_t len);

#define cmov KYBER_NAMESPACE(cmov)
void cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);

#define cmov_int16 KYBER_NAMESPACE(cmov_int16)
void cmov_int16(int16_t *r, int16_t v, uint16_t b);

/* Zeroize secret workspaces; calls are never optimized away. */
#define kaiburr_cleanse KYBER_NAMESPACE(cleanse)
void kaiburr_cleanse(void *ptr, size_t len);

/*
 * Mark data derived from secrets as public. Only the constant-time test build
 * (tests/ct_taint.c) defines KAIBURR_CT_TEST; otherwise this is a no-op.
 */
#ifdef KAIBURR_CT_TEST
# include <valgrind/memcheck.h>
# define KAIBURR_DECLASSIFY(ptr, len) (void)VALGRIND_MAKE_MEM_DEFINED(ptr, len)
#else
# define KAIBURR_DECLASSIFY(ptr, len) ((void)(ptr), (void)(len))
#endif

#endif
