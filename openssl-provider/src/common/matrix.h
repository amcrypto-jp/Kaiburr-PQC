/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/* Streaming multiplication by the public matrix A, or by its transpose. */
#ifndef KAIBURR_MATRIX_H
#define KAIBURR_MATRIX_H

#include <stdint.h>
#include "params.h"
#include "polyvec.h"

/*
 * r = A*s (transposed = 0) or A^T*s (transposed = 1) in the NTT domain, up to
 * the usual Montgomery factor, where A is expanded from seed. Entries are
 * generated, used and discarded, so the k*k matrix is never stored.
 */
#define matrix_mul KYBER_NAMESPACE(matrix_mul)
void matrix_mul(polyvec *r, const polyvec *s,
                const uint8_t seed[KYBER_SYMBYTES], int transposed);

#endif
