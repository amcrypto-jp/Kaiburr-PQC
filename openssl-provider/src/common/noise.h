/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/* Kaiburr's f(t) noise (IACR 2026/2730, Section 4.1 and Algorithm 1). */
#ifndef KAIBURR_NOISE_H
#define KAIBURR_NOISE_H

#include <stdint.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"

/* Map uniform bytes to one polynomial. Exposed separately for tests. */
#define poly_from_prf KYBER_NAMESPACE(poly_from_prf)
void poly_from_prf(poly *r, const uint8_t bytes[KAIBURR_PRF_BYTES]);

#define poly_sample_noise KYBER_NAMESPACE(poly_sample_noise)
void poly_sample_noise(poly *r, const uint8_t seed[KYBER_SYMBYTES],
                       uint8_t nonce);
/* Sample k polynomials with consecutive nonces; implemented by each backend. */
#define polyvec_sample_noise KYBER_NAMESPACE(polyvec_sample_noise)
void polyvec_sample_noise(polyvec *r, const uint8_t seed[KYBER_SYMBYTES],
                          uint8_t first_nonce);

#endif
