/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Kaiburr's f(t) noise (IACR 2026/2730, Section 4.1 and Algorithm 1).
 *
 * Each coefficient takes t uniform bits a_1, ..., a_t, least significant first,
 * and equals (2*a_t - 1) * (1 - a_1 + 2*a_1*a_2*...*a_(t-1)), so it lies in
 * {-2,...,2}. Control flow and memory accesses depend only on the coefficient
 * index, never on sampled bits.
 */
#include <stdint.h>
#include "params.h"
#include "noise.h"
#include "symmetric.h"
#include "verify.h"

#define LOW_BITS ((1u << (KAIBURR_T - 1)) - 1)

/* Decode one t-bit field; higher bits of w must be zero. */
static int16_t decode(uint32_t w)
{
  /* Section 6.2: adding one to a_1..a_(t-1) carries out exactly if all are 1. */
  const uint32_t product = ((w & LOW_BITS) + 1) >> (KAIBURR_T - 1);
  const uint32_t magnitude = (~w & 1) + 2*product;
  /* All-ones if a_t is 0, otherwise zero: a two's-complement negation mask. */
  const uint32_t mask = (w >> (KAIBURR_T - 1)) - 1;

  return (int16_t)((magnitude ^ mask) - mask);
}

void poly_from_prf(poly *r, const uint8_t bytes[KAIBURR_PRF_BYTES])
{
  uint32_t pool = 0;
  unsigned int i, held = 0, next = 0;

  for(i = 0; i < KYBER_N; i++) {
    /* At most 8 bits per field, so a single byte always refills the pool. */
    if(held < KAIBURR_T) {
      pool |= (uint32_t)bytes[next++] << held;
      held += 8;
    }
    r->coeffs[i] = decode(pool & ((1u << KAIBURR_T) - 1));
    pool >>= KAIBURR_T;
    held -= KAIBURR_T;
  }
}

void poly_sample_noise(poly *r, const uint8_t seed[KYBER_SYMBYTES],
                       uint8_t nonce)
{
  uint8_t bytes[KAIBURR_PRF_BYTES];

  prf(bytes, sizeof(bytes), seed, nonce);
  poly_from_prf(r, bytes);
  kaiburr_cleanse(bytes, sizeof(bytes));
}
