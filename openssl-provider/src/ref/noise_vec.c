/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdint.h>
#include "params.h"
#include "noise.h"
#include "polyvec.h"

void polyvec_sample_noise(polyvec *r, const uint8_t seed[KYBER_SYMBYTES],
                          uint8_t first_nonce)
{
  unsigned int i;

  for(i = 0; i < KYBER_K; i++)
    poly_sample_noise(&r->vec[i], seed, (uint8_t)(first_nonce + i));
}
