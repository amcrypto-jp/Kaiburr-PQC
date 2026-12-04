/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: split out of ref/indcpa.c, generated one matrix entry at a
 * time instead of storing A, and reduced the accumulator after every term.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#include <stddef.h>
#include <stdint.h>
#include "params.h"
#include "matrix.h"
#include "poly.h"
#include "polyvec.h"
#include "symmetric.h"
#include "verify.h"

/*************************************************
* Name:        rej_uniform
*
* Description: Run rejection sampling on uniform random bytes to generate
*              uniform random integers mod q
*
* Arguments:   - int16_t *r: pointer to output buffer
*              - unsigned int len: requested number of 16-bit integers (uniform mod q)
*              - const uint8_t *buf: pointer to input buffer (assumed to be uniformly random bytes)
*              - unsigned int buflen: length of input buffer in bytes
*
* Returns number of sampled 16-bit integers (at most len)
**************************************************/
static unsigned int rej_uniform(int16_t *r,
                                unsigned int len,
                                const uint8_t *buf,
                                unsigned int buflen)
{
  unsigned int ctr, pos;
  uint16_t val0, val1;

  ctr = pos = 0;
  while(ctr < len && pos + 3 <= buflen) {
    val0 = ((buf[pos+0] >> 0) | ((uint16_t)buf[pos+1] << 8)) & 0xFFF;
    val1 = ((buf[pos+1] >> 4) | ((uint16_t)buf[pos+2] << 4)) & 0xFFF;
    pos += 3;

    if(val0 < KYBER_Q)
      r[ctr++] = val0;
    if(ctr < len && val1 < KYBER_Q)
      r[ctr++] = val1;
  }

  return ctr;
}

#if(XOF_BLOCKBYTES % 3)
#error "Implementation of gen_entry assumes that XOF_BLOCKBYTES is a multiple of 3"
#endif

#define GEN_ENTRY_NBLOCKS ((12*KYBER_N/8*(1 << 12)/KYBER_Q + XOF_BLOCKBYTES)/XOF_BLOCKBYTES)

/*************************************************
* Name:        gen_entry
*
* Description: Deterministically generate one entry of A from a seed and two
*              domain-separator bytes by rejection sampling on the output of
*              a XOF. All inputs and outputs are public.
*
* Arguments:   - poly *a: pointer to output matrix entry
*              - const uint8_t *seed: pointer to input seed
*              - uint8_t x: first domain-separator byte
*              - uint8_t y: second domain-separator byte
**************************************************/
static void gen_entry(poly *a, const uint8_t seed[KYBER_SYMBYTES],
                      uint8_t x, uint8_t y)
{
  unsigned int ctr;
  unsigned int buflen;
  uint8_t buf[GEN_ENTRY_NBLOCKS*XOF_BLOCKBYTES];
  xof_state state;

  xof_absorb(&state, seed, x, y);

  xof_squeezeblocks(buf, GEN_ENTRY_NBLOCKS, &state);
  buflen = GEN_ENTRY_NBLOCKS*XOF_BLOCKBYTES;
  ctr = rej_uniform(a->coeffs, KYBER_N, buf, buflen);

  while(ctr < KYBER_N) {
    xof_squeezeblocks(buf, 1, &state);
    buflen = XOF_BLOCKBYTES;
    ctr += rej_uniform(a->coeffs + ctr, KYBER_N - ctr, buf, buflen);
  }
}

void matrix_mul(polyvec *r, const polyvec *s,
                const uint8_t seed[KYBER_SYMBYTES], int transposed)
{
  unsigned int i, j;
  poly a, t;

  for(i=0;i<KYBER_K;i++) {
    for(j=0;j<KYBER_K;j++) {
      if(transposed)
        gen_entry(&a, seed, i, j);
      else
        gen_entry(&a, seed, j, i);

      if(j == 0) {
        poly_basemul_montgomery(&r->vec[i], &a, &s->vec[j]);
      } else {
        poly_basemul_montgomery(&t, &a, &s->vec[j]);
        poly_add(&r->vec[i], &r->vec[i], &t);
      }
      /* Section 6.1: without this, the 16-bit sum overflows for k > 4. */
      poly_reduce(&r->vec[i]);
    }
  }
  kaiburr_cleanse(&t, sizeof(t));
}
