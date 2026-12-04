/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: split out of avx2/indcpa.c, generated four matrix entries at
 * a time for any rank instead of storing A, and reduced the accumulator after
 * every term.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "align.h"
#include "fips202x4.h"
#include "matrix.h"
#include "poly.h"
#include "polyvec.h"
#include "rejsample.h"
#include "symmetric.h"
#include "verify.h"

#define LANES 4
#define ENTRIES (KYBER_K * KYBER_K)

/*************************************************
* Name:        rej_uniform
*
* Description: Run rejection sampling on uniform random bytes to generate
*              uniform random integers mod q
*
* Arguments:   - int16_t *r: pointer to output array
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
  while(ctr < len && pos <= buflen - 3) {  // buflen is always at least 3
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

/* Generate the entries with domain separators x[i], y[i]. All public. */
static void gen_entries(poly a[LANES], const uint8_t seed[KYBER_SYMBYTES],
                        const uint8_t x[LANES], const uint8_t y[LANES])
{
  unsigned int ctr[LANES], i;
  ALIGNED_UINT8(REJ_UNIFORM_AVX_BUFLEN) buf[LANES];
  keccakx4_state state;

  for(i=0;i<LANES;i++) {
    memcpy(buf[i].coeffs, seed, KYBER_SYMBYTES);
    buf[i].coeffs[KYBER_SYMBYTES+0] = x[i];
    buf[i].coeffs[KYBER_SYMBYTES+1] = y[i];
  }

  shake128x4_absorb_once(&state, buf[0].coeffs, buf[1].coeffs,
                         buf[2].coeffs, buf[3].coeffs, KYBER_SYMBYTES+2);
  shake128x4_squeezeblocks(buf[0].coeffs, buf[1].coeffs,
                           buf[2].coeffs, buf[3].coeffs,
                           REJ_UNIFORM_AVX_NBLOCKS, &state);

  for(i=0;i<LANES;i++)
    ctr[i] = rej_uniform_avx(a[i].coeffs, buf[i].coeffs);

  while(ctr[0] < KYBER_N || ctr[1] < KYBER_N ||
        ctr[2] < KYBER_N || ctr[3] < KYBER_N) {
    shake128x4_squeezeblocks(buf[0].coeffs, buf[1].coeffs,
                             buf[2].coeffs, buf[3].coeffs, 1, &state);
    for(i=0;i<LANES;i++)
      ctr[i] += rej_uniform(a[i].coeffs + ctr[i], KYBER_N - ctr[i],
                            buf[i].coeffs, SHAKE128_RATE);
  }

  for(i=0;i<LANES;i++)
    poly_nttunpack(&a[i]);
}

void matrix_mul(polyvec *r, const polyvec *s,
                const uint8_t seed[KYBER_SYMBYTES], int transposed)
{
  unsigned int first, i;
  uint8_t row[LANES], col[LANES];
  poly a[LANES], t;

  /* Walk all entries in row-major order, so batches may span two rows. */
  for(first = 0; first < ENTRIES; first += LANES) {
    for(i=0;i<LANES;i++) {
      /* Lanes past the last entry repeat it; their output is ignored. */
      const unsigned int entry = first+i < ENTRIES ? first+i : ENTRIES-1;

      row[i] = (uint8_t)(entry / KYBER_K);
      col[i] = (uint8_t)(entry % KYBER_K);
    }

    if(transposed)
      gen_entries(a, seed, row, col);
    else
      gen_entries(a, seed, col, row);

    for(i=0;i<LANES && first+i < ENTRIES;i++) {
      poly *acc = &r->vec[row[i]];

      if(col[i] == 0) {
        poly_basemul_montgomery(acc, &a[i], &s->vec[0]);
      } else {
        poly_basemul_montgomery(&t, &a[i], &s->vec[col[i]]);
        poly_add(acc, acc, &t);
      }
      /* Section 6.1: without this, the 16-bit sum overflows for k > 4. */
      poly_reduce(acc);
    }
  }
  kaiburr_cleanse(&t, sizeof(t));
}
