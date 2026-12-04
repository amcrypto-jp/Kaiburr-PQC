/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from poly_getnoise_eta1_4x() in avx2/poly.c of pq-crystals/kyber commit
 * 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: sampled f(t) instead of CBD, accepted any rank, and
 * zeroized the PRF inputs and outputs.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "align.h"
#include "fips202x4.h"
#include "noise.h"
#include "polyvec.h"
#include "verify.h"

#define LANES 4

void polyvec_sample_noise(polyvec *r, const uint8_t seed[KYBER_SYMBYTES],
                          uint8_t first_nonce)
{
  unsigned int first, i;
  ALIGNED_UINT8(KYBER_SYMBYTES+1) in[LANES];
  ALIGNED_UINT8(KAIBURR_PRF_BYTES) out[LANES];

  for(first = 0; first < KYBER_K; first += LANES) {
    for(i = 0; i < LANES; i++) {
      /* Lanes past the last polynomial repeat it; their output is ignored. */
      const unsigned int index = first+i < KYBER_K ? first+i : KYBER_K-1;

      memcpy(in[i].coeffs, seed, KYBER_SYMBYTES);
      in[i].coeffs[KYBER_SYMBYTES] = (uint8_t)(first_nonce + index);
    }
    shake256x4(out[0].coeffs, out[1].coeffs, out[2].coeffs, out[3].coeffs,
               KAIBURR_PRF_BYTES,
               in[0].coeffs, in[1].coeffs, in[2].coeffs, in[3].coeffs,
               KYBER_SYMBYTES+1);
    for(i = 0; i < LANES && first+i < KYBER_K; i++)
      poly_from_prf(&r->vec[first+i], out[i].coeffs);
  }
  kaiburr_cleanse(in, sizeof(in));
  kaiburr_cleanse(out, sizeof(out));
}
