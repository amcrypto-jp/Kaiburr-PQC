/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: removed the full-matrix generation declaration and
 * moved the vectors into a caller-provided workspace.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#ifndef INDCPA_H
#define INDCPA_H

#include <stdint.h>
#include "params.h"
#include "poly.h"
#include "polyvec.h"

/*
 * Vectors and polynomials of one call: up to 4k+3 polynomials, about 50 KiB
 * at k = 24. They are kept off the stack, which can be as small as 32 KiB in
 * an OpenSSL async job.
 */
typedef union {
  struct { polyvec e, pkpv, skpv; } keypair;
  struct { polyvec sp, pkpv, ep, b; poly v, k, epp; } enc;
  struct { polyvec b, skpv; poly v, mp; } dec;
} indcpa_scratch;

#define indcpa_keypair_derand KYBER_NAMESPACE(indcpa_keypair_derand)
void indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
                           uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES],
                           const uint8_t coins[KYBER_SYMBYTES],
                           indcpa_scratch *ws);

#define indcpa_enc KYBER_NAMESPACE(indcpa_enc)
void indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                const uint8_t m[KYBER_INDCPA_MSGBYTES],
                const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
                const uint8_t coins[KYBER_SYMBYTES],
                indcpa_scratch *ws);

#define indcpa_dec KYBER_NAMESPACE(indcpa_dec)
void indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                const uint8_t c[KYBER_INDCPA_BYTES],
                const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES],
                indcpa_scratch *ws);

#endif
