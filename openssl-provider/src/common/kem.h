/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: removed the algorithm-name macros and the randomized
 * keypair and encapsulation declarations, and added a caller-provided
 * workspace.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#ifndef KEM_H
#define KEM_H

#include <stdint.h>
#include "params.h"
#include "indcpa.h"

/*
 * Workspace of one call. Callers pass KAIBURR_SCRATCH_BYTES(KYBER_K) bytes
 * (kem_api.h) at any alignment; the functions align it themselves.
 */
typedef struct {
  indcpa_scratch indcpa;
  uint8_t cmp[KYBER_CIPHERTEXTBYTES];
} kem_scratch;

#define crypto_kem_keypair_derand KYBER_NAMESPACE(keypair_derand)
int crypto_kem_keypair_derand(uint8_t *pk, uint8_t *sk, const uint8_t *coins,
                              void *scratch);

#define crypto_kem_enc_derand KYBER_NAMESPACE(enc_derand)
int crypto_kem_enc_derand(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                          const uint8_t *coins, void *scratch);

#define crypto_kem_dec KYBER_NAMESPACE(dec)
int crypto_kem_dec(uint8_t *ss, const uint8_t *ct, const uint8_t *sk,
                   void *scratch);

#endif
