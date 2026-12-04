/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: moved matrix generation and multiplication to
 * matrix_mul(), switched to the f(t) sampler, removed ciphertext compression,
 * moved the vectors into a caller-provided workspace, zeroized secret
 * workspaces, and shared the file between backends.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#include <stdint.h>
#include <string.h>
#include "params.h"
#include "indcpa.h"
#include "matrix.h"
#include "noise.h"
#include "poly.h"
#include "polyvec.h"
#include "symmetric.h"
#include "verify.h"

/*************************************************
* Name:        indcpa_keypair_derand
*
* Description: Generates public and private key for the CPA-secure
*              public-key encryption scheme underlying Kyber
*
* Arguments:   - uint8_t *pk: pointer to output public key
*                             (of length KYBER_INDCPA_PUBLICKEYBYTES bytes)
*              - uint8_t *sk: pointer to output private key
*                             (of length KYBER_INDCPA_SECRETKEYBYTES bytes)
*              - const uint8_t *coins: pointer to input randomness
*                             (of length KYBER_SYMBYTES bytes)
*              - indcpa_scratch *ws: pointer to the workspace
**************************************************/
void indcpa_keypair_derand(uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
                           uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES],
                           const uint8_t coins[KYBER_SYMBYTES],
                           indcpa_scratch *ws)
{
  unsigned int i;
  uint8_t buf[2*KYBER_SYMBYTES];
  const uint8_t *publicseed = buf;
  const uint8_t *noiseseed = buf+KYBER_SYMBYTES;
  polyvec *e = &ws->keypair.e;
  polyvec *pkpv = &ws->keypair.pkpv;
  polyvec *skpv = &ws->keypair.skpv;

  memcpy(buf, coins, KYBER_SYMBYTES);
  buf[KYBER_SYMBYTES] = KYBER_K;
  hash_g(buf, buf, KYBER_SYMBYTES+1);
  KAIBURR_DECLASSIFY(publicseed, KYBER_SYMBYTES); /* part of the public key */

  polyvec_sample_noise(skpv, noiseseed, 0);
  polyvec_sample_noise(e, noiseseed, KYBER_K);

  polyvec_ntt(skpv);
  polyvec_reduce(skpv);
  polyvec_ntt(e);

  // matrix-vector multiplication
  matrix_mul(pkpv, skpv, publicseed, 0);
  for(i=0;i<KYBER_K;i++)
    poly_tomont(&pkpv->vec[i]);

  polyvec_add(pkpv, pkpv, e);
  polyvec_reduce(pkpv);

  polyvec_tobytes(sk, skpv);
  polyvec_tobytes(pk, pkpv);
  memcpy(pk+KYBER_POLYVECBYTES, publicseed, KYBER_SYMBYTES);

  kaiburr_cleanse(buf, sizeof(buf));
  kaiburr_cleanse(e, sizeof(*e));
  kaiburr_cleanse(skpv, sizeof(*skpv));
}

/*************************************************
* Name:        indcpa_enc
*
* Description: Encryption function of the CPA-secure
*              public-key encryption scheme underlying Kyber.
*
* Arguments:   - uint8_t *c: pointer to output ciphertext
*                            (of length KYBER_INDCPA_BYTES bytes)
*              - const uint8_t *m: pointer to input message
*                                  (of length KYBER_INDCPA_MSGBYTES bytes)
*              - const uint8_t *pk: pointer to input public key
*                                   (of length KYBER_INDCPA_PUBLICKEYBYTES)
*              - const uint8_t *coins: pointer to input random coins used as seed
*                                      (of length KYBER_SYMBYTES) to deterministically
*                                      generate all randomness
*              - indcpa_scratch *ws: pointer to the workspace
**************************************************/
void indcpa_enc(uint8_t c[KYBER_INDCPA_BYTES],
                const uint8_t m[KYBER_INDCPA_MSGBYTES],
                const uint8_t pk[KYBER_INDCPA_PUBLICKEYBYTES],
                const uint8_t coins[KYBER_SYMBYTES],
                indcpa_scratch *ws)
{
  unsigned int i;
  polyvec *sp = &ws->enc.sp, *pkpv = &ws->enc.pkpv;
  polyvec *ep = &ws->enc.ep, *b = &ws->enc.b;
  poly *v = &ws->enc.v, *k = &ws->enc.k, *epp = &ws->enc.epp;

  polyvec_frombytes(pkpv, pk);
  poly_frommsg(k, m);

  polyvec_sample_noise(sp, coins, 0);
  polyvec_sample_noise(ep, coins, KYBER_K);
  poly_sample_noise(epp, coins, 2*KYBER_K);

  polyvec_ntt(sp);

  // matrix-vector multiplication
  matrix_mul(b, sp, pk+KYBER_POLYVECBYTES, 1);
  polyvec_basemul_acc_montgomery(v, pkpv, sp);

  polyvec_invntt_tomont(b);
  poly_invntt_tomont(v);

  polyvec_add(b, b, ep);
  poly_add(v, v, epp);
  poly_add(v, v, k);
  polyvec_reduce(b);
  poly_reduce(v);

  /* Both ciphertext components are sent uncompressed, u before v. */
  for(i=0;i<KYBER_K;i++)
    poly_tobytes_standard(c+i*KYBER_POLYBYTES, &b->vec[i]);
  poly_tobytes_standard(c+KYBER_POLYVECBYTES, v);

  kaiburr_cleanse(sp, sizeof(*sp));
  kaiburr_cleanse(ep, sizeof(*ep));
  kaiburr_cleanse(b, sizeof(*b));
  kaiburr_cleanse(v, sizeof(*v));
  kaiburr_cleanse(k, sizeof(*k));
  kaiburr_cleanse(epp, sizeof(*epp));
}

/*************************************************
* Name:        indcpa_dec
*
* Description: Decryption function of the CPA-secure
*              public-key encryption scheme underlying Kyber.
*
* Arguments:   - uint8_t *m: pointer to output decrypted message
*                            (of length KYBER_INDCPA_MSGBYTES)
*              - const uint8_t *c: pointer to input ciphertext
*                                  (of length KYBER_INDCPA_BYTES)
*              - const uint8_t *sk: pointer to input secret key
*                                   (of length KYBER_INDCPA_SECRETKEYBYTES)
*              - indcpa_scratch *ws: pointer to the workspace
**************************************************/
void indcpa_dec(uint8_t m[KYBER_INDCPA_MSGBYTES],
                const uint8_t c[KYBER_INDCPA_BYTES],
                const uint8_t sk[KYBER_INDCPA_SECRETKEYBYTES],
                indcpa_scratch *ws)
{
  unsigned int i;
  polyvec *b = &ws->dec.b, *skpv = &ws->dec.skpv;
  poly *v = &ws->dec.v, *mp = &ws->dec.mp;

  for(i=0;i<KYBER_K;i++)
    poly_frombytes_standard(&b->vec[i], c+i*KYBER_POLYBYTES);
  poly_frombytes_standard(v, c+KYBER_POLYVECBYTES);
  polyvec_frombytes(skpv, sk);

  polyvec_ntt(b);
  polyvec_basemul_acc_montgomery(mp, skpv, b);
  poly_invntt_tomont(mp);

  poly_sub(mp, v, mp);
  poly_reduce(mp);

  poly_tomsg(m, mp);

  kaiburr_cleanse(skpv, sizeof(*skpv));
  kaiburr_cleanse(mp, sizeof(*mp));
}
