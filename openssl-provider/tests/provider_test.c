/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "kem_api.h"
#include "test_common.h"

/* Workspace for the backend calls. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES];

typedef struct {
  const char *name;
  size_t pklen, sklen, ctlen;
  int (*keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, void *);
  int (*dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
} VARIANT;

static const VARIANT variants[] = {
  { "Kaiburr-1792", 2720, 5472, 3072, kaiburr_ref_1792_keypair_derand,
    kaiburr_ref_1792_enc_derand, kaiburr_ref_1792_dec },
  { "Kaiburr-4608", 6944, 13920, 7296, kaiburr_ref_4608_keypair_derand,
    kaiburr_ref_4608_enc_derand, kaiburr_ref_4608_dec },
  { "Kaiburr-6144", 9248, 18528, 9600, kaiburr_ref_6144_keypair_derand,
    kaiburr_ref_6144_enc_derand, kaiburr_ref_6144_dec }
};

static int run_variant(OSSL_LIB_CTX *libctx, const VARIANT *v)
{
  unsigned char seed[KAIBURR_KEYPAIR_COIN_BYTES];
  unsigned char ikme[KAIBURR_ENCAP_COIN_BYTES];
  unsigned char *ref_pk = NULL, *ref_sk = NULL, *ref_ct = NULL;
  unsigned char ref_ss[32], ref_reject[32];
  unsigned char *pk = NULL, *sk = NULL, *ct = NULL, *bad_ct = NULL;
  unsigned char *encoded = NULL;
  unsigned char ss[32], dec_ss[32], reject_ss[32], pub_ss[32];
  size_t pklen = 0, sklen = 0, ctlen, sslen, encoded_len = 0;
  size_t i;
  EVP_PKEY *key = NULL, *pubkey = NULL, *privkey = NULL, *seedkey = NULL;
  EVP_PKEY *randomkey = NULL, *invalid = NULL;
  EVP_PKEY_CTX *checkctx = NULL;
  int ok = 0;

  for (i = 0; i < sizeof(seed); i++)
    seed[i] = (unsigned char)(3*i + v->ctlen);
  for (i = 0; i < sizeof(ikme); i++)
    ikme[i] = (unsigned char)(7*i + 1);

  ref_pk = OPENSSL_malloc(v->pklen);
  ref_sk = OPENSSL_malloc(v->sklen);
  ref_ct = OPENSSL_malloc(v->ctlen);
  pk = OPENSSL_malloc(v->pklen);
  sk = OPENSSL_malloc(v->sklen);
  ct = OPENSSL_malloc(v->ctlen);
  bad_ct = OPENSSL_malloc(v->ctlen);
  TEST_CHECK(ref_pk != NULL && ref_sk != NULL && ref_ct != NULL
             && pk != NULL && sk != NULL && ct != NULL && bad_ct != NULL);
  TEST_CHECK(v->keypair(ref_pk, ref_sk, seed, scratch) == 0
             && v->enc(ref_ct, ref_ss, ref_pk, ikme, scratch) == 0);
  memcpy(bad_ct, ref_ct, v->ctlen);
  bad_ct[17] ^= 1;
  TEST_CHECK(v->dec(ref_reject, bad_ct, ref_sk, scratch) == 0);

  key = kem_generate(libctx, v->name, seed, sizeof(seed));
  TEST_CHECK(key != NULL);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                             NULL, 0, &pklen) == 1);
  TEST_CHECK(pklen == v->pklen);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                             pk, pklen, &pklen) == 1);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                             NULL, 0, &sklen) == 1);
  TEST_CHECK(sklen == v->sklen);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                             sk, sklen, &sklen) == 1);
  TEST_CHECK(pklen == v->pklen && sklen == v->sklen
             && memcmp(pk, ref_pk, pklen) == 0
             && memcmp(sk, ref_sk, sklen) == 0);

  encoded_len = EVP_PKEY_get1_encoded_public_key(key, &encoded);
  TEST_CHECK(encoded != NULL && encoded_len == v->pklen
             && memcmp(encoded, pk, pklen) == 0);
  checkctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  TEST_CHECK(checkctx != NULL && EVP_PKEY_public_check(checkctx) > 0
             && EVP_PKEY_pairwise_check(checkctx) > 0);
  EVP_PKEY_CTX_free(checkctx);
  checkctx = NULL;

  ctlen = v->ctlen;
  sslen = sizeof(ss);
  TEST_CHECK(kem_encapsulate(libctx, key, ikme, sizeof(ikme), ct, &ctlen, ss,
                             &sslen));
  TEST_CHECK(ctlen == v->ctlen && sslen == sizeof(ss)
             && memcmp(ct, ref_ct, ctlen) == 0
             && memcmp(ss, ref_ss, sizeof(ss)) == 0);
  sslen = sizeof(dec_ss);
  TEST_CHECK(kem_decapsulate(libctx, key, ct, ctlen, dec_ss, &sslen));
  TEST_CHECK(sslen == sizeof(dec_ss) && memcmp(ss, dec_ss, sizeof(ss)) == 0);
  sslen = sizeof(reject_ss);
  TEST_CHECK(kem_decapsulate(libctx, key, bad_ct, v->ctlen, reject_ss, &sslen));
  TEST_CHECK(memcmp(reject_ss, ref_reject, sizeof(reject_ss)) == 0
             && memcmp(reject_ss, ss, sizeof(ss)) != 0);

  pubkey = kem_import(libctx, v->name, EVP_PKEY_PUBLIC_KEY, NULL, 0, NULL, 0,
                      pk, pklen);
  TEST_CHECK(pubkey != NULL);
  ctlen = v->ctlen;
  sslen = sizeof(pub_ss);
  TEST_CHECK(kem_encapsulate(libctx, pubkey, ikme, sizeof(ikme), bad_ct, &ctlen,
                             pub_ss, &sslen));
  TEST_CHECK(memcmp(bad_ct, ref_ct, ctlen) == 0
             && memcmp(pub_ss, ss, sizeof(ss)) == 0);

  privkey = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, NULL, 0, sk, sklen,
                       NULL, 0);
  TEST_CHECK(privkey != NULL);
  sslen = sizeof(dec_ss);
  TEST_CHECK(kem_decapsulate(libctx, privkey, ref_ct, v->ctlen, dec_ss,
                             &sslen));
  TEST_CHECK(memcmp(dec_ss, ss, sizeof(ss)) == 0);

  seedkey = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, seed, sizeof(seed),
                       NULL, 0, NULL, 0);
  TEST_CHECK(seedkey != NULL && EVP_PKEY_eq(key, seedkey) == 1);

  /* Public-only data cannot satisfy a request for just the private key. */
  invalid = kem_import(libctx, v->name, EVP_PKEY_PRIVATE_KEY, NULL, 0, NULL, 0,
                       pk, pklen);
  TEST_CHECK(invalid == NULL);
  ERR_clear_error();

  /* Non-canonical 12-bit coefficients (q and above) are invalid key encodings. */
  memcpy(bad_ct, pk, pklen);
  bad_ct[0] = 0x01;
  bad_ct[1] = (bad_ct[1] & 0xF0) | 0x0D;
  invalid = kem_import(libctx, v->name, EVP_PKEY_PUBLIC_KEY, NULL, 0, NULL, 0,
                       bad_ct, pklen);
  TEST_CHECK(invalid == NULL);
  ERR_clear_error();
  memcpy(sk, ref_sk, sklen);
  sk[0] = 0x01;
  sk[1] = (sk[1] & 0xF0) | 0x0D;
  invalid = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, NULL, 0, sk, sklen,
                       NULL, 0);
  TEST_CHECK(invalid == NULL);
  ERR_clear_error();

  /* A short ciphertext must be rejected rather than read out of bounds. */
  sslen = sizeof(dec_ss);
  TEST_CHECK(!kem_decapsulate(libctx, key, ct, v->ctlen - 1, dec_ss, &sslen));

  randomkey = kem_generate(libctx, v->name, NULL, 0);
  TEST_CHECK(randomkey != NULL);
  TEST_CHECK(EVP_PKEY_eq(key, randomkey) == 0);
  ok = 1;

err:
  if (!ok)
    ERR_print_errors_fp(stderr);
  EVP_PKEY_free(key);
  EVP_PKEY_free(pubkey);
  EVP_PKEY_free(privkey);
  EVP_PKEY_free(seedkey);
  EVP_PKEY_free(randomkey);
  EVP_PKEY_free(invalid);
  EVP_PKEY_CTX_free(checkctx);
  OPENSSL_free(encoded);
  OPENSSL_clear_free(ref_sk, v->sklen);
  OPENSSL_clear_free(sk, v->sklen);
  OPENSSL_free(ref_pk);
  OPENSSL_free(ref_ct);
  OPENSSL_free(pk);
  OPENSSL_free(ct);
  OPENSSL_free(bad_ct);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(ikme, sizeof(ikme));
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers;
  size_t i;

  if (argc != 2) {
    fprintf(stderr, "usage: %s /path/to/kaiburr.so\n", argv[0]);
    return 2;
  }
  if (!test_providers_init(&providers, argv[1]))
    return 1;
  for (i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
    if (!run_variant(providers.libctx, &variants[i])) {
      test_providers_cleanup(&providers);
      return 1;
    }
    printf("%s EVP/KEM/import/export tests passed\n", variants[i].name);
  }
  test_providers_cleanup(&providers);
  return 0;
}
