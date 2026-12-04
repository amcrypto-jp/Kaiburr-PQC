/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Compare the normal provider with one that is forced to use scalar code. Every
 * operation asserts which provider ran it: OpenSSL silently falls back to a
 * key's original provider if the key cannot be exported to the requested one.
 */
#include <stdio.h>
#include <string.h>
#include "evp_common.h"

static int run_pair(const TEST_PROVIDERS *normal, const TEST_PROVIDERS *forced,
                    const ALG *alg)
{
  const TEST_PROVIDERS *sides[2] = { normal, forced };
  unsigned char seed[MAX_SEED], ikme[64];
  unsigned char pub[2][MAX_PUB], priv[2][MAX_PRIV], ct[2][MAX_CT], ss[2][MAX_SS];
  unsigned char bad[MAX_CT], dec[2][MAX_SS], expected[32];
  EVP_PKEY *key[2] = { NULL, NULL }, *peer = NULL;
  size_t i, j;
  int ok = 0;

  for (i = 0; i < sizeof(seed); i++)
    seed[i] = (unsigned char)(3*i + 17);
  for (i = 0; i < sizeof(ikme); i++)
    ikme[i] = (unsigned char)(29*i + 5);

  for (i = 0; i < 2; i++) {
    key[i] = alg_generate(sides[i]->libctx, alg, seed);
    TEST_CHECK(key[i] != NULL
               && EVP_PKEY_get0_provider(key[i]) == sides[i]->kaiburr_provider
               && alg_get(key[i], OSSL_PKEY_PARAM_PUB_KEY, pub[i], alg->publen)
               && alg_get(key[i], OSSL_PKEY_PARAM_PRIV_KEY, priv[i],
                          alg->privlen));
  }
  TEST_CHECK(memcmp(pub[0], pub[1], alg->publen) == 0
             && memcmp(priv[0], priv[1], alg->privlen) == 0);

  /* Encapsulate to one public-only key in both providers. */
  peer = alg_import(normal->libctx, alg, EVP_PKEY_PUBLIC_KEY, NULL, NULL, pub[0]);
  TEST_CHECK(peer != NULL);
  for (i = 0; i < 2; i++)
    TEST_CHECK(alg_encap(sides[i]->libctx, peer, alg, ikme, ct[i], ss[i],
                         sides[i]->kaiburr_provider));
  TEST_CHECK(memcmp(ct[0], ct[1], alg->ctlen) == 0
             && memcmp(ss[0], ss[1], alg->sslen) == 0);

  /* Decapsulate with each key in both providers, valid and modified. */
  memcpy(bad, ct[0], alg->ctlen);
  bad[alg->kctlen - 1] ^= 1;
  TEST_CHECK(alg_rejection(normal->libctx, alg, priv[0], bad, expected));
  for (i = 0; i < 2; i++) {
    for (j = 0; j < 2; j++) {
      TEST_CHECK(alg_decap(sides[i]->libctx, key[j], alg, ct[0], dec[i],
                           sides[i]->kaiburr_provider)
                 && memcmp(dec[i], ss[0], alg->sslen) == 0);
      TEST_CHECK(alg_decap(sides[i]->libctx, key[j], alg, bad, dec[i],
                           sides[i]->kaiburr_provider)
                 && memcmp(dec[i], expected, 32) == 0);
    }
  }
  ok = 1;

err:
  EVP_PKEY_free(key[0]);
  EVP_PKEY_free(key[1]);
  EVP_PKEY_free(peer);
  OPENSSL_cleanse(priv, sizeof(priv));
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS normal = {0}, forced = {0};
  size_t i;
  int ok = 0;

  if (argc != 3) {
    fprintf(stderr, "usage: %s kaiburr.so kaiburr_test.so\n", argv[0]);
    return 2;
  }
  TEST_CHECK(test_providers_init(&normal, argv[1])
             && test_providers_init(&forced, argv[2]));
  for (i = 0; i < ALG_COUNT; i++) {
    TEST_CHECK(run_pair(&normal, &forced, &algs[i]));
    printf("%s: normal and forced-scalar providers agree\n", algs[i].name);
  }
  ok = 1;

err:
  test_providers_cleanup(&normal);
  test_providers_cleanup(&forced);
  return ok ? 0 : 1;
}
