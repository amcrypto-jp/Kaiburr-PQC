/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Key lifetimes across library contexts.
 *
 * Using a key in another library context makes OpenSSL export it and cache the
 * copy inside the EVP_PKEY. Marking the key as modified and using it in a third
 * context drops that cache, while KEM contexts may still use the cached copy.
 * Run this under AddressSanitizer as well: without the KEM contexts' own
 * references, it is a use after free.
 */
#include <stdio.h>
#include <string.h>
#include "evp_common.h"

static int drop_cache(EVP_PKEY *key, OSSL_LIB_CTX *libctx, EVP_PKEY_CTX **out)
{
  OSSL_PARAM none[] = { OSSL_PARAM_END };

  /* Even an empty update marks the key as modified. */
  EVP_PKEY_set_params(key, none);
  *out = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  return *out != NULL && EVP_PKEY_encapsulate_init(*out, NULL) > 0;
}

static int test_lifetime(TEST_PROVIDERS ctxs[3], const ALG *alg)
{
  unsigned char ct[MAX_CT], ss[MAX_SS], dec[MAX_SS];
  size_t ctlen = alg->ctlen, sslen = alg->sslen;
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ectx = NULL, *dctx = NULL, *edup = NULL, *drop = NULL;
  int ok = 0;

  key = alg_generate(ctxs[0].libctx, alg, NULL);
  TEST_CHECK(key != NULL);
  ectx = EVP_PKEY_CTX_new_from_pkey(ctxs[1].libctx, key, PROPQ);
  dctx = EVP_PKEY_CTX_new_from_pkey(ctxs[1].libctx, key, PROPQ);
  TEST_CHECK(ectx != NULL && EVP_PKEY_encapsulate_init(ectx, NULL) > 0
             && dctx != NULL && EVP_PKEY_decapsulate_init(dctx, NULL) > 0);
  /* The test is only meaningful if the key was really exported. */
  TEST_CHECK(EVP_PKEY_CTX_get0_provider(ectx) == ctxs[1].kaiburr_provider
             && EVP_PKEY_CTX_get0_provider(dctx) == ctxs[1].kaiburr_provider);
  edup = EVP_PKEY_CTX_dup(ectx);
  TEST_CHECK(edup != NULL);

  TEST_CHECK(drop_cache(key, ctxs[2].libctx, &drop));
  TEST_CHECK(EVP_PKEY_encapsulate(ectx, ct, &ctlen, ss, &sslen) > 0);
  TEST_CHECK(EVP_PKEY_decapsulate(dctx, dec, &sslen, ct, ctlen) > 0
             && memcmp(ss, dec, alg->sslen) == 0);
  EVP_PKEY_CTX_free(ectx);
  ectx = NULL;

  /* A duplicate has its own reference and outlives the original. */
  TEST_CHECK(EVP_PKEY_encapsulate(edup, ct, &ctlen, ss, &sslen) > 0
             && EVP_PKEY_decapsulate(dctx, dec, &sslen, ct, ctlen) > 0
             && memcmp(ss, dec, alg->sslen) == 0);

  /* Re-initializing a context releases its previous key exactly once. */
  TEST_CHECK(EVP_PKEY_encapsulate_init(edup, NULL) > 0
             && EVP_PKEY_encapsulate_init(edup, NULL) > 0
             && EVP_PKEY_encapsulate(edup, ct, &ctlen, ss, &sslen) > 0);
  ok = 1;

err:
  EVP_PKEY_CTX_free(ectx);
  EVP_PKEY_CTX_free(dctx);
  EVP_PKEY_CTX_free(drop);
  EVP_PKEY_free(key);
  /* The last context may outlive every other reference to the key. */
  EVP_PKEY_CTX_free(edup);
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS ctxs[3] = {0};
  size_t i;
  int ok = 0;

  if (argc != 2) {
    fprintf(stderr, "usage: %s provider.so\n", argv[0]);
    return 2;
  }
  for (i = 0; i < 3; i++)
    TEST_CHECK(test_providers_init(&ctxs[i], argv[1]));
  for (i = 0; i < ALG_COUNT; i++) {
    TEST_CHECK(test_lifetime(ctxs, &algs[i]));
    printf("%s: key lifetime checks passed\n", algs[i].name);
  }
  ok = 1;

err:
  for (i = 0; i < 3; i++)
    test_providers_cleanup(&ctxs[i]);
  return ok ? 0 : 1;
}
