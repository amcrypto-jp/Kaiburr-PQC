/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "test_common.h"

#define NAME "Kaiburr1792X25519Draft01"
#define PUBLEN 2752
#define PRIVLEN 5504
#define CTLEN 3104

static int encapsulate(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                       const unsigned char entropy[64],
                       unsigned char *ct, size_t *ctlen,
                       unsigned char *ss, size_t *sslen,
                       int *operation_started)
{
  EVP_PKEY_CTX *ctx = NULL;
  OSSL_PARAM params[2];
  size_t query_ct = 0, query_ss = 0;
  int ret = 0;

  if (operation_started != NULL)
    *operation_started = 0;
  params[0] = OSSL_PARAM_construct_octet_string(
      OSSL_KEM_PARAM_IKME, (void *)entropy, 64);
  params[1] = OSSL_PARAM_construct_end();
  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  if (ctx == NULL)
    goto end;
  if (EVP_PKEY_encapsulate_init(ctx, params) <= 0
      || EVP_PKEY_encapsulate(ctx, NULL, &query_ct, NULL, &query_ss) <= 0
      || query_ct != *ctlen || query_ss != *sslen)
    goto end;
  if (operation_started != NULL)
    *operation_started = 1;
  if (EVP_PKEY_encapsulate(ctx, ct, ctlen, ss, sslen) <= 0)
    goto end;
  ret = 1;

end:
  EVP_PKEY_CTX_free(ctx);
  return ret;
}

static int decapsulate(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                       const unsigned char *ct, size_t ctlen,
                       unsigned char *ss, size_t *sslen,
                       int *operation_started)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  size_t query_ss = 0;
  int ret = 0;

  if (operation_started != NULL)
    *operation_started = 0;
  if (ctx == NULL)
    goto end;
  if (EVP_PKEY_decapsulate_init(ctx, NULL) <= 0
      || EVP_PKEY_decapsulate(ctx, NULL, &query_ss, ct, ctlen) <= 0
      || query_ss != *sslen)
    goto end;
  if (operation_started != NULL)
    *operation_started = 1;
  if (EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen) <= 0)
    goto end;
  ret = 1;

end:
  EVP_PKEY_CTX_free(ctx);
  return ret;
}

static void fail_after(int n)
{
  char value[32];

  snprintf(value, sizeof(value), "%d", n);
  setenv("KAIBURR_TEST_FAIL_ALLOC_AFTER", value, 1);
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers;
  unsigned char seed[96], entropy[64];
  unsigned char pub[PUBLEN], priv[PRIVLEN], ct[CTLEN], ss[64], decss[64];
  size_t len, sslen, i;
  int generation_failures = 0, operation_failures = 0, import_failures = 0;
  int pure_failures = 0, post_start_failures = 0, self_test_failures = 0;
  int started = 0;
  int ok = 0;
  EVP_PKEY *base = NULL, *key = NULL, *imported = NULL, *pure = NULL;

  if (argc != 2) {
    fprintf(stderr, "usage: %s /path/to/kaiburr_test.so\n", argv[0]);
    return 2;
  }
  if (!test_providers_init(&providers, argv[1]))
    return 1;
  for (i = 0; i < 64; i++)
    seed[i] = (unsigned char)(3*i + 7);
  for (i = 0; i < 32; i++) {
    seed[64+i] = (unsigned char)(11*i + 17);
    entropy[i] = (unsigned char)(7*i + 1);
    entropy[32+i] = (unsigned char)(13*i + 19);
  }

  base = kem_generate(providers.libctx, NAME, seed, 96);
  TEST_CHECK(base != NULL);
  len = sizeof(pub);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(base, OSSL_PKEY_PARAM_PUB_KEY,
                                             pub, sizeof(pub), &len) == 1
             && len == sizeof(pub));
  len = sizeof(priv);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(base, OSSL_PKEY_PARAM_PRIV_KEY,
                                             priv, sizeof(priv), &len) == 1
             && len == sizeof(priv));

  for (i = 0; i < 48; i++) {
    fail_after((int)i);
    key = kem_generate(providers.libctx, NAME, seed, 96);
    if (key == NULL) {
      generation_failures++;
      unsetenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
      ERR_clear_error();
      continue;
    }
    len = sizeof(ct);
    sslen = sizeof(ss);
    memset(ss, 0xA5, sizeof(ss));
    if (!encapsulate(providers.libctx, key, entropy, ct, &len, ss, &sslen,
                     &started)) {
      operation_failures++;
      if (started)
        TEST_CHECK(all_zero(ss, sizeof(ss)));
      ERR_clear_error();
    } else {
      sslen = sizeof(decss);
      memset(decss, 0xA5, sizeof(decss));
      if (!decapsulate(providers.libctx, key, ct, len, decss, &sslen,
                       &started)) {
        operation_failures++;
        if (started)
          TEST_CHECK(all_zero(decss, sizeof(decss)));
        ERR_clear_error();
      } else {
        TEST_CHECK(memcmp(ss, decss, sizeof(ss)) == 0);
      }
    }
    unsetenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
    EVP_PKEY_free(key);
    key = NULL;
  }

  for (i = 0; i < 48; i++) {
    fail_after((int)i);
    imported = kem_import(providers.libctx, NAME, EVP_PKEY_KEYPAIR, seed, 96,
                          priv, PRIVLEN, pub, PUBLEN);
    if (imported == NULL) {
      import_failures++;
      ERR_clear_error();
    }
    unsetenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
    EVP_PKEY_free(imported);
    imported = NULL;
  }
  for (i = 0; i < 48; i++) {
    fail_after((int)i);
    pure = kem_generate(providers.libctx, "Kaiburr-1792", seed, 64);
    if (pure == NULL) {
      pure_failures++;
      ERR_clear_error();
    }
    unsetenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
    EVP_PKEY_free(pure);
    pure = NULL;
  }

  /* Explicitly exercise cleanup after the KEM operation has started. */
  key = kem_generate(providers.libctx, NAME, seed, 96);
  TEST_CHECK(key != NULL);
  setenv("KAIBURR_TEST_FAIL_OPERATION", "1", 1);
  len = sizeof(ct);
  sslen = sizeof(ss);
  memset(ss, 0xA5, sizeof(ss));
  started = 0;
  if (!encapsulate(providers.libctx, key, entropy, ct, &len, ss, &sslen,
                   &started)) {
    post_start_failures++;
    TEST_CHECK(started && all_zero(ss, sizeof(ss)));
    ERR_clear_error();
  }
  unsetenv("KAIBURR_TEST_FAIL_OPERATION");
  EVP_PKEY_free(key);
  key = NULL;

  EVP_PKEY_free(base);
  base = NULL;
  /* Each failed self-test quarantines its own instance. */
  for (i = 0; i < 13; i++) {
    int result;

    test_providers_cleanup(&providers);
    TEST_CHECK(test_providers_init(&providers, argv[1]));
    fail_after((int)i);
    result = OSSL_PROVIDER_self_test(providers.kaiburr_provider);
    unsetenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
    if (result != 1)
      self_test_failures++;
    ERR_clear_error();
    TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == result);
  }
  TEST_CHECK(self_test_failures >= 9);
  test_providers_cleanup(&providers);
  TEST_CHECK(test_providers_init(&providers, argv[1]));

  printf("OOM sweep: %d generation, %d operation, %d import, %d pure, "
         "and %d post-start failures injected\n",
         generation_failures, operation_failures, import_failures,
         pure_failures, post_start_failures);
  TEST_CHECK(generation_failures > 0 && operation_failures > 0
             && import_failures > 0 && pure_failures > 0
             && post_start_failures > 0);
  key = kem_generate(providers.libctx, NAME, seed, 96);
  TEST_CHECK(key != NULL);
  len = sizeof(ct);
  sslen = sizeof(ss);
  TEST_CHECK(encapsulate(providers.libctx, key, entropy, ct, &len, ss, &sslen,
                         NULL));
  sslen = sizeof(decss);
  TEST_CHECK(decapsulate(providers.libctx, key, ct, len, decss, &sslen, NULL)
             && memcmp(ss, decss, sizeof(ss)) == 0);
  ok = 1;

err:
  unsetenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
  unsetenv("KAIBURR_TEST_FAIL_OPERATION");
  if (!ok)
    ERR_print_errors_fp(stderr);
  EVP_PKEY_free(base);
  EVP_PKEY_free(key);
  EVP_PKEY_free(imported);
  EVP_PKEY_free(pure);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(entropy, sizeof(entropy));
  OPENSSL_cleanse(priv, sizeof(priv));
  OPENSSL_cleanse(ss, sizeof(ss));
  OPENSSL_cleanse(decss, sizeof(decss));
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
