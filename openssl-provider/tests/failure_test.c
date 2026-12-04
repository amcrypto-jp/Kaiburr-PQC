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

#define HYBRID_NAME "Kaiburr1792X25519Draft01"
#define HYBRID_CT_LEN 3104
#define HYBRID_SS_LEN 64
#define PURE_CT_LEN 3072

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers;
  unsigned char seed[96], ct[HYBRID_CT_LEN], zero_ct[HYBRID_CT_LEN];
  unsigned char ss[64], decss[64];
  size_t ctlen, sslen, i;
  EVP_PKEY *pure = NULL, *hybrid = NULL;
  int ok = 0, status = 1;
  OSSL_PARAM status_p[] = {
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, &status), OSSL_PARAM_END
  };

  if (argc != 2) {
    fprintf(stderr, "usage: %s /path/to/kaiburr_test.so\n", argv[0]);
    return 2;
  }
  if (!test_providers_init(&providers, argv[1]))
    return 1;
  for (i = 0; i < 64; i++)
    seed[i] = (unsigned char)(3*i + 7);
  for (i = 0; i < 32; i++)
    seed[64+i] = (unsigned char)(11*i + 17);

  setenv("KAIBURR_TEST_FAIL_RAND", "1", 1);
  pure = kem_generate(providers.libctx, "Kaiburr-1792", NULL, 0);
  TEST_CHECK(pure == NULL);
  ERR_clear_error();
  unsetenv("KAIBURR_TEST_FAIL_RAND");
  puts("Pure key-generation RNG failure rejected");

  pure = kem_generate(providers.libctx, "Kaiburr-1792", NULL, 0);
  TEST_CHECK(pure != NULL);
  setenv("KAIBURR_TEST_FAIL_RAND", "1", 1);
  ctlen = PURE_CT_LEN;
  sslen = 32;
  memset(ss, 0xA5, sizeof(ss));
  TEST_CHECK(!kem_encapsulate(providers.libctx, pure, NULL, 0, ct, &ctlen, ss,
                              &sslen));
  for (i = 0; i < sizeof(ss); i++)
    TEST_CHECK(ss[i] == 0xA5);
  ERR_clear_error();
  unsetenv("KAIBURR_TEST_FAIL_RAND");
  ctlen = PURE_CT_LEN;
  sslen = 32;
  TEST_CHECK(kem_encapsulate(providers.libctx, pure, NULL, 0, ct, &ctlen, ss,
                             &sslen));
  puts("Pure encapsulation RNG failure rejected without output");

  hybrid = kem_generate(providers.libctx, HYBRID_NAME, seed, sizeof(seed));
  TEST_CHECK(hybrid != NULL);

  setenv("KAIBURR_TEST_FAIL_RAND", "1", 1);
  ctlen = sizeof(ct);
  sslen = sizeof(ss);
  memset(ss, 0xA5, sizeof(ss));
  TEST_CHECK(!kem_encapsulate(providers.libctx, hybrid, NULL, 0, ct, &ctlen, ss,
                              &sslen));
  TEST_CHECK(all_zero(ss, sizeof(ss)));
  ERR_clear_error();
  unsetenv("KAIBURR_TEST_FAIL_RAND");
  puts("Hybrid RNG failure released no partial secret");

  setenv("KAIBURR_TEST_FAIL_X25519", "1", 1);
  ctlen = sizeof(ct);
  sslen = sizeof(ss);
  memset(ss, 0xA5, sizeof(ss));
  TEST_CHECK(!kem_encapsulate(providers.libctx, hybrid, NULL, 0, ct, &ctlen, ss,
                              &sslen));
  TEST_CHECK(all_zero(ss, sizeof(ss)));
  ERR_clear_error();
  unsetenv("KAIBURR_TEST_FAIL_X25519");
  puts("Hybrid X25519 failure released no partial secret");

  ctlen = sizeof(ct);
  sslen = sizeof(ss);
  TEST_CHECK(kem_encapsulate(providers.libctx, hybrid, NULL, 0, ct, &ctlen, ss,
                             &sslen));
  TEST_CHECK(setenv("KAIBURR_TEST_X25519_ZERO_RESULT", "1", 1) == 0);
  {
    size_t zero_ctlen = sizeof(zero_ct);

    sslen = sizeof(decss);
    memset(decss, 0xA5, sizeof(decss));
    TEST_CHECK(!kem_encapsulate(providers.libctx, hybrid, NULL, 0, zero_ct,
                                &zero_ctlen, decss, &sslen));
    TEST_CHECK(all_zero(decss, sizeof(decss)));
    ERR_clear_error();
  }
  sslen = sizeof(decss);
  memset(decss, 0xA5, sizeof(decss));
  TEST_CHECK(!kem_decapsulate(providers.libctx, hybrid, ct, ctlen, decss,
                              &sslen));
  TEST_CHECK(all_zero(decss, sizeof(decss)));
  ERR_clear_error();
  unsetenv("KAIBURR_TEST_X25519_ZERO_RESULT");
  puts("Successful X25519 derive with all-zero output rejected on both sides");

  sslen = sizeof(decss);
  TEST_CHECK(kem_decapsulate(providers.libctx, hybrid, ct, ctlen, decss, &sslen)
             && memcmp(ss, decss, sizeof(ss)) == 0);
  puts("Normal operation recovered after injected failures");

  TEST_CHECK(setenv("KAIBURR_TEST_X25519_ZERO_RESULT", "1", 1) == 0);
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  unsetenv("KAIBURR_TEST_X25519_ZERO_RESULT");
  ERR_clear_error();
  TEST_CHECK(OSSL_PROVIDER_get_params(providers.kaiburr_provider, status_p)
             && status == 0);
  sslen = sizeof(decss);
  TEST_CHECK(!kem_decapsulate(providers.libctx, hybrid, ct, ctlen, decss,
                              &sslen));
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  puts("An invalid result on valid KAT inputs latched the provider failure");
  ok = 1;

err:
  unsetenv("KAIBURR_TEST_FAIL_RAND");
  unsetenv("KAIBURR_TEST_FAIL_X25519");
  unsetenv("KAIBURR_TEST_X25519_ZERO_RESULT");
  if (!ok)
    ERR_print_errors_fp(stderr);
  EVP_PKEY_free(pure);
  EVP_PKEY_free(hybrid);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(ss, sizeof(ss));
  OPENSSL_cleanse(decss, sizeof(decss));
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
