/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdio.h>
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include "test_common.h"

static int reject_capability(const OSSL_PARAM params[], void *arg)
{
  (void)params;
  (void)arg;
  return 0;
}

static EVP_PKEY *generate(OSSL_LIB_CTX *libctx, const char *name,
                          const unsigned char *seed, size_t seedlen)
{
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *key = NULL;
  OSSL_PARAM params[2];

  ctx = EVP_PKEY_CTX_new_from_name(libctx, name, "provider=kaiburr");
  if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0)
    goto end;
  if (seed != NULL) {
    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, seedlen);
    params[1] = OSSL_PARAM_construct_end();
    if (EVP_PKEY_CTX_set_params(ctx, params) <= 0)
      goto end;
  }
  if (EVP_PKEY_generate(ctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
  }

end:
  EVP_PKEY_CTX_free(ctx);
  return key;
}

static int test_contract(OSSL_LIB_CTX *libctx, OSSL_PROVIDER *provider,
                         const char *name, size_t ctlen, size_t seedlen)
{
  unsigned char seed[96], entropy[64];
  unsigned char ct1[9632], ct2[9632], ss1[64], ss2[64];
  size_t ct1len = ctlen, ct2len = ctlen;
  size_t ss1len = 64, ss2len = 64;
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = NULL, *dup = NULL;
  int ok = 0;
  size_t i;

  TEST_CHECK(OSSL_PROVIDER_get_capabilities(provider, "TLS-SIGALG",
                                             reject_capability, NULL) == 1);
  TEST_CHECK(OSSL_PROVIDER_get_capabilities(provider, "tls-group",
                                             reject_capability, NULL) == 0);
  for (i = 0; i < sizeof(seed); i++)
    seed[i] = (unsigned char)(3*i + 17);
  for (i = 0; i < sizeof(entropy); i++)
    entropy[i] = (unsigned char)(7*i + 1);
  key = generate(libctx, name, seed, seedlen);
  TEST_CHECK(key != NULL);
  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=kaiburr");
  TEST_CHECK(ctx != NULL);
  {
    OSSL_PARAM params[2];

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_KEM_PARAM_IKME, entropy, seedlen == 64 ? 32 : 64);
    params[1] = OSSL_PARAM_construct_end();
    TEST_CHECK(EVP_PKEY_encapsulate_init(ctx, params) > 0);
    dup = EVP_PKEY_CTX_dup(ctx);
    TEST_CHECK(dup != NULL);
  }
  TEST_CHECK(EVP_PKEY_encapsulate(ctx, ct1, &ct1len, ss1, &ss1len) > 0);
  /* The duplicate must not replay the source context's pending ikmE. */
  TEST_CHECK(EVP_PKEY_encapsulate(dup, ct2, &ct2len, ss2, &ss2len) > 0
             && (ct1len != ct2len || memcmp(ct1, ct2, ct1len) != 0
                 || memcmp(ss1, ss2, ss1len) != 0));
  EVP_PKEY_CTX_free(ctx);
  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=kaiburr");
  TEST_CHECK(ctx != NULL);
  {
    OSSL_PARAM params[2];
    unsigned char in[9632] = {0};

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_KEM_PARAM_IKME, entropy, seedlen == 64 ? 32 : 64);
    params[1] = OSSL_PARAM_construct_end();
    TEST_CHECK(EVP_PKEY_decapsulate_init(ctx, params) <= 0);
    ERR_clear_error();
    ss2len = sizeof(ss2);
    TEST_CHECK(EVP_PKEY_decapsulate(ctx, ss2, &ss2len, in, ctlen) <= 0);
    ERR_clear_error();
  }
  ok = 1;

err:
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_CTX_free(dup);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(entropy, sizeof(entropy));
  OPENSSL_cleanse(ss1, sizeof(ss1));
  OPENSSL_cleanse(ss2, sizeof(ss2));
  return ok;
}

static int test_isolated_hybrid(const char *path)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0), OSSL_PARAM_END
  };
  OSSL_LIB_CTX *libctx = NULL;
  OSSL_PROVIDER *null_provider = NULL, *default_provider = NULL;
  OSSL_PROVIDER *kaiburr = NULL;
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  char *directory = NULL;
  const char *module = path;
  unsigned char ct[3104], ss[64];
  size_t ctlen = sizeof(ct), sslen = sizeof(ss);
  int ok = 0;

  libctx = OSSL_LIB_CTX_new();
  TEST_CHECK(libctx != NULL);
  null_provider = OSSL_PROVIDER_load(libctx, "null");
  TEST_CHECK(null_provider != NULL);
  TEST_CHECK(test_provider_path(path, &directory, &module));
  if (directory != NULL)
    TEST_CHECK(OSSL_PROVIDER_set_default_search_path(libctx, directory));
  if (strlen(module) > 3) {
    char *copy = OPENSSL_strndup(module, strlen(module) - 3);
    TEST_CHECK(copy != NULL);
    kaiburr = OSSL_PROVIDER_load_ex(libctx, copy, config);
    OPENSSL_free(copy);
  }
  TEST_CHECK(kaiburr != NULL);
  default_provider = OSSL_PROVIDER_load(libctx, "default");
  TEST_CHECK(default_provider != NULL);
  key = generate(libctx, "Kaiburr1792X25519Draft01", NULL, 0);
  TEST_CHECK(key != NULL);
  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=kaiburr");
  TEST_CHECK(ctx != NULL
             && EVP_PKEY_encapsulate_init(ctx, NULL) > 0
             && EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen) > 0);
  ok = 1;

err:
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  OSSL_PROVIDER_unload(kaiburr);
  OSSL_PROVIDER_unload(default_provider);
  OSSL_PROVIDER_unload(null_provider);
  OSSL_LIB_CTX_free(libctx);
  OPENSSL_free(directory);
  OPENSSL_cleanse(ss, sizeof(ss));
  return ok;
}

static OSSL_PARAM malformed_octets(const char *name, unsigned char *buf,
                                    size_t len, size_t scenario)
{
  switch (scenario) {
  case 0:
    return OSSL_PARAM_construct_octet_string(name, NULL, len);
  case 1:
    return OSSL_PARAM_construct_octet_string(name, buf, 0);
  case 2:
    return OSSL_PARAM_construct_octet_string(name, buf, len - 1);
  default:
    return OSSL_PARAM_construct_utf8_string(name, (char *)buf, len);
  }
}

static int test_param_inputs(OSSL_LIB_CTX *libctx, const char *name,
                             size_t publen, size_t privlen, size_t seedlen)
{
  const struct {
    const char *name;
    size_t len;
  } fields[] = {
    { OSSL_PKEY_PARAM_PUB_KEY, publen },
    { OSSL_PKEY_PARAM_PRIV_KEY, privlen },
    { OSSL_PKEY_PARAM_ML_KEM_SEED, seedlen }
  };
  EVP_PKEY_CTX *ctx = NULL, *kem = NULL;
  EVP_PKEY *empty = NULL, *key = NULL, *imported = NULL;
  unsigned char buf[5504] = {0};
  char group[64];
  OSSL_PARAM params[3];
  size_t i, scenario, len = strlen(name);
  int ok = 0;

  TEST_CHECK(publen <= sizeof(buf) && privlen <= sizeof(buf)
             && seedlen <= sizeof(buf) && len + 1 < sizeof(group));
  ctx = EVP_PKEY_CTX_new_from_name(libctx, name, "provider=kaiburr");
  TEST_CHECK(ctx != NULL && EVP_PKEY_fromdata_init(ctx) > 0);
  for (i = 0; i < sizeof(fields)/sizeof(fields[0]); i++) {
    for (scenario = 0; scenario < 4; scenario++) {
      params[0] = malformed_octets(fields[i].name, buf, fields[i].len, scenario);
      /* An invalid optional companion must also fail when a valid seed
       * is present; it must not be silently treated as an absent field. */
      params[1] = i == 2 ? OSSL_PARAM_construct_end()
          : OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                               buf, seedlen);
      params[2] = OSSL_PARAM_construct_end();
      TEST_CHECK(EVP_PKEY_fromdata(ctx, &imported, EVP_PKEY_KEYPAIR, params) <= 0
                 && imported == NULL);
      ERR_clear_error();
    }
  }

  TEST_CHECK(EVP_PKEY_paramgen_init(ctx) > 0
             && EVP_PKEY_generate(ctx, &empty) > 0);
  params[1] = OSSL_PARAM_construct_end();
  for (scenario = 0; scenario < 4; scenario++) {
    params[0] = malformed_octets(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, buf,
                                  publen, scenario);
    TEST_CHECK(EVP_PKEY_set_params(empty, params) <= 0);
    ERR_clear_error();
  }

  TEST_CHECK(EVP_PKEY_keygen_init(ctx) > 0);
  memcpy(group, name, len + 1);
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                               NULL, len);
  TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
  ERR_clear_error();
  params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME,
                                               group, len - 1);
  TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
  ERR_clear_error();
  params[0].data_size = len + 2;
  group[len + 1] = 'x';
  TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
  ERR_clear_error();
  params[0].data_size = len + 1;
  TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) > 0);
  group[len] = 'x'; /* A correctly sized byte string need not include NUL. */
  params[0].data_size = len;
  TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) > 0);

  for (scenario = 0; scenario < 4; scenario++) {
    params[0] = malformed_octets(OSSL_PKEY_PARAM_ML_KEM_SEED, buf,
                                  seedlen, scenario);
    TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    ERR_clear_error();
  }
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                               buf, seedlen);
  TEST_CHECK(EVP_PKEY_CTX_set_params(ctx, params) > 0
             && EVP_PKEY_generate(ctx, &key) > 0);
  kem = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=kaiburr");
  TEST_CHECK(kem != NULL);
  for (scenario = 0; scenario < 4; scenario++) {
    size_t ikmelen = seedlen == 64 ? 32 : 64;
    size_t ctlen = 0;

    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME,
                                                 buf, ikmelen);
    TEST_CHECK(EVP_PKEY_encapsulate_init(kem, params) > 0);
    params[0] = malformed_octets(OSSL_KEM_PARAM_IKME, buf, ikmelen, scenario);
    TEST_CHECK(EVP_PKEY_encapsulate_init(kem, params) <= 0);
    ERR_clear_error();
    TEST_CHECK(EVP_PKEY_encapsulate(kem, NULL, &ctlen, NULL, NULL) <= 0);
    ERR_clear_error();
  }
  TEST_CHECK(EVP_PKEY_encapsulate_init(kem, NULL) > 0);
  ok = 1;

err:
  EVP_PKEY_free(imported);
  EVP_PKEY_free(empty);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(kem);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int test_child_drbg(const char *path)
{
  TEST_PROVIDERS providers = {0};
  EVP_PKEY *key = NULL;
  unsigned char bytes[32];
  int ok = 0;

  TEST_CHECK(test_providers_init(&providers, path));
  TEST_CHECK(RAND_set_DRBG_type(providers.libctx, "kaiburr-test-unavailable",
                                NULL, NULL, NULL) == 1);
  TEST_CHECK(RAND_priv_bytes_ex(providers.libctx, bytes, sizeof(bytes), 256) == 0);
  ERR_clear_error();
  key = generate(providers.libctx, "Kaiburr-1792", NULL, 0);
  TEST_CHECK(key != NULL);
  ok = 1;

err:
  OPENSSL_cleanse(bytes, sizeof(bytes));
  EVP_PKEY_free(key);
  test_providers_cleanup(&providers);
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers = {0};
  int ok = 0;

  if (argc != 2) {
    fprintf(stderr, "usage: %s kaiburr.so\n", argv[0]);
    return 2;
  }
  TEST_CHECK(test_providers_init(&providers, argv[1]));
  TEST_CHECK(test_contract(providers.libctx, providers.kaiburr_provider,
                           "Kaiburr-1792", 3072, 64));
  TEST_CHECK(test_contract(providers.libctx, providers.kaiburr_provider,
                           "Kaiburr1792X25519Draft01", 3104, 96));
  TEST_CHECK(test_param_inputs(providers.libctx, "Kaiburr-1792",
                               2720, 5472, 64));
  TEST_CHECK(test_param_inputs(providers.libctx, "Kaiburr1792X25519Draft01",
                               2752, 5504, 96));
  TEST_CHECK(test_isolated_hybrid(argv[1]));
  TEST_CHECK(test_child_drbg(argv[1]));
  puts("Provider capabilities, parameter input, KEM, and child-context contracts passed");
  ok = 1;

err:
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
