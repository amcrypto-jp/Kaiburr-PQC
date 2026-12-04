/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#ifndef KAIBURR_TEST_COMMON_H
#define KAIBURR_TEST_COMMON_H

#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#define TEST_CHECK(cond)                                                        \
  do {                                                                          \
    if (!(cond)) {                                                              \
      fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
      ERR_print_errors_fp(stderr);                                              \
      goto err;                                                                 \
    }                                                                           \
  } while (0)

#define PROPQ "provider=kaiburr"

#ifndef OSSL_PKEY_PARAM_SECURITY_CATEGORY
# define OSSL_PKEY_PARAM_SECURITY_CATEGORY "security-category"
#endif

/* Check OpenSSL's cached rating and the estimates in Tables 2 and 3. */
static inline int test_key_strength(const EVP_PKEY *key, unsigned int k)
{
  static const struct {
    unsigned int k;
    int classical, quantum;
    double log2_cost;
  } paper[] = {
    { 7, 479, 434, 467.3 },
    { 18, 1281, 1162, 1268.9 },
    { 24, 1717, 1557, 1694.3 }
  };
  int bits = 0, category = -1, classical = 0, quantum = 0;
  double log2_cost = 0;
  OSSL_PARAM estimates[] = {
    OSSL_PARAM_int("kaiburr-core-svp-classical-bits", &classical),
    OSSL_PARAM_int("kaiburr-core-svp-quantum-bits", &quantum),
    OSSL_PARAM_double("kaiburr-lattice-estimator-log2", &log2_cost),
    OSSL_PARAM_END
  };
  const OSSL_PARAM *gettable = EVP_PKEY_gettable_params(key);
  const OSSL_PARAM *settable = EVP_PKEY_settable_params(key);
  size_t i;

  if (EVP_PKEY_get_int_param(key, OSSL_PKEY_PARAM_SECURITY_BITS, &bits) != 1
      || bits != 256 || EVP_PKEY_get_security_bits(key) != 256
      || OSSL_PARAM_locate_const(gettable, OSSL_PKEY_PARAM_SECURITY_CATEGORY) != NULL
      || EVP_PKEY_get_int_param(key, OSSL_PKEY_PARAM_SECURITY_CATEGORY, &category))
    return 0;
#if OPENSSL_VERSION_NUMBER >= 0x30600000L
  if (EVP_PKEY_get_security_category(key) != -1)
    return 0;
#endif
  for (i = 0; estimates[i].key != NULL; i++) {
    const OSSL_PARAM *p = OSSL_PARAM_locate_const(gettable, estimates[i].key);

    if (p == NULL || p->data_type != estimates[i].data_type
        || OSSL_PARAM_locate_const(settable, estimates[i].key) != NULL)
      return 0;
  }
  if (EVP_PKEY_get_params(key, estimates) != 1)
    return 0;
  for (i = 0; i < sizeof(paper)/sizeof(paper[0]); i++)
    if (paper[i].k == k)
      return classical == paper[i].classical && quantum == paper[i].quantum
             && log2_cost == paper[i].log2_cost;
  return 0;
}

typedef struct {
  OSSL_LIB_CTX *libctx;
  OSSL_PROVIDER *default_provider;
  OSSL_PROVIDER *kaiburr_provider;
} TEST_PROVIDERS;

static int test_provider_path(const char *path, char **directory,
                              const char **module)
{
  const char *slash = strrchr(path, '/');

  *directory = NULL;
  *module = path;
  if (slash == NULL)
    return 1;
  /* A module in the root directory keeps "/" as its search path. */
  *directory = OPENSSL_strndup(path, slash == path ? 1 : (size_t)(slash - path));
  *module = slash + 1;
  return *directory != NULL;
}

static void test_providers_cleanup(TEST_PROVIDERS *providers)
{
  OSSL_PROVIDER_unload(providers->kaiburr_provider);
  OSSL_PROVIDER_unload(providers->default_provider);
  OSSL_LIB_CTX_free(providers->libctx);
  memset(providers, 0, sizeof(*providers));
}

static int test_providers_init_ex(TEST_PROVIDERS *providers, const char *path,
                                  OSSL_PARAM *params)
{
  char *directory = NULL;
  char *module_copy = NULL;
  const char *module = path;
  size_t module_len;
  int ok = 0;

  memset(providers, 0, sizeof(*providers));
  providers->libctx = OSSL_LIB_CTX_new();
  if (providers->libctx == NULL)
    goto end;
  providers->default_provider = OSSL_PROVIDER_load(providers->libctx, "default");
  if (providers->default_provider == NULL)
    goto end;
  if (!test_provider_path(path, &directory, &module))
    goto end;
  if (directory != NULL
      && !OSSL_PROVIDER_set_default_search_path(providers->libctx, directory))
    goto end;

  /* OSSL_PROVIDER_load wants a module name, not a filename suffix. */
  module_len = strlen(module);
  if (module_len > 3 && strcmp(module + module_len - 3, ".so") == 0) {
    module_copy = OPENSSL_strndup(module, module_len - 3);
    if (module_copy == NULL)
      goto end;
    module = module_copy;
  }
  providers->kaiburr_provider = OSSL_PROVIDER_load_ex(providers->libctx, module, params);
  if (providers->kaiburr_provider == NULL)
    goto end;
  ok = 1;

end:
  OPENSSL_free(directory);
  OPENSSL_free(module_copy);
  if (!ok) {
    test_providers_cleanup(providers);
    ERR_print_errors_fp(stderr);
  }
  return ok;
}

static inline int test_providers_init(TEST_PROVIDERS *providers, const char *path)
{
  /* Most integration tests exercise all six algorithms. */
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0), OSSL_PARAM_END
  };
  return test_providers_init_ex(providers, path, config);
}

/* Generate a key, from a one-shot seed if one is given. */
static inline EVP_PKEY *kem_generate(OSSL_LIB_CTX *libctx, const char *name,
                                     const unsigned char *seed, size_t seedlen)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, name, PROPQ);
  EVP_PKEY *key = NULL;
  OSSL_PARAM params[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, seedlen),
    OSSL_PARAM_END
  };

  if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
      || (seed != NULL && EVP_PKEY_CTX_set_params(ctx, params) <= 0)
      || EVP_PKEY_generate(ctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

/* Import whichever of seed, priv and pub are given, for the selection. */
static inline EVP_PKEY *kem_import(OSSL_LIB_CTX *libctx, const char *name,
                                   int selection,
                                   const unsigned char *seed, size_t seedlen,
                                   const unsigned char *priv, size_t privlen,
                                   const unsigned char *pub, size_t publen)
{
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *key = NULL;
  OSSL_PARAM params[4];
  size_t n = 0;

  if (seed != NULL)
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_ML_KEM_SEED, (void *)seed, seedlen);
  if (priv != NULL)
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PRIV_KEY, (void *)priv, privlen);
  if (pub != NULL)
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, publen);
  params[n] = OSSL_PARAM_construct_end();
  ctx = EVP_PKEY_CTX_new_from_name(libctx, name, PROPQ);
  if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
      || EVP_PKEY_fromdata(ctx, &key, selection, params) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

/*
 * Encapsulate, with one-shot ikmE if it is given. The size query must report
 * the lengths that *ctlen and *sslen hold on input.
 */
static inline int kem_encapsulate(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                                  const unsigned char *ikme, size_t ikmelen,
                                  unsigned char *ct, size_t *ctlen,
                                  unsigned char *ss, size_t *sslen)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  size_t query_ct = 0, query_ss = 0;
  OSSL_PARAM params[] = {
    OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, (void *)ikme, ikmelen),
    OSSL_PARAM_END
  };
  int ret = ctx != NULL
            && EVP_PKEY_encapsulate_init(ctx, ikme != NULL ? params : NULL) > 0
            && EVP_PKEY_encapsulate(ctx, NULL, &query_ct, NULL, &query_ss) > 0
            && query_ct == *ctlen && query_ss == *sslen
            && EVP_PKEY_encapsulate(ctx, ct, ctlen, ss, sslen) > 0;

  EVP_PKEY_CTX_free(ctx);
  return ret;
}

/* Decapsulate. The size query must report the length *sslen holds on input. */
static inline int kem_decapsulate(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                                  const unsigned char *ct, size_t ctlen,
                                  unsigned char *ss, size_t *sslen)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  size_t query_ss = 0;
  int ret = ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
            && EVP_PKEY_decapsulate(ctx, NULL, &query_ss, ct, ctlen) > 0
            && query_ss == *sslen
            && EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen) > 0;

  EVP_PKEY_CTX_free(ctx);
  return ret;
}

static inline int all_zero(const unsigned char *buf, size_t len)
{
  unsigned char acc = 0;
  size_t i;

  for (i = 0; i < len; i++)
    acc |= buf[i];
  return acc == 0;
}

#endif
