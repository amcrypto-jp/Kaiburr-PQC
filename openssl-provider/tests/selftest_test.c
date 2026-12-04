/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/self_test.h>
#include "test_common.h"
#include "tls_common.h"

static int corrupt_kat(const OSSL_PARAM params[], void *arg)
{
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(
      params, OSSL_PROV_PARAM_SELF_TEST_PHASE);
  const char *phase = NULL;

  (void)arg;
  /* Corrupt only at the corruption callback, not at every test phase. */
  return p == NULL
         || OSSL_PARAM_get_utf8_string_ptr(p, &phase) != 1
         || phase == NULL
         || strcmp(phase, OSSL_SELF_TEST_PHASE_CORRUPT) != 0;
}

/* Corrupt one output of one KAT, identified by algorithm and position. */
typedef struct {
  const char *algorithm;
  int target;   /* position to corrupt, or -1 for none */
  int points;   /* corruption points seen for the algorithm */
} CORRUPTION;

static int corrupt_one(const OSSL_PARAM params[], void *arg)
{
  CORRUPTION *corruption = arg;
  const OSSL_PARAM *p;
  const char *phase = NULL, *desc = NULL;

  p = OSSL_PARAM_locate_const(params, OSSL_PROV_PARAM_SELF_TEST_PHASE);
  if (p == NULL || OSSL_PARAM_get_utf8_string_ptr(p, &phase) != 1
      || phase == NULL || strcmp(phase, OSSL_SELF_TEST_PHASE_CORRUPT) != 0)
    return 1;
  p = OSSL_PARAM_locate_const(params, OSSL_PROV_PARAM_SELF_TEST_DESC);
  if (p == NULL || OSSL_PARAM_get_utf8_string_ptr(p, &desc) != 1
      || desc == NULL || strcmp(desc, corruption->algorithm) != 0)
    return 1;
  return corruption->points++ != corruption->target;
}

static int provider_status(OSSL_PROVIDER *provider, int *running)
{
  OSSL_PARAM params[2];

  params[0] = OSSL_PARAM_construct_int(OSSL_PROV_PARAM_STATUS, running);
  params[1] = OSSL_PARAM_construct_end();
  return OSSL_PROVIDER_get_params(provider, params) == 1;
}

static int generation_fails(OSSL_LIB_CTX *libctx, const char *name)
{
  EVP_PKEY_CTX *ctx;
  EVP_PKEY *key = NULL;
  int failed;

  ctx = EVP_PKEY_CTX_new_from_name(libctx, name, "provider=kaiburr");
  if (ctx == NULL)
    return 1;
  failed = EVP_PKEY_keygen_init(ctx) <= 0
           || EVP_PKEY_generate(ctx, &key) <= 0;
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
  return failed;
}

/* Every output of every KAT must matter, and a single mismatch must latch. */
static int test_each_kat(const char *path)
{
  static const struct {
    const char *name;
    int outputs;
  } kats[] = {
    { "Kaiburr-1792", 5 }, { "Kaiburr-4608", 5 }, { "Kaiburr-6144", 5 },
    { "Kaiburr1792X25519Draft01", 4 }, { "Kaiburr4608X25519Draft01", 4 },
    { "Kaiburr6144X25519Draft01", 4 }
  };
  TEST_PROVIDERS providers = {0};
  CORRUPTION corruption;
  size_t i;
  int target, running, ok = 0;

  for (i = 0; i < sizeof(kats)/sizeof(kats[0]); i++) {
    for (target = -1; target < kats[i].outputs; target++) {
      const int expected = target == -1;

      TEST_CHECK(test_providers_init(&providers, path));
      corruption.algorithm = kats[i].name;
      corruption.target = target;
      corruption.points = 0;
      OSSL_SELF_TEST_set_callback(providers.libctx, corrupt_one, &corruption);
      TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == expected
                 && corruption.points == kats[i].outputs);
      OSSL_SELF_TEST_set_callback(providers.libctx, NULL, NULL);
      ERR_clear_error();
      TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
                 && running == expected);
      TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == expected);
      ERR_clear_error();
      test_providers_cleanup(&providers);
    }
  }
  ok = 1;

err:
  if (providers.libctx != NULL)
    OSSL_SELF_TEST_set_callback(providers.libctx, NULL, NULL);
  test_providers_cleanup(&providers);
  return ok;
}

/* Repairing the dependency does not clear the original instance's failure. */
static int test_unavailable_environment(const char *path)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0), OSSL_PARAM_END
  };
  TEST_PROVIDERS providers = {0};
  OSSL_PROVIDER *null_provider = NULL;
  char *directory = NULL, *name = NULL;
  const char *module = path;
  int running = 0, ok = 0;

  /* X25519 is missing because the default properties exclude it. */
  TEST_CHECK(test_providers_init(&providers, path));
  TEST_CHECK(EVP_set_default_properties(providers.libctx, "fips=yes") == 1);
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  ERR_clear_error();
  TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
             && running == 0);
  TEST_CHECK(EVP_set_default_properties(providers.libctx, "") == 1
             && generation_fails(providers.libctx, "Kaiburr-1792")
             && generation_fails(providers.libctx, "Kaiburr1792X25519Draft01")
             && OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  test_providers_cleanup(&providers);

  /* X25519 is missing because its provider is loaded only afterwards. */
  TEST_CHECK(test_provider_path(path, &directory, &module));
  TEST_CHECK((providers.libctx = OSSL_LIB_CTX_new()) != NULL);
  null_provider = OSSL_PROVIDER_load(providers.libctx, "null");
  TEST_CHECK(null_provider != NULL
             && (directory == NULL
                 || OSSL_PROVIDER_set_default_search_path(providers.libctx,
                                                          directory)));
  name = OPENSSL_strndup(module, strlen(module) - 3); /* without ".so" */
  TEST_CHECK(name != NULL);
  providers.kaiburr_provider = OSSL_PROVIDER_load_ex(providers.libctx, name, config);
  TEST_CHECK(providers.kaiburr_provider != NULL
             && OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  ERR_clear_error();
  TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
             && running == 0);
  providers.default_provider = OSSL_PROVIDER_load(providers.libctx, "default");
  TEST_CHECK(providers.default_provider != NULL
             && OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0
             && generation_fails(providers.libctx, "Kaiburr-1792")
             && generation_fails(providers.libctx, "Kaiburr1792X25519Draft01"));
  ok = 1;

err:
  ERR_clear_error();
  OSSL_PROVIDER_unload(null_provider);
  test_providers_cleanup(&providers);
  OPENSSL_free(directory);
  OPENSSL_free(name);
  return ok;
}

typedef struct {
  EVP_PKEY *key;
  EVP_PKEY_CTX *gen, *enc, *dec, *check;
  unsigned char ct[3104];
  size_t ctlen;
} TEST_KEY;

static int prepare_key(OSSL_LIB_CTX *libctx, const char *name, TEST_KEY *t)
{
  unsigned char ss[64];
  size_t sslen = sizeof(ss);
  int ok = 0;

  t->gen = EVP_PKEY_CTX_new_from_name(libctx, name, "provider=kaiburr");
  TEST_CHECK(t->gen != NULL && EVP_PKEY_keygen_init(t->gen) > 0
             && EVP_PKEY_generate(t->gen, &t->key) > 0);
  t->enc = EVP_PKEY_CTX_new_from_pkey(libctx, t->key, "provider=kaiburr");
  t->dec = EVP_PKEY_CTX_new_from_pkey(libctx, t->key, "provider=kaiburr");
  t->check = EVP_PKEY_CTX_new_from_pkey(libctx, t->key, "provider=kaiburr");
  TEST_CHECK(t->enc != NULL && EVP_PKEY_encapsulate_init(t->enc, NULL) > 0);
  TEST_CHECK(t->dec != NULL && EVP_PKEY_decapsulate_init(t->dec, NULL) > 0);
  TEST_CHECK(t->check != NULL && EVP_PKEY_pairwise_check(t->check) > 0);
  t->ctlen = sizeof(t->ct);
  TEST_CHECK(EVP_PKEY_encapsulate(t->enc, t->ct, &t->ctlen, ss, &sslen) > 0);
  ok = 1;

err:
  OPENSSL_cleanse(ss, sizeof(ss));
  return ok;
}

static void test_key_clear(TEST_KEY *t)
{
  EVP_PKEY_CTX_free(t->check);
  EVP_PKEY_CTX_free(t->dec);
  EVP_PKEY_CTX_free(t->enc);
  EVP_PKEY_CTX_free(t->gen);
  EVP_PKEY_free(t->key);
  memset(t, 0, sizeof(*t));
}

static int check_latched_key(TEST_KEY *t)
{
  unsigned char ct[3104], ss[64];
  size_t ctlen = sizeof(ct), sslen = sizeof(ss);
  OSSL_PARAM *exported = NULL;
  EVP_PKEY *unexpected = NULL;
  int ok = 0;

  /* Exercise previously initialized operations before trying init again. */
  TEST_CHECK(EVP_PKEY_encapsulate(t->enc, ct, &ctlen, ss, &sslen) <= 0);
  ERR_clear_error();
  sslen = sizeof(ss);
  TEST_CHECK(EVP_PKEY_decapsulate(t->dec, ss, &sslen, t->ct, t->ctlen) <= 0);
  ERR_clear_error();
  TEST_CHECK(EVP_PKEY_generate(t->gen, &unexpected) <= 0 && unexpected == NULL);
  ERR_clear_error();
  TEST_CHECK(EVP_PKEY_encapsulate_init(t->enc, NULL) <= 0);
  ERR_clear_error();
  TEST_CHECK(EVP_PKEY_decapsulate_init(t->dec, NULL) <= 0);
  ERR_clear_error();
  TEST_CHECK(EVP_PKEY_pairwise_check(t->check) <= 0);
  ERR_clear_error();
  TEST_CHECK(EVP_PKEY_todata(t->key, EVP_PKEY_KEYPAIR, &exported) <= 0);
  ERR_clear_error();
  unexpected = EVP_PKEY_dup(t->key);
  TEST_CHECK(unexpected == NULL);
  ERR_clear_error();
  ok = 1;

err:
  EVP_PKEY_free(unexpected);
  OSSL_PARAM_free(exported);
  OPENSSL_cleanse(ss, sizeof(ss));
  return ok;
}

static int count_capability(const OSSL_PARAM params[], void *arg)
{
  unsigned int *count = arg;

  (void)params;
  (*count)++;
  return 1;
}

static int unadvertised(OSSL_PROVIDER *provider, int operation)
{
  int no_cache = 0;
  const OSSL_ALGORITHM *algs =
      OSSL_PROVIDER_query_operation(provider, operation, &no_cache);

  if (algs != NULL)
    OSSL_PROVIDER_unquery_operation(provider, operation, algs);
  return algs == NULL && no_cache == 1;
}

typedef struct {
  OSSL_PROVIDER *provider;
  int iterations;
  int ok;
} SELF_TEST_WORKER;

static void *self_test_worker(void *arg)
{
  SELF_TEST_WORKER *worker = arg;
  int i;

  worker->ok = 1;
  for (i = 0; i < worker->iterations; i++) {
    if (OSSL_PROVIDER_self_test(worker->provider) != 1) {
      worker->ok = 0;
      break;
    }
  }
  return NULL;
}

static int test_concurrent_latch(const char *path)
{
  TEST_PROVIDERS providers = {0};
  SELF_TEST_WORKER workers[2];
  pthread_t threads[2];
  int i, created = 0, joined = 0, running = 1;
  int ok = 0;

  TEST_CHECK(test_providers_init(&providers, path));
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 1);
  OSSL_SELF_TEST_set_callback(providers.libctx, corrupt_kat, NULL);
  for (i = 0; i < 2; i++) {
    workers[i].provider = providers.kaiburr_provider;
    workers[i].iterations = 32;
    workers[i].ok = 0;
    TEST_CHECK(pthread_create(&threads[i], NULL, self_test_worker,
                              &workers[i]) == 0);
    created++;
  }
  for (i = 0; i < created; i++) {
    TEST_CHECK(pthread_join(threads[i], NULL) == 0);
    joined++;
    TEST_CHECK(!workers[i].ok);
  }
  for (i = 0; i < 16; i++) {
    TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
               && running == 0);
  }
  ERR_clear_error();
  ok = 1;

err:
  for (i = joined; i < created; i++)
    pthread_join(threads[i], NULL);
  if (providers.libctx != NULL)
    OSSL_SELF_TEST_set_callback(providers.libctx, NULL, NULL);
  test_providers_cleanup(&providers);
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers = {0};
  TEST_KEY pure = {0}, hybrid = {0};
  unsigned int groups = 0;
  int running = -1;
  int ok = 0;

  if (argc != 2) {
    fprintf(stderr, "usage: %s /path/to/kaiburr.so\n", argv[0]);
    return 2;
  }
  TEST_CHECK(test_providers_init(&providers, argv[1]));
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 1);
  TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
             && running == 1);
  TEST_CHECK(OSSL_PROVIDER_get_capabilities(providers.kaiburr_provider,
             "TLS-GROUP", count_capability, &groups) == 1 && groups == 6);
  puts("Runtime pure and hybrid KAT self-tests passed");
  TEST_CHECK(prepare_key(providers.libctx, "Kaiburr-1792", &pure));
  TEST_CHECK(prepare_key(providers.libctx, "Kaiburr1792X25519Draft01", &hybrid));

  OSSL_SELF_TEST_set_callback(providers.libctx, corrupt_kat, NULL);
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  OSSL_SELF_TEST_set_callback(providers.libctx, NULL, NULL);
  TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
             && running == 0);
  ERR_clear_error();
  TEST_CHECK(generation_fails(providers.libctx, "Kaiburr-1792"));
  ERR_clear_error();
  TEST_CHECK(generation_fails(providers.libctx, "Kaiburr1792X25519Draft01"));
  ERR_clear_error();
  TEST_CHECK(check_latched_key(&pure));
  TEST_CHECK(check_latched_key(&hybrid));
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 0);
  ERR_clear_error();
  groups = 0;
  TEST_CHECK(OSSL_PROVIDER_get_capabilities(providers.kaiburr_provider,
             "TLS-GROUP", count_capability, &groups) == 1 && groups == 0);
  TEST_CHECK(unadvertised(providers.kaiburr_provider, OSSL_OP_KEYMGMT));
  TEST_CHECK(unadvertised(providers.kaiburr_provider, OSSL_OP_KEM));
  TEST_CHECK(run_handshake(providers.libctx, "x25519", NID_X25519));
  puts("Corrupted KAT disabled only Kaiburr; default-provider TLS still works");

  test_key_clear(&hybrid);
  test_key_clear(&pure);
  test_providers_cleanup(&providers);
  TEST_CHECK(test_providers_init(&providers, argv[1]));
  TEST_CHECK(OSSL_PROVIDER_self_test(providers.kaiburr_provider) == 1);
  TEST_CHECK(provider_status(providers.kaiburr_provider, &running)
             && running == 1);
  TEST_CHECK(test_concurrent_latch(argv[1]));
  TEST_CHECK(test_each_kat(argv[1]));
  puts("Corrupting any output of any KAT disabled the provider");
  TEST_CHECK(test_unavailable_environment(argv[1]));
  puts("An incomplete self-test disabled its instance even after X25519 became available");
  ok = 1;

err:
  test_key_clear(&hybrid);
  test_key_clear(&pure);
  if (providers.libctx != NULL)
    OSSL_SELF_TEST_set_callback(providers.libctx, NULL, NULL);
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
