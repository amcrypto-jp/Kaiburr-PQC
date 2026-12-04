/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <pthread.h>
#include <openssl/rand.h>
#include "evp_common.h"
#include "provider.h"

/* Hold a reference so the allocator cannot reuse a retired DRBG's address.
 * Observe the worker's state while both the worker and the child are live. */
static EVP_RAND_CTX *pin_private(OSSL_LIB_CTX *child)
{
  EVP_RAND_CTX *rng = RAND_get0_private(child);

  return rng != NULL && EVP_RAND_CTX_up_ref(rng) ? rng : NULL;
}

static int worker_operations(TEST_PROVIDERS *p)
{
  KAIBURR_PROV_CTX *instance = OSSL_PROVIDER_get0_provider_ctx(p->kaiburr_provider);
  OSSL_LIB_CTX *child = instance->libctx;
  EVP_RAND_CTX *before = NULL, *after = NULL;
  EVP_PKEY *key = NULL;
  unsigned char seed[MAX_SEED] = {0};
  int ok = 0;

  TEST_CHECK((before = pin_private(child)) != NULL);
  TEST_CHECK((key = alg_generate(p->libctx, &algs[0], NULL)) != NULL);
  TEST_CHECK((after = pin_private(child)) != NULL && before != after);
  EVP_RAND_CTX_free(before);
  before = after;
  after = NULL;
  EVP_PKEY_free(key);
  /* The seeded hybrid exercises a child-context X25519 fetch without a
   * Kaiburr RNG request. It must retire the worker's state independently. */
  key = alg_generate(p->libctx, &algs[3], seed);
  TEST_CHECK(key != NULL && (after = pin_private(child)) != NULL && before != after);
  EVP_PKEY_free(key);
  /* Finish through the normal API, retiring the final observation above. */
  key = alg_generate(p->libctx, &algs[0], NULL);
  TEST_CHECK(key != NULL);
  ok = 1;
err:
  EVP_PKEY_free(key);
  EVP_RAND_CTX_free(before);
  EVP_RAND_CTX_free(after);
  if (!ok)
    OPENSSL_thread_stop_ex(child);
  OPENSSL_thread_stop_ex(p->libctx);
  return ok;
}

static void *retire_instance(void *arg)
{
  test_providers_cleanup(arg);
  return NULL;
}

static void *worker_main(void *arg)
{
  pthread_t retire;

  /* The worker survives the actual destruction of the application context
   * and its provider. It performs no child cleanup after its last use. */
  if (!worker_operations(arg) || pthread_create(&retire, NULL, retire_instance, arg) != 0
      || pthread_join(retire, NULL) != 0)
    return NULL;
  return arg;
}

#ifndef OPENSSL_NO_DEPRECATED_3_0
static unsigned int legacy_requests;

static int refuse_legacy_bytes(unsigned char *out, int len)
{
  (void)out;
  (void)len;
  ++legacy_requests;
  return 0;
}
#endif

int main(int argc, char **argv)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0),
    OSSL_PARAM_utf8_string("drbg", "CTR-DRBG", 0),
    OSSL_PARAM_utf8_string("drbg-properties", "provider=default", 0),
    OSSL_PARAM_END
  };
  TEST_PROVIDERS providers = {0};
  pthread_t worker;
  void *result = NULL;
  int ok = 0;
#ifndef OPENSSL_NO_DEPRECATED_3_0
  static const RAND_METHOD refuse = { .bytes = refuse_legacy_bytes };
  const RAND_METHOD *original = NULL;
  int replaced = 0;
#endif

  TEST_CHECK(argc == 2 && test_providers_init_ex(&providers, argv[1], config));
  OPENSSL_thread_stop_ex(providers.libctx);
#ifndef OPENSSL_NO_DEPRECATED_3_0
  original = RAND_get_rand_method();
  TEST_CHECK(RAND_set_rand_method(&refuse) == 1);
  replaced = 1;
#endif
  TEST_CHECK(pthread_create(&worker, NULL, worker_main, &providers) == 0);
  TEST_CHECK(pthread_join(worker, &result) == 0 && result == &providers);
#ifndef OPENSSL_NO_DEPRECATED_3_0
  TEST_CHECK(legacy_requests == 0);
#endif
  ok = 1;
err:
#ifndef OPENSSL_NO_DEPRECATED_3_0
  if (replaced && RAND_set_rand_method(original) != 1)
    ok = 0;
#endif
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
