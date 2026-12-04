/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include "test_common.h"
#include "tls_common.h"

typedef struct {
  const char *group;
  const char *algorithm;
  unsigned int group_id;
  const char *provider_path;
  TEST_PROVIDERS *shared;
  int iterations;
  int ok;
} WORKER;

#define WORKER_CHECK(cond) do { if (!(cond)) goto end; } while (0)

static EVP_PKEY *generate(OSSL_LIB_CTX *libctx, const char *name)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, name,
                                                  "provider=kaiburr");
  EVP_PKEY *key = NULL;

  if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
      || EVP_PKEY_generate(ctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

static int kem_roundtrip(OSSL_LIB_CTX *libctx, const char *name)
{
  EVP_PKEY *key = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  unsigned char *ct = NULL;
  unsigned char ss1[64], ss2[64];
  size_t ctlen = 0, ss1len = 0, ss2len;
  int ok = 0;

  key = generate(libctx, name);
  WORKER_CHECK(key != NULL);
  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=kaiburr");
  WORKER_CHECK(ctx != NULL);
  WORKER_CHECK(EVP_PKEY_encapsulate_init(ctx, NULL) > 0
               && EVP_PKEY_encapsulate(ctx, NULL, &ctlen, NULL, &ss1len) > 0);
  ct = OPENSSL_malloc(ctlen);
  WORKER_CHECK(ct != NULL);
  WORKER_CHECK(EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss1, &ss1len) > 0);
  EVP_PKEY_CTX_free(ctx);
  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, "provider=kaiburr");
  WORKER_CHECK(ctx != NULL);
  ss2len = sizeof(ss2);
  WORKER_CHECK(EVP_PKEY_decapsulate_init(ctx, NULL) > 0
               && EVP_PKEY_decapsulate(ctx, ss2, &ss2len, ct, ctlen) > 0
               && ss1len == ss2len
               && CRYPTO_memcmp(ss1, ss2, ss1len) == 0);
  ok = 1;

end:
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(key);
  OPENSSL_free(ct);
  OPENSSL_cleanse(ss1, sizeof(ss1));
  OPENSSL_cleanse(ss2, sizeof(ss2));
  return ok;
}

static void *worker_main(void *arg)
{
  WORKER *worker = arg;
  TEST_PROVIDERS local;
  OSSL_LIB_CTX *libctx = NULL;
  int i;

  memset(&local, 0, sizeof(local));
  worker->ok = 0;
  if (worker->shared != NULL) {
    libctx = worker->shared->libctx;
  } else if (!test_providers_init(&local, worker->provider_path)) {
    return NULL;
  } else {
    libctx = local.libctx;
  }

  for (i = 0; i < worker->iterations; i++) {
    WORKER_CHECK(kem_roundtrip(libctx, worker->algorithm));
    WORKER_CHECK(run_handshake(libctx, worker->group, worker->group_id));
  }
  worker->ok = 1;

end:
  if (worker->shared == NULL)
    test_providers_cleanup(&local);
  return NULL;
}

int main(int argc, char **argv)
{
  static const WORKER templates[] = {
    { "Kaiburr1792", "Kaiburr-1792", 0xFEB0 },
    { "Kaiburr4608", "Kaiburr-4608", 0xFEB1 },
    { "Kaiburr6144", "Kaiburr-6144", 0xFEB2 },
    { "Kaiburr1792X25519Draft01", "Kaiburr1792X25519Draft01", 0xFEB3 },
    { "Kaiburr4608X25519Draft01", "Kaiburr4608X25519Draft01", 0xFEB4 },
    { "Kaiburr6144X25519Draft01", "Kaiburr6144X25519Draft01", 0xFEB5 }
  };
  TEST_PROVIDERS providers;
  WORKER workers[6];
  pthread_t threads[6];
  const char *env = getenv("KAIBURR_CONCURRENCY_ITERATIONS");
  int iterations = env != NULL ? atoi(env) : 4;
  size_t i, created;
  int phase, ok = 1;

  if (argc != 2) {
    fprintf(stderr, "usage: %s provider.so\n", argv[0]);
    return 2;
  }
  if (iterations <= 0)
    iterations = 1;
  if (!test_providers_init(&providers, argv[1]))
    return 1;

  /* Complete OpenSSL's first-use method/cache initialization sequentially. */
  for (i = 0; i < 6; i++) {
    if (!kem_roundtrip(providers.libctx, templates[i].algorithm)
        || !run_handshake(providers.libctx, templates[i].group,
                          templates[i].group_id)) {
      test_providers_cleanup(&providers);
      return 1;
    }
  }

  for (phase = 0; phase < 2; phase++) {
    created = 0;
    memset(workers, 0, sizeof(workers));
    for (i = 0; i < 6; i++) {
      workers[i] = templates[i];
      workers[i].provider_path = argv[1];
      workers[i].shared = phase == 0 ? &providers : NULL;
      workers[i].iterations = iterations;
      if (pthread_create(&threads[i], NULL, worker_main, &workers[i]) != 0) {
        ok = 0;
        break;
      }
      created++;
    }
    for (i = 0; i < created; i++) {
      pthread_join(threads[i], NULL);
      if (!workers[i].ok)
        ok = 0;
    }
    if (!ok)
      break;
    printf("Concurrent EVP/TLS phase %s passed (%d iterations per group)\n",
           phase == 0 ? "shared-libctx" : "independent-libctx", iterations);
  }

  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
