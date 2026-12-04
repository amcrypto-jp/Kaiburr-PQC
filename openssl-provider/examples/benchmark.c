/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

static const char *algorithms[] = {
  "Kaiburr-1792", "Kaiburr-4608", "Kaiburr-6144",
  "Kaiburr1792X25519Draft01", "Kaiburr4608X25519Draft01",
  "Kaiburr6144X25519Draft01"
};

static double seconds_now(void)
{
  struct timespec ts;

  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    perror("clock_gettime");
    exit(2);
  }
  return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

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

static int encapsulate(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                       unsigned char *ct, size_t *ctlen,
                       unsigned char *ss, size_t *sslen)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key,
                                                  "provider=kaiburr");
  int ok = 0;

  if (ctx == NULL)
    goto end;
  if (EVP_PKEY_encapsulate_init(ctx, NULL) <= 0
      || EVP_PKEY_encapsulate(ctx, NULL, ctlen, NULL, sslen) <= 0
      || EVP_PKEY_encapsulate(ctx, ct, ctlen, ss, sslen) <= 0)
    goto end;
  ok = 1;

end:
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int decapsulate(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                       const unsigned char *ct, size_t ctlen,
                       unsigned char *ss, size_t *sslen)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key,
                                                  "provider=kaiburr");
  int ok = 0;

  if (ctx == NULL)
    goto end;
  if (EVP_PKEY_decapsulate_init(ctx, NULL) <= 0
      || EVP_PKEY_decapsulate(ctx, NULL, sslen, ct, ctlen) <= 0
      || EVP_PKEY_decapsulate(ctx, ss, sslen, ct, ctlen) <= 0)
    goto end;
  ok = 1;

end:
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int benchmark(OSSL_LIB_CTX *libctx, const char *name, int iterations)
{
  EVP_PKEY *key = NULL, *tmp = NULL;
  unsigned char *ct = NULL;
  unsigned char ss[64], check[64];
  size_t ctlen = 0, sslen = sizeof(ss), checklen = sizeof(check);
  size_t pklen = 0, sklen = 0;
  double start, keygen_time, encap_time, decap_time;
  int i, ok = 0;

  key = generate(libctx, name);
  if (key == NULL)
    goto end;
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                      NULL, 0, &pklen) != 1
      || EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                         NULL, 0, &sklen) != 1)
    goto end;

  /* Warm up all operations and establish a valid ciphertext. */
  if (!encapsulate(libctx, key, NULL, &ctlen, ss, &sslen))
    goto end;
  ct = OPENSSL_malloc(ctlen);
  if (ct == NULL || !encapsulate(libctx, key, ct, &ctlen, ss, &sslen)
      || !decapsulate(libctx, key, ct, ctlen, check, &checklen)
      || checklen != sslen || memcmp(ss, check, sslen) != 0)
    goto end;

  start = seconds_now();
  for (i = 0; i < iterations; i++) {
    tmp = generate(libctx, name);
    if (tmp == NULL)
      goto end;
    EVP_PKEY_free(tmp);
    tmp = NULL;
  }
  keygen_time = seconds_now() - start;

  start = seconds_now();
  for (i = 0; i < iterations; i++) {
    size_t out_ct = ctlen, out_ss = sizeof(ss);

    if (!encapsulate(libctx, key, ct, &out_ct, ss, &out_ss))
      goto end;
  }
  encap_time = seconds_now() - start;

  start = seconds_now();
  for (i = 0; i < iterations; i++) {
    checklen = sizeof(check);
    if (!decapsulate(libctx, key, ct, ctlen, check, &checklen)
        || checklen != sslen)
      goto end;
  }
  decap_time = seconds_now() - start;

  printf("%s,%d,%.3f,%.3f,%.3f,%zu,%zu,%zu,%zu\n",
         name, iterations,
         keygen_time * 1000000.0 / iterations,
         encap_time * 1000000.0 / iterations,
         decap_time * 1000000.0 / iterations,
         pklen, sklen, ctlen, sslen);
  ok = 1;

end:
  if (!ok)
    ERR_print_errors_fp(stderr);
  EVP_PKEY_free(key);
  EVP_PKEY_free(tmp);
  OPENSSL_clear_free(ct, ctlen);
  OPENSSL_cleanse(ss, sizeof(ss));
  OPENSSL_cleanse(check, sizeof(check));
  return ok;
}

int main(int argc, char **argv)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0), OSSL_PARAM_END
  };
  OSSL_LIB_CTX *libctx = NULL;
  OSSL_PROVIDER *default_provider = NULL, *kaiburr = NULL;
  const char *directory, *algorithm;
  long iterations;
  size_t i;
  int found = 0, ok = 0;

  if (argc < 2 || argc > 4) {
    fprintf(stderr, "usage: %s PROVIDER_DIRECTORY [ALGORITHM|all] [ITERATIONS]\n",
            argv[0]);
    return 2;
  }
  directory = argv[1];
  algorithm = argc >= 3 ? argv[2] : "all";
  iterations = argc >= 4 ? strtol(argv[3], NULL, 10) : 100;
  if (iterations <= 0 || iterations > 1000000) {
    fprintf(stderr, "ITERATIONS must be between 1 and 1000000\n");
    return 2;
  }

  libctx = OSSL_LIB_CTX_new();
  if (libctx == NULL
      || !OSSL_PROVIDER_set_default_search_path(libctx, directory))
    goto end;
  default_provider = OSSL_PROVIDER_load(libctx, "default");
  kaiburr = OSSL_PROVIDER_load_ex(libctx, "kaiburr", config);
  if (default_provider == NULL || kaiburr == NULL)
    goto end;

  puts("algorithm,iterations,keygen_avg_us,encap_avg_us,decap_avg_us,pk_bytes,sk_bytes,ct_bytes,ss_bytes");
  for (i = 0; i < sizeof(algorithms)/sizeof(algorithms[0]); i++) {
    if (strcmp(algorithm, "all") != 0 && strcmp(algorithm, algorithms[i]) != 0)
      continue;
    found = 1;
    if (!benchmark(libctx, algorithms[i], (int)iterations))
      goto end;
  }
  if (!found) {
    fprintf(stderr, "unknown algorithm: %s\n", algorithm);
    goto end;
  }
  ok = 1;

end:
  if (!ok)
    ERR_print_errors_fp(stderr);
  OSSL_PROVIDER_unload(kaiburr);
  OSSL_PROVIDER_unload(default_provider);
  OSSL_LIB_CTX_free(libctx);
  return ok ? 0 : 1;
}
