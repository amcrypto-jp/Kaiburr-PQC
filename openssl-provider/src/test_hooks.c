/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdio.h>
#include <stdlib.h>
#include "test_hooks.h"
#undef OPENSSL_malloc
#undef OPENSSL_zalloc
#undef OPENSSL_secure_malloc
#undef EVP_RAND_generate

static int should_fail_allocation(void)
{
  const char *value = getenv("KAIBURR_TEST_FAIL_ALLOC_AFTER");
  char next[32];
  char *end;
  long remaining;

  if (value == NULL)
    return 0;
  remaining = strtol(value, &end, 10);
  if (end == value || remaining <= 0)
    return 1;
  snprintf(next, sizeof(next), "%ld", remaining - 1);
  setenv("KAIBURR_TEST_FAIL_ALLOC_AFTER", next, 1);
  return 0;
}

void *kaiburr_test_malloc(size_t num, const char *file, int line)
{
  if (should_fail_allocation())
    return NULL;
  return CRYPTO_malloc(num, file, line);
}

void *kaiburr_test_secure_malloc(size_t num, const char *file, int line)
{
  if (should_fail_allocation())
    return NULL;
  return CRYPTO_secure_malloc(num, file, line);
}

void *kaiburr_test_zalloc(size_t num, const char *file, int line)
{
  if (should_fail_allocation())
    return NULL;
  return CRYPTO_zalloc(num, file, line);
}

/* Compiled only into the test provider, never into production kaiburr.so. */
int kaiburr_test_rand_generate(EVP_RAND_CTX *ctx, unsigned char *out, size_t len,
                               unsigned int strength, int prediction_resistance,
                               const unsigned char *addin, size_t addin_len)
{
  if (getenv("KAIBURR_TEST_FAIL_RAND") != NULL)
    return 0;
  /* Every secret the provider draws is at least 32 bytes at full strength. */
  if (len < 32 || strength < 256)
    return 0;
  return EVP_RAND_generate(ctx, out, len, strength, prediction_resistance, addin, addin_len);
}
