/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#ifndef KAIBURR_TEST_HOOKS_H
#define KAIBURR_TEST_HOOKS_H

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#ifdef KAIBURR_TEST_HOOKS
void *kaiburr_test_malloc(size_t num, const char *file, int line);
void *kaiburr_test_secure_malloc(size_t num, const char *file, int line);
void *kaiburr_test_zalloc(size_t num, const char *file, int line);
int kaiburr_test_rand_generate(EVP_RAND_CTX *ctx, unsigned char *out, size_t len,
                               unsigned int strength, int prediction_resistance,
                               const unsigned char *addin, size_t addin_len);

#undef OPENSSL_malloc
#undef OPENSSL_zalloc
#undef OPENSSL_secure_malloc
#define OPENSSL_malloc(num) kaiburr_test_malloc(num, __FILE__, __LINE__)
#define OPENSSL_secure_malloc(num) kaiburr_test_secure_malloc(num, __FILE__, __LINE__)
#define OPENSSL_zalloc(num) kaiburr_test_zalloc(num, __FILE__, __LINE__)
#define EVP_RAND_generate kaiburr_test_rand_generate
#endif

#endif
