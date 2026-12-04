/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#define _POSIX_C_SOURCE 200809L
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/crypto.h>
#include "kem_api.h"
#ifdef KAIBURR_TEST_AVX2
#define TIMING_IMPL "AVX2"
#define TIMING_FUNCS(tag) kaiburr_avx2_##tag##_keypair_derand, \
  kaiburr_avx2_##tag##_enc_derand, kaiburr_avx2_##tag##_dec
#else
#define TIMING_IMPL "scalar reference"
#define TIMING_FUNCS(tag) kaiburr_ref_##tag##_keypair_derand, \
  kaiburr_ref_##tag##_enc_derand, kaiburr_ref_##tag##_dec
#endif

typedef struct {
  const char *name;
  unsigned int k;
  size_t pklen, sklen, ctlen;
  int iterations;
  int (*keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, void *);
  int (*dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
} VARIANT;

static const VARIANT variants[] = {
  { "Kaiburr-1792", 7, 2720, 5472, 3072, 2000,
    TIMING_FUNCS(1792) },
  { "Kaiburr-4608", 18, 6944, 13920, 7296, 1000,
    TIMING_FUNCS(4608) },
  { "Kaiburr-6144", 24, 9248, 18528, 9600, 500,
    TIMING_FUNCS(6144) }
};

static volatile unsigned char timing_sink;

/* Workspace for the backend calls. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES];
#define SCRATCH scratch

static uint64_t nanoseconds_now(void)
{
  struct timespec ts;

  if (clock_gettime(CLOCK_MONOTONIC_RAW, &ts) != 0) {
    perror("clock_gettime");
    exit(2);
  }
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int compare_i64(const void *a, const void *b)
{
  int64_t aa = *(const int64_t *)a, bb = *(const int64_t *)b;

  return aa < bb ? -1 : aa > bb ? 1 : 0;
}

static double paired_t(int64_t *differences, size_t n)
{
  /* Preserve each randomized valid/rejection pair while trimming outliers. */
  size_t trim = n / 1000, used = n - 2*trim, i;
  double mean = 0, variance = 0, se, t;

  qsort(differences, n, sizeof(*differences), compare_i64);
  for (i = trim; i < n - trim; i++)
    mean += (double)differences[i];
  mean /= (double)used;
  for (i = trim; i < n - trim; i++)
    variance += ((double)differences[i] - mean)
                * ((double)differences[i] - mean);
  variance /= (double)(used - 1);
  se = sqrt(variance/(double)used);
  printf("  paired delta: mean %.1f ns, standard error %.1f ns; ", mean, se);
  if (se == 0)
    return mean == 0 ? 0 : INFINITY;
  t = fabs(mean/se);
  return isfinite(t) ? t : INFINITY;
}

static int run_variant(const VARIANT *v, int scale)
{
  unsigned char seed[64], entropy[32];
  unsigned char *pk = NULL, *sk = NULL, *valid = NULL, *reject = NULL;
  unsigned char expected_ss[32], valid_ss[32], reject_ss[32];
  uint64_t *valid_times = NULL, *reject_times = NULL;
  int64_t *differences = NULL;
  uint64_t state = 0xD1B54A32D192ED03ULL, start;
  size_t i, n = (size_t)(v->iterations * scale);
  double t;
  int ok = 0;

  for (i = 0; i < sizeof(seed); i++)
    seed[i] = (unsigned char)(3*i + v->k);
  for (i = 0; i < sizeof(entropy); i++)
    entropy[i] = (unsigned char)(7*i + 1);
  pk = OPENSSL_malloc(v->pklen);
  sk = OPENSSL_malloc(v->sklen);
  valid = OPENSSL_malloc(v->ctlen);
  reject = OPENSSL_malloc(v->ctlen);
  valid_times = OPENSSL_malloc(n * sizeof(*valid_times));
  reject_times = OPENSSL_malloc(n * sizeof(*reject_times));
  differences = OPENSSL_malloc(n * sizeof(*differences));
  if (pk == NULL || sk == NULL || valid == NULL || reject == NULL
      || valid_times == NULL || reject_times == NULL || differences == NULL)
    goto end;
  if (v->keypair(pk, sk, seed, SCRATCH) != 0
      || v->enc(valid, expected_ss, pk, entropy, SCRATCH) != 0)
    goto end;
  memcpy(reject, valid, v->ctlen);
  reject[17] ^= 1;

  for (i = 0; i < 32; i++) {
    if (v->dec(valid_ss, valid, sk, SCRATCH) != 0
        || v->dec(reject_ss, reject, sk, SCRATCH) != 0)
      goto end;
  }
  for (i = 0; i < n; i++) {
    state ^= state << 7;
    state ^= state >> 9;
    if ((state & 1) != 0) {
      start = nanoseconds_now();
      if (v->dec(valid_ss, valid, sk, SCRATCH) != 0) goto end;
      valid_times[i] = nanoseconds_now() - start;
      start = nanoseconds_now();
      if (v->dec(reject_ss, reject, sk, SCRATCH) != 0) goto end;
      reject_times[i] = nanoseconds_now() - start;
    } else {
      start = nanoseconds_now();
      if (v->dec(reject_ss, reject, sk, SCRATCH) != 0) goto end;
      reject_times[i] = nanoseconds_now() - start;
      start = nanoseconds_now();
      if (v->dec(valid_ss, valid, sk, SCRATCH) != 0) goto end;
      valid_times[i] = nanoseconds_now() - start;
    }
    timing_sink ^= valid_ss[0] ^ reject_ss[0];
  }
  if (CRYPTO_memcmp(valid_ss, expected_ss, sizeof(valid_ss)) != 0
      || CRYPTO_memcmp(valid_ss, reject_ss, sizeof(valid_ss)) == 0)
    goto end;
  for (i = 0; i < n; i++)
    differences[i] = (int64_t)valid_times[i] - (int64_t)reject_times[i];
  t = paired_t(differences, n);
  printf("%s [%s]: |t| = %.3f (%zu samples/class)\n",
         v->name, TIMING_IMPL, t, n);
  if (t >= 4.5) {
    fprintf(stderr, "%s: timing difference exceeds the dudect-style 4.5 threshold\n",
            v->name);
    goto end;
  }
  ok = 1;

end:
  OPENSSL_free(pk);
  OPENSSL_clear_free(sk, v->sklen);
  OPENSSL_free(valid);
  OPENSSL_free(reject);
  OPENSSL_free(valid_times);
  OPENSSL_free(reject_times);
  OPENSSL_free(differences);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(entropy, sizeof(entropy));
  OPENSSL_cleanse(expected_ss, sizeof(expected_ss));
  OPENSSL_cleanse(valid_ss, sizeof(valid_ss));
  OPENSSL_cleanse(reject_ss, sizeof(reject_ss));
  return ok;
}

int main(int argc, char **argv)
{
  const char *env = getenv("KAIBURR_TIMING_SCALE");
  int scale = env != NULL ? atoi(env) : 1;
  size_t i;

  if (argc != 1 || scale <= 0) {
    fprintf(stderr, "usage: %s [no arguments; KAIBURR_TIMING_SCALE=N]\n", argv[0]);
    return 2;
  }
#ifdef KAIBURR_TEST_AVX2
  if (!kaiburr_cpu_has_avx2()) {
    puts("AVX2/BMI2/POPCNT unavailable; skipping AVX2 timing test");
    return 77;
  }
#endif
  for (i = 0; i < sizeof(variants)/sizeof(variants[0]); i++)
    if (!run_variant(&variants[i], scale))
      return 1;
  return 0;
}
