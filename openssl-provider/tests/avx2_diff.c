/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include "kem_api.h"
#include "avx2/fips202.h"
#include "avx2/fips202x4.h"
#include "test_common.h"

/* Workspace for the backend calls, misaligned on purpose: the backends must
 * align it themselves before their aligned vector loads and stores. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES + 1];
#define SCRATCH (scratch + 1)

typedef struct {
  const char *name;
  unsigned int k;
  size_t pklen, sklen, ctlen;
  int (*ref_keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*ref_enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *,
                 void *);
  int (*ref_dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
  int (*avx_keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*avx_enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *,
                 void *);
  int (*avx_dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
} VARIANT;

static const VARIANT variants[] = {
  { "Kaiburr-1792", 7, 2720, 5472, 3072,
    kaiburr_ref_1792_keypair_derand, kaiburr_ref_1792_enc_derand,
    kaiburr_ref_1792_dec, kaiburr_avx2_1792_keypair_derand,
    kaiburr_avx2_1792_enc_derand, kaiburr_avx2_1792_dec },
  { "Kaiburr-4608", 18, 6944, 13920, 7296,
    kaiburr_ref_4608_keypair_derand, kaiburr_ref_4608_enc_derand,
    kaiburr_ref_4608_dec, kaiburr_avx2_4608_keypair_derand,
    kaiburr_avx2_4608_enc_derand, kaiburr_avx2_4608_dec },
  { "Kaiburr-6144", 24, 9248, 18528, 9600,
    kaiburr_ref_6144_keypair_derand, kaiburr_ref_6144_enc_derand,
    kaiburr_ref_6144_dec, kaiburr_avx2_6144_keypair_derand,
    kaiburr_avx2_6144_enc_derand, kaiburr_avx2_6144_dec }
};

static int run_diff(const VARIANT *v)
{
  unsigned char seed[64], entropy[32];
  unsigned char *rpk = NULL, *rsk = NULL, *rct = NULL;
  unsigned char *apk = NULL, *ask = NULL, *act = NULL;
  unsigned char rss[32], rej_r[32], rej_a[32];
  size_t i, j;
  int ok = 0;

  rpk = OPENSSL_malloc(v->pklen);
  rsk = OPENSSL_malloc(v->sklen);
  rct = OPENSSL_malloc(v->ctlen);
  apk = OPENSSL_malloc(v->pklen);
  ask = OPENSSL_malloc(v->sklen);
  act = OPENSSL_malloc(v->ctlen);
  TEST_CHECK(rpk != NULL && rsk != NULL && rct != NULL
             && apk != NULL && ask != NULL && act != NULL);

  for (j = 0; j < 24; j++) {
    for (i = 0; i < sizeof(seed); i++)
      seed[i] = (unsigned char)(3*i + v->k + 17*j);
    for (i = 0; i < sizeof(entropy); i++)
      entropy[i] = (unsigned char)(7*i + 1 + 31*j);
    TEST_CHECK(v->ref_keypair(rpk, rsk, seed, SCRATCH) == 0
               && v->avx_keypair(apk, ask, seed, SCRATCH) == 0
               && memcmp(rpk, apk, v->pklen) == 0
               && memcmp(rsk, ask, v->sklen) == 0);
    TEST_CHECK(v->ref_enc(rct, rss, rpk, entropy, SCRATCH) == 0
               && v->avx_enc(act, rej_a, apk, entropy, SCRATCH) == 0
               && memcmp(rct, act, v->ctlen) == 0
               && memcmp(rss, rej_a, sizeof(rss)) == 0);
    rct[17] ^= 1;
    act[17] ^= 1;
    TEST_CHECK(v->ref_dec(rej_r, rct, rsk, SCRATCH) == 0
               && v->avx_dec(rej_a, act, ask, SCRATCH) == 0
               && memcmp(rej_r, rej_a, sizeof(rej_r)) == 0);
  }
  ok = 1;

err:
  OPENSSL_free(rpk);
  OPENSSL_clear_free(rsk, v->sklen);
  OPENSSL_free(rct);
  OPENSSL_free(apk);
  OPENSSL_clear_free(ask, v->sklen);
  OPENSSL_free(act);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(entropy, sizeof(entropy));
  OPENSSL_cleanse(rss, sizeof(rss));
  OPENSSL_cleanse(rej_r, sizeof(rej_r));
  OPENSSL_cleanse(rej_a, sizeof(rej_a));
  return ok;
}

static int test_xof(void)
{
  static const size_t input_lengths[] = {0, 1, 7, 8, 31, 32, 33, 34, 63};
  static const size_t output_lengths[] = {1, 31, 32, 135, 136, 167, 168, 199};
  unsigned char input[4][64], expected[199], out0[199], out1[199], out2[199], out3[199];
  size_t i, j, lane;

  for (i = 0; i < sizeof(input_lengths)/sizeof(input_lengths[0]); i++) {
    size_t len = input_lengths[i];

    for (j = 0; j < len; j++) {
      input[0][j] = (unsigned char)(3*j + 1);
      input[1][j] = (unsigned char)(5*j + 2);
      input[2][j] = (unsigned char)(7*j + 3);
      input[3][j] = (unsigned char)(11*j + 4);
    }
    for (j = 0; j < sizeof(output_lengths)/sizeof(output_lengths[0]); j++) {
      size_t outlen = output_lengths[j];

      shake128(expected, outlen, input[0], len);
      shake128x4(out0, out1, out2, out3, outlen,
                 input[0], input[0], input[0], input[0], len);
      if (memcmp(expected, out0, outlen) != 0) {
        fprintf(stderr, "SHAKE128 same-input mismatch: inlen=%zu outlen=%zu\n", len, outlen);
        return 0;
      }
      for (lane = 0; lane < 4; lane++) {
        unsigned char *outs[4] = { out0, out1, out2, out3 };

        shake128x4(out0, out1, out2, out3, outlen,
                   input[0], input[1], input[2], input[3], len);
        shake128(expected, outlen, input[lane], len);
        if (memcmp(expected, outs[lane], outlen) != 0) {
          fprintf(stderr, "SHAKE128 lane-%zu mismatch: inlen=%zu outlen=%zu "
                  "expected=%02x got=%02x\n",
                  lane, len, outlen, expected[0], outs[lane][0]);
          return 0;
        }
      }
      for (lane = 0; lane < 4; lane++) {
        unsigned char *outs[4] = { out0, out1, out2, out3 };

        shake256x4(out0, out1, out2, out3, outlen,
                   input[0], input[1], input[2], input[3], len);
        shake256(expected, outlen, input[lane], len);
        if (memcmp(expected, outs[lane], outlen) != 0) {
          fprintf(stderr, "SHAKE256 lane-%zu mismatch: inlen=%zu outlen=%zu "
                  "expected=%02x got=%02x\n",
                  lane, len, outlen, expected[0], outs[lane][0]);
          return 0;
        }
      }
    }
  }
  for (lane = 0; lane < 4; lane++)
    OPENSSL_cleanse(input[lane], sizeof(input[lane]));
  OPENSSL_cleanse(expected, sizeof(expected));
  OPENSSL_cleanse(out0, sizeof(out0));
  OPENSSL_cleanse(out1, sizeof(out1));
  OPENSSL_cleanse(out2, sizeof(out2));
  OPENSSL_cleanse(out3, sizeof(out3));
  return 1;
}

int main(void)
{
  size_t i;

  if (!kaiburr_cpu_has_avx2()) {
    puts("AVX2/BMI2/POPCNT unavailable; skipping differential tests");
    return 77;
  }
  for (i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
    if (!run_diff(&variants[i]))
      return 1;
    printf("%s: 24 scalar/AVX2 differential cases passed\n", variants[i].name);
  }
  if (!test_xof())
    return 1;
  puts("Four-way SHAKE short-input tests passed");
  return 0;
}
