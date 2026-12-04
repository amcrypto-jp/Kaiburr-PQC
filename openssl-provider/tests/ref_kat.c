/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include "kem_api.h"
#ifdef KAIBURR_TEST_AVX2
#define KAT_IMPL "AVX2"
#define KAT_FUNCS(tag) kaiburr_avx2_##tag##_keypair_derand, \
  kaiburr_avx2_##tag##_enc_derand, kaiburr_avx2_##tag##_dec
#else
#define KAT_IMPL "scalar reference"
#define KAT_FUNCS(tag) kaiburr_ref_##tag##_keypair_derand, \
  kaiburr_ref_##tag##_enc_derand, kaiburr_ref_##tag##_dec
#endif
#include "test_common.h"

/* Workspace for the backend calls, misaligned on purpose: the backends must
 * align it themselves before their aligned vector loads and stores. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES + 1];
#define SCRATCH (scratch + 1)

typedef struct {
  const char *name;
  unsigned int k;
  size_t pklen, sklen, ctlen;
  const char *sha256;
  int (*keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, void *);
  int (*dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
} KAT;

/*
 * SHA-256(pk || sk || modified_ct || valid_ss || rejection_ss), using
 * keygen_coins[i] = 3*i+k and encap_coins[i] = 7*i+1, with ct[17] flipped.
 * Generated with the authors' kaiburr-c commit
 * 21c01b890c346301d7cfc4265274d361890626ce.
 */
static const KAT kats[] = {
  { "Kaiburr-1792", 7, 2720, 5472, 3072,
    "16261e2641d02bb85e6bd409be0d8dd591af3cdb97797b57452ca80cb8d92001",
    KAT_FUNCS(1792) },
  { "Kaiburr-4608", 18, 6944, 13920, 7296,
    "76176dbf72a80a5150e9a0cba50ddac4c224bb90dc205e150575c93f774bb159",
    KAT_FUNCS(4608) },
  { "Kaiburr-6144", 24, 9248, 18528, 9600,
    "0a6bc2669cff0ad9abc073d7d8ce5b7eb64c9ef267f9fe41b467ea9ff6cbd62c",
    KAT_FUNCS(6144) }
};

static unsigned char hex_nibble(char c)
{
  if (c >= '0' && c <= '9') return (unsigned char)(c - '0');
  if (c >= 'a' && c <= 'f') return (unsigned char)(c - 'a' + 10);
  return 0;
}

static int run_kat(const KAT *kat)
{
  unsigned char keycoins[64], enccoins[32];
  unsigned char *pk = NULL, *sk = NULL, *ct = NULL;
  unsigned char ss[32], dec_ss[32], reject_ss[32], digest[32], expected[32];
  unsigned int digest_len = 0;
  EVP_MD_CTX *mdctx = NULL;
  size_t i;
  int ok = 0;

  for (i = 0; i < sizeof(keycoins); i++)
    keycoins[i] = (unsigned char)(3*i + kat->k);
  for (i = 0; i < sizeof(enccoins); i++)
    enccoins[i] = (unsigned char)(7*i + 1);
  for (i = 0; i < sizeof(expected); i++)
    expected[i] = (unsigned char)((hex_nibble(kat->sha256[2*i]) << 4)
                                  | hex_nibble(kat->sha256[2*i+1]));

  pk = OPENSSL_malloc(kat->pklen);
  sk = OPENSSL_malloc(kat->sklen);
  ct = OPENSSL_malloc(kat->ctlen);
  mdctx = EVP_MD_CTX_new();
  TEST_CHECK(pk != NULL && sk != NULL && ct != NULL && mdctx != NULL);
  TEST_CHECK(kat->keypair(pk, sk, keycoins, SCRATCH) == 0
             && kat->enc(ct, ss, pk, enccoins, SCRATCH) == 0
             && kat->dec(dec_ss, ct, sk, SCRATCH) == 0
             && memcmp(ss, dec_ss, sizeof(ss)) == 0);
  ct[17] ^= 1;
  TEST_CHECK(kat->dec(reject_ss, ct, sk, SCRATCH) == 0);
  TEST_CHECK(EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) == 1
             && EVP_DigestUpdate(mdctx, pk, kat->pklen) == 1
             && EVP_DigestUpdate(mdctx, sk, kat->sklen) == 1
             && EVP_DigestUpdate(mdctx, ct, kat->ctlen) == 1
             && EVP_DigestUpdate(mdctx, ss, sizeof(ss)) == 1
             && EVP_DigestUpdate(mdctx, reject_ss, sizeof(reject_ss)) == 1
             && EVP_DigestFinal_ex(mdctx, digest, &digest_len) == 1);
  TEST_CHECK(digest_len == sizeof(digest)
             && memcmp(digest, expected, sizeof(digest)) == 0);
  ok = 1;

err:
  EVP_MD_CTX_free(mdctx);
  OPENSSL_free(pk);
  OPENSSL_clear_free(sk, kat->sklen);
  OPENSSL_free(ct);
  OPENSSL_cleanse(keycoins, sizeof(keycoins));
  OPENSSL_cleanse(enccoins, sizeof(enccoins));
  return ok;
}

int main(void)
{
  size_t i;

#ifdef KAIBURR_TEST_AVX2
  if (!kaiburr_cpu_has_avx2()) {
    puts("AVX2/BMI2/POPCNT unavailable; skipping direct AVX2 KAT");
    return 77;
  }
#endif
  for (i = 0; i < sizeof(kats)/sizeof(kats[0]); i++) {
    if (!run_kat(&kats[i]))
      return 1;
    printf("%s external known-answer digest passed (%s)\n",
           kats[i].name, KAT_IMPL);
  }
  return 0;
}
