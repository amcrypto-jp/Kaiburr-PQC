/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/* Algorithm table and EVP helpers shared by the provider tests. */
#ifndef KAIBURR_EVP_COMMON_H
#define KAIBURR_EVP_COMMON_H

#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "test_common.h"

#define MAX_PUB 9280
#define MAX_PRIV 18560
#define MAX_CT 9632
#define MAX_SS 64
#define MAX_SEED 96

typedef struct {
  const char *name;
  int hybrid;
  unsigned int k;
  size_t publen, privlen, ctlen, sslen, seedlen, ikmelen;
  /* Lengths of the Kaiburr component, which always comes first. */
  size_t kpublen, kprivlen, kctlen;
  const char *group;
  unsigned int group_id;
} ALG;

static const ALG algs[] = {
  { "Kaiburr-1792", 0, 7, 2720, 5472, 3072, 32, 64, 32,
    2720, 5472, 3072, "Kaiburr1792", 0xFEB0 },
  { "Kaiburr-4608", 0, 18, 6944, 13920, 7296, 32, 64, 32,
    6944, 13920, 7296, "Kaiburr4608", 0xFEB1 },
  { "Kaiburr-6144", 0, 24, 9248, 18528, 9600, 32, 64, 32,
    9248, 18528, 9600, "Kaiburr6144", 0xFEB2 },
  { "Kaiburr1792X25519Draft01", 1, 7, 2752, 5504, 3104, 64, 96, 64,
    2720, 5472, 3072, "Kaiburr1792X25519Draft01", 0xFEB3 },
  { "Kaiburr4608X25519Draft01", 1, 18, 6976, 13952, 7328, 64, 96, 64,
    6944, 13920, 7296, "Kaiburr4608X25519Draft01", 0xFEB4 },
  { "Kaiburr6144X25519Draft01", 1, 24, 9280, 18560, 9632, 64, 96, 64,
    9248, 18528, 9600, "Kaiburr6144X25519Draft01", 0xFEB5 }
};
#define ALG_COUNT (sizeof(algs)/sizeof(algs[0]))

static inline EVP_PKEY *alg_import(OSSL_LIB_CTX *libctx, const ALG *alg,
                                   int selection, const unsigned char *seed,
                                   const unsigned char *priv,
                                   const unsigned char *pub)
{
  return kem_import(libctx, alg->name, selection, seed, alg->seedlen,
                    priv, alg->privlen, pub, alg->publen);
}

static inline EVP_PKEY *alg_generate(OSSL_LIB_CTX *libctx, const ALG *alg,
                                     const unsigned char *seed)
{
  return kem_generate(libctx, alg->name, seed, alg->seedlen);
}

/* An empty key, as libssl creates for a peer's key share. */
static inline EVP_PKEY *alg_empty(OSSL_LIB_CTX *libctx, const ALG *alg)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, alg->name, PROPQ);
  EVP_PKEY *key = NULL;

  if (ctx == NULL || EVP_PKEY_paramgen_init(ctx) <= 0
      || EVP_PKEY_generate(ctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return key;
}

static inline int alg_get(const EVP_PKEY *key, const char *name,
                          unsigned char *out, size_t len)
{
  size_t outlen = 0;

  return EVP_PKEY_get_octet_string_param(key, name, out, len, &outlen) == 1
         && outlen == len;
}

/*
 * Encapsulate to key in libctx, with one-shot randomness if ikme is given. If
 * provider is not NULL, the operation must run in exactly that provider.
 */
static inline int alg_encap(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                            const ALG *alg, const unsigned char *ikme,
                            unsigned char *ct, unsigned char *ss,
                            const OSSL_PROVIDER *provider)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  size_t ctlen = alg->ctlen, sslen = alg->sslen;
  OSSL_PARAM params[2];
  int ret;

  params[0] = OSSL_PARAM_construct_octet_string(
      OSSL_KEM_PARAM_IKME, (void *)ikme, alg->ikmelen);
  params[1] = OSSL_PARAM_construct_end();
  ret = ctx != NULL
        && EVP_PKEY_encapsulate_init(ctx, ikme != NULL ? params : NULL) > 0
        && (provider == NULL || EVP_PKEY_CTX_get0_provider(ctx) == provider)
        && EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen) > 0
        && ctlen == alg->ctlen && sslen == alg->sslen;
  EVP_PKEY_CTX_free(ctx);
  return ret;
}

static inline int alg_decap(OSSL_LIB_CTX *libctx, EVP_PKEY *key,
                            const ALG *alg, const unsigned char *ct,
                            unsigned char *ss, const OSSL_PROVIDER *provider)
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  size_t sslen = alg->sslen;
  int ret = ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0
            && (provider == NULL || EVP_PKEY_CTX_get0_provider(ctx) == provider)
            && EVP_PKEY_decapsulate(ctx, ss, &sslen, ct, alg->ctlen) > 0
            && sslen == alg->sslen;

  EVP_PKEY_CTX_free(ctx);
  return ret;
}

/* Implicit rejection by definition: J(z || c) = SHAKE256(z || c, 32). */
static inline int alg_rejection(OSSL_LIB_CTX *libctx, const ALG *alg,
                                const unsigned char *priv,
                                const unsigned char *ct, unsigned char out[32])
{
  EVP_MD *md = EVP_MD_fetch(libctx, "SHAKE256", NULL);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int ret = md != NULL && ctx != NULL
            && EVP_DigestInit_ex2(ctx, md, NULL) == 1
            && EVP_DigestUpdate(ctx, priv + alg->kprivlen - 32, 32) == 1
            && EVP_DigestUpdate(ctx, ct, alg->kctlen) == 1
            && EVP_DigestFinalXOF(ctx, out, 32) == 1;

  EVP_MD_CTX_free(ctx);
  EVP_MD_free(md);
  return ret;
}

/* Overwrite the first 12-bit coefficient with q, the smallest invalid value. */
static inline void make_noncanonical(unsigned char *encoding)
{
  encoding[0] = 3329 & 0xFF;
  encoding[1] = (unsigned char)((encoding[1] & 0xF0) | (3329 >> 8));
}

#endif
