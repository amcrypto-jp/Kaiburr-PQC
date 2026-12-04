/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Externally visible behavior of every algorithm, checked against definitions
 * rather than against this implementation. Run on both the normal and the
 * forced-scalar provider.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/prov_ssl.h>
#include "evp_common.h"

typedef struct {
  OSSL_LIB_CTX *libctx;
  const ALG *alg;
  unsigned char seed[MAX_SEED];
  unsigned char pub[MAX_PUB], priv[MAX_PRIV];
  unsigned char ct[MAX_CT], ss[MAX_SS];
  EVP_PKEY *key;
} FIXTURE;

static int fixture_init(FIXTURE *f, OSSL_LIB_CTX *libctx, const ALG *alg)
{
  size_t i;

  memset(f, 0, sizeof(*f));
  f->libctx = libctx;
  f->alg = alg;
  for (i = 0; i < sizeof(f->seed); i++)
    f->seed[i] = (unsigned char)(5*i + alg->k);
  TEST_CHECK((f->key = alg_generate(libctx, alg, f->seed)) != NULL);
  TEST_CHECK(alg_get(f->key, OSSL_PKEY_PARAM_PUB_KEY, f->pub, alg->publen)
             && alg_get(f->key, OSSL_PKEY_PARAM_PRIV_KEY, f->priv, alg->privlen));
  TEST_CHECK(alg_encap(libctx, f->key, alg, NULL, f->ct, f->ss, NULL));
  return 1;

err:
  return 0;
}

/* The re-encryption check must cover every byte of the ciphertext. */
static int test_rejection(FIXTURE *f)
{
  const ALG *alg = f->alg;
  const size_t u_len = 384 * (size_t)alg->k;
  const size_t positions[] = {
    0, 1, 17, 31, 32, 33, 63, 64, 383, 384, u_len/2, u_len - 1,
    u_len, u_len + 1, u_len + 191, alg->kctlen - 2, alg->kctlen - 1
  };
  unsigned char ct[MAX_CT], ss[MAX_SS], expected[32];
  size_t i, j;

  for (i = 0; i < sizeof(positions)/sizeof(positions[0]); i++) {
    for (j = 0; j < 8; j += 7) {
      memcpy(ct, f->ct, alg->ctlen);
      ct[positions[i]] ^= (unsigned char)(1 << j);
      TEST_CHECK(alg_rejection(f->libctx, alg, f->priv, ct, expected));
      TEST_CHECK(alg_decap(f->libctx, f->key, alg, ct, ss, NULL)
                 && memcmp(ss, expected, 32) == 0
                 && memcmp(ss, f->ss, 32) != 0);
      /* The X25519 half is unaffected by a modified Kaiburr ciphertext. */
      TEST_CHECK(!alg->hybrid || memcmp(ss + 32, f->ss + 32, 32) == 0);
    }
  }
  return 1;

err:
  return 0;
}

/* c + q encodes the same polynomial, but is a different ciphertext. */
static int test_noncanonical_ciphertext(FIXTURE *f)
{
  const ALG *alg = f->alg;
  unsigned char ct[MAX_CT], ss[MAX_SS], expected[32];
  size_t i, tested = 0;

  for (i = 0; i + 2 < alg->kctlen && tested < 16; i += 3) {
    unsigned int value = (f->ct[i] | ((unsigned int)f->ct[i+1] << 8)) & 0xFFF;

    if (value + 3329 > 0xFFF)
      continue;
    value += 3329;
    memcpy(ct, f->ct, alg->ctlen);
    ct[i] = (unsigned char)value;
    ct[i+1] = (unsigned char)((ct[i+1] & 0xF0) | (value >> 8));
    TEST_CHECK(alg_rejection(f->libctx, alg, f->priv, ct, expected)
               && alg_decap(f->libctx, f->key, alg, ct, ss, NULL)
               && memcmp(ss, expected, 32) == 0);
    tested++;
  }
  TEST_CHECK(tested > 0);

  /* Extreme encodings must be handled like any other ciphertext. */
  for (i = 0; i < 2; i++) {
    memcpy(ct, f->ct, alg->ctlen);
    memset(ct, i == 0 ? 0x00 : 0xFF, alg->kctlen);
    TEST_CHECK(alg_rejection(f->libctx, alg, f->priv, ct, expected)
               && alg_decap(f->libctx, f->key, alg, ct, ss, NULL)
               && memcmp(ss, expected, 32) == 0);
  }
  return 1;

err:
  return 0;
}

/* Each component of each random value must differ between two calls. */
static int test_randomness(FIXTURE *f)
{
  const ALG *alg = f->alg;
  unsigned char ct[MAX_CT], ss[MAX_SS], dec[MAX_SS];
  unsigned char pub1[MAX_PUB], pub2[MAX_PUB];
  size_t seedlen;
  EVP_PKEY *key1 = NULL, *key2 = NULL;
  int ok = 0;

  TEST_CHECK(alg_encap(f->libctx, f->key, alg, NULL, ct, ss, NULL));
  TEST_CHECK(memcmp(ct, f->ct, 384) != 0
             && memcmp(ct + alg->kctlen - 384, f->ct + alg->kctlen - 384, 384) != 0
             && memcmp(ss, f->ss, 32) != 0);
  TEST_CHECK(!alg->hybrid
             || (memcmp(ct + alg->kctlen, f->ct + alg->kctlen, 32) != 0
                 && memcmp(ss + 32, f->ss + 32, 32) != 0));
  TEST_CHECK(alg_decap(f->libctx, f->key, alg, ct, dec, NULL)
             && memcmp(ss, dec, alg->sslen) == 0);

  key1 = alg_generate(f->libctx, alg, NULL);
  key2 = alg_generate(f->libctx, alg, NULL);
  TEST_CHECK(key1 != NULL && key2 != NULL && EVP_PKEY_eq(key1, key2) == 0
             && alg_get(key1, OSSL_PKEY_PARAM_PUB_KEY, pub1, alg->publen)
             && alg_get(key2, OSSL_PKEY_PARAM_PUB_KEY, pub2, alg->publen));
  if (alg->hybrid) {
    TEST_CHECK(!EVP_PKEY_get_octet_string_param(key1, OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                NULL, 0, &seedlen));
    ERR_clear_error();
  }
  TEST_CHECK(memcmp(pub1, pub2, 384) != 0                     /* t_hat */
             && memcmp(pub1 + alg->kpublen - 32,
                       pub2 + alg->kpublen - 32, 32) != 0     /* rho */
             && (!alg->hybrid || memcmp(pub1 + alg->kpublen,
                                        pub2 + alg->kpublen, 32) != 0));
  ok = 1;

err:
  EVP_PKEY_free(key1);
  EVP_PKEY_free(key2);
  return ok;
}

/* Deterministic inputs must be used exactly once, then be forgotten. */
static int test_one_shot_inputs(FIXTURE *f)
{
  const ALG *alg = f->alg;
  unsigned char ikme[64], ct1[MAX_CT], ct2[MAX_CT], ss1[MAX_SS], ss2[MAX_SS];
  size_t ctlen = alg->ctlen, sslen = alg->sslen, i;
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *key1 = NULL, *key2 = NULL;
  OSSL_PARAM params[2];
  int ok = 0;

  for (i = 0; i < sizeof(ikme); i++)
    ikme[i] = (unsigned char)(7*i + 1);
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, ikme,
                                                alg->ikmelen);
  params[1] = OSSL_PARAM_construct_end();
  ctx = EVP_PKEY_CTX_new_from_pkey(f->libctx, f->key, PROPQ);
  TEST_CHECK(ctx != NULL && EVP_PKEY_encapsulate_init(ctx, params) > 0);
  TEST_CHECK(EVP_PKEY_encapsulate(ctx, ct1, &ctlen, ss1, &sslen) > 0
             && EVP_PKEY_encapsulate(ctx, ct2, &ctlen, ss2, &sslen) > 0);
  TEST_CHECK(memcmp(ct1, ct2, alg->kctlen) != 0 && memcmp(ss1, ss2, 32) != 0);
  TEST_CHECK(!alg->hybrid
             || memcmp(ct1 + alg->kctlen, ct2 + alg->kctlen, 32) != 0);
  EVP_PKEY_CTX_free(ctx);

  params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                f->seed, alg->seedlen);
  ctx = EVP_PKEY_CTX_new_from_name(f->libctx, alg->name, PROPQ);
  TEST_CHECK(ctx != NULL && EVP_PKEY_keygen_init(ctx) > 0
             && EVP_PKEY_CTX_set_params(ctx, params) > 0
             && EVP_PKEY_generate(ctx, &key1) > 0
             && EVP_PKEY_generate(ctx, &key2) > 0);
  TEST_CHECK(EVP_PKEY_eq(key1, f->key) == 1 && EVP_PKEY_eq(key2, f->key) == 0);
  ok = 1;

err:
  EVP_PKEY_free(key1);
  EVP_PKEY_free(key2);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

static int import_fails(FIXTURE *f, int selection, const unsigned char *seed,
                        const unsigned char *priv, const unsigned char *pub)
{
  EVP_PKEY *key = alg_import(f->libctx, f->alg, selection, seed, priv, pub);
  int failed = key == NULL;

  EVP_PKEY_free(key);
  ERR_clear_error();
  return failed;
}

/* Redundant or derived key material must be consistent. */
static int test_import(FIXTURE *f)
{
  const ALG *alg = f->alg;
  const size_t ek = 384 * (size_t)alg->k; /* offset of ek inside dk */
  unsigned char seed2[MAX_SEED], pub2[MAX_PUB], bad[MAX_PRIV], ss[MAX_SS];
  EVP_PKEY *key = NULL, *other = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  int ok = 0;

  memcpy(seed2, f->seed, sizeof(seed2));
  seed2[0] ^= 1;
  seed2[MAX_SEED - 1] ^= 2;
  other = alg_generate(f->libctx, alg, seed2);
  TEST_CHECK(other != NULL
             && alg_get(other, OSSL_PKEY_PARAM_PUB_KEY, pub2, alg->publen));

  /* Consistent combinations work. */
  key = alg_import(f->libctx, alg, EVP_PKEY_KEYPAIR, f->seed, f->priv, f->pub);
  TEST_CHECK(key != NULL && EVP_PKEY_eq(key, f->key) == 1
             && alg_decap(f->libctx, key, alg, f->ct, ss, NULL)
             && memcmp(ss, f->ss, alg->sslen) == 0);
  EVP_PKEY_free(key);
  key = alg_import(f->libctx, alg, EVP_PKEY_PRIVATE_KEY, NULL, f->priv, NULL);
  TEST_CHECK(key != NULL && EVP_PKEY_eq(key, f->key) == 1);
  EVP_PKEY_free(key);
  key = NULL;

  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, seed2, f->priv, NULL));
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, seed2, NULL, f->pub));
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, f->priv, pub2));
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, NULL, NULL));

  /* Every field of the expanded private key is validated. */
  memcpy(bad, f->priv, alg->privlen);
  make_noncanonical(bad);
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, bad, NULL));
  memcpy(bad, f->priv, alg->privlen);
  make_noncanonical(bad + ek);
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, bad, NULL));
  memcpy(bad, f->priv, alg->privlen);
  bad[ek + 384*(size_t)alg->k] ^= 1; /* rho, so that only H(ek) is wrong */
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, bad, NULL));
  memcpy(bad, f->priv, alg->privlen);
  bad[alg->kprivlen - 64] ^= 1; /* H(ek) itself */
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, bad, NULL));

  /* Both components have valid encodings and H(ek), but come from different keys. */
  TEST_CHECK(alg_get(other, OSSL_PKEY_PARAM_PRIV_KEY, bad, alg->privlen));
  memcpy(bad + ek, f->priv + ek, alg->privlen - ek);
  TEST_CHECK(import_fails(f, EVP_PKEY_KEYPAIR, NULL, bad, f->pub));
  key = EVP_PKEY_new_raw_private_key_ex(f->libctx, alg->name, PROPQ, bad, alg->privlen);
  TEST_CHECK(key == NULL);
  ERR_clear_error();
  ctx = EVP_PKEY_CTX_new_from_pkey(f->libctx, f->key, PROPQ);
  TEST_CHECK(ctx != NULL && EVP_PKEY_pairwise_check(ctx) > 0);
  ok = 1;

err:
  EVP_PKEY_free(key);
  EVP_PKEY_free(other);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

/* Public-only keys: every standard way to create one, and what it allows. */
static int test_public_only(FIXTURE *f)
{
  const ALG *alg = f->alg;
  unsigned char bad[MAX_PUB], ct[MAX_CT], ss[MAX_SS], dec[MAX_SS];
  unsigned char raw[MAX_PRIV];
  EVP_PKEY *keys[4] = { NULL, NULL, NULL, NULL }, *empty = NULL, *key = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  size_t i, rawlen;
  int ok = 0;

  /* OpenSSL uses a keypair selection for raw public keys. */
  keys[0] = EVP_PKEY_new_raw_public_key_ex(f->libctx, alg->name, PROPQ,
                                           f->pub, alg->publen);
  keys[1] = alg_import(f->libctx, alg, EVP_PKEY_PUBLIC_KEY, NULL, NULL, f->pub);
  keys[2] = alg_import(f->libctx, alg, EVP_PKEY_KEYPAIR, NULL, NULL, f->pub);
  keys[3] = alg_empty(f->libctx, alg);
  TEST_CHECK(keys[3] != NULL
             && EVP_PKEY_set1_encoded_public_key(keys[3], f->pub,
                                                 alg->publen) > 0);
  for (i = 0; i < 4; i++) {
    TEST_CHECK(keys[i] != NULL && EVP_PKEY_eq(keys[i], f->key) == 1);
    TEST_CHECK(test_key_strength(keys[i], alg->k));
    TEST_CHECK(alg_encap(f->libctx, keys[i], alg, NULL, ct, ss, NULL)
               && alg_decap(f->libctx, f->key, alg, ct, dec, NULL)
               && memcmp(ss, dec, alg->sslen) == 0);
    ctx = EVP_PKEY_CTX_new_from_pkey(f->libctx, keys[i], PROPQ);
    TEST_CHECK(ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) <= 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_from_pkey(f->libctx, keys[i], PROPQ);
    TEST_CHECK(ctx != NULL && EVP_PKEY_public_check(ctx) > 0
               && EVP_PKEY_private_check(ctx) <= 0
               && EVP_PKEY_pairwise_check(ctx) <= 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
    ctx = NULL;
    rawlen = sizeof(raw);
    TEST_CHECK(EVP_PKEY_get_raw_public_key(keys[i], raw, &rawlen) > 0
               && rawlen == alg->publen && memcmp(raw, f->pub, rawlen) == 0);
    rawlen = sizeof(raw);
    TEST_CHECK(EVP_PKEY_get_raw_private_key(keys[i], raw, &rawlen) <= 0);
    ERR_clear_error();
  }
  TEST_CHECK(import_fails(f, EVP_PKEY_PRIVATE_KEY, NULL, NULL, f->pub));

  rawlen = sizeof(raw);
  TEST_CHECK(EVP_PKEY_get_raw_private_key(f->key, raw, &rawlen) > 0
             && rawlen == alg->privlen && memcmp(raw, f->priv, rawlen) == 0);
  key = EVP_PKEY_new_raw_private_key_ex(f->libctx, alg->name, PROPQ,
                                        raw, rawlen);
  TEST_CHECK(key != NULL && EVP_PKEY_eq(key, f->key) == 1
             && alg_decap(f->libctx, key, alg, f->ct, dec, NULL)
             && memcmp(dec, f->ss, alg->sslen) == 0);

  /* Non-canonical public keys are refused on every path. */
  memcpy(bad, f->pub, alg->publen);
  make_noncanonical(bad);
  TEST_CHECK(import_fails(f, EVP_PKEY_PUBLIC_KEY, NULL, NULL, bad)
             && import_fails(f, EVP_PKEY_KEYPAIR, NULL, NULL, bad));
  empty = alg_empty(f->libctx, alg);
  TEST_CHECK(empty != NULL
             && EVP_PKEY_set1_encoded_public_key(empty, bad, alg->publen) <= 0);
  ERR_clear_error();
  /* ... including in the last coefficient. */
  memcpy(bad, f->pub, alg->publen);
  bad[384*(size_t)alg->k - 1] = 0xFF;
  bad[384*(size_t)alg->k - 2] |= 0xF0;
  TEST_CHECK(EVP_PKEY_set1_encoded_public_key(empty, bad, alg->publen) <= 0);
  ERR_clear_error();

  /* A key that already has material is immutable. */
  memcpy(bad, f->pub, alg->publen);
  bad[alg->kpublen - 1] ^= 1; /* a different, well-formed key */
  TEST_CHECK(EVP_PKEY_set1_encoded_public_key(f->key, bad, alg->publen) <= 0);
  ERR_clear_error();
  TEST_CHECK(EVP_PKEY_set1_encoded_public_key(keys[0], bad, alg->publen) <= 0);
  ERR_clear_error();
  TEST_CHECK(alg_get(keys[0], OSSL_PKEY_PARAM_PUB_KEY, raw, alg->publen)
             && memcmp(raw, f->pub, alg->publen) == 0);
  ok = 1;

err:
  for (i = 0; i < 4; i++)
    EVP_PKEY_free(keys[i]);
  EVP_PKEY_free(empty);
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
  return ok;
}

/* Duplication and export lose nothing. */
static int test_dup_export(FIXTURE *f)
{
  const ALG *alg = f->alg;
  unsigned char seed[MAX_SEED], ss[MAX_SS];
  EVP_PKEY *dup = NULL;
  OSSL_PARAM *params = NULL;
  const OSSL_PARAM *p;
  int ok = 0;

  dup = EVP_PKEY_dup(f->key);
  TEST_CHECK(dup != NULL && EVP_PKEY_eq(dup, f->key) == 1);
  TEST_CHECK(alg_get(dup, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, alg->seedlen)
             && memcmp(seed, f->seed, alg->seedlen) == 0);
  TEST_CHECK(alg_decap(f->libctx, dup, alg, f->ct, ss, NULL)
             && memcmp(ss, f->ss, alg->sslen) == 0);
  TEST_CHECK(EVP_PKEY_todata(f->key, EVP_PKEY_KEYPAIR, &params) == 1 && params != NULL);
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED);
  TEST_CHECK(p != NULL && p->data_size == alg->seedlen
             && (!CRYPTO_secure_malloc_initialized() || CRYPTO_secure_allocated(p->data))
             && memcmp(p->data, f->seed, alg->seedlen) == 0);
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
  TEST_CHECK(p != NULL && p->data_size == alg->privlen
             && (!CRYPTO_secure_malloc_initialized() || CRYPTO_secure_allocated(p->data))
             && memcmp(p->data, f->priv, alg->privlen) == 0);
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
  TEST_CHECK(p != NULL && p->data_size == alg->publen
             && memcmp(p->data, f->pub, alg->publen) == 0);
  TEST_CHECK(test_key_strength(f->key, alg->k));
  TEST_CHECK(EVP_PKEY_get_bits(f->key) == (int)(256*alg->k)
             && EVP_PKEY_get_size(f->key) == (int)alg->ctlen);
  ok = 1;

err:
  EVP_PKEY_free(dup);
  OSSL_PARAM_free(params);
  return ok;
}

typedef struct {
  size_t seen;
  int ok;
} CAPABILITIES;

static int check_group(const OSSL_PARAM params[], void *arg)
{
  CAPABILITIES *caps = arg;
  const ALG *alg = &algs[caps->seen < ALG_COUNT ? caps->seen : 0];
  const OSSL_PARAM *name, *internal, *kem;
  unsigned int id = 0, bits = 0, is_kem = 0;
  int min = 0, max = 0, dmin = 0, dmax = 0;

  name = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_NAME);
  internal = OSSL_PARAM_locate_const(params,
                                     OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL);
  kem = OSSL_PARAM_locate_const(params, OSSL_CAPABILITY_TLS_GROUP_ALG);
  caps->ok = caps->ok && caps->seen < ALG_COUNT
      && name != NULL && internal != NULL && kem != NULL
      && strcmp(name->data, alg->group) == 0
      && strcmp(internal->data, alg->group) == 0
      && strcmp(kem->data, alg->name) == 0
      && OSSL_PARAM_get_uint(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_ID), &id)
      && OSSL_PARAM_get_uint(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS), &bits)
      && OSSL_PARAM_get_uint(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_IS_KEM), &is_kem)
      && OSSL_PARAM_get_int(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_MIN_TLS), &min)
      && OSSL_PARAM_get_int(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_MAX_TLS), &max)
      && OSSL_PARAM_get_int(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS), &dmin)
      && OSSL_PARAM_get_int(OSSL_PARAM_locate_const(
             params, OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS), &dmax)
      && id == alg->group_id && bits == 256 && is_kem == 1
      && min == TLS1_3_VERSION && max == TLS1_3_VERSION
      && dmin == -1 && dmax == -1;
  caps->seen++;
  return 1;
}

/* Initialize the heap after generating keys so both allocation histories are
 * exercised in one process. The remaining behavior suite now creates keys
 * with the heap already active. */
static int enable_secure_heap(OSSL_LIB_CTX *libctx)
{
  EVP_PKEY *keys[ALG_COUNT] = {NULL};
  unsigned char seed[MAX_SEED] = {0};
  OSSL_PARAM *params = NULL;
  const OSSL_PARAM *priv, *seed_param;
  size_t i;
  int result = 0;

  for (i = 0; i < ALG_COUNT; i++)
    TEST_CHECK((keys[i] = alg_generate(libctx, &algs[i], seed)) != NULL);
  if (CRYPTO_secure_malloc_init(1U << 20, 32) == 0) {
    result = 77;
    goto err;
  }
  for (i = 0; i < ALG_COUNT; i++) {
    TEST_CHECK(EVP_PKEY_todata(keys[i], EVP_PKEY_KEYPAIR, &params) == 1
               && params != NULL);
    priv = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    seed_param = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED);
    TEST_CHECK(priv != NULL && CRYPTO_secure_allocated(priv->data)
               && seed_param != NULL && CRYPTO_secure_allocated(seed_param->data));
    OSSL_PARAM_free(params);
    params = NULL;
  }
  result = 1;

err:
  OSSL_PARAM_free(params);
  for (i = 0; i < ALG_COUNT; i++)
    EVP_PKEY_free(keys[i]);
  return result;
}

int main(int argc, char **argv)
{
  static const struct {
    const char *name;
    int (*run)(FIXTURE *f);
  } tests[] = {
    { "implicit rejection", test_rejection },
    { "non-canonical ciphertexts", test_noncanonical_ciphertext },
    { "fresh randomness", test_randomness },
    { "one-shot inputs", test_one_shot_inputs },
    { "import consistency", test_import },
    { "public-only keys", test_public_only },
    { "duplication and export", test_dup_export }
  };
  static FIXTURE f;
  TEST_PROVIDERS providers = {0};
  CAPABILITIES caps = { 0, 1 };
  size_t i, j;
  int ok = 0;

  if (argc != 2 && (argc != 3 || strcmp(argv[2], "--secure-heap") != 0)) {
    fprintf(stderr, "usage: %s provider.so [--secure-heap]\n", argv[0]);
    return 2;
  }
  TEST_CHECK(test_providers_init(&providers, argv[1]));
  if (argc == 3) {
    int result = enable_secure_heap(providers.libctx);
    if (result == 77) {
      test_providers_cleanup(&providers);
      return 77;
    }
    TEST_CHECK(result == 1);
  }
  TEST_CHECK(OSSL_PROVIDER_get_capabilities(providers.kaiburr_provider,
                                            "TLS-GROUP", check_group, &caps) == 1
             && caps.ok && caps.seen == ALG_COUNT);
  for (i = 0; i < ALG_COUNT; i++) {
    TEST_CHECK(fixture_init(&f, providers.libctx, &algs[i]));
    for (j = 0; j < sizeof(tests)/sizeof(tests[0]); j++) {
      if (!tests[j].run(&f)) {
        fprintf(stderr, "%s: %s failed\n", algs[i].name, tests[j].name);
        goto err;
      }
    }
    EVP_PKEY_free(f.key);
    f.key = NULL;
    printf("%s: behavior checks passed\n", algs[i].name);
  }
  ok = 1;

err:
  EVP_PKEY_free(f.key);
  OPENSSL_cleanse(&f, sizeof(f));
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
