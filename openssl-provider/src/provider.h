/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#ifndef KAIBURR_PROVIDER_INTERNAL_H
#define KAIBURR_PROVIDER_INTERNAL_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include <openssl/thread.h>
#include "kem_api.h"

#define KAIBURR_PROVIDER_NAME "kaiburr"
#define KAIBURR_PROVIDER_VERSION "1.0.0"
#define KAIBURR_VARIANT_COUNT 3

/* For each set, the paper's classical lattice estimates exceed the cost of
 * generic search over the 256-bit encapsulation input m. */
#define KAIBURR_SECURITY_BITS 256
/* Strength requested from the DRBG for Kaiburr seeds and coins. */
#define KAIBURR_RNG_STRENGTH 256

/* Input parameters must carry actual data, not a size-query placeholder. */
static inline int kaiburr_param_octets(const OSSL_PARAM *p, size_t len,
                                       const unsigned char **data)
{
  if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data == NULL
      || p->data_size != len)
    return 0;
  *data = p->data;
  return 1;
}

static inline int kaiburr_param_optional_octets(const OSSL_PARAM params[],
                                                const char *name, size_t len,
                                                const unsigned char **data)
{
  const OSSL_PARAM *p = OSSL_PARAM_locate_const(params, name);

  *data = NULL;
  return p == NULL || kaiburr_param_octets(p, len, data);
}

static inline void kaiburr_clear_secret(unsigned char *buf, size_t len,
                                        int *present)
{
  OPENSSL_cleanse(buf, len);
  *present = 0;
}

/* Store a one-shot seed or ikmE. An invalid value also clears any old one. */
static inline int kaiburr_param_get_secret(const OSSL_PARAM *p,
                                           unsigned char *buf, size_t len,
                                           int *present)
{
  const unsigned char *data;

  if (p == NULL)
    return 1;
  if (!kaiburr_param_octets(p, len, &data)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_SEED_LENGTH);
    kaiburr_clear_secret(buf, len, present);
    return 0;
  }
  memcpy(buf, data, len);
  *present = 1;
  return 1;
}

static inline int kaiburr_param_string_equals(const OSSL_PARAM *p,
                                               const char *value)
{
  const char *input = p->data;
  size_t len = strlen(value);

  /* The constructor's default size excludes the terminator. Some callers
   * count it, so accept either convention without reading beyond data_size. */
  return p->data_type == OSSL_PARAM_UTF8_STRING && input != NULL
         && (p->data_size == len
             || (p->data_size == len + 1 && input[len] == '\0'))
         && memcmp(input, value, len) == 0;
}

static inline int kaiburr_param_set_int(OSSL_PARAM params[], const char *name,
                                        int value)
{
  OSSL_PARAM *p = OSSL_PARAM_locate(params, name);

  return p == NULL || OSSL_PARAM_set_int(p, value);
}

/* Report an octet-string parameter if the caller asked for it. */
static inline int kaiburr_param_set_octets(OSSL_PARAM params[],
                                           const char *name,
                                           const unsigned char *data,
                                           size_t len)
{
  OSSL_PARAM *p = OSSL_PARAM_locate(params, name);

  if (p == NULL)
    return 1;
  if (p->data_type != OSSL_PARAM_OCTET_STRING)
    return 0;
  p->return_size = len;
  if (p->data == NULL)
    return 1;
  if (p->data_size < len)
    return 0;
  memcpy(p->data, data, len);
  return 1;
}

/* OSSL_PARAM_dup preserves the allocation class of its source octets. */
static inline unsigned char *kaiburr_secure_memdup(const unsigned char *src,
                                                  size_t len)
{
  unsigned char *copy = OPENSSL_secure_malloc(len);

  if (copy != NULL)
    memcpy(copy, src, len);
  return copy;
}

/* A key may predate secure-heap initialization. Stage only those sources
 * that would otherwise make OSSL_PARAM_dup allocate ordinary output. */
static inline int kaiburr_export_secret(OSSL_PARAM *param, const char *name,
                                        unsigned char *value, size_t len,
                                        unsigned char **staged)
{
  if (CRYPTO_secure_malloc_initialized() && !CRYPTO_secure_allocated(value)) {
    *staged = kaiburr_secure_memdup(value, len);
    if (*staged == NULL)
      return 0;
    value = *staged;
  }
  *param = OSSL_PARAM_construct_octet_string(name, value, len);
  return 1;
}

typedef struct {
  OSSL_LIB_CTX *libctx;
  const OSSL_CORE_HANDLE *handle;
  OSSL_FUNC_core_get_libctx_fn *core_get_libctx;
  OSSL_FUNC_self_test_cb_fn *self_test_cb;
  CRYPTO_RWLOCK *state_lock;
  CRYPTO_RWLOCK *self_test_lock;
  CRYPTO_RWLOCK *ref_lock;
  CRYPTO_THREAD_LOCAL child_depth;
  int child_depth_initialized;
  char *x25519_properties;
  char *drbg_name;
  char *drbg_properties;
  int hybrids_enabled;
  int retain_seed;
  int fixed_import_pct;
  int running;
  int use_avx2;
} KAIBURR_PROV_CTX;

/* Scope every operation that uses the private child library context. */
int kaiburr_child_enter(KAIBURR_PROV_CTX *ctx);
void kaiburr_child_leave(KAIBURR_PROV_CTX *ctx);
int kaiburr_random(KAIBURR_PROV_CTX *ctx, unsigned char *out, size_t len);

/* A failed self-test permanently disables this provider instance. */
static inline int kaiburr_prov_status(KAIBURR_PROV_CTX *ctx)
{
  int running = 0;

  if (ctx == NULL || ctx->state_lock == NULL
      || CRYPTO_THREAD_read_lock(ctx->state_lock) != 1)
    return 0;
  running = ctx->running;
  CRYPTO_THREAD_unlock(ctx->state_lock);
  return running;
}

static inline int kaiburr_prov_is_running(KAIBURR_PROV_CTX *ctx)
{
  int running = kaiburr_prov_status(ctx);

  if (!running)
    ERR_raise(ERR_LIB_PROV, PROV_R_IN_ERROR_STATE);
  return running;
}

static inline void kaiburr_prov_set_error_state(KAIBURR_PROV_CTX *ctx)
{
  if (ctx == NULL || ctx->state_lock == NULL
      || CRYPTO_THREAD_write_lock(ctx->state_lock) != 1)
    return;
  ctx->running = 0;
  CRYPTO_THREAD_unlock(ctx->state_lock);
}

/*
 * Key objects are reference counted: KEM contexts keep the key they were
 * initialized with even if OpenSSL drops its own copy in the meantime, such as
 * a copy that it cached after exporting the key from another library context.
 */
static inline int kaiburr_ref_up(KAIBURR_PROV_CTX *ctx, int *references)
{
  int count = 0;

  return CRYPTO_atomic_add(references, 1, &count, ctx->ref_lock) == 1
         && count > 1;
}

/* Return 1 if the caller dropped the last reference and must free the object. */
static inline int kaiburr_ref_down(KAIBURR_PROV_CTX *ctx, int *references)
{
  int count = 0;

  return CRYPTO_atomic_add(references, -1, &count, ctx->ref_lock) == 1
         && count == 0;
}

typedef struct kaiburr_vinfo_st {
  const char *name;
  const char *tls_name;
  unsigned int dimension;
  unsigned int k;
  unsigned int noise_t;
  unsigned int tls_group_id;
  /* MLWE attack estimates from Tables 2 and 3 of IACR 2026/2730. */
  int core_svp_classical_bits;
  int core_svp_quantum_bits;
  double lattice_estimator_log2;
  size_t public_key_bytes;
  size_t private_key_bytes;
  size_t ciphertext_bytes;
  size_t scratch_bytes;    /* KAIBURR_SCRATCH_BYTES(k) */
  int (*keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins,
                        void *scratch);
  int (*enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                    const uint8_t *coins, void *scratch);
  int (*dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk, void *scratch);
#ifdef KAIBURR_ENABLE_AVX2
  int (*avx2_keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *coins,
                             void *scratch);
  int (*avx2_enc_derand)(uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                         const uint8_t *coins, void *scratch);
  int (*avx2_dec)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk,
                  void *scratch);
#endif
} KAIBURR_VINFO;

typedef struct {
  KAIBURR_PROV_CTX *provctx;
  const KAIBURR_VINFO *v;
  int references;
  unsigned char *pub;
  unsigned char *priv;
  unsigned char *seed;
  int has_pub;
  int has_priv;
} KAIBURR_KEY;

extern const KAIBURR_VINFO kaiburr_variants[KAIBURR_VARIANT_COUNT];
extern const OSSL_DISPATCH kaiburr1792_keymgmt_functions[];
extern const OSSL_DISPATCH kaiburr4608_keymgmt_functions[];
extern const OSSL_DISPATCH kaiburr6144_keymgmt_functions[];
extern const OSSL_DISPATCH kaiburr_kem_functions[];

int kaiburr_key_up_ref(KAIBURR_KEY *key);
void kaiburr_key_free(void *vkey);
/* Parameter tables shared by the pure and hybrid algorithms. */
const OSSL_PARAM *kaiburr_key_gettable_params(void *provctx);
const OSSL_PARAM *kaiburr_key_settable_params(void *provctx);
const OSSL_PARAM *kaiburr_key_imexport_types(int selection);
const OSSL_PARAM *kaiburr_gen_settable_params(void *genctx, void *provctx);
const OSSL_PARAM *kaiburr_kem_settable_ctx_params(void *ctx, void *provctx);
int kaiburr_key_get_variant_params(const KAIBURR_VINFO *v, size_t max_size,
                                   OSSL_PARAM params[]);

/* ek is stored inside dk = dkPKE || ek || H(ek) || z at this offset. */
size_t kaiburr_public_key_offset(const KAIBURR_VINFO *v);
/* Check that every 12-bit coefficient is canonical and, for dk, that the
 * stored H(ek) matches ek. The buffers must have the variant's lengths. */
int kaiburr_public_encoding_valid(const KAIBURR_VINFO *v,
                                  const unsigned char *pub);
int kaiburr_private_encoding_valid(const KAIBURR_VINFO *v,
                                   const unsigned char *priv);

int kaiburr_self_test(void *provctx);

/*
 * Backend operations. The *_scratch functions take a workspace of
 * v->scratch_bytes and cannot fail. The others allocate and cleanse one per
 * call, and fail only if that allocation does. Large vectors must not be put
 * on the stack: OpenSSL async jobs (SSL_MODE_ASYNC) run on 32 KiB stacks.
 */
static inline void *kaiburr_scratch_new(const KAIBURR_VINFO *v)
{
  return OPENSSL_malloc(v->scratch_bytes);
}

static inline void kaiburr_scratch_free(const KAIBURR_VINFO *v, void *scratch)
{
  OPENSSL_clear_free(scratch, v->scratch_bytes);
}

static inline int kaiburr_keypair_derand_scratch(KAIBURR_PROV_CTX *ctx,
                                                 const KAIBURR_VINFO *v,
                                                 uint8_t *pk, uint8_t *sk,
                                                 const uint8_t *coins,
                                                 void *scratch)
{
#ifdef KAIBURR_ENABLE_AVX2
  if (ctx != NULL && ctx->use_avx2)
    return v->avx2_keypair_derand(pk, sk, coins, scratch);
#endif
  (void)ctx;
  return v->keypair_derand(pk, sk, coins, scratch);
}

static inline int kaiburr_enc_derand_scratch(KAIBURR_PROV_CTX *ctx,
                                             const KAIBURR_VINFO *v,
                                             uint8_t *ct, uint8_t *ss,
                                             const uint8_t *pk,
                                             const uint8_t *coins,
                                             void *scratch)
{
#ifdef KAIBURR_ENABLE_AVX2
  if (ctx != NULL && ctx->use_avx2)
    return v->avx2_enc_derand(ct, ss, pk, coins, scratch);
#endif
  (void)ctx;
  return v->enc_derand(ct, ss, pk, coins, scratch);
}

static inline int kaiburr_dec_scratch(KAIBURR_PROV_CTX *ctx,
                                      const KAIBURR_VINFO *v, uint8_t *ss,
                                      const uint8_t *ct, const uint8_t *sk,
                                      void *scratch)
{
#ifdef KAIBURR_ENABLE_AVX2
  if (ctx != NULL && ctx->use_avx2)
    return v->avx2_dec(ss, ct, sk, scratch);
#endif
  (void)ctx;
  return v->dec(ss, ct, sk, scratch);
}

static inline int kaiburr_keypair_derand(KAIBURR_PROV_CTX *ctx,
                                         const KAIBURR_VINFO *v,
                                         uint8_t *pk, uint8_t *sk,
                                         const uint8_t *coins)
{
  void *scratch = kaiburr_scratch_new(v);
  int ret;

  if (scratch == NULL)
    return -1;
  ret = kaiburr_keypair_derand_scratch(ctx, v, pk, sk, coins, scratch);
  kaiburr_scratch_free(v, scratch);
  return ret;
}

static inline int kaiburr_enc_derand(KAIBURR_PROV_CTX *ctx,
                                     const KAIBURR_VINFO *v,
                                     uint8_t *ct, uint8_t *ss,
                                     const uint8_t *pk, const uint8_t *coins)
{
  void *scratch = kaiburr_scratch_new(v);
  int ret;

  if (scratch == NULL)
    return -1;
  ret = kaiburr_enc_derand_scratch(ctx, v, ct, ss, pk, coins, scratch);
  kaiburr_scratch_free(v, scratch);
  return ret;
}

static inline int kaiburr_dec(KAIBURR_PROV_CTX *ctx, const KAIBURR_VINFO *v,
                              uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
  void *scratch = kaiburr_scratch_new(v);
  int ret;

  if (scratch == NULL)
    return -1;
  ret = kaiburr_dec_scratch(ctx, v, ss, ct, sk, scratch);
  kaiburr_scratch_free(v, scratch);
  return ret;
}

#endif
