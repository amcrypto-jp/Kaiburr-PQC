/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <string.h>
#ifdef KAIBURR_TEST_HOOKS
#include <stdlib.h>
#endif
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "hybrid.h"

const KAIBURR_HYBRID_VINFO kaiburr_hybrid_variants[HYBRID_VARIANT_COUNT] = {
  { "Kaiburr1792X25519Draft01", 0xFEB3, &kaiburr_variants[0], 2752, 3104 },
  { "Kaiburr4608X25519Draft01", 0xFEB4, &kaiburr_variants[1], 6976, 7328 },
  { "Kaiburr6144X25519Draft01", 0xFEB5, &kaiburr_variants[2], 9280, 9632 }
};

typedef struct {
  KAIBURR_PROV_CTX *provctx;
  KAIBURR_HYBRID_KEY *key;
  int operation;
  unsigned char entropy[HYBRID_ENTROPY_BYTES];
  int has_entropy;
} KAIBURR_HYBRID_KEM_CTX;

EVP_PKEY *kaiburr_x25519_keygen(KAIBURR_PROV_CTX *provctx,
                                const unsigned char private_bytes[X25519_BYTES])
{
  EVP_PKEY_CTX *ctx = NULL;
  EVP_PKEY *key = NULL;

  if (!kaiburr_child_enter(provctx))
    return NULL;
  if (private_bytes != NULL) {
    key = EVP_PKEY_new_raw_private_key_ex(provctx->libctx, "X25519",
                                         provctx->x25519_properties,
                                         private_bytes, X25519_BYTES);
    goto end;
  }
#ifdef KAIBURR_TEST_HOOKS
  if (getenv("KAIBURR_TEST_FAIL_X25519") != NULL)
    goto end;
#endif
  ctx = EVP_PKEY_CTX_new_from_name(provctx->libctx, "X25519",
                                   provctx->x25519_properties);
  if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0
      || EVP_PKEY_generate(ctx, &key) <= 0) {
    EVP_PKEY_free(key);
    key = NULL;
  }
end:
  EVP_PKEY_CTX_free(ctx);
  kaiburr_child_leave(provctx);
  return key;
}

EVP_PKEY *kaiburr_x25519_public_key(KAIBURR_PROV_CTX *provctx,
                                    const unsigned char public_bytes[X25519_BYTES])
{
  EVP_PKEY *key;

  if (!kaiburr_child_enter(provctx))
    return NULL;
  key = EVP_PKEY_new_raw_public_key_ex(provctx->libctx, "X25519",
                                       provctx->x25519_properties,
                                       public_bytes, X25519_BYTES);
  kaiburr_child_leave(provctx);
  return key;
}

KAIBURR_HYBRID_RESULT kaiburr_x25519_get_public(const EVP_PKEY *key,
                                               unsigned char out[X25519_BYTES])
{
  size_t len = X25519_BYTES;

  if (key == NULL || EVP_PKEY_get_octet_string_param(key,
          OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, out, X25519_BYTES, &len) != 1)
    return HYBRID_ERROR;
  return len == X25519_BYTES ? HYBRID_OK : HYBRID_INVALID_RESULT;
}

int kaiburr_x25519_get_private(const EVP_PKEY *key,
                               unsigned char out[X25519_BYTES])
{
  size_t len = X25519_BYTES;

  return key != NULL
         && EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                            out, X25519_BYTES, &len) == 1
         && len == X25519_BYTES;
}

static KAIBURR_HYBRID_RESULT x25519_derive(KAIBURR_PROV_CTX *provctx,
                                          EVP_PKEY *own, EVP_PKEY *peer,
                                          unsigned char out[X25519_BYTES])
{
  static const unsigned char zero[X25519_BYTES] = {0};
  EVP_PKEY_CTX *ctx = NULL;
  size_t len = X25519_BYTES;
  KAIBURR_HYBRID_RESULT ret = HYBRID_ERROR;

  if (own == NULL || peer == NULL || !kaiburr_child_enter(provctx))
    return HYBRID_ERROR;
  ctx = EVP_PKEY_CTX_new_from_pkey(provctx->libctx, own, provctx->x25519_properties);
  if (ctx == NULL)
    goto end;
  if (EVP_PKEY_derive_init(ctx) <= 0
      || EVP_PKEY_derive_set_peer(ctx, peer) <= 0
      || EVP_PKEY_derive(ctx, out, &len) <= 0)
    goto end;
#ifdef KAIBURR_TEST_HOOKS
  /* Model a backend that reports success for an all-zero result. */
  if (getenv("KAIBURR_TEST_X25519_ZERO_RESULT") != NULL)
    memset(out, 0, X25519_BYTES);
#endif
  if (len != sizeof(zero) || CRYPTO_memcmp(out, zero, sizeof(zero)) == 0) {
    ret = HYBRID_INVALID_RESULT;
    ERR_raise(ERR_LIB_PROV, PROV_R_FAILED_DURING_DERIVATION);
    goto end;
  }
  ret = HYBRID_OK;

end:
  EVP_PKEY_CTX_free(ctx);
  kaiburr_child_leave(provctx);
  if (ret != HYBRID_OK)
    OPENSSL_cleanse(out, X25519_BYTES);
  return ret;
}

KAIBURR_HYBRID_RESULT kaiburr_hybrid_encap_components(
    KAIBURR_PROV_CTX *provctx, const KAIBURR_HYBRID_VINFO *v,
    const unsigned char *kpub, EVP_PKEY *xpeer, const unsigned char *coins,
    const unsigned char *xprivate, unsigned char *out, unsigned char *ss)
{
  unsigned char random_coins[KAIBURR_ENCAP_COIN_BYTES];
  EVP_PKEY *xown = NULL;
  KAIBURR_HYBRID_RESULT ret = HYBRID_ERROR;

  if (coins == NULL) {
    if (!kaiburr_random(provctx, random_coins, sizeof(random_coins)))
      goto end;
    coins = random_coins;
  }
  if (kaiburr_enc_derand(provctx, v->kem, out, ss, kpub, coins) != 0)
    goto end;
#ifdef KAIBURR_TEST_HOOKS
  if (getenv("KAIBURR_TEST_FAIL_OPERATION") != NULL)
    goto end;
#endif
  xown = kaiburr_x25519_keygen(provctx, xprivate);
  ret = kaiburr_x25519_get_public(xown, out + v->kem->ciphertext_bytes);
  if (ret == HYBRID_OK)
    ret = x25519_derive(provctx, xown, xpeer,
                        ss + KAIBURR_SHARED_SECRET_BYTES);

end:
  EVP_PKEY_free(xown);
  OPENSSL_cleanse(random_coins, sizeof(random_coins));
  if (ret != HYBRID_OK)
    OPENSSL_cleanse(ss, HYBRID_SHARED_SECRET_BYTES);
  return ret;
}

KAIBURR_HYBRID_RESULT kaiburr_hybrid_decap_components(
    KAIBURR_PROV_CTX *provctx, const KAIBURR_HYBRID_VINFO *v,
    const unsigned char *kpriv, EVP_PKEY *xown, const unsigned char *in,
    unsigned char *ss)
{
  EVP_PKEY *xpeer = NULL;
  KAIBURR_HYBRID_RESULT ret = HYBRID_ERROR;

  if (kaiburr_dec(provctx, v->kem, ss, in, kpriv) != 0)
    goto end;
  xpeer = kaiburr_x25519_public_key(provctx,
                                    in + v->kem->ciphertext_bytes);
  ret = x25519_derive(provctx, xown, xpeer, ss + KAIBURR_SHARED_SECRET_BYTES);

end:
  EVP_PKEY_free(xpeer);
  if (ret != HYBRID_OK)
    OPENSSL_cleanse(ss, HYBRID_SHARED_SECRET_BYTES);
  return ret;
}

static void *hybrid_kem_newctx(void *provctx)
{
  KAIBURR_HYBRID_KEM_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

  if (ctx != NULL)
    ctx->provctx = provctx;
  return ctx;
}

static void hybrid_kem_freectx(void *vctx)
{
  KAIBURR_HYBRID_KEM_CTX *ctx = vctx;

  if (ctx == NULL)
    return;
  kaiburr_hybrid_key_free(ctx->key);
  OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *hybrid_kem_dupctx(void *vctx)
{
  KAIBURR_HYBRID_KEM_CTX *src = vctx;
  KAIBURR_HYBRID_KEM_CTX *dst;

  if (src == NULL || (dst = hybrid_kem_newctx(src->provctx)) == NULL)
    return NULL;
  /* Deterministic ikmE is one-shot and must never be copied. */
  if (src->key != NULL) {
    if (!kaiburr_hybrid_key_up_ref(src->key)) {
      hybrid_kem_freectx(dst);
      return NULL;
    }
    dst->key = src->key;
    dst->operation = src->operation;
  }
  return dst;
}

static int hybrid_kem_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
  KAIBURR_HYBRID_KEM_CTX *ctx = vctx;
  const OSSL_PARAM *p;

  if (ctx == NULL || !kaiburr_prov_is_running(ctx->provctx))
    return 0;
  if (params == NULL)
    return 1;
  p = OSSL_PARAM_locate_const(params, OSSL_KEM_PARAM_IKME);
  if (p != NULL && ctx->operation != EVP_PKEY_OP_ENCAPSULATE) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    return 0;
  }
  return kaiburr_param_get_secret(p, ctx->entropy, sizeof(ctx->entropy),
                                  &ctx->has_entropy);
}

static int hybrid_kem_init(void *vctx, int operation, void *vkey,
                           const OSSL_PARAM params[])
{
  KAIBURR_HYBRID_KEM_CTX *ctx = vctx;
  KAIBURR_HYBRID_KEY *key = vkey;

  if (ctx == NULL)
    return 0;
  kaiburr_hybrid_key_free(ctx->key);
  ctx->key = NULL;
  ctx->operation = EVP_PKEY_OP_UNDEFINED;
  kaiburr_clear_secret(ctx->entropy, sizeof(ctx->entropy), &ctx->has_entropy);
  if (!kaiburr_prov_is_running(ctx->provctx))
    return 0;
  if (key == NULL
      || (operation == EVP_PKEY_OP_ENCAPSULATE
          ? (!key->has_kpub || !key->has_xpub)
          : (!key->has_kpriv || !key->has_xpriv))) {
    ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
    return 0;
  }
  ctx->operation = operation;
  /* The context keeps its own reference: OpenSSL may free its copy first. */
  if (!hybrid_kem_set_ctx_params(ctx, params)
      || !kaiburr_hybrid_key_up_ref(key)) {
    ctx->operation = EVP_PKEY_OP_UNDEFINED;
    return 0;
  }
  ctx->key = key;
  return 1;
}

static int hybrid_kem_encapsulate_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
  return hybrid_kem_init(vctx, EVP_PKEY_OP_ENCAPSULATE, vkey, params);
}

static int hybrid_kem_decapsulate_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
  return hybrid_kem_init(vctx, EVP_PKEY_OP_DECAPSULATE, vkey, params);
}

static int hybrid_kem_encapsulate(void *vctx, unsigned char *out,
                                  size_t *outlen, unsigned char *ss,
                                  size_t *sslen)
{
  KAIBURR_HYBRID_KEM_CTX *ctx = vctx;
  const unsigned char *coins = NULL, *xprivate = NULL;
  int ret;

  if (ctx == NULL || ctx->key == NULL
      || ctx->operation != EVP_PKEY_OP_ENCAPSULATE
      || !kaiburr_prov_is_running(ctx->provctx)
      || !ctx->key->has_kpub || !ctx->key->has_xpub)
    return 0;
  if (out == NULL) {
    if (outlen == NULL && sslen == NULL)
      return 0;
    if (outlen != NULL)
      *outlen = ctx->key->v->server_share_bytes;
    if (sslen != NULL)
      *sslen = HYBRID_SHARED_SECRET_BYTES;
    return 1;
  }
  if (outlen == NULL || sslen == NULL || ss == NULL)
    return 0;
  if (*outlen < ctx->key->v->server_share_bytes
      || *sslen < HYBRID_SHARED_SECRET_BYTES) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
    return 0;
  }
  if (ctx->has_entropy) {
    coins = ctx->entropy;
    xprivate = ctx->entropy + KAIBURR_ENCAP_COIN_BYTES;
  }
  ret = kaiburr_hybrid_encap_components(ctx->provctx, ctx->key->v,
                                        ctx->key->kpub, ctx->key->xkey,
                                        coins, xprivate, out, ss) == HYBRID_OK;
  kaiburr_clear_secret(ctx->entropy, sizeof(ctx->entropy), &ctx->has_entropy);
  if (ret) {
    *outlen = ctx->key->v->server_share_bytes;
    *sslen = HYBRID_SHARED_SECRET_BYTES;
  }
  return ret;
}

static int hybrid_kem_decapsulate(void *vctx, unsigned char *ss,
                                  size_t *sslen, const unsigned char *in,
                                  size_t inlen)
{
  KAIBURR_HYBRID_KEM_CTX *ctx = vctx;
  int ret;

  if (ctx == NULL || ctx->key == NULL
      || ctx->operation != EVP_PKEY_OP_DECAPSULATE
      || !kaiburr_prov_is_running(ctx->provctx)
      || !ctx->key->has_kpriv || !ctx->key->has_xpriv)
    return 0;
  if (ss == NULL) {
    if (sslen == NULL)
      return 0;
    *sslen = HYBRID_SHARED_SECRET_BYTES;
    return 1;
  }
  if (sslen == NULL || *sslen < HYBRID_SHARED_SECRET_BYTES) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
    return 0;
  }
  if (in == NULL || inlen != ctx->key->v->server_share_bytes) {
    ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_CIPHERTEXT_SIZE);
    return 0;
  }
  ret = kaiburr_hybrid_decap_components(ctx->provctx, ctx->key->v,
                                        ctx->key->kpriv, ctx->key->xkey,
                                        in, ss) == HYBRID_OK;
  if (ret)
    *sslen = HYBRID_SHARED_SECRET_BYTES;
  return ret;
}

const OSSL_DISPATCH kaiburr_hybrid_kem_functions[] = {
  { OSSL_FUNC_KEM_NEWCTX, (OSSL_FUNC)hybrid_kem_newctx },
  { OSSL_FUNC_KEM_FREECTX, (OSSL_FUNC)hybrid_kem_freectx },
  { OSSL_FUNC_KEM_DUPCTX, (OSSL_FUNC)hybrid_kem_dupctx },
  { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (OSSL_FUNC)hybrid_kem_encapsulate_init },
  { OSSL_FUNC_KEM_ENCAPSULATE, (OSSL_FUNC)hybrid_kem_encapsulate },
  { OSSL_FUNC_KEM_DECAPSULATE_INIT, (OSSL_FUNC)hybrid_kem_decapsulate_init },
  { OSSL_FUNC_KEM_DECAPSULATE, (OSSL_FUNC)hybrid_kem_decapsulate },
  { OSSL_FUNC_KEM_SET_CTX_PARAMS, (OSSL_FUNC)hybrid_kem_set_ctx_params },
  { OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS,
    (OSSL_FUNC)kaiburr_kem_settable_ctx_params },
  OSSL_DISPATCH_END
};
