/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "provider.h"

typedef struct {
  KAIBURR_PROV_CTX *provctx;
  KAIBURR_KEY *key;
  int operation;
  unsigned char entropy[KAIBURR_ENCAP_COIN_BYTES];
  int has_entropy;
} KAIBURR_KEM_CTX;

static void *kaiburr_kem_newctx(void *provctx)
{
  KAIBURR_KEM_CTX *ctx = OPENSSL_zalloc(sizeof(*ctx));

  if (ctx != NULL)
    ctx->provctx = provctx;
  return ctx;
}

static void kaiburr_kem_freectx(void *vctx)
{
  KAIBURR_KEM_CTX *ctx = vctx;

  if (ctx == NULL)
    return;
  kaiburr_key_free(ctx->key);
  OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static void *kaiburr_kem_dupctx(void *vctx)
{
  KAIBURR_KEM_CTX *src = vctx;
  KAIBURR_KEM_CTX *dst;

  if (src == NULL || (dst = kaiburr_kem_newctx(src->provctx)) == NULL)
    return NULL;
  /* Deterministic ikmE is one-shot and must never be copied. */
  if (src->key != NULL) {
    if (!kaiburr_key_up_ref(src->key)) {
      kaiburr_kem_freectx(dst);
      return NULL;
    }
    dst->key = src->key;
    dst->operation = src->operation;
  }
  return dst;
}

static int kaiburr_kem_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
  KAIBURR_KEM_CTX *ctx = vctx;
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

const OSSL_PARAM *kaiburr_kem_settable_ctx_params(void *ctx, void *provctx)
{
  static const OSSL_PARAM params[] = {
    OSSL_PARAM_octet_string(OSSL_KEM_PARAM_IKME, NULL, 0),
    OSSL_PARAM_END
  };

  (void)ctx;
  (void)provctx;
  return params;
}

static int kaiburr_kem_init(void *vctx, int operation, void *vkey,
                            const OSSL_PARAM params[])
{
  KAIBURR_KEM_CTX *ctx = vctx;
  KAIBURR_KEY *key = vkey;

  if (ctx == NULL)
    return 0;
  kaiburr_key_free(ctx->key);
  ctx->key = NULL;
  ctx->operation = EVP_PKEY_OP_UNDEFINED;
  kaiburr_clear_secret(ctx->entropy, sizeof(ctx->entropy), &ctx->has_entropy);
  if (!kaiburr_prov_is_running(ctx->provctx))
    return 0;
  if (key == NULL
      || (operation == EVP_PKEY_OP_ENCAPSULATE ? !key->has_pub : !key->has_priv)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
    return 0;
  }
  ctx->operation = operation;
  /* The context keeps its own reference: OpenSSL may free its copy first. */
  if (!kaiburr_kem_set_ctx_params(ctx, params) || !kaiburr_key_up_ref(key)) {
    ctx->operation = EVP_PKEY_OP_UNDEFINED;
    return 0;
  }
  ctx->key = key;
  return 1;
}

static int kaiburr_kem_encapsulate_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
  return kaiburr_kem_init(vctx, EVP_PKEY_OP_ENCAPSULATE, vkey, params);
}

static int kaiburr_kem_decapsulate_init(void *vctx, void *vkey,
                                        const OSSL_PARAM params[])
{
  return kaiburr_kem_init(vctx, EVP_PKEY_OP_DECAPSULATE, vkey, params);
}

static int kaiburr_kem_encapsulate(void *vctx, unsigned char *ct,
                                   size_t *ctlen, unsigned char *ss,
                                   size_t *sslen)
{
  KAIBURR_KEM_CTX *ctx = vctx;
  const KAIBURR_VINFO *v;
  unsigned char coins[KAIBURR_ENCAP_COIN_BYTES];
  int ret = 0;

  if (ctx == NULL || ctx->key == NULL
      || ctx->operation != EVP_PKEY_OP_ENCAPSULATE
      || !kaiburr_prov_is_running(ctx->provctx) || !ctx->key->has_pub)
    return 0;
  v = ctx->key->v;
  if (ct == NULL) {
    if (ctlen == NULL && sslen == NULL)
      return 0;
    if (ctlen != NULL)
      *ctlen = v->ciphertext_bytes;
    if (sslen != NULL)
      *sslen = KAIBURR_SHARED_SECRET_BYTES;
    return 1;
  }
  if (ctlen == NULL || sslen == NULL || ss == NULL)
    return 0;
  if (*ctlen < v->ciphertext_bytes || *sslen < KAIBURR_SHARED_SECRET_BYTES) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
    return 0;
  }

  if (ctx->has_entropy) {
    memcpy(coins, ctx->entropy, sizeof(coins));
  } else if (!kaiburr_random(ctx->provctx, coins, sizeof(coins))) {
    goto end;
  }
  ret = kaiburr_enc_derand(ctx->provctx, v, ct, ss, ctx->key->pub, coins) == 0;
  if (ret) {
    *ctlen = v->ciphertext_bytes;
    *sslen = KAIBURR_SHARED_SECRET_BYTES;
  }

end:
  OPENSSL_cleanse(coins, sizeof(coins));
  kaiburr_clear_secret(ctx->entropy, sizeof(ctx->entropy), &ctx->has_entropy);
  return ret;
}

static int kaiburr_kem_decapsulate(void *vctx, unsigned char *ss,
                                   size_t *sslen, const unsigned char *ct,
                                   size_t ctlen)
{
  KAIBURR_KEM_CTX *ctx = vctx;
  const KAIBURR_VINFO *v;

  if (ctx == NULL || ctx->key == NULL
      || ctx->operation != EVP_PKEY_OP_DECAPSULATE
      || !kaiburr_prov_is_running(ctx->provctx) || !ctx->key->has_priv)
    return 0;
  v = ctx->key->v;
  if (ss == NULL) {
    if (sslen == NULL)
      return 0;
    *sslen = KAIBURR_SHARED_SECRET_BYTES;
    return 1;
  }
  if (sslen == NULL || *sslen < KAIBURR_SHARED_SECRET_BYTES) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OUTPUT_BUFFER_TOO_SMALL);
    return 0;
  }
  if (ct == NULL || ctlen != v->ciphertext_bytes) {
    ERR_raise(ERR_LIB_PROV, PROV_R_WRONG_CIPHERTEXT_SIZE);
    return 0;
  }
  if (kaiburr_dec(ctx->provctx, v, ss, ct, ctx->key->priv) != 0)
    return 0;
  *sslen = KAIBURR_SHARED_SECRET_BYTES;
  return 1;
}

const OSSL_DISPATCH kaiburr_kem_functions[] = {
  { OSSL_FUNC_KEM_NEWCTX, (OSSL_FUNC)kaiburr_kem_newctx },
  { OSSL_FUNC_KEM_FREECTX, (OSSL_FUNC)kaiburr_kem_freectx },
  { OSSL_FUNC_KEM_DUPCTX, (OSSL_FUNC)kaiburr_kem_dupctx },
  { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (OSSL_FUNC)kaiburr_kem_encapsulate_init },
  { OSSL_FUNC_KEM_ENCAPSULATE, (OSSL_FUNC)kaiburr_kem_encapsulate },
  { OSSL_FUNC_KEM_DECAPSULATE_INIT, (OSSL_FUNC)kaiburr_kem_decapsulate_init },
  { OSSL_FUNC_KEM_DECAPSULATE, (OSSL_FUNC)kaiburr_kem_decapsulate },
  { OSSL_FUNC_KEM_SET_CTX_PARAMS, (OSSL_FUNC)kaiburr_kem_set_ctx_params },
  { OSSL_FUNC_KEM_SETTABLE_CTX_PARAMS,
    (OSSL_FUNC)kaiburr_kem_settable_ctx_params },
  OSSL_DISPATCH_END
};
