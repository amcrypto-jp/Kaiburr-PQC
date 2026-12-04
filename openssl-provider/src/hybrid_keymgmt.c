/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "hybrid.h"

typedef struct {
  KAIBURR_PROV_CTX *provctx;
  const KAIBURR_HYBRID_VINFO *v;
  int selection;
  unsigned char seed[HYBRID_SEED_BYTES];
  int has_seed;
} KAIBURR_HYBRID_GEN_CTX;

static void hybrid_clear_material(KAIBURR_HYBRID_KEY *key)
{
  if (key == NULL)
    return;
  OPENSSL_secure_clear_free(key->kpriv, key->v->kem->private_key_bytes);
  OPENSSL_free(key->kpub);
  key->kpriv = NULL;
  key->kpub = NULL;
  EVP_PKEY_free(key->xkey);
  key->xkey = NULL;
  key->has_kpub = key->has_kpriv = 0;
  key->has_xpub = key->has_xpriv = 0;
  OPENSSL_secure_clear_free(key->kseed, KAIBURR_KEYPAIR_COIN_BYTES);
  key->kseed = NULL;
  OPENSSL_cleanse(key->xpub, sizeof(key->xpub));
}

int kaiburr_hybrid_key_up_ref(KAIBURR_HYBRID_KEY *key)
{
  return kaiburr_ref_up(key->provctx, &key->references);
}

void kaiburr_hybrid_key_free(void *vkey)
{
  KAIBURR_HYBRID_KEY *key = vkey;

  if (key == NULL || !kaiburr_ref_down(key->provctx, &key->references))
    return;
  hybrid_clear_material(key);
  OPENSSL_free(key);
}

static KAIBURR_HYBRID_KEY *hybrid_key_new(void *provctx,
                                          const KAIBURR_HYBRID_VINFO *v)
{
  KAIBURR_HYBRID_KEY *key;

  if (!kaiburr_prov_is_running(provctx))
    return NULL;
  key = OPENSSL_zalloc(sizeof(*key));
  if (key != NULL) {
    key->provctx = provctx;
    key->v = v;
    key->references = 1;
  }
  return key;
}

static int hybrid_allocate_keypair(KAIBURR_HYBRID_KEY *key)
{
  if (key->kpub == NULL)
    key->kpub = OPENSSL_malloc(key->v->kem->public_key_bytes);
  if (key->kpriv == NULL)
    key->kpriv = OPENSSL_secure_malloc(key->v->kem->private_key_bytes);
  if (key->kpub == NULL || key->kpriv == NULL) {
    OPENSSL_free(key->kpub);
    OPENSSL_secure_clear_free(key->kpriv, key->v->kem->private_key_bytes);
    key->kpub = key->kpriv = NULL;
    return 0;
  }
  return 1;
}

static int hybrid_get_public(const KAIBURR_HYBRID_KEY *key, unsigned char *out)
{
  if (!key->has_kpub || !key->has_xpub)
    return 0;
  memcpy(out, key->kpub, key->v->kem->public_key_bytes);
  memcpy(out + key->v->kem->public_key_bytes, key->xpub, X25519_BYTES);
  return 1;
}

static int hybrid_get_private(const KAIBURR_HYBRID_KEY *key,
                              const unsigned char *prefix, size_t prefix_len,
                              unsigned char *out)
{
  unsigned char scalar[X25519_BYTES];
  int ok = key->has_kpriv && key->has_xpriv
           && kaiburr_x25519_get_private(key->xkey, scalar);

  if (ok) {
    memcpy(out, prefix, prefix_len);
    memcpy(out + prefix_len, scalar, sizeof(scalar));
  }
  OPENSSL_cleanse(scalar, sizeof(scalar));
  return ok;
}

static int hybrid_set_public(KAIBURR_HYBRID_KEY *key,
                             const unsigned char *pub, size_t publen)
{
  const KAIBURR_HYBRID_VINFO *v = key->v;

  if (key->has_kpub || key->has_xpub || key->has_kpriv || key->has_xpriv
      || key->kseed != NULL || key->xkey != NULL) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    return 0;
  }
  if (publen != v->client_share_bytes) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
    return 0;
  }
  if (!kaiburr_public_encoding_valid(v->kem, pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
    return 0;
  }
  key->kpub = OPENSSL_malloc(v->kem->public_key_bytes);
  if (key->kpub == NULL)
    return 0;
  memcpy(key->kpub, pub, v->kem->public_key_bytes);
  key->xkey = kaiburr_x25519_public_key(key->provctx,
                                        pub + v->kem->public_key_bytes);
  if (key->xkey == NULL) {
    OPENSSL_free(key->kpub);
    key->kpub = NULL;
    return 0;
  }
  memcpy(key->xpub, pub + v->kem->public_key_bytes, X25519_BYTES);
  key->has_kpub = key->has_xpub = 1;
  return 1;
}

static int hybrid_key_has(const void *vkey, int selection)
{
  const KAIBURR_HYBRID_KEY *key = vkey;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx))
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0
      && (!key->has_kpub || !key->has_xpub))
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
      && (!key->has_kpriv || !key->has_xpriv))
    return 0;
  return 1;
}

static int hybrid_key_match(const void *vkey1, const void *vkey2, int selection)
{
  const KAIBURR_HYBRID_KEY *key1 = vkey1;
  const KAIBURR_HYBRID_KEY *key2 = vkey2;
  unsigned char priv1[X25519_BYTES], priv2[X25519_BYTES];
  int ret = 1;

  if (key1 == NULL || key2 == NULL || key1->v != key2->v
      || !kaiburr_prov_is_running(key1->provctx))
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
    if (!key1->has_kpub || !key2->has_kpub
        || CRYPTO_memcmp(key1->kpub, key2->kpub,
                         key1->v->kem->public_key_bytes) != 0
        || !key1->has_xpub || !key2->has_xpub
        || CRYPTO_memcmp(key1->xpub, key2->xpub, X25519_BYTES) != 0)
      return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
    if (!key1->has_kpriv || !key2->has_kpriv
        || CRYPTO_memcmp(key1->kpriv, key2->kpriv,
                         key1->v->kem->private_key_bytes) != 0
        || !key1->has_xpriv || !key2->has_xpriv)
      ret = 0;
    else if (key1->xkey != key2->xkey)
      ret = kaiburr_x25519_get_private(key1->xkey, priv1)
            && kaiburr_x25519_get_private(key2->xkey, priv2)
            && CRYPTO_memcmp(priv1, priv2, sizeof(priv1)) == 0;
  }
  OPENSSL_cleanse(priv1, sizeof(priv1));
  OPENSSL_cleanse(priv2, sizeof(priv2));
  return ret;
}

static int hybrid_pairwise_test(const KAIBURR_HYBRID_KEY *key, int fixed)
{
  static const unsigned char fixed_coins[KAIBURR_ENCAP_COIN_BYTES] = {0};
  static const unsigned char fixed_scalar[X25519_BYTES] = {0x42};
  unsigned char *ct = NULL;
  EVP_PKEY *peer = NULL;
  unsigned char ss1[HYBRID_SHARED_SECRET_BYTES];
  unsigned char ss2[HYBRID_SHARED_SECRET_BYTES];
  int ret = 0;

  ct = OPENSSL_malloc(key->v->server_share_bytes);
  if (ct == NULL)
    goto end;
  peer = kaiburr_x25519_public_key(key->provctx, key->xpub);
  if (peer == NULL
      || kaiburr_hybrid_encap_components(key->provctx, key->v, key->kpub, peer,
                                         fixed ? fixed_coins : NULL,
                                         fixed ? fixed_scalar : NULL, ct, ss1) != HYBRID_OK
      || kaiburr_hybrid_decap_components(key->provctx, key->v, key->kpriv,
                                         key->xkey, ct, ss2) != HYBRID_OK)
    goto end;
  ret = CRYPTO_memcmp(ss1, ss2, sizeof(ss1)) == 0;
  if (!ret)
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);

end:
  OPENSSL_free(ct);
  EVP_PKEY_free(peer);
  OPENSSL_cleanse(ss1, sizeof(ss1));
  OPENSSL_cleanse(ss2, sizeof(ss2));
  return ret;
}

static int hybrid_key_validate(const void *vkey, int selection, int check_type)
{
  const KAIBURR_HYBRID_KEY *key = vkey;

  (void)check_type;
  if (!hybrid_key_has(key, selection))
    return 0;
  if (key->has_kpub && !kaiburr_public_encoding_valid(key->v->kem, key->kpub))
    return 0;
  if (key->has_kpriv
      && !kaiburr_private_encoding_valid(key->v->kem, key->kpriv))
    return 0;
  if (key->has_kpub && key->has_kpriv
      && CRYPTO_memcmp(key->kpub,
                       key->kpriv + kaiburr_public_key_offset(key->v->kem),
                       key->v->kem->public_key_bytes) != 0)
    return 0;
  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != OSSL_KEYMGMT_SELECT_KEYPAIR
         || hybrid_pairwise_test(key, 0);
}

static void *hybrid_key_dup(const void *vfrom, int selection)
{
  const KAIBURR_HYBRID_KEY *from = vfrom;
  KAIBURR_HYBRID_KEY *to;

  if (from == NULL || (to = hybrid_key_new(from->provctx, from->v)) == NULL)
    return NULL;
  if ((selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0 && from->has_xpub) {
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0
        && from->has_xpriv) {
      /* Nested handles are immutable and can belong to an opaque backend. */
      if (!EVP_PKEY_up_ref(from->xkey))
        goto err;
      to->xkey = from->xkey;
    } else {
      to->xkey = kaiburr_x25519_public_key(from->provctx, from->xpub);
      if (to->xkey == NULL)
        goto err;
    }
    memcpy(to->xpub, from->xpub, X25519_BYTES);
    to->has_xpub = 1;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && from->has_kpub) {
    to->kpub = OPENSSL_malloc(from->v->kem->public_key_bytes);
    if (to->kpub == NULL)
      goto err;
    memcpy(to->kpub, from->kpub, from->v->kem->public_key_bytes);
    to->has_kpub = 1;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
    if (from->has_kpriv) {
      to->kpriv = kaiburr_secure_memdup(from->kpriv, from->v->kem->private_key_bytes);
      if (to->kpriv == NULL)
        goto err;
      to->has_kpriv = 1;
    }
    to->has_xpriv = from->has_xpriv;
    if (from->kseed != NULL) {
      to->kseed = kaiburr_secure_memdup(from->kseed, KAIBURR_KEYPAIR_COIN_BYTES);
      if (to->kseed == NULL)
        goto err;
    }
  }
  return to;

err:
  kaiburr_hybrid_key_free(to);
  return NULL;
}

static int hybrid_get_key_param(const KAIBURR_HYBRID_KEY *key, OSSL_PARAM *p,
                                size_t len, const unsigned char *private_prefix)
{
  if (p == NULL)
    return 1;
  if (p->data_type != OSSL_PARAM_OCTET_STRING)
    return 0;
  p->return_size = len;
  if (p->data == NULL)
    return 1;
  if (p->data_size < len)
    return 0;
  return private_prefix != NULL
         ? hybrid_get_private(key, private_prefix, len - X25519_BYTES, p->data)
         : hybrid_get_public(key, p->data);
}

static int hybrid_key_get_params(void *vkey, OSSL_PARAM params[])
{
  KAIBURR_HYBRID_KEY *key = vkey;
  OSSL_PARAM *p;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx)
      || !kaiburr_key_get_variant_params(key->v->kem, key->v->server_share_bytes,
                                        params))
    return 0;

  if (key->has_kpub && key->has_xpub) {
    size_t len = key->v->client_share_bytes;

    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PUB_KEY);
    if (!hybrid_get_key_param(key, p, len, NULL))
      return 0;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
    if (!hybrid_get_key_param(key, p, len, NULL))
      return 0;
  }
  if (key->has_kpriv && key->has_xpriv
      && !hybrid_get_key_param(key, OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY),
                               key->v->kem->private_key_bytes + X25519_BYTES, key->kpriv))
    return 0;
  return key->kseed == NULL
         || hybrid_get_key_param(key, OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_ML_KEM_SEED),
                                 HYBRID_SEED_BYTES, key->kseed);
}

static int hybrid_key_set_params(void *vkey, const OSSL_PARAM params[])
{
  KAIBURR_HYBRID_KEY *key = vkey;
  const OSSL_PARAM *p;
  const unsigned char *pub;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx))
    return 0;
  if (params == NULL)
    return 1;
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
  if (p == NULL)
    return 1;
  if (!kaiburr_param_octets(p, key->v->client_share_bytes, &pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
    return 0;
  }
  return hybrid_set_public(key, pub, key->v->client_share_bytes);
}

static int hybrid_key_import(void *vkey, int selection,
                             const OSSL_PARAM params[])
{
  KAIBURR_HYBRID_KEY *key = vkey;
  const unsigned char *seed = NULL, *priv = NULL, *pub;
  const KAIBURR_HYBRID_VINFO *v;
  size_t expected_privlen;
  int include_private;
  int ret = 0;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx)
      || key->has_kpub || key->has_kpriv
      || key->has_xpub || key->has_xpriv || key->kseed != NULL
      || key->xkey != NULL
      || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
    return 0;
  v = key->v;
  expected_privlen = v->kem->private_key_bytes + X25519_BYTES;
  include_private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
  if ((include_private
       && (!kaiburr_param_optional_octets(params, OSSL_PKEY_PARAM_ML_KEM_SEED,
                                          HYBRID_SEED_BYTES, &seed)
           || !kaiburr_param_optional_octets(params, OSSL_PKEY_PARAM_PRIV_KEY,
                                             expected_privlen, &priv)))
      || !kaiburr_param_optional_octets(params, OSSL_PKEY_PARAM_PUB_KEY,
                                        v->client_share_bytes, &pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
    return 0;
  }
  /* As for pure keys, public data alone may satisfy a keypair selection. */
  if (seed == NULL && priv == NULL
      && (pub == NULL || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
    return 0;
  }

  if (seed != NULL || priv != NULL) {
    if (!hybrid_allocate_keypair(key)) {
      ERR_raise(ERR_LIB_PROV, ERR_R_MALLOC_FAILURE);
      goto end;
    }
    if (seed != NULL) {
      if (kaiburr_keypair_derand(key->provctx, v->kem, key->kpub, key->kpriv,
                                 seed) != 0)
        goto end;
      key->xkey = kaiburr_x25519_keygen(key->provctx,
                                        seed + KAIBURR_KEYPAIR_COIN_BYTES);
    } else {
      if (!kaiburr_private_encoding_valid(v->kem, priv)) {
        ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
        goto end;
      }
      memcpy(key->kpriv, priv, v->kem->private_key_bytes);
      memcpy(key->kpub, priv + kaiburr_public_key_offset(v->kem),
             v->kem->public_key_bytes);
      key->xkey = kaiburr_x25519_keygen(key->provctx,
                                        priv + v->kem->private_key_bytes);
    }
    if (key->xkey == NULL
        || kaiburr_x25519_get_public(key->xkey, key->xpub) != HYBRID_OK) {
      ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
      goto end;
    }
    if ((pub != NULL
         && (CRYPTO_memcmp(key->kpub, pub, v->kem->public_key_bytes) != 0
             || CRYPTO_memcmp(key->xpub, pub + v->kem->public_key_bytes,
                              X25519_BYTES) != 0))
        || (seed != NULL && priv != NULL
            && (CRYPTO_memcmp(key->kpriv, priv, v->kem->private_key_bytes) != 0
                || CRYPTO_memcmp(seed + KAIBURR_KEYPAIR_COIN_BYTES,
                                 priv + v->kem->private_key_bytes,
                                 X25519_BYTES) != 0))) {
      ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
      goto end;
    }
    if (seed == NULL && !hybrid_pairwise_test(key, key->provctx->fixed_import_pct))
      goto end;
    if (seed != NULL && key->provctx->retain_seed) {
      key->kseed = kaiburr_secure_memdup(seed, KAIBURR_KEYPAIR_COIN_BYTES);
      if (key->kseed == NULL)
        goto end;
    }
    key->has_kpub = key->has_kpriv = key->has_xpub = key->has_xpriv = 1;
    ret = 1;
  } else {
    ret = hybrid_set_public(key, pub, v->client_share_bytes);
  }

end:
  if (!ret)
    hybrid_clear_material(key);
  return ret;
}

static int hybrid_key_export(void *vkey, int selection,
                             OSSL_CALLBACK *param_cb, void *cbarg)
{
  KAIBURR_HYBRID_KEY *key = vkey;
  unsigned char *pub = NULL, *priv = NULL, *staged_seed = NULL;
  OSSL_PARAM params[4];
  size_t privlen, n = 0;
  int ret = 0;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx)
      || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
    return 0;
  privlen = key->v->kem->private_key_bytes + X25519_BYTES;
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->has_kpub) {
    pub = OPENSSL_malloc(key->v->client_share_bytes);
    if (pub == NULL || !hybrid_get_public(key, pub))
      goto end;
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, pub, key->v->client_share_bytes);
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_kpriv) {
    priv = OPENSSL_secure_malloc(privlen);
    if (priv == NULL || !hybrid_get_private(key, key->kpriv,
                                            key->v->kem->private_key_bytes, priv))
      goto end;
    if (key->kseed != NULL) {
      staged_seed = OPENSSL_secure_malloc(HYBRID_SEED_BYTES);
      if (staged_seed == NULL)
        goto end;
      memcpy(staged_seed, key->kseed, KAIBURR_KEYPAIR_COIN_BYTES);
      /* Use the same backend-authorized scalar representation in both exports. */
      memcpy(staged_seed + KAIBURR_KEYPAIR_COIN_BYTES,
             priv + key->v->kem->private_key_bytes, X25519_BYTES);
      params[n++] = OSSL_PARAM_construct_octet_string(
          OSSL_PKEY_PARAM_ML_KEM_SEED, staged_seed, HYBRID_SEED_BYTES);
    }
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PRIV_KEY, priv, privlen);
  }
  if (n == 0)
    goto end;
  params[n] = OSSL_PARAM_construct_end();
  ret = param_cb(params, cbarg);

end:
  OPENSSL_free(pub);
  OPENSSL_secure_clear_free(staged_seed, HYBRID_SEED_BYTES);
  OPENSSL_secure_clear_free(priv, privlen);
  return ret;
}

static int hybrid_gen_set_params(void *vgctx, const OSSL_PARAM params[])
{
  KAIBURR_HYBRID_GEN_CTX *gctx = vgctx;
  const OSSL_PARAM *p;

  if (gctx == NULL || !kaiburr_prov_is_running(gctx->provctx))
    return 0;
  if (params == NULL)
    return 1;
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
  if (p != NULL && !kaiburr_param_string_equals(p, gctx->v->name)) {
    ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
    return 0;
  }
  return kaiburr_param_get_secret(
      OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED),
      gctx->seed, sizeof(gctx->seed), &gctx->has_seed);
}

static void hybrid_gen_cleanup(void *vgctx)
{
  KAIBURR_HYBRID_GEN_CTX *gctx = vgctx;

  OPENSSL_clear_free(gctx, sizeof(*gctx));
}

static void *hybrid_gen_init(void *provctx, int selection,
                             const OSSL_PARAM params[],
                             const KAIBURR_HYBRID_VINFO *v)
{
  KAIBURR_HYBRID_GEN_CTX *gctx;

  if (!kaiburr_prov_is_running(provctx)
      || (selection & (OSSL_KEYMGMT_SELECT_PRIVATE_KEY
                       | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) == 0)
    return NULL;
  gctx = OPENSSL_zalloc(sizeof(*gctx));
  if (gctx == NULL)
    return NULL;
  gctx->provctx = provctx;
  gctx->v = v;
  gctx->selection = selection;
  if (hybrid_gen_set_params(gctx, params))
    return gctx;
  hybrid_gen_cleanup(gctx);
  return NULL;
}

static void *hybrid_gen(void *vgctx, OSSL_CALLBACK *cb, void *cbarg)
{
  KAIBURR_HYBRID_GEN_CTX *gctx = vgctx;
  KAIBURR_HYBRID_KEY *key = NULL;
  unsigned char coins[KAIBURR_KEYPAIR_COIN_BYTES];

  (void)cb;
  (void)cbarg;
  if (gctx == NULL || !kaiburr_prov_is_running(gctx->provctx)
      || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
         == OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
    return NULL;
  key = hybrid_key_new(gctx->provctx, gctx->v);
  if (key == NULL
      || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
    return key;
  if (!hybrid_allocate_keypair(key))
    goto err;
  if (gctx->has_seed) {
    memcpy(coins, gctx->seed, sizeof(coins));
    if (key->provctx->retain_seed) {
      key->kseed = kaiburr_secure_memdup(gctx->seed, KAIBURR_KEYPAIR_COIN_BYTES);
      if (key->kseed == NULL)
        goto err;
    }
  } else if (!kaiburr_random(gctx->provctx, coins, sizeof(coins))) {
    goto err;
  }
  if (kaiburr_keypair_derand(key->provctx, key->v->kem,
                             key->kpub, key->kpriv, coins) != 0)
    goto err;
  key->xkey = kaiburr_x25519_keygen(
      gctx->provctx,
      gctx->has_seed ? gctx->seed + KAIBURR_KEYPAIR_COIN_BYTES : NULL);
  if (key->xkey == NULL
      || kaiburr_x25519_get_public(key->xkey, key->xpub) != HYBRID_OK)
    goto err;
  key->has_kpub = key->has_kpriv = 1;
  key->has_xpub = key->has_xpriv = 1;
  kaiburr_clear_secret(gctx->seed, sizeof(gctx->seed), &gctx->has_seed);
  OPENSSL_cleanse(coins, sizeof(coins));
  return key;

err:
  OPENSSL_cleanse(coins, sizeof(coins));
  kaiburr_hybrid_key_free(key);
  return NULL;
}

#define DECLARE_HYBRID_KEYMGMT(tag, index)                                         \
  static void *kaiburr##tag##x25519_new(void *provctx)                             \
  {                                                                                \
    return hybrid_key_new(provctx, &kaiburr_hybrid_variants[index]);               \
  }                                                                                \
  static void *kaiburr##tag##x25519_gen_init(                                      \
      void *provctx, int selection, const OSSL_PARAM params[])                     \
  {                                                                                \
    return hybrid_gen_init(provctx, selection, params,                             \
                           &kaiburr_hybrid_variants[index]);                       \
  }                                                                                \
  const OSSL_DISPATCH kaiburr##tag##x25519_keymgmt_functions[] = {                 \
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)kaiburr##tag##x25519_new },                \
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)kaiburr_hybrid_key_free },                \
    { OSSL_FUNC_KEYMGMT_GEN_INIT,                                                  \
      (OSSL_FUNC)kaiburr##tag##x25519_gen_init },                                  \
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)hybrid_gen_set_params },        \
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                       \
      (OSSL_FUNC)kaiburr_gen_settable_params },                                    \
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)hybrid_gen },                              \
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)hybrid_gen_cleanup },              \
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)hybrid_key_get_params },            \
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                           \
      (OSSL_FUNC)kaiburr_key_gettable_params },                                    \
    { OSSL_FUNC_KEYMGMT_SET_PARAMS, (OSSL_FUNC)hybrid_key_set_params },            \
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                           \
      (OSSL_FUNC)kaiburr_key_settable_params },                                    \
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)hybrid_key_has },                          \
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)hybrid_key_match },                      \
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)hybrid_key_validate },                \
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)hybrid_key_dup },                          \
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)hybrid_key_import },                    \
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                              \
      (OSSL_FUNC)kaiburr_key_imexport_types },                                     \
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)hybrid_key_export },                    \
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                              \
      (OSSL_FUNC)kaiburr_key_imexport_types },                                     \
    OSSL_DISPATCH_END                                                              \
  }

DECLARE_HYBRID_KEYMGMT(1792, 0);
DECLARE_HYBRID_KEYMGMT(4608, 1);
DECLARE_HYBRID_KEYMGMT(6144, 2);
