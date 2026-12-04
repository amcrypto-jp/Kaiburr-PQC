/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <string.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/proverr.h>
#include "provider.h"
#include "ref/fips202.h"

#define CORE_SVP_CLASSICAL_BITS "kaiburr-core-svp-classical-bits"
#define CORE_SVP_QUANTUM_BITS "kaiburr-core-svp-quantum-bits"
#define LATTICE_ESTIMATOR_LOG2 "kaiburr-lattice-estimator-log2"

typedef struct {
  KAIBURR_PROV_CTX *provctx;
  const KAIBURR_VINFO *v;
  int selection;
  unsigned char seed[KAIBURR_KEYPAIR_COIN_BYTES];
  int has_seed;
} KAIBURR_GEN_CTX;

size_t kaiburr_public_key_offset(const KAIBURR_VINFO *v)
{
  return 384 * (size_t)v->k;
}

static void clear_key_material(KAIBURR_KEY *key)
{
  if (key == NULL)
    return;
  OPENSSL_secure_clear_free(key->priv, key->v->private_key_bytes);
  OPENSSL_free(key->pub);
  key->priv = NULL;
  key->pub = NULL;
  key->has_priv = 0;
  key->has_pub = 0;
  OPENSSL_secure_clear_free(key->seed, KAIBURR_KEYPAIR_COIN_BYTES);
  key->seed = NULL;
}

static KAIBURR_KEY *kaiburr_key_new(void *provctx, const KAIBURR_VINFO *v)
{
  KAIBURR_KEY *key;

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

int kaiburr_key_up_ref(KAIBURR_KEY *key)
{
  return kaiburr_ref_up(key->provctx, &key->references);
}

static int allocate_public_key(KAIBURR_KEY *key)
{
  if (key->pub == NULL)
    key->pub = OPENSSL_malloc(key->v->public_key_bytes);
  return key->pub != NULL;
}

static int allocate_keypair(KAIBURR_KEY *key)
{
  if (!allocate_public_key(key))
    return 0;
  if (key->priv == NULL)
    key->priv = OPENSSL_secure_malloc(key->v->private_key_bytes);
  if (key->priv == NULL) {
    OPENSSL_free(key->pub);
    key->pub = NULL;
    return 0;
  }
  return 1;
}

void kaiburr_key_free(void *vkey)
{
  KAIBURR_KEY *key = vkey;

  if (key == NULL || !kaiburr_ref_down(key->provctx, &key->references))
    return;
  clear_key_material(key);
  OPENSSL_free(key);
}

static int canonical_poly_encoding(const unsigned char *data, size_t len)
{
  unsigned int bad = 0;
  size_t i;

  if (len % 384 != 0)
    return 0;
  for (i = 0; i < len; i += 3) {
    uint32_t v0 = (data[i] | ((uint32_t)data[i+1] << 8)) & 0xFFF;
    uint32_t v1 = ((data[i+1] >> 4) | ((uint32_t)data[i+2] << 4)) & 0xFFF;

    bad |= (v0 >= 3329) | (v1 >= 3329);
  }
  return bad == 0;
}

int kaiburr_public_encoding_valid(const KAIBURR_VINFO *v,
                                  const unsigned char *pub)
{
  /* Only t_hat is encoded; the trailing rho is unrestricted. */
  return canonical_poly_encoding(pub, v->public_key_bytes - 32);
}

int kaiburr_private_encoding_valid(const KAIBURR_VINFO *v,
                                   const unsigned char *priv)
{
  const unsigned char *pub = priv + kaiburr_public_key_offset(v);
  unsigned char digest[32];
  int ok;

  ok = canonical_poly_encoding(priv, kaiburr_public_key_offset(v));
  ok &= kaiburr_public_encoding_valid(v, pub);
  sha3_256(digest, pub, v->public_key_bytes);
  ok &= CRYPTO_memcmp(digest, priv + v->private_key_bytes - 64,
                      sizeof(digest)) == 0;
  OPENSSL_cleanse(digest, sizeof(digest));
  return ok;
}

static int kaiburr_key_has(const void *vkey, int selection)
{
  const KAIBURR_KEY *key = vkey;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx))
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && !key->has_pub)
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && !key->has_priv)
    return 0;
  return 1;
}

static int kaiburr_key_match(const void *vkey1, const void *vkey2,
                             int selection)
{
  const KAIBURR_KEY *key1 = vkey1;
  const KAIBURR_KEY *key2 = vkey2;

  if (key1 == NULL || key2 == NULL || key1->v != key2->v
      || !kaiburr_prov_is_running(key1->provctx))
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
    if (!key1->has_pub || !key2->has_pub
        || CRYPTO_memcmp(key1->pub, key2->pub,
                         key1->v->public_key_bytes) != 0)
      return 0;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
    if (!key1->has_priv || !key2->has_priv
        || CRYPTO_memcmp(key1->priv, key2->priv,
                         key1->v->private_key_bytes) != 0)
      return 0;
  }
  return 1;
}

/* Run only on structurally checked key material. Fixed coins are for import
 * in environments without a DRBG; explicit pairwise validation uses fresh coins. */
static int kaiburr_pairwise_test(const KAIBURR_KEY *key, int fixed)
{
  unsigned char *ct = NULL;
  unsigned char coins[KAIBURR_ENCAP_COIN_BYTES] = {0};
  unsigned char ss1[KAIBURR_SHARED_SECRET_BYTES];
  unsigned char ss2[KAIBURR_SHARED_SECRET_BYTES];
  int ret = 0;

  if (!fixed && !kaiburr_random(key->provctx, coins, sizeof(coins)))
    goto end;
  ct = OPENSSL_malloc(key->v->ciphertext_bytes);
  if (ct == NULL)
    goto end;
  if (kaiburr_enc_derand(key->provctx, key->v, ct, ss1, key->pub, coins) != 0
      || kaiburr_dec(key->provctx, key->v, ss2, ct, key->priv) != 0)
    goto end;
  ret = CRYPTO_memcmp(ss1, ss2, sizeof(ss1)) == 0;
  if (!ret)
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);

end:
  OPENSSL_free(ct);
  OPENSSL_cleanse(coins, sizeof(coins));
  OPENSSL_cleanse(ss1, sizeof(ss1));
  OPENSSL_cleanse(ss2, sizeof(ss2));
  return ret;
}

static int kaiburr_key_validate(const void *vkey, int selection, int check_type)
{
  const KAIBURR_KEY *key = vkey;

  (void)check_type;
  if (!kaiburr_key_has(key, selection))
    return 0;
  if (key->has_pub && !kaiburr_public_encoding_valid(key->v, key->pub))
    return 0;
  if (key->has_priv && !kaiburr_private_encoding_valid(key->v, key->priv))
    return 0;
  if (key->has_priv && key->has_pub
      && CRYPTO_memcmp(key->pub, key->priv + kaiburr_public_key_offset(key->v),
                       key->v->public_key_bytes) != 0)
    return 0;
  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != OSSL_KEYMGMT_SELECT_KEYPAIR
         || kaiburr_pairwise_test(key, 0);
}

static void *kaiburr_key_dup(const void *vfrom, int selection)
{
  const KAIBURR_KEY *from = vfrom;
  KAIBURR_KEY *to;

  if (from == NULL || (to = kaiburr_key_new(from->provctx, from->v)) == NULL)
    return NULL;
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && from->has_pub) {
    if (!allocate_public_key(to))
      goto err;
    memcpy(to->pub, from->pub, from->v->public_key_bytes);
    to->has_pub = 1;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && from->has_priv) {
    to->priv = kaiburr_secure_memdup(from->priv, from->v->private_key_bytes);
    if (to->priv == NULL)
      goto err;
    to->has_priv = 1;
    if (from->seed != NULL) {
      to->seed = kaiburr_secure_memdup(from->seed, KAIBURR_KEYPAIR_COIN_BYTES);
      if (to->seed == NULL)
        goto err;
    }
  }
  return to;

err:
  kaiburr_key_free(to);
  return NULL;
}

/* Pure and hybrid keys report the estimates of their Kaiburr parameter set. */
int kaiburr_key_get_variant_params(const KAIBURR_VINFO *v, size_t max_size,
                                   OSSL_PARAM params[])
{
  OSSL_PARAM *cost = OSSL_PARAM_locate(params, LATTICE_ESTIMATOR_LOG2);

  return kaiburr_param_set_int(params, OSSL_PKEY_PARAM_BITS, (int)v->dimension)
         && kaiburr_param_set_int(params, OSSL_PKEY_PARAM_SECURITY_BITS,
                                  KAIBURR_SECURITY_BITS)
         && kaiburr_param_set_int(params, OSSL_PKEY_PARAM_MAX_SIZE, (int)max_size)
         && kaiburr_param_set_int(params, CORE_SVP_CLASSICAL_BITS,
                                  v->core_svp_classical_bits)
         && kaiburr_param_set_int(params, CORE_SVP_QUANTUM_BITS,
                                  v->core_svp_quantum_bits)
         && (cost == NULL || OSSL_PARAM_set_double(cost, v->lattice_estimator_log2));
}

static int kaiburr_key_get_params(void *vkey, OSSL_PARAM params[])
{
  KAIBURR_KEY *key = vkey;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx)
      || !kaiburr_key_get_variant_params(key->v, key->v->ciphertext_bytes, params))
    return 0;
  if (key->has_pub) {
    if (!kaiburr_param_set_octets(params, OSSL_PKEY_PARAM_PUB_KEY,
                                  key->pub, key->v->public_key_bytes)
        || !kaiburr_param_set_octets(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                     key->pub, key->v->public_key_bytes))
      return 0;
  }
  if (key->has_priv
      && !kaiburr_param_set_octets(params, OSSL_PKEY_PARAM_PRIV_KEY,
                                   key->priv, key->v->private_key_bytes))
    return 0;
  if (key->seed != NULL
      && !kaiburr_param_set_octets(params, OSSL_PKEY_PARAM_ML_KEM_SEED,
                                   key->seed, KAIBURR_KEYPAIR_COIN_BYTES))
    return 0;
  return 1;
}

const OSSL_PARAM *kaiburr_key_gettable_params(void *provctx)
{
  static const OSSL_PARAM params[] = {
    OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, NULL),
    OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, NULL),
    OSSL_PARAM_int(CORE_SVP_CLASSICAL_BITS, NULL),
    OSSL_PARAM_int(CORE_SVP_QUANTUM_BITS, NULL),
    OSSL_PARAM_double(LATTICE_ESTIMATOR_LOG2, NULL),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END
  };

  (void)provctx;
  return params;
}

static int kaiburr_key_set_params(void *vkey, const OSSL_PARAM params[])
{
  KAIBURR_KEY *key = vkey;
  const OSSL_PARAM *p;
  const unsigned char *pub;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx))
    return 0;
  if (params == NULL)
    return 1;
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY);
  if (p == NULL)
    return 1;
  if (!kaiburr_param_octets(p, key->v->public_key_bytes, &pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
    return 0;
  }
  if (key->has_pub || key->has_priv || key->seed != NULL) {
    ERR_raise(ERR_LIB_PROV, PROV_R_OPERATION_NOT_SUPPORTED_FOR_THIS_KEYTYPE);
    return 0;
  }
  if (!kaiburr_public_encoding_valid(key->v, pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
    return 0;
  }
  if (!allocate_public_key(key))
    return 0;
  memcpy(key->pub, pub, key->v->public_key_bytes);
  key->has_pub = 1;
  return 1;
}

const OSSL_PARAM *kaiburr_key_settable_params(void *provctx)
{
  static const OSSL_PARAM params[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, NULL, 0),
    OSSL_PARAM_END
  };

  (void)provctx;
  return params;
}

const OSSL_PARAM *kaiburr_key_imexport_types(int selection)
{
  static const OSSL_PARAM types[] = {
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
    OSSL_PARAM_END
  };

  return (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) != 0 ? types : NULL;
}

static int kaiburr_key_import(void *vkey, int selection,
                              const OSSL_PARAM params[])
{
  KAIBURR_KEY *key = vkey;
  const unsigned char *seed = NULL, *priv = NULL, *pub;
  const KAIBURR_VINFO *v;
  int include_private;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx)
      || key->has_pub || key->has_priv
      || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
    return 0;
  v = key->v;
  include_private = (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0;
  if ((include_private
       && (!kaiburr_param_optional_octets(params, OSSL_PKEY_PARAM_ML_KEM_SEED,
                                          KAIBURR_KEYPAIR_COIN_BYTES, &seed)
           || !kaiburr_param_optional_octets(params, OSSL_PKEY_PARAM_PRIV_KEY,
                                             v->private_key_bytes, &priv)))
      || !kaiburr_param_optional_octets(params, OSSL_PKEY_PARAM_PUB_KEY,
                                        v->public_key_bytes, &pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY_LENGTH);
    return 0;
  }
  /* As with ML-KEM, public data alone may satisfy a keypair selection. OpenSSL
   * uses one for raw public keys and to export keys between providers. */
  if (seed == NULL && priv == NULL
      && (pub == NULL || (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) == 0)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_MISSING_KEY);
    return 0;
  }

  if (seed != NULL) {
    if (!allocate_keypair(key)
        || kaiburr_keypair_derand(key->provctx, v, key->pub, key->priv,
                                  seed) != 0)
      goto err;
    if ((priv != NULL
         && CRYPTO_memcmp(key->priv, priv, v->private_key_bytes) != 0)
        || (pub != NULL
            && CRYPTO_memcmp(key->pub, pub, v->public_key_bytes) != 0)) {
      ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
      goto err;
    }
    if (key->provctx->retain_seed) {
      key->seed = kaiburr_secure_memdup(seed, KAIBURR_KEYPAIR_COIN_BYTES);
      if (key->seed == NULL)
        goto err;
    }
    key->has_pub = key->has_priv = 1;
    return 1;
  }

  if (priv != NULL) {
    if (!kaiburr_private_encoding_valid(v, priv)
        || (pub != NULL
            && CRYPTO_memcmp(priv + kaiburr_public_key_offset(v),
                             pub, v->public_key_bytes) != 0)) {
      ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
      return 0;
    }
    if (!allocate_keypair(key))
      return 0;
    memcpy(key->priv, priv, v->private_key_bytes);
    memcpy(key->pub, priv + kaiburr_public_key_offset(v), v->public_key_bytes);
    if (!kaiburr_pairwise_test(key, key->provctx->fixed_import_pct))
      goto err;
    key->has_pub = key->has_priv = 1;
    return 1;
  }

  if (!kaiburr_public_encoding_valid(v, pub)) {
    ERR_raise(ERR_LIB_PROV, PROV_R_INVALID_KEY);
    return 0;
  }
  if (!allocate_public_key(key))
    return 0;
  memcpy(key->pub, pub, v->public_key_bytes);
  key->has_pub = 1;
  return 1;

err:
  clear_key_material(key);
  return 0;
}

static int kaiburr_key_export(void *vkey, int selection,
                              OSSL_CALLBACK *param_cb, void *cbarg)
{
  KAIBURR_KEY *key = vkey;
  unsigned char *staged_seed = NULL, *staged_priv = NULL;
  OSSL_PARAM params[4];
  size_t n = 0;
  int ret = 0;

  if (key == NULL || !kaiburr_prov_is_running(key->provctx)
      || (selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
    return 0;
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 && key->has_priv) {
    if (key->seed != NULL
        && !kaiburr_export_secret(&params[n++], OSSL_PKEY_PARAM_ML_KEM_SEED,
                                  key->seed, KAIBURR_KEYPAIR_COIN_BYTES,
                                  &staged_seed))
      goto end;
    if (!kaiburr_export_secret(&params[n++], OSSL_PKEY_PARAM_PRIV_KEY,
                               key->priv, key->v->private_key_bytes, &staged_priv))
      goto end;
  }
  if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0 && key->has_pub)
    params[n++] = OSSL_PARAM_construct_octet_string(
        OSSL_PKEY_PARAM_PUB_KEY, key->pub, key->v->public_key_bytes);
  if (n == 0)
    return 0;
  params[n] = OSSL_PARAM_construct_end();
  ret = param_cb(params, cbarg);
end:
  OPENSSL_secure_clear_free(staged_seed, KAIBURR_KEYPAIR_COIN_BYTES);
  OPENSSL_secure_clear_free(staged_priv, key->v->private_key_bytes);
  return ret;
}

static int kaiburr_gen_set_params(void *vgctx, const OSSL_PARAM params[])
{
  KAIBURR_GEN_CTX *gctx = vgctx;
  const OSSL_PARAM *p;

  if (gctx == NULL || !kaiburr_prov_is_running(gctx->provctx))
    return 0;
  if (params == NULL)
    return 1;
  p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
  if (p != NULL && !kaiburr_param_string_equals(p, gctx->v->name)
      && !kaiburr_param_string_equals(p, gctx->v->tls_name)) {
    ERR_raise(ERR_LIB_PROV, ERR_R_PASSED_INVALID_ARGUMENT);
    return 0;
  }

  return kaiburr_param_get_secret(
      OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED),
      gctx->seed, sizeof(gctx->seed), &gctx->has_seed);
}

const OSSL_PARAM *kaiburr_gen_settable_params(void *genctx, void *provctx)
{
  static const OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, NULL, 0),
    OSSL_PARAM_END
  };

  (void)genctx;
  (void)provctx;
  return params;
}

static void kaiburr_gen_cleanup(void *vgctx)
{
  KAIBURR_GEN_CTX *gctx = vgctx;

  OPENSSL_clear_free(gctx, sizeof(*gctx));
}

static void *kaiburr_gen_init(void *provctx, int selection,
                              const OSSL_PARAM params[],
                              const KAIBURR_VINFO *v)
{
  KAIBURR_GEN_CTX *gctx;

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
  if (kaiburr_gen_set_params(gctx, params))
    return gctx;
  kaiburr_gen_cleanup(gctx);
  return NULL;
}

static void *kaiburr_gen(void *vgctx, OSSL_CALLBACK *cb, void *cbarg)
{
  KAIBURR_GEN_CTX *gctx = vgctx;
  unsigned char coins[KAIBURR_KEYPAIR_COIN_BYTES];
  KAIBURR_KEY *key = NULL;

  (void)cb;
  (void)cbarg;
  if (gctx == NULL || !kaiburr_prov_is_running(gctx->provctx)
      || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR)
         == OSSL_KEYMGMT_SELECT_PUBLIC_KEY)
    return NULL;
  key = kaiburr_key_new(gctx->provctx, gctx->v);
  if (key == NULL
      || (gctx->selection & OSSL_KEYMGMT_SELECT_KEYPAIR) == 0)
    return key;
  if (!allocate_keypair(key))
    goto err;

  if (gctx->has_seed) {
    memcpy(coins, gctx->seed, sizeof(coins));
  } else if (!kaiburr_random(gctx->provctx, coins, sizeof(coins))) {
    goto err;
  }
  if (kaiburr_keypair_derand(gctx->provctx, gctx->v,
                             key->pub, key->priv, coins) != 0)
    goto err;
  if (key->provctx->retain_seed) {
    key->seed = kaiburr_secure_memdup(coins, KAIBURR_KEYPAIR_COIN_BYTES);
    if (key->seed == NULL)
      goto err;
  }
  key->has_pub = key->has_priv = 1;
  kaiburr_clear_secret(gctx->seed, sizeof(gctx->seed), &gctx->has_seed);
  OPENSSL_cleanse(coins, sizeof(coins));
  return key;

err:
  OPENSSL_cleanse(coins, sizeof(coins));
  kaiburr_key_free(key);
  return NULL;
}

#define DECLARE_KEYMGMT(tag, index)                                                \
  static void *kaiburr##tag##_new(void *provctx)                                   \
  {                                                                                \
    return kaiburr_key_new(provctx, &kaiburr_variants[index]);                     \
  }                                                                                \
  static void *kaiburr##tag##_gen_init(void *provctx, int selection,               \
                                       const OSSL_PARAM params[])                  \
  {                                                                                \
    return kaiburr_gen_init(provctx, selection, params,                            \
                            &kaiburr_variants[index]);                             \
  }                                                                                \
  const OSSL_DISPATCH kaiburr##tag##_keymgmt_functions[] = {                       \
    { OSSL_FUNC_KEYMGMT_NEW, (OSSL_FUNC)kaiburr##tag##_new },                      \
    { OSSL_FUNC_KEYMGMT_FREE, (OSSL_FUNC)kaiburr_key_free },                       \
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (OSSL_FUNC)kaiburr##tag##_gen_init },            \
    { OSSL_FUNC_KEYMGMT_GEN_SET_PARAMS, (OSSL_FUNC)kaiburr_gen_set_params },       \
    { OSSL_FUNC_KEYMGMT_GEN_SETTABLE_PARAMS,                                       \
      (OSSL_FUNC)kaiburr_gen_settable_params },                                    \
    { OSSL_FUNC_KEYMGMT_GEN, (OSSL_FUNC)kaiburr_gen },                             \
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (OSSL_FUNC)kaiburr_gen_cleanup },             \
    { OSSL_FUNC_KEYMGMT_GET_PARAMS, (OSSL_FUNC)kaiburr_key_get_params },           \
    { OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS,                                           \
      (OSSL_FUNC)kaiburr_key_gettable_params },                                    \
    { OSSL_FUNC_KEYMGMT_SET_PARAMS, (OSSL_FUNC)kaiburr_key_set_params },           \
    { OSSL_FUNC_KEYMGMT_SETTABLE_PARAMS,                                           \
      (OSSL_FUNC)kaiburr_key_settable_params },                                    \
    { OSSL_FUNC_KEYMGMT_HAS, (OSSL_FUNC)kaiburr_key_has },                         \
    { OSSL_FUNC_KEYMGMT_MATCH, (OSSL_FUNC)kaiburr_key_match },                     \
    { OSSL_FUNC_KEYMGMT_VALIDATE, (OSSL_FUNC)kaiburr_key_validate },               \
    { OSSL_FUNC_KEYMGMT_DUP, (OSSL_FUNC)kaiburr_key_dup },                         \
    { OSSL_FUNC_KEYMGMT_IMPORT, (OSSL_FUNC)kaiburr_key_import },                   \
    { OSSL_FUNC_KEYMGMT_IMPORT_TYPES,                                              \
      (OSSL_FUNC)kaiburr_key_imexport_types },                                     \
    { OSSL_FUNC_KEYMGMT_EXPORT, (OSSL_FUNC)kaiburr_key_export },                   \
    { OSSL_FUNC_KEYMGMT_EXPORT_TYPES,                                              \
      (OSSL_FUNC)kaiburr_key_imexport_types },                                     \
    OSSL_DISPATCH_END                                                              \
  }

DECLARE_KEYMGMT(1792, 0);
DECLARE_KEYMGMT(4608, 1);
DECLARE_KEYMGMT(6144, 2);
