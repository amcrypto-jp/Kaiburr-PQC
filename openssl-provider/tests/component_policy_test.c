/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <openssl/core_dispatch.h>
#include <openssl/rand.h>
#include "evp_common.h"
#include "tls_common.h"

/* Borrow the loaded default provider's X25519 implementation, changing only
 * its private export policy and counting derives. Both providers stay loaded
 * for the lifetime of all keys in this single-threaded test. */
static const OSSL_PROVIDER *native;
static OSSL_DISPATCH keymgmt[64], keyexch[32];
static OSSL_FUNC_keymgmt_get_params_fn *native_get;
static OSSL_FUNC_keymgmt_export_fn *native_export;
static OSSL_FUNC_keyexch_derive_fn *native_derive;
static unsigned int denied, derives;
static int normalize_private;

static int opaque_get(void *key, OSSL_PARAM params[])
{
  OSSL_PARAM *priv = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_PRIV_KEY);

  if (priv != NULL && !normalize_private) {
    denied++;
    return 0;
  }
  if (!native_get(key, params))
    return 0;
  if (priv != NULL && priv->data != NULL && priv->return_size == 32) {
    unsigned char *scalar = priv->data;
    scalar[0] &= 248;
    scalar[31] = (scalar[31] & 127) | 64;
  }
  return 1;
}

static int opaque_export(void *key, int selection, OSSL_CALLBACK *cb, void *arg)
{
  if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
    denied++;
    return 0;
  }
  return native_export(key, selection, cb, arg);
}

static int opaque_derive(void *ctx, unsigned char *secret, size_t *len, size_t size)
{
  if (secret != NULL)
    derives++;
  return native_derive(ctx, secret, len, size);
}

static int copy_x25519(int op, OSSL_DISPATCH *out, size_t capacity)
{
  const OSSL_ALGORITHM *list, *alg;
  int no_cache, ok = 0;
  size_t n;

  list = OSSL_PROVIDER_query_operation(native, op, &no_cache);
  for (alg = list; alg != NULL && alg->algorithm_names != NULL; alg++) {
    if (OPENSSL_strncasecmp(alg->algorithm_names, "X25519", 6) != 0
        || (alg->algorithm_names[6] != '\0' && alg->algorithm_names[6] != ':'))
      continue;
    for (n = 0; n < capacity; n++) {
      out[n] = alg->implementation[n];
      if (out[n].function_id == 0) {
        ok = 1;
        goto end;
      }
      if (op == OSSL_OP_KEYMGMT && out[n].function_id == OSSL_FUNC_KEYMGMT_GET_PARAMS) {
        native_get = OSSL_FUNC_keymgmt_get_params(out + n);
        out[n].function = (void (*)(void))opaque_get;
      } else if (op == OSSL_OP_KEYMGMT && out[n].function_id == OSSL_FUNC_KEYMGMT_EXPORT) {
        native_export = OSSL_FUNC_keymgmt_export(out + n);
        out[n].function = (void (*)(void))opaque_export;
      } else if (op == OSSL_OP_KEYEXCH && out[n].function_id == OSSL_FUNC_KEYEXCH_DERIVE) {
        native_derive = OSSL_FUNC_keyexch_derive(out + n);
        out[n].function = (void (*)(void))opaque_derive;
      }
    }
    break;
  }
end:
  OSSL_PROVIDER_unquery_operation(native, op, list);
  return ok;
}

static const OSSL_ALGORITHM *opaque_query(void *ctx, int op, int *no_cache)
{
  static const OSSL_ALGORITHM km[] = {
    { "X25519", "provider=opaque", keymgmt, NULL }, { NULL, NULL, NULL, NULL }
  };
  static const OSSL_ALGORITHM ex[] = {
    { "X25519", "provider=opaque", keyexch, NULL }, { NULL, NULL, NULL, NULL }
  };
  (void)ctx;
  *no_cache = 0;
  if (op == OSSL_OP_KEYMGMT)
    return km;
  return op == OSSL_OP_KEYEXCH ? ex : NULL;
}

static int opaque_init(const OSSL_CORE_HANDLE *h, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **ctx)
{
  static const OSSL_DISPATCH funcs[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))opaque_query },
    { 0, NULL }
  };
  (void)h;
  (void)in;
  *out = funcs;
  *ctx = OSSL_PROVIDER_get0_provider_ctx(native);
  return copy_x25519(OSSL_OP_KEYMGMT, keymgmt, sizeof(keymgmt)/sizeof(*keymgmt))
         && copy_x25519(OSSL_OP_KEYEXCH, keyexch, sizeof(keyexch)/sizeof(*keyexch))
         && native_get != NULL && native_export != NULL && native_derive != NULL;
}

static int test_seed_custody(OSSL_LIB_CTX *ctx, const ALG *alg, int retain)
{
  unsigned char seed[MAX_SEED] = {0}, output[MAX_SEED], sentinel[MAX_SEED];
  EVP_PKEY *key = NULL, *copy = NULL, *roundtrip = NULL;
  OSSL_PARAM *params = NULL;
  const OSSL_PARAM *priv, *exported_seed;
  int imported, ok = 0;

  seed[64] = 7;
  seed[95] = 128;
  memset(sentinel, 0xa5, sizeof(sentinel));
  for (imported = 0; imported <= 1; imported++) {
    key = imported ? alg_import(ctx, alg, EVP_PKEY_KEYPAIR, seed, NULL, NULL)
                   : alg_generate(ctx, alg, seed);
    TEST_CHECK(key != NULL && (copy = EVP_PKEY_dup(key)) != NULL);
    memcpy(output, sentinel, sizeof(output));
    denied = 0;
    TEST_CHECK(!alg_get(key, OSSL_PKEY_PARAM_ML_KEM_SEED, output, sizeof(output))
               && !alg_get(copy, OSSL_PKEY_PARAM_ML_KEM_SEED, output, sizeof(output))
               && memcmp(output, sentinel, sizeof(output)) == 0
               && denied == (retain ? 2u : 0u));
    ERR_clear_error();
    TEST_CHECK(EVP_PKEY_todata(copy, EVP_PKEY_KEYPAIR, &params) == 0 && params == NULL);
    ERR_clear_error();

    /* The same component now permits a normalized scalar representation. */
    normalize_private = 1;
    TEST_CHECK(EVP_PKEY_todata(copy, EVP_PKEY_KEYPAIR, &params) == 1 && params != NULL);
    priv = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
    exported_seed = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED);
    TEST_CHECK(priv != NULL && priv->data_size == alg->privlen && (exported_seed != NULL) == retain);
    if (retain) {
      TEST_CHECK(alg_get(copy, OSSL_PKEY_PARAM_ML_KEM_SEED, output, sizeof(output))
                 && exported_seed->data_size == sizeof(output)
                 && memcmp(output, exported_seed->data, sizeof(output)) == 0
                 && memcmp(output, seed, 64) == 0 && output[64] == 0 && output[95] == 64
                 && memcmp(output + 64, (unsigned char *)priv->data + alg->kprivlen, 32) == 0);
    }
    roundtrip = alg_import(ctx, alg, EVP_PKEY_KEYPAIR, retain ? output : NULL, priv->data, NULL);
    TEST_CHECK(roundtrip != NULL && EVP_PKEY_eq(key, roundtrip) == 1);
    normalize_private = 0;
    EVP_PKEY_free(roundtrip);
    EVP_PKEY_free(copy);
    EVP_PKEY_free(key);
    roundtrip = copy = key = NULL;
    OSSL_PARAM_free(params);
    params = NULL;
  }
  ok = 1;
err:
  normalize_private = 0;
  OSSL_PARAM_free(params);
  EVP_PKEY_free(roundtrip);
  EVP_PKEY_free(copy);
  EVP_PKEY_free(key);
  return ok;
}

static int test_opaque(const char *path, int retain)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0),
    OSSL_PARAM_utf8_string("x25519-properties", "provider=opaque", 0),
    OSSL_PARAM_utf8_string("drbg", "CTR-DRBG", 0),
    OSSL_PARAM_utf8_string("drbg-properties", "provider=default", 0),
    OSSL_PARAM_utf8_string("retain-seed", "0", 0),
    OSSL_PARAM_END
  };
  TEST_PROVIDERS p = {0};
  OSSL_PROVIDER *backend = NULL;
  EVP_PKEY *key = NULL, *dup = NULL;
  EVP_PKEY_CTX *ctx = NULL;
  OSSL_PARAM *exported = NULL;
  unsigned char priv[MAX_PRIV];
  size_t len, i, j;
  int ok = 0;

  if (retain)
    config[4] = OSSL_PARAM_construct_end(); /* exercise the default */
  TEST_CHECK(test_providers_init_ex(&p, path, config));
  native = p.default_provider;
  TEST_CHECK(OSSL_PROVIDER_add_builtin(p.libctx, "opaque", opaque_init));
  TEST_CHECK((backend = OSSL_PROVIDER_load(p.libctx, "opaque")) != NULL);
  for (i = 0; i < ALG_COUNT; i++) {
    if (!algs[i].hybrid)
      continue;
    TEST_CHECK(test_seed_custody(p.libctx, &algs[i], retain));
    derives = denied = 0;
    TEST_CHECK((key = alg_generate(p.libctx, &algs[i], NULL)) != NULL);
    TEST_CHECK((dup = EVP_PKEY_dup(key)) != NULL && EVP_PKEY_eq(key, dup) == 1);
    ctx = EVP_PKEY_CTX_new_from_pkey(p.libctx, dup, PROPQ);
    TEST_CHECK(ctx != NULL && EVP_PKEY_pairwise_check(ctx) == 1);
    TEST_CHECK(EVP_PKEY_todata(key, EVP_PKEY_PUBLIC_KEY, &exported) == 1
               && exported != NULL);
    OSSL_PARAM_free(exported);
    exported = NULL;
    derives = 0;
    TEST_CHECK(run_handshake(p.libctx, algs[i].group, algs[i].group_id));
    TEST_CHECK(derives >= 2 && denied == 0);
    TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                               NULL, 0, &len) == 1
               && len == algs[i].privlen && denied == 0);
    memset(priv, 0xa5, len);
    TEST_CHECK(EVP_PKEY_get_raw_private_key(key, priv, &len) == 0 && denied > 0);
    for (j = 0; j < algs[i].privlen; j++)
      TEST_CHECK(priv[j] == 0xa5);
    ERR_clear_error();
    TEST_CHECK(EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &exported) == 0 && exported == NULL);
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(dup);
    EVP_PKEY_free(key);
    ctx = NULL;
    dup = key = NULL;
  }
  ok = 1;
err:
  OSSL_PARAM_free(exported);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(dup);
  EVP_PKEY_free(key);
  OSSL_PROVIDER_unload(backend);
  test_providers_cleanup(&p);
  return ok;
}

static int count_group(const OSSL_PARAM params[], void *arg)
{
  unsigned int *count = arg;
  (void)params;
  ++*count;
  return 1;
}

static int test_first_load(const char *path)
{
  OSSL_PARAM defaults[] = { OSSL_PARAM_END };
  OSSL_PARAM requested[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0),
    OSSL_PARAM_utf8_string("retain-seed", "0", 0),
    OSSL_PARAM_utf8_string("import-pct", "fixed", 0),
    OSSL_PARAM_utf8_string("x25519-properties", "provider=default", 0),
    OSSL_PARAM_utf8_string("drbg", "HASH-DRBG", 0),
    OSSL_PARAM_utf8_string("drbg-properties", "provider=default", 0),
    OSSL_PARAM_END
  };
  int hybrids = -1, retain = -1;
  char *pct = NULL, *xprop = NULL, *drbg = NULL, *rprop = NULL;
  OSSL_PARAM policy[] = {
    OSSL_PARAM_int("enable-hybrid", &hybrids), OSSL_PARAM_int("retain-seed", &retain),
    OSSL_PARAM_utf8_ptr("import-pct", &pct, 0), OSSL_PARAM_utf8_ptr("x25519-properties", &xprop, 0),
    OSSL_PARAM_utf8_ptr("drbg", &drbg, 0), OSSL_PARAM_utf8_ptr("drbg-properties", &rprop, 0),
    OSSL_PARAM_END
  };
  TEST_PROVIDERS first = {0}, fresh = {0};
  OSSL_PROVIDER *again = NULL;
  const OSSL_PARAM *gettable;
  size_t i;
  int ok = 0;

  TEST_CHECK(test_providers_init_ex(&first, path, defaults));
  again = OSSL_PROVIDER_load_ex(first.libctx, OSSL_PROVIDER_get0_name(first.kaiburr_provider),
                                requested);
  TEST_CHECK(again != NULL && again == first.kaiburr_provider);
  gettable = OSSL_PROVIDER_gettable_params(again);
  for (i = 0; policy[i].key != NULL; i++) {
    const OSSL_PARAM *advertised = OSSL_PARAM_locate_const(gettable, policy[i].key);
    TEST_CHECK(advertised != NULL && advertised->data_type == policy[i].data_type);
  }
  TEST_CHECK(OSSL_PROVIDER_get_params(again, policy) && hybrids == 0 && retain == 1
             && pct != NULL && drbg != NULL && xprop != NULL && rprop != NULL
             && strcmp(pct, "random") == 0 && strcmp(drbg, "CTR-DRBG") == 0
             && *xprop == '\0' && *rprop == '\0');
  TEST_CHECK(test_providers_init_ex(&fresh, path, requested));
  TEST_CHECK(OSSL_PROVIDER_get_params(fresh.kaiburr_provider, policy) && hybrids == 1 && retain == 0
             && strcmp(pct, "fixed") == 0 && strcmp(drbg, "HASH-DRBG") == 0
             && strcmp(xprop, "provider=default") == 0 && strcmp(rprop, "provider=default") == 0);
  ok = 1;
err:
  OSSL_PROVIDER_unload(again);
  test_providers_cleanup(&fresh);
  test_providers_cleanup(&first);
  return ok;
}

static int test_pure_only(const char *path)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("x25519-properties", "provider=unavailable", 0),
    OSSL_PARAM_utf8_string("drbg-properties", "provider=unavailable", 0),
    OSSL_PARAM_END
  };
  TEST_PROVIDERS p = {0};
  unsigned char seed[MAX_SEED] = {0};
  unsigned int groups = 0;
  EVP_KEM *kem = NULL;
  EVP_KEYMGMT *km = NULL;
  EVP_PKEY *key = NULL;
  size_t i;
  int ok = 0;

  TEST_CHECK(test_providers_init_ex(&p, path, config));
  for (i = 0; i < ALG_COUNT; i++) {
    kem = EVP_KEM_fetch(p.libctx, algs[i].name, PROPQ);
    km = EVP_KEYMGMT_fetch(p.libctx, algs[i].name, PROPQ);
    TEST_CHECK((kem == NULL) == algs[i].hybrid && (km == NULL) == algs[i].hybrid);
    EVP_KEM_free(kem);
    EVP_KEYMGMT_free(km);
    km = NULL;
    kem = NULL;
    ERR_clear_error();
  }
  TEST_CHECK(OSSL_PROVIDER_get_capabilities(p.kaiburr_provider, "TLS-GROUP",
                                           count_group, &groups) && groups == 3);
  TEST_CHECK(OSSL_PROVIDER_self_test(p.kaiburr_provider));
  TEST_CHECK((key = alg_generate(p.libctx, &algs[0], NULL)) == NULL);
  ERR_clear_error();
  TEST_CHECK((key = alg_generate(p.libctx, &algs[0], seed)) != NULL);
  TEST_CHECK(RAND_priv_bytes_ex(p.libctx, seed, sizeof(seed), 256) == 1);
  ok = 1;
err:
  EVP_KEM_free(kem);
  EVP_KEYMGMT_free(km);
  EVP_PKEY_free(key);
  test_providers_cleanup(&p);
  return ok;
}

static int expanded_only(EVP_PKEY *key, const ALG *alg)
{
  OSSL_PARAM *params = NULL;
  const OSSL_PARAM *priv;
  size_t len = 0;
  int ok = 0;

  TEST_CHECK(key != NULL
             && !EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_KEM_SEED,
                                                NULL, 0, &len)
             && EVP_PKEY_todata(key, EVP_PKEY_KEYPAIR, &params) == 1
             && params != NULL
             && OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_ML_KEM_SEED) == NULL);
  priv = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
  TEST_CHECK(priv != NULL && priv->data != NULL && priv->data_size == alg->privlen);
  OPENSSL_cleanse(priv->data, priv->data_size);
  ok = 1;
err:
  OSSL_PARAM_free(params);
  return ok;
}

static int test_seed_retention(const char *path)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0),
    OSSL_PARAM_utf8_string("retain-seed", "0", 0), OSSL_PARAM_END
  };
  TEST_PROVIDERS p = {0};
  unsigned char seed[MAX_SEED] = {0};
  EVP_PKEY *key = NULL, *dup = NULL;
  size_t i;
  int ok = 0;

  TEST_CHECK(test_providers_init_ex(&p, path, config));
  for (i = 0; i < ALG_COUNT; i++) {
    const ALG *alg = &algs[i];

    key = alg_generate(p.libctx, alg, NULL);
    TEST_CHECK(expanded_only(key, alg));
    EVP_PKEY_free(key);
    key = alg_generate(p.libctx, alg, seed);
    TEST_CHECK(expanded_only(key, alg));
    EVP_PKEY_free(key);
    key = alg_import(p.libctx, alg, EVP_PKEY_KEYPAIR, seed, NULL, NULL);
    TEST_CHECK(expanded_only(key, alg));
    dup = EVP_PKEY_dup(key);
    TEST_CHECK(expanded_only(dup, alg) && EVP_PKEY_eq(dup, key) == 1);
    EVP_PKEY_free(dup);
    EVP_PKEY_free(key);
    dup = key = NULL;
  }
  ok = 1;
err:
  EVP_PKEY_free(dup);
  EVP_PKEY_free(key);
  test_providers_cleanup(&p);
  return ok;
}

/* With the child DRBG unavailable, seed import still regenerates the pair.
 * Only the fixed PCT can complete an expanded import, including hybrid derive. */
static int test_import_pct(const char *path, int fixed)
{
  OSSL_PARAM config[] = {
    OSSL_PARAM_utf8_string("enable-hybrid", "1", 0),
    OSSL_PARAM_utf8_string("drbg-properties", "provider=unavailable", 0),
    OSSL_PARAM_utf8_string("import-pct", "fixed", 0), OSSL_PARAM_END
  };
  TEST_PROVIDERS p = {0};
  EVP_PKEY *key = NULL, *raw = NULL;
  unsigned char seed[MAX_SEED] = {0}, priv[MAX_PRIV];
  size_t i;
  int ok = 0;

  if (!fixed)
    config[2] = OSSL_PARAM_construct_end(); /* exercise the default */
  TEST_CHECK(test_providers_init_ex(&p, path, config));
  for (i = 0; i < ALG_COUNT; i++) {
    const ALG *alg = &algs[i];

    key = alg_import(p.libctx, alg, EVP_PKEY_KEYPAIR, seed, NULL, NULL);
    TEST_CHECK(key != NULL && alg_get(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, alg->privlen));
    raw = alg_import(p.libctx, alg, EVP_PKEY_PRIVATE_KEY, NULL, priv, NULL);
    TEST_CHECK(fixed ? raw != NULL && EVP_PKEY_eq(raw, key) == 1 : raw == NULL);
    ERR_clear_error();
    EVP_PKEY_free(raw);
    EVP_PKEY_free(key);
    raw = key = NULL;
  }
  ok = 1;
err:
  OPENSSL_cleanse(priv, sizeof(priv));
  EVP_PKEY_free(raw);
  EVP_PKEY_free(key);
  test_providers_cleanup(&p);
  return ok;
}

int main(int argc, char **argv)
{
  return argc == 2 && test_first_load(argv[1])
         && test_opaque(argv[1], 1) && test_opaque(argv[1], 0) && test_pure_only(argv[1])
         && test_seed_retention(argv[1])
         && test_import_pct(argv[1], 0) && test_import_pct(argv[1], 1) ? 0 : 1;
}
