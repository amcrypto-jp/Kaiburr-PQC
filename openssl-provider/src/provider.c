/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <string.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/params.h>
#include <openssl/prov_ssl.h>
#include <openssl/rand.h>
#include "hybrid.h"

/* A nested backend or a second OpenSSL ASYNC job can re-enter on the same
 * worker. Only the last active user may retire this worker's child state. */
int kaiburr_child_enter(KAIBURR_PROV_CTX *ctx)
{
  uintptr_t depth = (uintptr_t)CRYPTO_THREAD_get_local(&ctx->child_depth);

  return depth != UINTPTR_MAX
         && CRYPTO_THREAD_set_local(&ctx->child_depth, (void *)(depth + 1));
}

void kaiburr_child_leave(KAIBURR_PROV_CTX *ctx)
{
  uintptr_t depth = (uintptr_t)CRYPTO_THREAD_get_local(&ctx->child_depth);

  if (depth == 1)
    OPENSSL_thread_stop_ex(ctx->libctx);
  if (depth == 0
      || !CRYPTO_THREAD_set_local(&ctx->child_depth, (void *)(depth - 1)))
    kaiburr_prov_set_error_state(ctx);
}

int kaiburr_random(KAIBURR_PROV_CTX *ctx, unsigned char *out, size_t len)
{
  EVP_RAND_CTX *drbg;
  int ok;

  if (!kaiburr_child_enter(ctx))
    return 0;
  /* Address the configured private DRBG directly. RAND_priv_bytes_ex can
   * dispatch to a process-wide legacy method without a strength argument. */
  drbg = RAND_get0_private(ctx->libctx);
  ok = drbg != NULL && EVP_RAND_generate(drbg, out, len, KAIBURR_RNG_STRENGTH,
                                         0, NULL, 0);
  kaiburr_child_leave(ctx);
  return ok;
}

const KAIBURR_VINFO kaiburr_variants[KAIBURR_VARIANT_COUNT] = {
  {
    "Kaiburr-1792", "Kaiburr1792", 1792, 7, 4, 0xFEB0,
    479, 434, 467.3,
    2720, 5472, 3072, KAIBURR_SCRATCH_BYTES(7),
    kaiburr_ref_1792_keypair_derand, kaiburr_ref_1792_enc_derand,
    kaiburr_ref_1792_dec,
#ifdef KAIBURR_ENABLE_AVX2
    kaiburr_avx2_1792_keypair_derand, kaiburr_avx2_1792_enc_derand,
    kaiburr_avx2_1792_dec
#endif
  },
  {
    "Kaiburr-4608", "Kaiburr4608", 4608, 18, 6, 0xFEB1,
    1281, 1162, 1268.9,
    6944, 13920, 7296, KAIBURR_SCRATCH_BYTES(18),
    kaiburr_ref_4608_keypair_derand, kaiburr_ref_4608_enc_derand,
    kaiburr_ref_4608_dec,
#ifdef KAIBURR_ENABLE_AVX2
    kaiburr_avx2_4608_keypair_derand, kaiburr_avx2_4608_enc_derand,
    kaiburr_avx2_4608_dec
#endif
  },
  {
    "Kaiburr-6144", "Kaiburr6144", 6144, 24, 8, 0xFEB2,
    1717, 1557, 1694.3,
    9248, 18528, 9600, KAIBURR_SCRATCH_BYTES(24),
    kaiburr_ref_6144_keypair_derand, kaiburr_ref_6144_enc_derand,
    kaiburr_ref_6144_dec,
#ifdef KAIBURR_ENABLE_AVX2
    kaiburr_avx2_6144_keypair_derand, kaiburr_avx2_6144_enc_derand,
    kaiburr_avx2_6144_dec
#endif
  }
};

/* The pure entries form a terminated suffix for pure-only instances. */
static const OSSL_ALGORITHM kaiburr_keymgmt[] = {
  { "Kaiburr1792X25519Draft01", "provider=kaiburr",
    kaiburr1792x25519_keymgmt_functions,
    "Kaiburr-1792-X25519 Draft01 hybrid key management" },
  { "Kaiburr4608X25519Draft01", "provider=kaiburr",
    kaiburr4608x25519_keymgmt_functions,
    "Kaiburr-4608-X25519 Draft01 hybrid key management" },
  { "Kaiburr6144X25519Draft01", "provider=kaiburr",
    kaiburr6144x25519_keymgmt_functions,
    "Kaiburr-6144-X25519 Draft01 hybrid key management" },
  { "Kaiburr-1792:Kaiburr1792", "provider=kaiburr",
    kaiburr1792_keymgmt_functions, "Kaiburr-1792 KEM key management" },
  { "Kaiburr-4608:Kaiburr4608", "provider=kaiburr",
    kaiburr4608_keymgmt_functions, "Kaiburr-4608 KEM key management" },
  { "Kaiburr-6144:Kaiburr6144", "provider=kaiburr",
    kaiburr6144_keymgmt_functions, "Kaiburr-6144 KEM key management" },
  { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM kaiburr_kems[] = {
  { "Kaiburr1792X25519Draft01", "provider=kaiburr",
    kaiburr_hybrid_kem_functions, "Kaiburr-1792-X25519 Draft01 hybrid KEM" },
  { "Kaiburr4608X25519Draft01", "provider=kaiburr",
    kaiburr_hybrid_kem_functions, "Kaiburr-4608-X25519 Draft01 hybrid KEM" },
  { "Kaiburr6144X25519Draft01", "provider=kaiburr",
    kaiburr_hybrid_kem_functions, "Kaiburr-6144-X25519 Draft01 hybrid KEM" },
  { "Kaiburr-1792:Kaiburr1792", "provider=kaiburr",
    kaiburr_kem_functions, "Kaiburr-1792 key encapsulation" },
  { "Kaiburr-4608:Kaiburr4608", "provider=kaiburr",
    kaiburr_kem_functions, "Kaiburr-4608 key encapsulation" },
  { "Kaiburr-6144:Kaiburr6144", "provider=kaiburr",
    kaiburr_kem_functions, "Kaiburr-6144 key encapsulation" },
  { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *kaiburr_query(void *provctx, int operation_id,
                                           int *no_cache)
{
  KAIBURR_PROV_CTX *ctx = provctx;

  *no_cache = 0;
  if (!kaiburr_prov_status(ctx)) {
    *no_cache = 1;
    return NULL;
  }
  /* Hybrid entries precede the pure algorithms in both tables. */
  switch (operation_id) {
  case OSSL_OP_KEYMGMT:
    return kaiburr_keymgmt + (ctx->hybrids_enabled ? 0 : HYBRID_VARIANT_COUNT);
  case OSSL_OP_KEM:
    return kaiburr_kems + (ctx->hybrids_enabled ? 0 : HYBRID_VARIANT_COUNT);
  default:
    return NULL;
  }
}

static int report_tls_group(OSSL_CALLBACK *cb, void *arg, const char *name,
                            const char *alg, unsigned int group_id)
{
  unsigned int security_bits = KAIBURR_SECURITY_BITS;
  unsigned int is_kem = 1;
  int min_tls = TLS1_3_VERSION;
  int max_tls = TLS1_3_VERSION;
  int min_dtls = -1;
  int max_dtls = -1;
  OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME,
                           (char *)name, strlen(name) + 1),
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_NAME_INTERNAL,
                           (char *)name, strlen(name) + 1),
    OSSL_PARAM_utf8_string(OSSL_CAPABILITY_TLS_GROUP_ALG,
                           (char *)alg, strlen(alg) + 1),
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_ID, &group_id),
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_SECURITY_BITS, &security_bits),
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_TLS, &min_tls),
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_TLS, &max_tls),
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MIN_DTLS, &min_dtls),
    OSSL_PARAM_int(OSSL_CAPABILITY_TLS_GROUP_MAX_DTLS, &max_dtls),
    OSSL_PARAM_uint(OSSL_CAPABILITY_TLS_GROUP_IS_KEM, &is_kem),
    OSSL_PARAM_END
  };

  return cb(params, arg);
}

static int kaiburr_get_capabilities(void *provctx, const char *capability,
                                    OSSL_CALLBACK *cb, void *arg)
{
  KAIBURR_PROV_CTX *ctx = provctx;
  size_t i;

  if (ctx == NULL || capability == NULL)
    return 0;
  /* Report no groups in the error state without breaking libssl's global
   * capability enumeration or preventing other providers' groups. */
  if (OPENSSL_strcasecmp(capability, "TLS-GROUP") != 0
      || !kaiburr_prov_status(ctx))
    return 1;

  for (i = 0; i < KAIBURR_VARIANT_COUNT; i++) {
    const KAIBURR_VINFO *v = &kaiburr_variants[i];

    if (!report_tls_group(cb, arg, v->tls_name, v->name, v->tls_group_id))
      return 0;
  }
  if (!ctx->hybrids_enabled)
    return 1;
  for (i = 0; i < HYBRID_VARIANT_COUNT; i++) {
    const KAIBURR_HYBRID_VINFO *v = &kaiburr_hybrid_variants[i];

    if (!report_tls_group(cb, arg, v->name, v->name, v->tls_group_id))
      return 0;
  }
  return 1;
}

static const OSSL_PARAM *kaiburr_gettable_params(void *provctx)
{
  static const OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
    OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
    OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
    OSSL_PARAM_int("enable-hybrid", NULL),
    OSSL_PARAM_int("retain-seed", NULL),
    OSSL_PARAM_utf8_ptr("import-pct", NULL, 0),
    OSSL_PARAM_utf8_ptr("x25519-properties", NULL, 0),
    OSSL_PARAM_utf8_ptr("drbg", NULL, 0),
    OSSL_PARAM_utf8_ptr("drbg-properties", NULL, 0),
    OSSL_PARAM_END
  };

  (void)provctx;
  return params;
}

static int report_string(OSSL_PARAM params[], const char *name, const char *value)
{
  OSSL_PARAM *p = OSSL_PARAM_locate(params, name);

  return p == NULL || OSSL_PARAM_set_utf8_ptr(p, value);
}

static int kaiburr_get_params(void *provctx, OSSL_PARAM params[])
{
  KAIBURR_PROV_CTX *ctx = provctx;
#ifdef KAIBURR_TEST_HOOKS
  const char *build = "Kaiburr fault-injection test provider";
#elif defined(KAIBURR_ENABLE_AVX2)
  const char *build = "Kaiburr production provider (scalar and AVX2)";
#else
  const char *build = "Kaiburr production provider (scalar)";
#endif

  return ctx != NULL
         && report_string(params, OSSL_PROV_PARAM_NAME, KAIBURR_PROVIDER_NAME)
         && report_string(params, OSSL_PROV_PARAM_VERSION, KAIBURR_PROVIDER_VERSION)
         && report_string(params, OSSL_PROV_PARAM_BUILDINFO, build)
         && kaiburr_param_set_int(params, OSSL_PROV_PARAM_STATUS,
                                  kaiburr_prov_status(ctx))
         && kaiburr_param_set_int(params, "enable-hybrid", ctx->hybrids_enabled)
         && kaiburr_param_set_int(params, "retain-seed", ctx->retain_seed)
         && report_string(params, "import-pct", ctx->fixed_import_pct ? "fixed" : "random")
         && report_string(params, "x25519-properties",
                          ctx->x25519_properties != NULL ? ctx->x25519_properties : "")
         && report_string(params, "drbg", ctx->drbg_name != NULL ? ctx->drbg_name : "CTR-DRBG")
         && report_string(params, "drbg-properties",
                          ctx->drbg_properties != NULL ? ctx->drbg_properties : "");
}

static void kaiburr_teardown(void *provctx)
{
  KAIBURR_PROV_CTX *ctx = provctx;

  if (ctx == NULL)
    return;
  OPENSSL_free(ctx->x25519_properties);
  OPENSSL_free(ctx->drbg_name);
  OPENSSL_free(ctx->drbg_properties);
  OSSL_LIB_CTX_free(ctx->libctx);
  if (ctx->child_depth_initialized)
    CRYPTO_THREAD_cleanup_local(&ctx->child_depth);
  CRYPTO_THREAD_lock_free(ctx->ref_lock);
  CRYPTO_THREAD_lock_free(ctx->self_test_lock);
  CRYPTO_THREAD_lock_free(ctx->state_lock);
  OPENSSL_free(ctx);
}

static const OSSL_DISPATCH kaiburr_dispatch[] = {
  { OSSL_FUNC_PROVIDER_TEARDOWN, (OSSL_FUNC)kaiburr_teardown },
  { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (OSSL_FUNC)kaiburr_query },
  { OSSL_FUNC_PROVIDER_GET_CAPABILITIES, (OSSL_FUNC)kaiburr_get_capabilities },
  { OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (OSSL_FUNC)kaiburr_gettable_params },
  { OSSL_FUNC_PROVIDER_GET_PARAMS, (OSSL_FUNC)kaiburr_get_params },
  { OSSL_FUNC_PROVIDER_SELF_TEST, (OSSL_FUNC)kaiburr_self_test },
  OSSL_DISPATCH_END
};

static int config_bool(const char *name, const char *value, int fallback,
                       int *result)
{
  if (value == NULL)
    *result = fallback;
  else if (strcmp(value, "0") == 0 || strcmp(value, "1") == 0)
    *result = value[0] == '1';
  else {
    ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_CONFIG_DATA,
                   "%s must be 0 or 1", name);
    return 0;
  }
  return 1;
}

static int configure_instance(KAIBURR_PROV_CTX *ctx,
                              OSSL_FUNC_core_get_params_fn *get_params)
{
  char *hybrids = NULL, *xprop = NULL, *drbg = NULL, *drbgprop = NULL;
  char *retain = NULL, *pct = NULL;
  OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_ptr("enable-hybrid", &hybrids, 0),
    OSSL_PARAM_utf8_ptr("retain-seed", &retain, 0),
    OSSL_PARAM_utf8_ptr("import-pct", &pct, 0),
    OSSL_PARAM_utf8_ptr("x25519-properties", &xprop, 0),
    OSSL_PARAM_utf8_ptr("drbg", &drbg, 0),
    OSSL_PARAM_utf8_ptr("drbg-properties", &drbgprop, 0),
    OSSL_PARAM_END
  };

  if (get_params != NULL && !get_params(ctx->handle, params))
    return 0;
  if (!config_bool("enable-hybrid", hybrids, 0, &ctx->hybrids_enabled)
      || !config_bool("retain-seed", retain, 1, &ctx->retain_seed))
    return 0;
  if (pct != NULL && strcmp(pct, "random") != 0 && strcmp(pct, "fixed") != 0) {
    ERR_raise_data(ERR_LIB_PROV, PROV_R_INVALID_CONFIG_DATA,
                   "import-pct must be random or fixed");
    return 0;
  }
  ctx->fixed_import_pct = pct != NULL && strcmp(pct, "fixed") == 0;
  if ((xprop != NULL && (ctx->x25519_properties = OPENSSL_strdup(xprop)) == NULL)
      || (drbg != NULL && (ctx->drbg_name = OPENSSL_strdup(drbg)) == NULL)
      || (drbgprop != NULL && (ctx->drbg_properties = OPENSSL_strdup(drbgprop)) == NULL))
    return 0;
  /* Configure only the new child context, before its first random request. */
  return (drbg == NULL && drbgprop == NULL)
         || RAND_set_DRBG_type(ctx->libctx, drbg, drbgprop, NULL, NULL);
}

#if defined(_WIN32)
__declspec(dllexport)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((visibility("default")))
#endif
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
                       const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provctx)
{
  KAIBURR_PROV_CTX *ctx;
  OSSL_FUNC_core_get_params_fn *get_params = NULL;

  if (out == NULL || provctx == NULL)
    return 0;
  ctx = OPENSSL_zalloc(sizeof(*ctx));
  if (ctx == NULL)
    return 0;
  ctx->handle = handle;
  ctx->running = 1;
#if defined(KAIBURR_ENABLE_AVX2) && !defined(KAIBURR_TEST_FORCE_SCALAR)
  ctx->use_avx2 = kaiburr_cpu_has_avx2();
#endif
  ctx->state_lock = CRYPTO_THREAD_lock_new();
  ctx->self_test_lock = CRYPTO_THREAD_lock_new();
  ctx->ref_lock = CRYPTO_THREAD_lock_new();
  ctx->child_depth_initialized = CRYPTO_THREAD_init_local(&ctx->child_depth, NULL);
  if (ctx->state_lock == NULL || ctx->self_test_lock == NULL
      || ctx->ref_lock == NULL || !ctx->child_depth_initialized) {
    kaiburr_teardown(ctx);
    return 0;
  }
  /* Mirror parent providers and default properties. The child maintains
   * its own DRBG configuration and state. */
  ctx->libctx = OSSL_LIB_CTX_new_child(handle, in);
  if (ctx->libctx == NULL) {
    kaiburr_teardown(ctx);
    return 0;
  }
  for (; in != NULL && in->function_id != 0; in++) {
    if (in->function_id == OSSL_FUNC_CORE_GET_PARAMS)
      get_params = OSSL_FUNC_core_get_params(in);
    else if (in->function_id == OSSL_FUNC_CORE_GET_LIBCTX)
      ctx->core_get_libctx = OSSL_FUNC_core_get_libctx(in);
    else if (in->function_id == OSSL_FUNC_SELF_TEST_CB)
      ctx->self_test_cb = OSSL_FUNC_self_test_cb(in);
  }
  if (!configure_instance(ctx, get_params)) {
    kaiburr_teardown(ctx);
    return 0;
  }
  /* The loading thread can also outlive the instance. */
  OPENSSL_thread_stop_ex(ctx->libctx);
  *out = kaiburr_dispatch;
  *provctx = ctx;
  return 1;
}
