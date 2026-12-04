/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Structure-aware fuzzing of key import, encapsulation and decapsulation.
 *
 * Arbitrary bytes are almost never a well-formed key, so most operations start
 * from valid material and let the input modify it. Results are compared with
 * the definitions of validity and implicit rejection, and with the scalar
 * reference code. A build with KAIBURR_FUZZER links the provider statically, so
 * that its code contributes to coverage; otherwise, this is a deterministic
 * CTest that also verifies that every operation really ran.
 *
 * Input: operation, algorithm, flags, then bytes consumed by the operation.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "evp_common.h"
#include "kem_api.h"

/* Workspace for the backend calls. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES];
#define SCRATCH scratch

#define REQUIRE(cond)                                                      \
  do {                                                                     \
    if (!(cond)) {                                                         \
      fprintf(stderr, "REQUIRE failed at %s:%d: %s (%s)\n", __FILE__,      \
              __LINE__, #cond, alg->name);                                 \
      ERR_print_errors_fp(stderr);                                         \
      abort();                                                             \
    }                                                                      \
  } while (0)

enum { FLAG_CANONICAL = 1, FLAG_REHASH = 2, FLAG_ENCODED = 4 };

typedef struct {
  int (*keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, void *);
  int (*dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
} REFERENCE;

#define REFERENCE_ENTRY(dimension)                 \
  { kaiburr_ref_##dimension##_keypair_derand,      \
    kaiburr_ref_##dimension##_enc_derand,          \
    kaiburr_ref_##dimension##_dec }

static const REFERENCE references[3] = {
  REFERENCE_ENTRY(1792), REFERENCE_ENTRY(4608), REFERENCE_ENTRY(6144)
};

/* Valid material to start from. */
typedef struct {
  EVP_PKEY *key;
  unsigned char pub[MAX_PUB], priv[MAX_PRIV], ct[MAX_CT], ss[MAX_SS];
} TEMPLATE;

enum {
  OP_PUBLIC, OP_PRIVATE, OP_DECAPSULATE, OP_SEED, OP_LENGTHS, OP_COUNT
};
static const char *const op_names[OP_COUNT] = {
  "public import", "private import", "decapsulation", "seed", "lengths"
};

static OSSL_LIB_CTX *libctx;
/* A repeatable import challenge lets the scalar oracle decide the outcome for
 * every mutated key, including keys near a decryption failure threshold. */
static OSSL_PARAM fuzz_config[] = {
  OSSL_PARAM_utf8_string("enable-hybrid", "1", 0),
  OSSL_PARAM_utf8_string("import-pct", "fixed", 0),
  OSSL_PARAM_END
};
static TEMPLATE templates[ALG_COUNT];
/* How often each operation ran, and how often its input was accepted. */
static unsigned long ran[ALG_COUNT][OP_COUNT], accepted[ALG_COUNT][OP_COUNT];

/* Consume the input; missing bytes read as zero. */
typedef struct {
  const unsigned char *data;
  size_t len;
} INPUT;

static void take(INPUT *in, unsigned char *out, size_t len)
{
  const size_t n = len < in->len ? len : in->len;

  memset(out, 0, len);
  if (n > 0)
    memcpy(out, in->data, n);
  in->data += n;
  in->len -= n;
}

static unsigned int take_number(INPUT *in)
{
  unsigned char b[2];

  take(in, b, sizeof(b));
  return b[0] | ((unsigned int)b[1] << 8);
}

/* XOR patches from the input into buf: offset, length, bytes. */
static void apply_patches(INPUT *in, unsigned char *buf, size_t len)
{
  while (in->len > 0) {
    unsigned char patch[64];
    const size_t offset = take_number(in) % len;
    size_t n, i;

    take(in, patch, 1);
    n = 1 + patch[0] % sizeof(patch);
    if (n > len - offset)
      n = len - offset;
    take(in, patch, n);
    for (i = 0; i < n; i++)
      buf[offset + i] ^= patch[i];
  }
}

static int coefficient(const unsigned char *enc, size_t i)
{
  return (i & 1) == 0 ? enc[3*(i/2)] | ((enc[3*(i/2)+1] & 0xF) << 8)
                      : (enc[3*(i/2)+1] >> 4) | (enc[3*(i/2)+2] << 4);
}

static int is_canonical(const unsigned char *enc, size_t k)
{
  size_t i;

  for (i = 0; i < 256*k; i++)
    if (coefficient(enc, i) >= 3329)
      return 0;
  return 1;
}

static void make_canonical(unsigned char *enc, size_t k)
{
  size_t i;

  for (i = 0; i < 256*k; i += 2) {
    const int a = coefficient(enc, i) % 3329;
    const int b = coefficient(enc, i + 1) % 3329;

    enc[3*(i/2)] = (unsigned char)a;
    enc[3*(i/2)+1] = (unsigned char)((a >> 8) | (b << 4));
    enc[3*(i/2)+2] = (unsigned char)(b >> 4);
  }
}

static int hash_h(const unsigned char *ek, size_t len, unsigned char out[32])
{
  size_t outlen = 32;

  return EVP_Q_digest(libctx, "SHA3-256", NULL, ek, len, out, &outlen) == 1;
}

static void fuzz_public(const ALG *alg, size_t index, unsigned int flags,
                        INPUT *in)
{
  unsigned char pub[MAX_PUB], copy[MAX_PUB], ikme[64];
  unsigned char ct[MAX_CT], ss[MAX_SS], ref_ct[MAX_CT], ref_ss[32];
  EVP_PKEY *key = NULL;
  int valid;

  memcpy(pub, templates[index].pub, alg->publen);
  take(in, ikme, sizeof(ikme));
  ikme[32] |= 8; /* an X25519 key must not be trivial */
  apply_patches(in, pub, alg->publen);
  if (flags & FLAG_CANONICAL)
    make_canonical(pub, alg->k);
  valid = is_canonical(pub, alg->k);

  if (flags & FLAG_ENCODED) {
    key = alg_empty(libctx, alg);
    REQUIRE(key != NULL);
    REQUIRE((EVP_PKEY_set1_encoded_public_key(key, pub, alg->publen) > 0)
            == valid);
  } else {
    key = alg_import(libctx, alg, EVP_PKEY_PUBLIC_KEY, NULL, NULL, pub);
    REQUIRE((key != NULL) == valid);
  }
  if (valid) {
    REQUIRE(alg_get(key, OSSL_PKEY_PARAM_PUB_KEY, copy, alg->publen)
            && memcmp(copy, pub, alg->publen) == 0);
    memset(ss, 0xA5, sizeof(ss));
    if (alg_encap(libctx, key, alg, ikme, ct, ss, NULL)) {
      REQUIRE(references[index % 3].enc(ref_ct, ref_ss, pub, ikme,
                                        SCRATCH) == 0);
      REQUIRE(memcmp(ct, ref_ct, alg->kctlen) == 0
              && memcmp(ss, ref_ss, 32) == 0 && is_canonical(ct, alg->k + 1));
      accepted[index][OP_PUBLIC]++;
    } else {
      static const unsigned char zero[MAX_SS];

      /* Only a low-order X25519 share can fail, without releasing a secret. */
      REQUIRE(alg->hybrid && memcmp(ss, zero, alg->sslen) == 0);
    }
  }
  EVP_PKEY_free(key);
}

static void fuzz_private(const ALG *alg, size_t index, unsigned int flags,
                         INPUT *in)
{
  unsigned char priv[MAX_PRIV], copy[MAX_PRIV], ct[MAX_CT], ss[MAX_SS];
  static const unsigned char pct_coins[32] = {0};
  unsigned char ref_ss[32], digest[32];
  unsigned char *ek = priv + 384*(size_t)alg->k;
  EVP_PKEY *key;
  int valid;

  memcpy(priv, templates[index].priv, alg->privlen);
  apply_patches(in, priv, alg->privlen);
  if (flags & FLAG_CANONICAL) {
    make_canonical(priv, alg->k);
    make_canonical(ek, alg->k);
  }
  REQUIRE(hash_h(ek, alg->kpublen, digest));
  if (flags & FLAG_REHASH)
    memcpy(priv + alg->kprivlen - 64, digest, 32);
  valid = is_canonical(priv, alg->k) && is_canonical(ek, alg->k)
          && memcmp(priv + alg->kprivlen - 64, digest, 32) == 0;
  if (valid) {
    const REFERENCE *reference = &references[index % 3];

    REQUIRE(reference->enc(ct, ss, ek, pct_coins, SCRATCH) == 0
            && reference->dec(ref_ss, ct, priv, SCRATCH) == 0);
    valid = memcmp(ss, ref_ss, sizeof(ref_ss)) == 0;
  }

  key = alg_import(libctx, alg, EVP_PKEY_KEYPAIR, NULL, priv, NULL);
  REQUIRE((key != NULL) == valid);
  if (valid) {
    REQUIRE(alg_get(key, OSSL_PKEY_PARAM_PRIV_KEY, copy, alg->privlen)
            && memcmp(copy, priv, alg->privlen) == 0);
    memcpy(ct, templates[index].ct, alg->ctlen);
    REQUIRE(alg_decap(libctx, key, alg, ct, ss, NULL));
    REQUIRE(references[index % 3].dec(ref_ss, ct, priv, SCRATCH) == 0
            && memcmp(ss, ref_ss, 32) == 0);
    accepted[index][OP_PRIVATE]++;
  }
  EVP_PKEY_free(key);
}

static void fuzz_decapsulate(const ALG *alg, size_t index, INPUT *in)
{
  const TEMPLATE *t = &templates[index];
  unsigned char ct[MAX_CT], ss[MAX_SS], expected[32];

  memcpy(ct, t->ct, alg->ctlen);
  apply_patches(in, ct, alg->kctlen);
  if (memcmp(ct, t->ct, alg->kctlen) == 0)
    memcpy(expected, t->ss, sizeof(expected));
  else
    REQUIRE(alg_rejection(libctx, alg, t->priv, ct, expected));
  REQUIRE(alg_decap(libctx, t->key, alg, ct, ss, NULL)
          && memcmp(ss, expected, 32) == 0
          && memcmp(ss + 32, t->ss + 32, alg->sslen - 32) == 0);
  accepted[index][OP_DECAPSULATE]++;
}

static void fuzz_seed(const ALG *alg, size_t index, INPUT *in)
{
  unsigned char seed[MAX_SEED], ikme[64], pub[MAX_PUB], priv[MAX_PRIV];
  unsigned char ref_pub[MAX_PUB], ref_priv[MAX_PRIV];
  unsigned char ct[MAX_CT], ss[MAX_SS], dec[MAX_SS];
  EVP_PKEY *key;

  take(in, seed, sizeof(seed));
  take(in, ikme, sizeof(ikme));
  key = alg_import(libctx, alg, EVP_PKEY_KEYPAIR, seed, NULL, NULL);
  REQUIRE(key != NULL);
  REQUIRE(references[index % 3].keypair(ref_pub, ref_priv, seed, SCRATCH) == 0
          && alg_get(key, OSSL_PKEY_PARAM_PUB_KEY, pub, alg->publen)
          && alg_get(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, alg->privlen)
          && memcmp(pub, ref_pub, alg->kpublen) == 0
          && memcmp(priv, ref_priv, alg->kprivlen) == 0);
  REQUIRE(alg_encap(libctx, key, alg, ikme, ct, ss, NULL)
          && alg_decap(libctx, key, alg, ct, dec, NULL)
          && memcmp(ss, dec, alg->sslen) == 0);
  accepted[index][OP_SEED]++;
  EVP_PKEY_free(key);
}

/* Buffers of arbitrary length: only exact ones may be processed. */
static void fuzz_lengths(const ALG *alg, size_t index, INPUT *in)
{
  unsigned char ss[MAX_SS];
  size_t sslen = take_number(in) % (MAX_SS + 1);
  size_t ctlen = in->len;
  const int expected = ctlen == alg->ctlen && sslen >= alg->sslen;
  EVP_PKEY_CTX *ctx;
  OSSL_PARAM params[2];
  EVP_PKEY *key = NULL;
  int ret;

  ctx = EVP_PKEY_CTX_new_from_pkey(libctx, templates[index].key, PROPQ);
  REQUIRE(ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0);
  memset(ss, 0xA5, sizeof(ss));
  ret = EVP_PKEY_decapsulate(ctx, ss, &sslen, in->data, ctlen);
  /* A correctly sized hybrid share can still hold a low-order point. */
  REQUIRE(ret > 0 ? expected : (!expected || alg->hybrid));
  if (ret > 0)
    accepted[index][OP_LENGTHS]++;
  EVP_PKEY_CTX_free(ctx);

  params[0] = OSSL_PARAM_construct_octet_string(
      OSSL_PKEY_PARAM_PUB_KEY, (void *)in->data, in->len);
  params[1] = OSSL_PARAM_construct_end();
  ctx = EVP_PKEY_CTX_new_from_name(libctx, alg->name, PROPQ);
  REQUIRE(ctx != NULL && EVP_PKEY_fromdata_init(ctx) > 0);
  ret = EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params);
  REQUIRE(ret <= 0 || (in->len == alg->publen
                       && is_canonical(in->data, alg->k)));
  EVP_PKEY_free(key);
  EVP_PKEY_CTX_free(ctx);
}

static void fuzz_one(const unsigned char *data, size_t len)
{
  unsigned char header[3];
  INPUT in;
  const ALG *alg;
  size_t index, op;

  in.data = data;
  in.len = len;
  take(&in, header, sizeof(header));
  op = header[0] % OP_COUNT;
  index = header[1] % ALG_COUNT;
  alg = &algs[index];
  ran[index][op]++;
  switch (op) {
  case OP_PUBLIC:
    fuzz_public(alg, index, header[2], &in);
    break;
  case OP_PRIVATE:
    fuzz_private(alg, index, header[2], &in);
    break;
  case OP_DECAPSULATE:
    fuzz_decapsulate(alg, index, &in);
    break;
  case OP_SEED:
    fuzz_seed(alg, index, &in);
    break;
  default:
    fuzz_lengths(alg, index, &in);
  }
  ERR_clear_error();
}

static int fuzz_init(OSSL_LIB_CTX *ctx)
{
  unsigned char seed[MAX_SEED], ikme[64];
  size_t i, j;

  libctx = ctx;
  for (i = 0; i < ALG_COUNT; i++) {
    TEMPLATE *t = &templates[i];
    const ALG *alg = &algs[i];

    for (j = 0; j < sizeof(seed); j++)
      seed[j] = (unsigned char)(3*j + alg->k);
    for (j = 0; j < sizeof(ikme); j++)
      ikme[j] = (unsigned char)(7*j + 1);
    t->key = alg_generate(libctx, alg, seed);
    if (t->key == NULL
        || !alg_get(t->key, OSSL_PKEY_PARAM_PUB_KEY, t->pub, alg->publen)
        || !alg_get(t->key, OSSL_PKEY_PARAM_PRIV_KEY, t->priv, alg->privlen)
        || !alg_encap(libctx, t->key, alg, ikme, t->ct, t->ss, NULL))
      return 0;
  }
  return 1;
}

static void fuzz_cleanup(void)
{
  size_t i;

  for (i = 0; i < ALG_COUNT; i++) {
    EVP_PKEY_free(templates[i].key);
    templates[i].key = NULL;
  }
}

static void print_counters(FILE *out)
{
  size_t i, j;

  for (i = 0; i < ALG_COUNT; i++) {
    fprintf(out, "%s:", algs[i].name);
    for (j = 0; j < OP_COUNT; j++)
      fprintf(out, " %s %lu/%lu%s", op_names[j], accepted[i][j], ran[i][j],
              j + 1 < OP_COUNT ? "," : "\n");
  }
}

#ifdef KAIBURR_FUZZER
extern OSSL_provider_init_fn OSSL_provider_init;

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const unsigned char *data, size_t len);

static OSSL_LIB_CTX *fuzz_libctx;
static OSSL_PROVIDER *fuzz_default, *fuzz_kaiburr;

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
  (void)argc;
  (void)argv;
  fuzz_libctx = OSSL_LIB_CTX_new();
  if (fuzz_libctx == NULL
      || !OSSL_PROVIDER_add_builtin(fuzz_libctx, "kaiburr", OSSL_provider_init)
      || (fuzz_default = OSSL_PROVIDER_load(fuzz_libctx, "default")) == NULL
      || (fuzz_kaiburr = OSSL_PROVIDER_load_ex(fuzz_libctx, "kaiburr", fuzz_config)) == NULL
      || !fuzz_init(fuzz_libctx)) {
    ERR_print_errors_fp(stderr);
    abort();
  }
  return 0;
}

int LLVMFuzzerTestOneInput(const unsigned char *data, size_t len)
{
  fuzz_one(data, len);
  return 0;
}

__attribute__((destructor)) static void fuzzer_exit(void)
{
  print_counters(stderr);
  fuzz_cleanup();
  OSSL_PROVIDER_unload(fuzz_kaiburr);
  OSSL_PROVIDER_unload(fuzz_default);
  OSSL_LIB_CTX_free(fuzz_libctx);
}
#else
static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static unsigned int rnd(void)
{
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (unsigned int)(rng_state >> 32);
}

int main(int argc, char **argv)
{
  const char *env = getenv("KAIBURR_FUZZ_ITERATIONS");
  const int iterations = env != NULL ? atoi(env) : 40;
  TEST_PROVIDERS providers = {0};
  static unsigned char data[MAX_PRIV + 16];
  size_t index, op, len, i;
  int round, ok = 0;

  if (argc != 2 || iterations <= 0) {
    fprintf(stderr, "usage: %s provider.so\n", argv[0]);
    return 2;
  }
  TEST_CHECK(test_providers_init_ex(&providers, argv[1], fuzz_config));
  TEST_CHECK(fuzz_init(providers.libctx));
  for (round = 0; round < iterations; round++) {
    for (index = 0; index < ALG_COUNT; index++) {
      for (op = 0; op < OP_COUNT; op++) {
        const ALG *alg = &algs[index];
        /* Lengths around every boundary, then short random inputs. */
        const size_t lengths[] = {
          0, 1, 32, alg->ctlen - 1, alg->ctlen, alg->ctlen + 1,
          alg->publen - 1, alg->publen, alg->publen + 1, alg->privlen
        };

        len = op == OP_LENGTHS
              ? 2 + lengths[(size_t)round % (sizeof(lengths)/sizeof(lengths[0]))]
              : rnd() % 400;
        for (i = 0; i < 3 + len; i++)
          data[i] = (unsigned char)rnd();
        data[0] = (unsigned char)op;
        data[1] = (unsigned char)index;
        data[2] = (unsigned char)round; /* cycle through all flags */
        if (op == OP_LENGTHS) {
          data[3] = MAX_SS; /* a sufficient output buffer */
          data[4] = 0;
        }
        fuzz_one(data, 3 + len);
      }
    }
  }
  /* Unmodified inputs must be accepted as well. */
  for (index = 0; index < ALG_COUNT; index++) {
    for (op = OP_PUBLIC; op <= OP_SEED; op++) {
      const unsigned char header[3] = { (unsigned char)op, (unsigned char)index, 0 };

      fuzz_one(header, sizeof(header));
    }
  }
  print_counters(stdout);
  for (index = 0; index < ALG_COUNT; index++)
    for (op = 0; op < OP_COUNT; op++)
      TEST_CHECK(accepted[index][op] > 0
                 && (op == OP_DECAPSULATE || op == OP_SEED
                     || accepted[index][op] < ran[index][op]));
  ok = 1;

err:
  fuzz_cleanup();
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
#endif
