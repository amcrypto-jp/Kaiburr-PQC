/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/proverr.h>
#include <openssl/self_test.h>
#include "hybrid.h"
#include "ref/fips202.h"

/*
 * Known-answer tests. Each covers deterministic key generation, encapsulation,
 * decapsulation and implicit rejection, and compares SHA3-256 of every output.
 * The digest is the provider's own: a faulty Keccak cannot produce outputs that
 * match an expected digest. This keeps the pure tests independent of other
 * providers; only the hybrid tests need X25519.
 *
 * pure:   SHA3-256(ek || dk || modified ct || ss || rejection ss)
 * hybrid: SHA3-256(client share || modified server share || ss || rejection ss)
 *
 * The inputs are those of tests/ref_kat.c and docs/HYBRID-PROTOCOL.md.
 */
static const unsigned char pure_digests[KAIBURR_VARIANT_COUNT][32] = {
  { 0x30, 0xb1, 0x62, 0x9a, 0x34, 0xcb, 0xbf, 0x7e,
    0x5d, 0xbb, 0x8b, 0x1d, 0x6e, 0x9f, 0x8d, 0x50,
    0x62, 0x7c, 0x70, 0x67, 0x3c, 0x7b, 0x50, 0x50,
    0xe5, 0x84, 0xae, 0x7f, 0x61, 0x53, 0x79, 0x2a },
  { 0xaa, 0x2d, 0x14, 0x38, 0x10, 0x84, 0xfd, 0x35,
    0xa5, 0xc1, 0x4c, 0x7b, 0xc0, 0xa2, 0xee, 0x8e,
    0xa0, 0x99, 0x9a, 0x80, 0x16, 0xa7, 0xca, 0xfb,
    0xf1, 0xff, 0x49, 0xf2, 0x03, 0x23, 0x2c, 0xf4 },
  { 0x77, 0x4f, 0x45, 0x68, 0xf7, 0x0e, 0x11, 0xc1,
    0x2a, 0x72, 0x6b, 0xc5, 0x04, 0xd8, 0x29, 0x39,
    0x84, 0x3d, 0x0b, 0x82, 0xea, 0x78, 0x48, 0x57,
    0x4c, 0x30, 0x27, 0xca, 0xdb, 0xee, 0xee, 0x56 }
};

static const unsigned char hybrid_digests[HYBRID_VARIANT_COUNT][32] = {
  { 0x60, 0xe5, 0x86, 0x2d, 0xf0, 0xe5, 0x7e, 0xa6,
    0xd5, 0x96, 0x2e, 0x19, 0x68, 0x2d, 0x3e, 0xcc,
    0x41, 0x6b, 0xae, 0xde, 0xc8, 0xeb, 0x50, 0x41,
    0x70, 0xbe, 0x0a, 0x5f, 0x94, 0x90, 0x69, 0x3f },
  { 0x3e, 0xc8, 0xb7, 0x3f, 0x36, 0x44, 0x02, 0xa7,
    0x10, 0xdb, 0xef, 0xaa, 0xff, 0x8b, 0x60, 0xb7,
    0x0f, 0xf3, 0x56, 0x51, 0x8f, 0x73, 0x53, 0x4e,
    0xc1, 0x29, 0x40, 0x01, 0x60, 0x07, 0xa4, 0x6d },
  { 0x3a, 0x6f, 0x5d, 0xd1, 0x7f, 0xf4, 0xbb, 0x02,
    0xa7, 0xd8, 0x1d, 0xeb, 0x00, 0xb8, 0x23, 0x55,
    0x81, 0xa2, 0xe3, 0x3b, 0x24, 0xd6, 0xca, 0x01,
    0x8c, 0x03, 0x9d, 0x7d, 0x15, 0xdc, 0x01, 0xb0 }
};

/* Both failures disable this instance. Keep the causes distinct for diagnostics. */
typedef enum {
  KAT_PASSED,
  KAT_NOT_RUN,
  KAT_MISMATCH
} KAT_RESULT;

static KAT_RESULT compare_digest(const unsigned char *data, size_t len,
                                 const unsigned char expected[32])
{
  unsigned char digest[32];
  int match;

  sha3_256(digest, data, len);
  match = CRYPTO_memcmp(digest, expected, sizeof(digest)) == 0;
  OPENSSL_cleanse(digest, sizeof(digest));
  return match ? KAT_PASSED : KAT_MISMATCH;
}

static KAT_RESULT kat_pure(KAIBURR_PROV_CTX *provctx, size_t index,
                           OSSL_SELF_TEST *st)
{
  const KAIBURR_VINFO *v = &kaiburr_variants[index];
  const size_t len = v->public_key_bytes + v->private_key_bytes
                     + v->ciphertext_bytes + 2*KAIBURR_SHARED_SECRET_BYTES;
  unsigned char seed[KAIBURR_KEYPAIR_COIN_BYTES];
  unsigned char coins[KAIBURR_ENCAP_COIN_BYTES];
  unsigned char dec[KAIBURR_SHARED_SECRET_BYTES];
  unsigned char *data, *pk, *sk, *ct, *ss, *reject;
  void *scratch;
  KAT_RESULT result = KAT_NOT_RUN;
  size_t i;

  OSSL_SELF_TEST_onbegin(st, OSSL_SELF_TEST_TYPE_KAT_KEM, v->name);
  for (i = 0; i < sizeof(seed); i++)
    seed[i] = (unsigned char)(3*i + v->k);
  for (i = 0; i < sizeof(coins); i++)
    coins[i] = (unsigned char)(7*i + 1);
  data = OPENSSL_malloc(len);
  scratch = kaiburr_scratch_new(v);
  if (data == NULL || scratch == NULL)
    goto end;
  pk = data;
  sk = pk + v->public_key_bytes;
  ct = sk + v->private_key_bytes;
  ss = ct + v->ciphertext_bytes;
  reject = ss + KAIBURR_SHARED_SECRET_BYTES;

  /* With the workspace allocated, Kaiburr operations cannot fail. */
  result = KAT_MISMATCH;
  if (kaiburr_keypair_derand_scratch(provctx, v, pk, sk, seed, scratch) != 0
      || kaiburr_enc_derand_scratch(provctx, v, ct, ss, pk, coins,
                                    scratch) != 0
      || kaiburr_dec_scratch(provctx, v, dec, ct, sk, scratch) != 0
      || CRYPTO_memcmp(ss, dec, sizeof(dec)) != 0)
    goto end;
  ct[17] ^= 1;
  if (kaiburr_dec_scratch(provctx, v, reject, ct, sk, scratch) != 0)
    goto end;

  OSSL_SELF_TEST_oncorrupt_byte(st, pk);
  OSSL_SELF_TEST_oncorrupt_byte(st, sk);
  OSSL_SELF_TEST_oncorrupt_byte(st, ct);
  OSSL_SELF_TEST_oncorrupt_byte(st, ss);
  OSSL_SELF_TEST_oncorrupt_byte(st, reject);
  result = compare_digest(data, len, pure_digests[index]);

end:
  OSSL_SELF_TEST_onend(st, result == KAT_PASSED);
  OPENSSL_clear_free(data, len);
  kaiburr_scratch_free(v, scratch);
  OPENSSL_cleanse(dec, sizeof(dec));
  return result;
}

static KAT_RESULT kat_hybrid(KAIBURR_PROV_CTX *provctx, size_t index,
                             OSSL_SELF_TEST *st)
{
  const KAIBURR_HYBRID_VINFO *v = &kaiburr_hybrid_variants[index];
  const size_t len = v->client_share_bytes + v->server_share_bytes
                     + 2*HYBRID_SHARED_SECRET_BYTES;
  unsigned char seed[HYBRID_SEED_BYTES], coins[HYBRID_ENTROPY_BYTES];
  unsigned char dec[HYBRID_SHARED_SECRET_BYTES];
  unsigned char *data, *client, *server, *ss, *reject, *kpriv;
  EVP_PKEY *xclient = NULL;
  KAT_RESULT result = KAT_NOT_RUN;
  KAIBURR_HYBRID_RESULT component = HYBRID_ERROR;
  size_t i;

  OSSL_SELF_TEST_onbegin(st, OSSL_SELF_TEST_TYPE_KAT_KEM, v->name);
  for (i = 0; i < KAIBURR_KEYPAIR_COIN_BYTES; i++)
    seed[i] = (unsigned char)(3*i + v->kem->k);
  for (i = 0; i < KAIBURR_ENCAP_COIN_BYTES; i++)
    coins[i] = (unsigned char)(7*i + 1);
  for (i = 0; i < X25519_BYTES; i++) {
    seed[KAIBURR_KEYPAIR_COIN_BYTES + i] = (unsigned char)(11*i + 17);
    coins[KAIBURR_ENCAP_COIN_BYTES + i] = (unsigned char)(13*i + 19);
  }
  data = OPENSSL_malloc(len);
  kpriv = OPENSSL_malloc(v->kem->private_key_bytes);
  if (data == NULL || kpriv == NULL)
    goto end;
  client = data;
  server = client + v->client_share_bytes;
  ss = server + v->server_share_bytes;
  reject = ss + HYBRID_SHARED_SECRET_BYTES;

  if (kaiburr_keypair_derand(provctx, v->kem, client, kpriv, seed) != 0)
    goto end;
  xclient = kaiburr_x25519_keygen(provctx, seed + KAIBURR_KEYPAIR_COIN_BYTES);
  component = kaiburr_x25519_get_public(xclient, client + v->kem->public_key_bytes);
  if (component != HYBRID_OK)
    goto end;
  component = kaiburr_hybrid_encap_components(
      provctx, v, client, xclient, coins, coins + KAIBURR_ENCAP_COIN_BYTES,
      server, ss);
  if (component != HYBRID_OK)
    goto end;
  component = kaiburr_hybrid_decap_components(provctx, v, kpriv, xclient, server, dec);
  if (component != HYBRID_OK)
    goto end;
  if (CRYPTO_memcmp(ss, dec, sizeof(dec)) != 0) {
    result = KAT_MISMATCH;
    goto end;
  }
  server[17] ^= 1;
  component = kaiburr_hybrid_decap_components(provctx, v, kpriv, xclient, server, reject);
  if (component != HYBRID_OK)
    goto end;

  OSSL_SELF_TEST_oncorrupt_byte(st, client);
  OSSL_SELF_TEST_oncorrupt_byte(st, server);
  OSSL_SELF_TEST_oncorrupt_byte(st, ss);
  OSSL_SELF_TEST_oncorrupt_byte(st, reject);
  result = compare_digest(data, len, hybrid_digests[index]);

end:
  if (component == HYBRID_INVALID_RESULT)
    result = KAT_MISMATCH;
  OSSL_SELF_TEST_onend(st, result == KAT_PASSED);
  EVP_PKEY_free(xclient);
  OPENSSL_clear_free(data, len);
  OPENSSL_clear_free(kpriv, v->kem->private_key_bytes);
  OPENSSL_cleanse(dec, sizeof(dec));
  return result;
}

int kaiburr_self_test(void *provctx)
{
  KAIBURR_PROV_CTX *ctx = provctx;
  OSSL_CALLBACK *cb = NULL;
  OSSL_SELF_TEST *st = NULL;
  void *cbarg = NULL;
  KAT_RESULT result = KAT_NOT_RUN, kat;
  size_t i;

  if (ctx == NULL)
    return 0;
  if (CRYPTO_THREAD_write_lock(ctx->self_test_lock) != 1) {
    kaiburr_prov_set_error_state(ctx);
    return 0;
  }
  if (!kaiburr_prov_is_running(ctx)) {
    CRYPTO_THREAD_unlock(ctx->self_test_lock);
    return 0;
  }
  if (ctx->self_test_cb != NULL && ctx->core_get_libctx != NULL)
    ctx->self_test_cb(ctx->core_get_libctx(ctx->handle), &cb, &cbarg);
  st = OSSL_SELF_TEST_new(cb, cbarg);
  if (st == NULL)
    goto end;

  /* Run everything that can run, so that no mismatch is missed. */
  result = KAT_PASSED;
  for (i = 0; i < KAIBURR_VARIANT_COUNT + (ctx->hybrids_enabled ? HYBRID_VARIANT_COUNT : 0u)
              && result != KAT_MISMATCH; i++) {
    kat = i < KAIBURR_VARIANT_COUNT
          ? kat_pure(ctx, i, st)
          : kat_hybrid(ctx, i - KAIBURR_VARIANT_COUNT, st);
    if (kat != KAT_PASSED)
      result = kat;
  }

end:
  OSSL_SELF_TEST_free(st);
  if (result != KAT_PASSED)
    kaiburr_prov_set_error_state(ctx);
  if (result == KAT_MISMATCH) {
    ERR_raise(ERR_LIB_PROV, PROV_R_SELF_TEST_KAT_FAILURE);
  } else if (result == KAT_NOT_RUN) {
    ERR_raise_data(ERR_LIB_PROV, PROV_R_SELF_TEST_POST_FAILURE,
                   "not all known-answer tests could run");
  }
  CRYPTO_THREAD_unlock(ctx->self_test_lock);
  return result == KAT_PASSED;
}
