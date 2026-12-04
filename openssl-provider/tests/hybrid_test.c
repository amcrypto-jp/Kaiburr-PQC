/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "kem_api.h"
#include "test_common.h"

#define SEED_BYTES 96
#define ENTROPY_BYTES 64
#define SECRET_BYTES 64

/* Workspace for the backend calls. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES];

typedef struct {
  const char *name;
  unsigned int k;
  size_t pklen, sklen, ctlen, clientlen, serverlen;
  const char *client_hash;
  const char *server_hash;
  const char *secret_hash;
  unsigned char reject_kaiburr[32];
  int (*keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, void *);
} VARIANT;

/* Rejection halves from SHAKE256(z || modified_ct) in independent_hybrid.py. */
static const VARIANT variants[] = {
  { "Kaiburr1792X25519Draft01", 7, 2720, 5472, 3072, 2752, 3104,
    "4a4817fc15635a7ed6cbe3ed2c122b33f6fbd90b864dc43a1b0bd7aee3549ec6",
    "2190fe6c62f1535096789b80fe13a4f51f2a29548b5d0a0b80e127279b529453",
    "9b036ef359c8416aa1ff1658023b48232ae850b50c00f66dbbfbf0482dbdf550",
    { 0x7d, 0x71, 0xd9, 0x0d, 0x44, 0x2e, 0xeb, 0xf5,
      0xf9, 0xb8, 0x70, 0xcb, 0x9e, 0x81, 0x5b, 0x3c,
      0x37, 0x7d, 0x40, 0x0e, 0x65, 0x42, 0x4c, 0x05,
      0x18, 0x56, 0x60, 0x74, 0xb8, 0x4f, 0x05, 0x66 },
    kaiburr_ref_1792_keypair_derand, kaiburr_ref_1792_enc_derand },
  { "Kaiburr4608X25519Draft01", 18, 6944, 13920, 7296, 6976, 7328,
    "0a0fc5a893fa334bd1533f32331ce6b65ef1de19190f8778958dbe0055eece7c",
    "5ff746e6038d29cffa771244edd531613aa20a55595d7d5dee67b948c3ec4894",
    "7ea6e82ca3fd0bd372d381a4978b1ede8e9aae2ffd14e77e9aeb50bbd27f1ac0",
    { 0x59, 0x86, 0xb6, 0x2b, 0x5c, 0x06, 0xdd, 0xf3,
      0xc4, 0x60, 0x25, 0x7a, 0x10, 0x4c, 0xe4, 0x62,
      0x2d, 0xf5, 0x90, 0xf5, 0x8a, 0x5d, 0xe4, 0x2d,
      0x51, 0x2a, 0x53, 0x99, 0x88, 0x96, 0xca, 0x69 },
    kaiburr_ref_4608_keypair_derand, kaiburr_ref_4608_enc_derand },
  { "Kaiburr6144X25519Draft01", 24, 9248, 18528, 9600, 9280, 9632,
    "d6b0a48816399b29af936a9a16a0ef96701e6b94c1407327836d240d8ae8d710",
    "c4df683707a80edd91f4b5aff750948a87377963b8ed669726dd9934a2596ef8",
    "446cf212acff3b50cd3363ae45e45cbb87e3f7f7bcb7abeff0ebbbff76f577e7",
    { 0x77, 0xf6, 0x7d, 0xbc, 0x9d, 0xbe, 0x1c, 0xb3,
      0x24, 0x72, 0x80, 0xf2, 0x72, 0xec, 0x82, 0xef,
      0xdd, 0x5d, 0x37, 0x5d, 0x78, 0x1e, 0x5a, 0x9e,
      0x1c, 0x7d, 0x40, 0xe2, 0x75, 0x2c, 0x44, 0xf4 },
    kaiburr_ref_6144_keypair_derand, kaiburr_ref_6144_enc_derand }
};

static int xpublic(const EVP_PKEY *key, unsigned char out[32])
{
  size_t len = 32;

  return EVP_PKEY_get_octet_string_param((EVP_PKEY *)key,
                                         OSSL_PKEY_PARAM_PUB_KEY,
                                         out, 32, &len) == 1 && len == 32;
}

static int xderive(OSSL_LIB_CTX *libctx, EVP_PKEY *own, EVP_PKEY *peer,
                   unsigned char out[32])
{
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, own,
                                                  "provider=default");
  size_t len = 32;
  int ret = 0;

  if (ctx == NULL)
    goto end;
  if (EVP_PKEY_derive_init(ctx) <= 0
      || EVP_PKEY_derive_set_peer(ctx, peer) <= 0
      || EVP_PKEY_derive(ctx, out, &len) <= 0 || len != 32)
    goto end;
  ret = 1;

end:
  EVP_PKEY_CTX_free(ctx);
  return ret;
}

static void sha256_hex(const unsigned char *data, size_t len, char out[65])
{
  static const char hex[] = "0123456789abcdef";
  unsigned char digest[32];
  unsigned int digest_len = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  size_t i;

  if (ctx == NULL
      || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1
      || EVP_DigestUpdate(ctx, data, len) != 1
      || EVP_DigestFinal_ex(ctx, digest, &digest_len) != 1
      || digest_len != 32) {
    EVP_MD_CTX_free(ctx);
    out[0] = '\0';
    return;
  }
  EVP_MD_CTX_free(ctx);
  for (i = 0; i < 32; i++) {
    out[2*i] = hex[digest[i] >> 4];
    out[2*i+1] = hex[digest[i] & 15];
  }
  out[64] = '\0';
}

/* Optional machine-readable output for the Python check; deterministic only. */
static void emit_vector(const VARIANT *v, const char *label,
                        const unsigned char *data, size_t len)
{
  size_t i;

  printf("%s %s ", v->name, label);
  for (i = 0; i < len; i++)
    printf("%02x", (unsigned int)data[i]);
  putchar('\n');
}

static int run_variant(OSSL_LIB_CTX *libctx, const VARIANT *v, int emit_vectors)
{
  unsigned char seed[SEED_BYTES], entropy[ENTROPY_BYTES];
  unsigned char *kpk = NULL, *ksk = NULL, *kct = NULL;
  unsigned char *client = NULL, *server = NULL, *pub = NULL, *priv = NULL;
  unsigned char *encoded = NULL, *modified = NULL;
  unsigned char expected_ss[SECRET_BYTES], ss[SECRET_BYTES];
  unsigned char decss[SECRET_BYTES], reject[SECRET_BYTES];
  unsigned char xclient_pub[32], xserver_pub[32];
  unsigned char *expected_priv = NULL;
  char client_hash[65], server_hash[65], secret_hash[65];
  size_t publen = 0, privlen = 0, outlen, sslen, encoded_len, i;
  int bits = 0, maxsize = 0;
  EVP_PKEY *xclient = NULL, *xserver = NULL;
  EVP_PKEY *key = NULL, *pubkey = NULL, *privkey = NULL, *seedkey = NULL;
  EVP_PKEY *dupkey = NULL, *clamped_variant = NULL;
  EVP_PKEY *invalid = NULL;
  EVP_PKEY_CTX *checkctx = NULL, *ectx = NULL;
  int ok = 0;

  for (i = 0; i < 64; i++)
    seed[i] = (unsigned char)(3*i + v->k);
  for (i = 0; i < 32; i++) {
    seed[64+i] = (unsigned char)(11*i + 17);
    entropy[i] = (unsigned char)(7*i + 1);
    entropy[32+i] = (unsigned char)(13*i + 19);
  }

  kpk = OPENSSL_malloc(v->pklen);
  ksk = OPENSSL_malloc(v->sklen);
  kct = OPENSSL_malloc(v->ctlen);
  client = OPENSSL_malloc(v->clientlen);
  server = OPENSSL_malloc(v->serverlen);
  pub = OPENSSL_malloc(v->clientlen);
  priv = OPENSSL_malloc(v->sklen + 32);
  modified = OPENSSL_malloc(v->serverlen);
  expected_priv = OPENSSL_malloc(v->sklen + 32);
  TEST_CHECK(kpk != NULL && ksk != NULL && kct != NULL && client != NULL
             && server != NULL && pub != NULL && priv != NULL
             && modified != NULL && expected_priv != NULL);

  /* Independently compose the expected result from Kaiburr and X25519. */
  TEST_CHECK(v->keypair(kpk, ksk, seed, scratch) == 0);
  xclient = EVP_PKEY_new_raw_private_key_ex(libctx, "X25519", "provider=default",
                                            seed + 64, 32);
  TEST_CHECK(xclient != NULL && xpublic(xclient, xclient_pub));
  memcpy(client, kpk, v->pklen);
  memcpy(client + v->pklen, xclient_pub, 32);
  memcpy(expected_priv, ksk, v->sklen);
  memcpy(expected_priv + v->sklen, seed + 64, 32);
  TEST_CHECK(v->enc(kct, expected_ss, kpk, entropy, scratch) == 0);
  xserver = EVP_PKEY_new_raw_private_key_ex(libctx, "X25519", "provider=default",
                                            entropy + 32, 32);
  TEST_CHECK(xserver != NULL && xpublic(xserver, xserver_pub));
  memcpy(server, kct, v->ctlen);
  memcpy(server + v->ctlen, xserver_pub, 32);
  TEST_CHECK(xderive(libctx, xserver, xclient, expected_ss + 32));

  sha256_hex(client, v->clientlen, client_hash);
  sha256_hex(server, v->serverlen, server_hash);
  sha256_hex(expected_ss, sizeof(expected_ss), secret_hash);
  if (!emit_vectors)
    printf("%s\n  client SHA256 %s\n  server SHA256 %s\n  secret SHA256 %s\n",
           v->name, client_hash, server_hash, secret_hash);
  if (v->client_hash != NULL) {
    TEST_CHECK(strcmp(client_hash, v->client_hash) == 0);
    TEST_CHECK(strcmp(server_hash, v->server_hash) == 0);
    TEST_CHECK(strcmp(secret_hash, v->secret_hash) == 0);
  }

  key = kem_generate(libctx, v->name, seed, SEED_BYTES);
  TEST_CHECK(key != NULL);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                             NULL, 0, &publen) == 1
             && publen == v->clientlen);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
                                             pub, publen, &publen) == 1
             && memcmp(pub, client, publen) == 0);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                             NULL, 0, &privlen) == 1
             && privlen == v->sklen + 32);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PRIV_KEY,
                                             priv, privlen, &privlen) == 1
             && memcmp(priv, expected_priv, privlen) == 0);
  TEST_CHECK(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_ML_KEM_SEED,
                                             modified, SEED_BYTES, &i) == 1
             && i == SEED_BYTES && memcmp(modified, seed, SEED_BYTES) == 0);
  encoded_len = EVP_PKEY_get1_encoded_public_key(key, &encoded);
  TEST_CHECK(encoded_len == v->clientlen
             && memcmp(encoded, client, encoded_len) == 0);
  TEST_CHECK(EVP_PKEY_get_int_param(key, OSSL_PKEY_PARAM_BITS, &bits) == 1
             && EVP_PKEY_get_int_param(key, OSSL_PKEY_PARAM_MAX_SIZE,
                                       &maxsize) == 1
             && bits == (int)(256*v->k) && maxsize == (int)v->serverlen
             && test_key_strength(key, v->k));
  checkctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, PROPQ);
  TEST_CHECK(checkctx != NULL && EVP_PKEY_public_check(checkctx) > 0
             && EVP_PKEY_pairwise_check(checkctx) > 0);
  EVP_PKEY_CTX_free(checkctx);
  checkctx = NULL;

  pubkey = kem_import(libctx, v->name, EVP_PKEY_PUBLIC_KEY, NULL, 0, NULL, 0,
                      client, v->clientlen);
  TEST_CHECK(pubkey != NULL);
  outlen = v->serverlen;
  sslen = sizeof(ss);
  TEST_CHECK(kem_encapsulate(libctx, pubkey, entropy, ENTROPY_BYTES, modified,
                             &outlen, ss, &sslen)
             && outlen == v->serverlen && sslen == sizeof(ss)
             && memcmp(modified, server, outlen) == 0
             && memcmp(ss, expected_ss, sizeof(ss)) == 0);
  if (emit_vectors) {
    emit_vector(v, "client", pub, publen);
    emit_vector(v, "server", modified, outlen);
    emit_vector(v, "secret", ss, sslen);
  }
  sslen = sizeof(decss);
  TEST_CHECK(kem_decapsulate(libctx, key, server, v->serverlen, decss, &sslen)
             && sslen == sizeof(decss)
             && memcmp(decss, expected_ss, sizeof(decss)) == 0);

  privkey = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, NULL, 0,
                       expected_priv, v->sklen + 32, NULL, 0);
  TEST_CHECK(privkey != NULL);
  sslen = sizeof(decss);
  TEST_CHECK(kem_decapsulate(libctx, privkey, server, v->serverlen, decss,
                             &sslen)
             && memcmp(decss, expected_ss, sizeof(decss)) == 0);
  seedkey = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, seed, SEED_BYTES,
                       NULL, 0, NULL, 0);
  TEST_CHECK(seedkey != NULL && EVP_PKEY_eq(key, seedkey) == 1);
  sslen = sizeof(decss);
  TEST_CHECK(kem_decapsulate(libctx, seedkey, server, v->serverlen, decss,
                             &sslen)
             && memcmp(decss, expected_ss, sizeof(decss)) == 0);
  dupkey = EVP_PKEY_dup(key);
  TEST_CHECK(dupkey != NULL && EVP_PKEY_eq(key, dupkey) == 1);
  memcpy(expected_priv, priv, privlen);
  /* RFC 7748 discards these bits when decoding an X25519 scalar. */
  expected_priv[v->sklen] ^= 7;
  expected_priv[v->sklen + 31] ^= 0xc0;
  clamped_variant = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, NULL, 0,
                               expected_priv, privlen, NULL, 0);
  TEST_CHECK(clamped_variant != NULL
             && EVP_PKEY_eq(key, clamped_variant) == 1);
  sslen = sizeof(decss);
  TEST_CHECK(kem_decapsulate(libctx, clamped_variant, server, v->serverlen,
                             decss, &sslen)
             && sslen == sizeof(decss) && memcmp(decss, expected_ss, sizeof(decss)) == 0);
  /* Mixed raw representations still have to agree byte for byte. */
  invalid = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, seed, SEED_BYTES,
                       expected_priv, privlen, NULL, 0);
  TEST_CHECK(invalid == NULL);
  ERR_clear_error();
  EVP_PKEY_free(clamped_variant);
  memcpy(expected_priv, priv, privlen);
  expected_priv[v->sklen + 2] ^= 0x80;
  clamped_variant = kem_import(libctx, v->name, EVP_PKEY_KEYPAIR, NULL, 0,
                               expected_priv, privlen, NULL, 0);
  TEST_CHECK(clamped_variant != NULL && EVP_PKEY_eq(key, clamped_variant) == 0);
  sslen = sizeof(decss);
  TEST_CHECK(kem_decapsulate(libctx, dupkey, server, v->serverlen, decss,
                             &sslen)
             && memcmp(decss, expected_ss, sizeof(decss)) == 0);

  /* Modified Kaiburr ciphertext: exact implicit rejection, same X25519 half. */
  memcpy(modified, server, v->serverlen);
  modified[17] ^= 0x01;
  sslen = sizeof(reject);
  TEST_CHECK(kem_decapsulate(libctx, key, modified, v->serverlen, reject,
                             &sslen)
             && sslen == sizeof(reject));
  TEST_CHECK(memcmp(reject, v->reject_kaiburr, sizeof(v->reject_kaiburr)) == 0
             && memcmp(reject, expected_ss, 32) != 0
             && memcmp(reject + 32, expected_ss + 32, 32) == 0);
  if (emit_vectors) {
    emit_vector(v, "rejection", reject, sslen);
  } else {
    char rejection_hash[65];

    sha256_hex(reject, sslen, rejection_hash);
    TEST_CHECK(rejection_hash[0] != '\0');
    printf("  rejection SHA256 %s\n", rejection_hash);
  }
  sslen = sizeof(decss);
  TEST_CHECK(!kem_decapsulate(libctx, key, server, v->serverlen - 1, decss,
                              &sslen));
  ERR_clear_error();

  memcpy(modified, server, v->serverlen);
  memset(modified + v->ctlen, 0, 32);
  sslen = sizeof(decss);
  TEST_CHECK(!kem_decapsulate(libctx, key, modified, v->serverlen, decss,
                              &sslen));
  ERR_clear_error();

  memcpy(modified, client, v->clientlen);
  modified[0] = 0x01;
  modified[1] = (modified[1] & 0xF0) | 0x0D;
  invalid = kem_import(libctx, v->name, EVP_PKEY_PUBLIC_KEY, NULL, 0, NULL, 0,
                       modified, v->clientlen);
  TEST_CHECK(invalid == NULL);
  ERR_clear_error();
  invalid = kem_import(libctx, v->name, EVP_PKEY_PRIVATE_KEY, NULL, 0, NULL, 0,
                       client, v->clientlen);
  TEST_CHECK(invalid == NULL);
  ERR_clear_error();

  /* ikmE is one-shot: the next encapsulation must use fresh randomness. */
  ectx = EVP_PKEY_CTX_new_from_pkey(libctx, pubkey, PROPQ);
  TEST_CHECK(ectx != NULL);
  {
    OSSL_PARAM params[2];
    size_t first_len = v->serverlen, first_ss = sizeof(ss);
    size_t second_len = v->serverlen, second_ss = sizeof(decss);

    params[0] = OSSL_PARAM_construct_octet_string(
        OSSL_KEM_PARAM_IKME, entropy, sizeof(entropy));
    params[1] = OSSL_PARAM_construct_end();
    TEST_CHECK(EVP_PKEY_encapsulate_init(ectx, params) > 0
               && EVP_PKEY_encapsulate(ectx, modified, &first_len,
                                       ss, &first_ss) > 0
               && memcmp(modified, server, v->serverlen) == 0
               && memcmp(ss, expected_ss, sizeof(ss)) == 0
               && EVP_PKEY_encapsulate(ectx, modified, &second_len,
                                       decss, &second_ss) > 0
               && memcmp(modified, server, v->ctlen) != 0
               && memcmp(modified + v->ctlen, server + v->ctlen, 32) != 0
               && memcmp(decss, expected_ss, 32) != 0
               && memcmp(decss + 32, expected_ss + 32, 32) != 0);
    sslen = sizeof(reject);
    TEST_CHECK(kem_decapsulate(libctx, key, modified, v->serverlen, reject,
                               &sslen)
               && memcmp(reject, decss, sizeof(reject)) == 0);
  }
  ok = 1;

err:
  if (!ok)
    ERR_print_errors_fp(stderr);
  EVP_PKEY_free(xclient);
  EVP_PKEY_free(xserver);
  EVP_PKEY_free(key);
  EVP_PKEY_free(pubkey);
  EVP_PKEY_free(privkey);
  EVP_PKEY_free(seedkey);
  EVP_PKEY_free(dupkey);
  EVP_PKEY_free(clamped_variant);
  EVP_PKEY_free(invalid);
  EVP_PKEY_CTX_free(checkctx);
  EVP_PKEY_CTX_free(ectx);
  OPENSSL_free(kpk);
  OPENSSL_clear_free(ksk, v->sklen);
  OPENSSL_free(kct);
  OPENSSL_free(client);
  OPENSSL_free(server);
  OPENSSL_free(pub);
  OPENSSL_clear_free(priv, v->sklen + 32);
  OPENSSL_free(encoded);
  OPENSSL_free(modified);
  OPENSSL_clear_free(expected_priv, v->sklen + 32);
  OPENSSL_cleanse(seed, sizeof(seed));
  OPENSSL_cleanse(entropy, sizeof(entropy));
  OPENSSL_cleanse(expected_ss, sizeof(expected_ss));
  OPENSSL_cleanse(ss, sizeof(ss));
  OPENSSL_cleanse(decss, sizeof(decss));
  OPENSSL_cleanse(reject, sizeof(reject));
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers;
  size_t i;
  int emit_vectors = argc == 3 && strcmp(argv[2], "--emit-vectors") == 0;

  if (argc != 2 && !emit_vectors) {
    fprintf(stderr, "usage: %s /path/to/kaiburr.so [--emit-vectors]\n", argv[0]);
    return 2;
  }
  if (!test_providers_init(&providers, argv[1]))
    return 1;
  for (i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
    if (!run_variant(providers.libctx, &variants[i], emit_vectors)) {
      test_providers_cleanup(&providers);
      return 1;
    }
    if (!emit_vectors)
      printf("%s hybrid EVP/KEM tests passed\n", variants[i].name);
  }
  test_providers_cleanup(&providers);
  return 0;
}
