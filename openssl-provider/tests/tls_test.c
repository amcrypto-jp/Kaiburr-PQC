/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include <stdio.h>
#include <stdlib.h>
#include "evp_common.h"
#include "tls_common.h"

static int do_handshake_with_zero_x25519(SSL *ssl)
{
  int ret;

  if (setenv("KAIBURR_TEST_X25519_ZERO_RESULT", "1", 1) != 0)
    return -1;
  ret = SSL_do_handshake(ssl);
  unsetenv("KAIBURR_TEST_X25519_ZERO_RESULT");
  return ret;
}

/* A backend that returns success with an all-zero X25519 result. */
static int test_zero_x25519(const char *test_module)
{
  static const int alerts[2] = { SSL_AD_INTERNAL_ERROR, SSL_AD_ILLEGAL_PARAMETER };
  TEST_PROVIDERS providers = {0};
  TLS_PAIR pair = {0};
  int side, ok = 0;

  TEST_CHECK(test_providers_init(&providers, test_module));
  for (side = 0; side < 2; side++) {
    TEST_CHECK(tls_pair_init(&pair, providers.libctx, "Kaiburr1792X25519Draft01",
                             "Kaiburr1792X25519Draft01", -1));
    pair.handshake[side] = do_handshake_with_zero_x25519;
    TEST_CHECK(!tls_pair_handshake(&pair) && pair.alert[side] == alerts[side]
               && pair.alert[!side] == 0);
    ERR_clear_error();
    tls_pair_free(&pair);
  }
  ok = 1;

err:
  tls_pair_free(&pair);
  test_providers_cleanup(&providers);
  return ok;
}

/* The first client share is for a group that the server does not accept. */
static int test_hello_retry(OSSL_LIB_CTX *libctx)
{
  char groups[64];
  TLS_PAIR pair = {0};
  size_t i;
  int ok = 0;

  for (i = 0; i < ALG_COUNT; i++) {
    snprintf(groups, sizeof(groups), "X25519:%s", algs[i].group);
    TEST_CHECK(tls_pair_init(&pair, libctx, groups, algs[i].group, -1));
    TEST_CHECK(tls_pair_handshake(&pair) && pair.client_hellos == 2
               && tls_pair_negotiated(&pair, algs[i].group, algs[i].group_id)
               && tls_pair_echo(&pair));
    tls_pair_free(&pair);
  }
  ok = 1;

err:
  tls_pair_free(&pair);
  return ok;
}

/* Set *completed to whether a handshake with only this group completes. */
static int handshake_at_level(OSSL_LIB_CTX *libctx, const char *group,
                              int level, int *completed)
{
  TLS_PAIR pair = {0};
  int ok = 0;

  TEST_CHECK(tls_pair_init(&pair, libctx, group, group, level));
  *completed = tls_pair_handshake(&pair);
  ERR_clear_error();
  ok = 1;

err:
  tls_pair_free(&pair);
  return ok;
}

/* ML-KEM-1024 passes every level. X25519 checks group filtering at levels 4 and 5. */
static int test_security_levels(OSSL_LIB_CTX *libctx)
{
  size_t i;
  int level, completed = 0, ok = 0;

  for (level = 1; level <= 5; level++) {
    TEST_CHECK(handshake_at_level(libctx, "MLKEM1024", level, &completed)
               && completed);
    TEST_CHECK(handshake_at_level(libctx, "X25519", level, &completed)
               && completed == (level <= 3));
    for (i = 0; i < ALG_COUNT; i++)
      TEST_CHECK(handshake_at_level(libctx, algs[i].group, level, &completed)
                 && completed);
  }
  ok = 1;

err:
  return ok;
}

/* Find a KeyShareEntry by group and length; return its key_exchange. */
static unsigned char *find_share(unsigned char *data, size_t len,
                                 unsigned int group, size_t share_len)
{
  size_t i;

  for (i = 0; i + 4 + share_len <= len; i++)
    if (data[i] == group >> 8 && data[i+1] == (group & 0xFF)
        && data[i+2] == share_len >> 8 && data[i+3] == (share_len & 0xFF))
      return data + i + 4;
  return NULL;
}

typedef enum {
  CLIENT_NONCANONICAL, CLIENT_LOW_ORDER,
  SERVER_LOW_ORDER, SERVER_MODIFIED_CT, SERVER_NONCANONICAL_CT,
  TAMPER_COUNT
} TAMPER;

static TAMPER tamper_mode;
static const ALG *tamper_alg;
static int tampered;

static void tamper_share(TLS_PAIR *pair, int from, unsigned char *data,
                         size_t len)
{
  const int client = tamper_mode <= CLIENT_LOW_ORDER;
  unsigned char *share;

  (void)pair;
  if (from != (client ? TLS_CLIENT : TLS_SERVER) || tampered)
    return;
  share = find_share(data, len, tamper_alg->group_id,
                     client ? tamper_alg->publen : tamper_alg->ctlen);
  if (share == NULL)
    return;
  tampered = 1;
  switch (tamper_mode) {
  case CLIENT_NONCANONICAL:
    make_noncanonical(share);
    break;
  case CLIENT_LOW_ORDER:
    memset(share + tamper_alg->kpublen, 0, 32);
    break;
  case SERVER_LOW_ORDER:
    memset(share + tamper_alg->kctlen, 0, 32);
    break;
  case SERVER_MODIFIED_CT:
    share[tamper_alg->kctlen - 1] ^= 1;
    break;
  default:
    memset(share, 0xFF, tamper_alg->kctlen);
  }
}

/*
 * A bad client share is an illegal parameter. An X25519 failure on the client
 * surfaces as an internal error, as for libssl's own hybrid groups. A modified
 * ciphertext is rejected implicitly, so that only the record keys differ.
 */
static int test_tampered_shares(OSSL_LIB_CTX *libctx)
{
  TLS_PAIR pair = {0};
  size_t i;
  int mode, ok = 0;

  for (i = 0; i < ALG_COUNT; i++) {
    for (mode = 0; mode < TAMPER_COUNT; mode++) {
      const int x25519 = mode == CLIENT_LOW_ORDER || mode == SERVER_LOW_ORDER;

      if (x25519 && !algs[i].hybrid)
        continue;
      tamper_mode = (TAMPER)mode;
      tamper_alg = &algs[i];
      tampered = 0;
      TEST_CHECK(tls_pair_init(&pair, libctx, algs[i].group, algs[i].group, -1));
      pair.tamper = tamper_share;
      TEST_CHECK(!tls_pair_handshake(&pair) && tampered);
      if (mode == CLIENT_NONCANONICAL || mode == CLIENT_LOW_ORDER)
        TEST_CHECK(pair.alert[TLS_SERVER] == SSL_AD_ILLEGAL_PARAMETER
                   && pair.alert[TLS_CLIENT] == 0);
      else if (mode == SERVER_LOW_ORDER)
        TEST_CHECK(pair.alert[TLS_CLIENT] == SSL_AD_INTERNAL_ERROR);
      else
        TEST_CHECK(pair.alert[TLS_CLIENT] == SSL_AD_BAD_RECORD_MAC);
      ERR_clear_error();
      tls_pair_free(&pair);
    }
  }
  ok = 1;

err:
  tls_pair_free(&pair);
  return ok;
}

int main(int argc, char **argv)
{
  TEST_PROVIDERS providers = {0};
  size_t i;
  int ok = 0;

  if (argc != 3) {
    fprintf(stderr, "usage: %s provider.so test-provider.so\n", argv[0]);
    return 2;
  }
  TEST_CHECK(test_providers_init(&providers, argv[1]));
  for (i = 0; i < ALG_COUNT; i++) {
    TEST_CHECK(run_handshake(providers.libctx, algs[i].group,
                             algs[i].group_id));
    printf("TLS 1.3 handshake and application data passed with %s\n",
           algs[i].group);
  }
  TEST_CHECK(test_hello_retry(providers.libctx));
  puts("HelloRetryRequest passed with every group");
  TEST_CHECK(test_security_levels(providers.libctx));
  puts("All six Kaiburr groups pass at security levels 1 through 5");
  TEST_CHECK(test_tampered_shares(providers.libctx));
  puts("Tampered key shares produced the expected alerts");
  TEST_CHECK(test_zero_x25519(argv[2]));
  puts("Successful all-zero X25519 results produced the expected alerts");
  ok = 1;

err:
  test_providers_cleanup(&providers);
  return ok ? 0 : 1;
}
