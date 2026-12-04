/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/* In-memory TLS 1.3 client/server pairs. */
#ifndef KAIBURR_TLS_COMMON_H
#define KAIBURR_TLS_COMMON_H

#include <string.h>
#include <openssl/evp.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include "test_common.h"

enum { TLS_CLIENT = 0, TLS_SERVER = 1 };

typedef struct TLS_PAIR_st {
  SSL_CTX *ctx[2];
  SSL *ssl[2];
  int (*handshake[2])(SSL *ssl);
  /* Modify data in flight; from is the sending side. */
  void (*tamper)(struct TLS_PAIR_st *pair, int from,
                 unsigned char *data, size_t len);
  int done[2], failed[2];
  int alert[2];     /* fatal alert written by each side, or 0 */
  int client_hellos;
} TLS_PAIR;

static inline void tls_capture_alert(const SSL *ssl, int where, int value)
{
  TLS_PAIR *pair = SSL_get_app_data(ssl);

  if (where == SSL_CB_WRITE_ALERT && value >> 8 == SSL3_AL_FATAL)
    pair->alert[SSL_is_server(ssl) ? TLS_SERVER : TLS_CLIENT] = value & 0xFF;
}

/*
 * A self-signed certificate: P-384 satisfies security levels up to 4, and
 * P-521 is used for level 5.
 */
static inline int tls_use_ephemeral_certificate(OSSL_LIB_CTX *libctx,
                                                SSL_CTX *ctx,
                                                int security_level)
{
  int top = security_level >= 5;
  EVP_PKEY *pkey = EVP_PKEY_Q_keygen(libctx, NULL, "EC",
                                     top ? "P-521" : "P-384");
  X509 *cert = X509_new_ex(libctx, NULL);
  X509_NAME *name = X509_NAME_new();
  int ok = 0;

  TEST_CHECK(pkey != NULL && cert != NULL && name != NULL
             && X509_set_version(cert, X509_VERSION_3) == 1
             && ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) == 1
             && X509_gmtime_adj(X509_getm_notBefore(cert), 0) != NULL
             && X509_gmtime_adj(X509_getm_notAfter(cert), 86400) != NULL
             && X509_set_pubkey(cert, pkey) == 1
             && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                 (const unsigned char *)"kaiburr-test-only", -1, -1, 0) == 1
             && X509_set_subject_name(cert, name) == 1
             && X509_set_issuer_name(cert, name) == 1
             && X509_sign(cert, pkey, top ? EVP_sha512() : EVP_sha384()) > 0
             && SSL_CTX_use_certificate(ctx, cert) == 1
             && SSL_CTX_use_PrivateKey(ctx, pkey) == 1
             && SSL_CTX_check_private_key(ctx) == 1);
  ok = 1;

err:
  X509_NAME_free(name);
  X509_free(cert);
  EVP_PKEY_free(pkey);
  return ok;
}

static inline void tls_pair_free(TLS_PAIR *pair)
{
  int i;

  for (i = 0; i < 2; i++) {
    SSL_free(pair->ssl[i]);
    SSL_CTX_free(pair->ctx[i]);
  }
  memset(pair, 0, sizeof(*pair));
}

/* security_level < 0 keeps the default. */
static inline int tls_pair_init(TLS_PAIR *pair, OSSL_LIB_CTX *libctx,
                                const char *client_groups,
                                const char *server_groups, int security_level)
{
  const char *groups[2] = { client_groups, server_groups };
  int i;

  memset(pair, 0, sizeof(*pair));
  pair->ctx[TLS_CLIENT] = SSL_CTX_new_ex(libctx, NULL, TLS_client_method());
  pair->ctx[TLS_SERVER] = SSL_CTX_new_ex(libctx, NULL, TLS_server_method());
  TEST_CHECK(pair->ctx[0] != NULL && pair->ctx[1] != NULL);
  TEST_CHECK(tls_use_ephemeral_certificate(libctx, pair->ctx[TLS_SERVER],
                                           security_level));
  SSL_CTX_set_verify(pair->ctx[TLS_CLIENT], SSL_VERIFY_NONE, NULL);
  for (i = 0; i < 2; i++) {
    if (security_level >= 0)
      SSL_CTX_set_security_level(pair->ctx[i], security_level);
    TEST_CHECK(SSL_CTX_set_min_proto_version(pair->ctx[i], TLS1_3_VERSION) == 1
               && SSL_CTX_set_max_proto_version(pair->ctx[i],
                                                TLS1_3_VERSION) == 1
               && SSL_CTX_set1_groups_list(pair->ctx[i], groups[i]) == 1);
    pair->ssl[i] = SSL_new(pair->ctx[i]);
    TEST_CHECK(pair->ssl[i] != NULL);
    {
      BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());

      TEST_CHECK(in != NULL && out != NULL);
      SSL_set_bio(pair->ssl[i], in, out);
    }
    TEST_CHECK(SSL_set_app_data(pair->ssl[i], pair) == 1);
    SSL_set_info_callback(pair->ssl[i], tls_capture_alert);
    pair->handshake[i] = SSL_do_handshake;
  }
  SSL_set_connect_state(pair->ssl[TLS_CLIENT]);
  SSL_set_accept_state(pair->ssl[TLS_SERVER]);
  return 1;

err:
  tls_pair_free(pair);
  return 0;
}

/* Deliver everything one side has written. */
static inline int tls_deliver(TLS_PAIR *pair, int from)
{
  unsigned char buf[16384]; /* every key share arrives in one piece */
  int len, moved = 0;

  while ((len = BIO_read(SSL_get_wbio(pair->ssl[from]), buf, sizeof(buf))) > 0) {
    if (pair->tamper != NULL)
      pair->tamper(pair, from, buf, (size_t)len);
    if (BIO_write(SSL_get_rbio(pair->ssl[!from]), buf, len) != len)
      return 0;
    moved = 1;
  }
  return moved;
}

/* Return 1 if both sides complete the handshake. */
static inline int tls_pair_handshake(TLS_PAIR *pair)
{
  int round, side;

  for (round = 0; round < 20; round++) {
    for (side = 0; side < 2; side++) {
      int ret, sslerr;

      if (pair->done[side] || pair->failed[side])
        continue;
      ret = pair->handshake[side](pair->ssl[side]);
      sslerr = SSL_get_error(pair->ssl[side], ret);
      if (ret == 1)
        pair->done[side] = 1;
      else if (sslerr != SSL_ERROR_WANT_READ && sslerr != SSL_ERROR_WANT_WRITE)
        pair->failed[side] = 1;
      if (tls_deliver(pair, side) && side == TLS_CLIENT && !pair->done[side])
        pair->client_hellos++;
    }
    if (pair->done[0] && pair->done[1])
      return 1;
    if (pair->failed[0] && pair->failed[1])
      break;
  }
  return 0;
}

/* Exchange application data over a completed handshake. */
static inline int tls_pair_echo(TLS_PAIR *pair)
{
  char buf[4];

  TEST_CHECK(SSL_write(pair->ssl[TLS_CLIENT], "ping", 4) == 4);
  tls_deliver(pair, TLS_CLIENT);
  TEST_CHECK(SSL_read(pair->ssl[TLS_SERVER], buf, 4) == 4
             && memcmp(buf, "ping", 4) == 0);
  TEST_CHECK(SSL_write(pair->ssl[TLS_SERVER], "pong", 4) == 4);
  tls_deliver(pair, TLS_SERVER);
  TEST_CHECK(SSL_read(pair->ssl[TLS_CLIENT], buf, 4) == 4
             && memcmp(buf, "pong", 4) == 0);
  return 1;

err:
  return 0;
}

static inline int tls_pair_negotiated(const TLS_PAIR *pair, const char *group,
                                      unsigned int expected_id)
{
  int i;

  for (i = 0; i < 2; i++) {
    TEST_CHECK(strcmp(SSL_get0_group_name(pair->ssl[i]), group) == 0);
    TEST_CHECK(((unsigned long)SSL_get_negotiated_group(pair->ssl[i]) & 0xFFFFUL)
               == expected_id);
  }
  return 1;

err:
  return 0;
}

/* A complete connection with a single group on both sides. */
static inline int run_handshake(OSSL_LIB_CTX *libctx, const char *group,
                                unsigned int expected_id)
{
  TLS_PAIR pair;
  int ok = 0;

  TEST_CHECK(tls_pair_init(&pair, libctx, group, group, -1));
  ok = tls_pair_handshake(&pair) && tls_pair_negotiated(&pair, group, expected_id)
       && tls_pair_echo(&pair);
  tls_pair_free(&pair);

err:
  if (!ok)
    ERR_print_errors_fp(stderr);
  return ok;
}

#endif
