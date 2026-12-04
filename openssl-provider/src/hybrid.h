/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#ifndef KAIBURR_HYBRID_INTERNAL_H
#define KAIBURR_HYBRID_INTERNAL_H

#include <openssl/evp.h>
#include "provider.h"

#define X25519_BYTES 32
#define HYBRID_SHARED_SECRET_BYTES 64
#define HYBRID_SEED_BYTES 96
#define HYBRID_ENTROPY_BYTES 64
#define HYBRID_VARIANT_COUNT 3

typedef struct {
  const char *name;
  unsigned int tls_group_id;
  const KAIBURR_VINFO *kem;
  size_t client_share_bytes;
  size_t server_share_bytes;
} KAIBURR_HYBRID_VINFO;

typedef struct {
  KAIBURR_PROV_CTX *provctx;
  const KAIBURR_HYBRID_VINFO *v;
  int references;
  unsigned char *kpub;
  unsigned char *kpriv;
  unsigned char *kseed; /* Retained Kaiburr d || z of an explicitly seeded key. */
  EVP_PKEY *xkey;
  unsigned char xpub[X25519_BYTES];
  int has_kpub;
  int has_kpriv;
  int has_xpub;
  int has_xpriv;
} KAIBURR_HYBRID_KEY;

extern const KAIBURR_HYBRID_VINFO kaiburr_hybrid_variants[HYBRID_VARIANT_COUNT];
extern const OSSL_DISPATCH kaiburr1792x25519_keymgmt_functions[];
extern const OSSL_DISPATCH kaiburr4608x25519_keymgmt_functions[];
extern const OSSL_DISPATCH kaiburr6144x25519_keymgmt_functions[];
extern const OSSL_DISPATCH kaiburr_hybrid_kem_functions[];

int kaiburr_hybrid_key_up_ref(KAIBURR_HYBRID_KEY *key);
void kaiburr_hybrid_key_free(void *vkey);

EVP_PKEY *kaiburr_x25519_keygen(KAIBURR_PROV_CTX *provctx,
                                const unsigned char private_bytes[X25519_BYTES]);
EVP_PKEY *kaiburr_x25519_public_key(KAIBURR_PROV_CTX *provctx,
                                    const unsigned char public_bytes[X25519_BYTES]);
/* A successful backend operation can still yield a protocol-invalid value. */
typedef enum {
  HYBRID_ERROR,
  HYBRID_OK,
  HYBRID_INVALID_RESULT
} KAIBURR_HYBRID_RESULT;

KAIBURR_HYBRID_RESULT kaiburr_x25519_get_public(const EVP_PKEY *key,
                                               unsigned char out[X25519_BYTES]);
int kaiburr_x25519_get_private(const EVP_PKEY *key,
                               unsigned char out[X25519_BYTES]);

/* Component operations cleanse ss on failure. A violated output invariant
 * is distinct from an unavailable component or workspace during a KAT. */
KAIBURR_HYBRID_RESULT kaiburr_hybrid_encap_components(
    KAIBURR_PROV_CTX *provctx, const KAIBURR_HYBRID_VINFO *v,
    const unsigned char *kpub, EVP_PKEY *xpeer, const unsigned char *coins,
    const unsigned char *xprivate, unsigned char *out, unsigned char *ss);
KAIBURR_HYBRID_RESULT kaiburr_hybrid_decap_components(
    KAIBURR_PROV_CTX *provctx, const KAIBURR_HYBRID_VINFO *v,
    const unsigned char *kpriv, EVP_PKEY *xown, const unsigned char *in,
    unsigned char *ss);

#endif
