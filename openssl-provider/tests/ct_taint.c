/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Constant-time check, to be run under Valgrind's memcheck (tests/ct_taint.sh).
 *
 * Secret inputs are marked as undefined, so memcheck reports every conditional
 * jump and every memory address that depends on them in the compiled code. It
 * does not model instructions with data-dependent latency; the code has no
 * secret-dependent divisions. With --control, leak one bit on purpose to prove
 * that a leak would be reported.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <valgrind/memcheck.h>
#include "kem_api.h"

#define STR_(x) #x
#define STR(x) STR_(x)
#define FN_(backend, dimension, name) kaiburr_##backend##_##dimension##_##name
#define FN(backend, dimension, name) FN_(backend, dimension, name)

#define SECRET(p, len) (void)VALGRIND_MAKE_MEM_UNDEFINED(p, len)
#define PUBLIC(p, len) (void)VALGRIND_MAKE_MEM_DEFINED(p, len)

/* Workspace for the backend calls. */
static unsigned char scratch[KAIBURR_SCRATCH_MAX_BYTES];
#define SCRATCH scratch

typedef struct {
  const char *name;
  size_t k;
  int (*keypair)(uint8_t *, uint8_t *, const uint8_t *, void *);
  int (*enc)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *, void *);
  int (*dec)(uint8_t *, const uint8_t *, const uint8_t *, void *);
} VARIANT;

#define VARIANT_ENTRY(dimension)                        \
  { STR(dimension), dimension/256,                      \
    FN(KAIBURR_CT_BACKEND, dimension, keypair_derand),  \
    FN(KAIBURR_CT_BACKEND, dimension, enc_derand),      \
    FN(KAIBURR_CT_BACKEND, dimension, dec) }

static const VARIANT variants[] = {
  VARIANT_ENTRY(1792), VARIANT_ENTRY(4608), VARIANT_ENTRY(6144)
};

static uint8_t pk[9248], sk[18528], ct[9600];

static void run(const VARIANT *v)
{
  const size_t pklen = 384*v->k + 32, sklen = 768*v->k + 96;
  const size_t ctlen = 384*(v->k + 1);
  uint8_t seed[64], coins[32], ss1[32], ss2[32];
  size_t i;
  int rejected;

  for (i = 0; i < sizeof(seed); i++)
    seed[i] = (uint8_t)(3*i + v->k);
  for (i = 0; i < sizeof(coins); i++)
    coins[i] = (uint8_t)(7*i + 1);

  SECRET(seed, sizeof(seed));
  v->keypair(pk, sk, seed, SCRATCH);
  PUBLIC(pk, pklen);

  SECRET(coins, sizeof(coins));
  v->enc(ct, ss1, pk, coins, SCRATCH);
  PUBLIC(ct, ctlen);

  /* Accepted and rejected ciphertexts must be indistinguishable. */
  for (rejected = 0; rejected < 2; rejected++) {
    ct[ctlen - 1] ^= (uint8_t)rejected;
    PUBLIC(sk, sklen);
    SECRET(sk, 384*v->k);             /* dkPKE */
    SECRET(sk + sklen - 32, 32);      /* z */
    v->dec(ss2, ct, sk, SCRATCH);
    PUBLIC(ss1, sizeof(ss1));
    PUBLIC(ss2, sizeof(ss2));
    if ((memcmp(ss1, ss2, sizeof(ss1)) != 0) != rejected) {
      fprintf(stderr, "Kaiburr-%s: wrong decapsulation result\n", v->name);
      exit(1);
    }
  }
  printf("Kaiburr-%s (%s): no secret-dependent jump or address\n",
         v->name, STR(KAIBURR_CT_BACKEND));
}

int main(int argc, char **argv)
{
  size_t i;

  if (!RUNNING_ON_VALGRIND) {
    fprintf(stderr, "Run this program under Valgrind.\n");
    return 1;
  }
#ifdef KAIBURR_ENABLE_AVX2
  if (strcmp(STR(KAIBURR_CT_BACKEND), "avx2") == 0 && !kaiburr_cpu_has_avx2())
    return 77;
#endif
  if (argc == 2 && strcmp(argv[1], "--control") == 0) {
    uint8_t secret[1] = { 1 };

    SECRET(secret, sizeof(secret));
    if (secret[0] & 1)
      puts("Leaked one bit on purpose.");
    return 0;
  }
  for (i = 0; i < sizeof(variants)/sizeof(variants[0]); i++)
    run(&variants[i]);
  /* Errors are counted by Valgrind itself; see --error-exitcode. */
  return 0;
}
