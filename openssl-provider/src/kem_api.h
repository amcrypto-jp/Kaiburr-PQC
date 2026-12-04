/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/* Entry points of the Kaiburr arithmetic backends. */
#ifndef KAIBURR_KEM_API_H
#define KAIBURR_KEM_API_H

#include <stddef.h>
#include <stdint.h>

#define KAIBURR_SHARED_SECRET_BYTES 32
#define KAIBURR_KEYPAIR_COIN_BYTES 64
#define KAIBURR_ENCAP_COIN_BYTES 32

/*
 * Every entry point takes a workspace of KAIBURR_SCRATCH_BYTES(k) bytes, at
 * any alignment: at most 4k+3 polynomials of 512 bytes and a re-encrypted
 * ciphertext, about 59 KiB at k = 24. It keeps these buffers off the stack,
 * which in an OpenSSL async job (SSL_MODE_ASYNC) has only 32 KiB.
 * src/common/kem.c checks at compile time that the size covers its layout.
 */
#define KAIBURR_SCRATCH_ALIGN 64
#define KAIBURR_SCRATCH_BYTES(k)                                               \
  ((4*(size_t)(k) + 3) * 512 + 384*((size_t)(k) + 1) + KAIBURR_SCRATCH_ALIGN)
#define KAIBURR_SCRATCH_MAX_BYTES KAIBURR_SCRATCH_BYTES(24)

#define KAIBURR_DECLARE_KEM(backend, dimension)                                \
  int kaiburr_##backend##_##dimension##_keypair_derand(                        \
      uint8_t *pk, uint8_t *sk, const uint8_t *coins, void *scratch);          \
  int kaiburr_##backend##_##dimension##_enc_derand(                            \
      uint8_t *ct, uint8_t *ss, const uint8_t *pk, const uint8_t *coins,       \
      void *scratch);                                                          \
  int kaiburr_##backend##_##dimension##_dec(                                   \
      uint8_t *ss, const uint8_t *ct, const uint8_t *sk, void *scratch)

KAIBURR_DECLARE_KEM(ref, 1792);
KAIBURR_DECLARE_KEM(ref, 4608);
KAIBURR_DECLARE_KEM(ref, 6144);

#ifdef KAIBURR_ENABLE_AVX2
KAIBURR_DECLARE_KEM(avx2, 1792);
KAIBURR_DECLARE_KEM(avx2, 4608);
KAIBURR_DECLARE_KEM(avx2, 6144);
#endif

/* Whether the CPU and the operating system support the AVX2 backend. */
int kaiburr_cpu_has_avx2(void);

#endif
