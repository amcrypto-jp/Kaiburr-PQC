/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Kaiburr parameters, under the macro names the upstream Kyber sources use.
 *
 * A build selects one parameter set by its lattice dimension, 256*k, and one
 * arithmetic backend. Everything else follows from Table 2 of IACR 2026/2730:
 * k and t are listed there, and all sizes derive from k because Kaiburr sends
 * both ciphertext components at the full 12 bits per coefficient.
 */
#ifndef KAIBURR_PARAMS_H
#define KAIBURR_PARAMS_H

#if !defined(KAIBURR_DIMENSION) || !defined(KAIBURR_BACKEND)
# error "Build with KAIBURR_DIMENSION and KAIBURR_BACKEND; see CMakeLists.txt"
#endif

#define KYBER_N 256
#define KYBER_Q 3329
#define KYBER_K (KAIBURR_DIMENSION / KYBER_N)

/* Uniform bits per noise coefficient: the t of the paper's f(t). */
#if KAIBURR_DIMENSION == 1792
# define KAIBURR_T 4
#elif KAIBURR_DIMENSION == 4608
# define KAIBURR_T 6
#elif KAIBURR_DIMENSION == 6144
# define KAIBURR_T 8
#else
# error "KAIBURR_DIMENSION does not name a Kaiburr parameter set"
#endif

/* Section 6.2: the PRF output grows to t*n/8 bytes per polynomial. */
#define KAIBURR_PRF_BYTES (KAIBURR_T * KYBER_N / 8)

#define KYBER_SYMBYTES 32
#define KYBER_SSBYTES  32

#define KYBER_POLYBYTES    384
#define KYBER_POLYVECBYTES (KYBER_K * KYBER_POLYBYTES)

#define KYBER_INDCPA_MSGBYTES       (KYBER_SYMBYTES)
#define KYBER_INDCPA_PUBLICKEYBYTES (KYBER_POLYVECBYTES + KYBER_SYMBYTES)
#define KYBER_INDCPA_SECRETKEYBYTES (KYBER_POLYVECBYTES)
/* Section 6.3: (k+1) polynomials of 384 bytes. */
#define KYBER_INDCPA_BYTES          ((KYBER_K + 1) * KYBER_POLYBYTES)

#define KYBER_PUBLICKEYBYTES  (KYBER_INDCPA_PUBLICKEYBYTES)
/* dkPKE || ek || H(ek) || z */
#define KYBER_SECRETKEYBYTES  (KYBER_INDCPA_SECRETKEYBYTES + KYBER_INDCPA_PUBLICKEYBYTES + 2*KYBER_SYMBYTES)
#define KYBER_CIPHERTEXTBYTES (KYBER_INDCPA_BYTES)

/* Symbols are kaiburr_<backend>_<dimension>_<name>, so that every combination
 * can be linked into the same module. */
#define KAIBURR_SYMBOL_(backend, dimension, s) kaiburr_##backend##_##dimension##_##s
#define KAIBURR_SYMBOL(backend, dimension, s)  KAIBURR_SYMBOL_(backend, dimension, s)
#define KYBER_NAMESPACE(s) KAIBURR_SYMBOL(KAIBURR_BACKEND, KAIBURR_DIMENSION, s)

#endif
