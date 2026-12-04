/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * Arithmetic of one backend and parameter set, checked exhaustively or against
 * independent schoolbook computations. Randomly chosen inputs rarely approach
 * the 16-bit limits, so the accumulation tests construct inputs that overflow
 * any sum which is not reduced after every term.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include "kem_api.h"
#include "params.h"
#include "matrix.h"
#include "noise.h"
#include "poly.h"
#include "polyvec.h"
#include "verify.h"
#ifdef KAIBURR_TEST_AVX2
#include "consts.h"
#endif

#define Q KYBER_Q
#define N KYBER_N
#define K KYBER_K

#define CHECK(cond)                                                      \
  do {                                                                   \
    if (!(cond)) {                                                       \
      fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, \
              #cond);                                                    \
      exit(1);                                                           \
    }                                                                    \
  } while (0)

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint32_t rnd(void)
{
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (uint32_t)(rng_state >> 32);
}

static int modq(int64_t x)
{
  x %= Q;
  return (int)(x < 0 ? x + Q : x);
}

static int power(int base, int exponent)
{
  int r = 1;

  while (exponent-- > 0)
    r = modq((int64_t)r*base);
  return r;
}

/* Odd powers of zeta = 17 by which FIPS 203 multiplies coefficient pairs. */
static int gamma_of(int pair)
{
  int i, rev = 0;

  for (i = 0; i < 7; i++)
    rev |= ((pair >> i) & 1) << (6 - i);
  return power(17, 2*rev + 1);
}

/* Read a polynomial in NTT representation in the standard order, mod q. */
static void ntt_coeffs(int out[N], const poly *a)
{
  uint8_t bytes[KYBER_POLYBYTES];
  poly t = *a;
  int i;

  poly_reduce(&t);
  poly_tobytes(bytes, &t);
  for (i = 0; i < N/2; i++) {
    out[2*i] = bytes[3*i] | ((bytes[3*i+1] & 0xF) << 8);
    out[2*i+1] = (bytes[3*i+1] >> 4) | (bytes[3*i+2] << 4);
    CHECK(out[2*i] < Q && out[2*i+1] < Q);
  }
}

/* Encode standard-order coefficients in 12 bits each. */
static void encode(uint8_t bytes[KYBER_POLYBYTES], const int in[N])
{
  int i;

  for (i = 0; i < N/2; i++) {
    bytes[3*i] = (uint8_t)in[2*i];
    bytes[3*i+1] = (uint8_t)((in[2*i] >> 8) | (in[2*i+1] << 4));
    bytes[3*i+2] = (uint8_t)(in[2*i+1] >> 4);
  }
}

static void test_reduction(void)
{
  int value, i;
  poly a, r;

  for (value = -32768; value < 32768; value += N) {
    for (i = 0; i < N; i++)
      a.coeffs[i] = (int16_t)(value + i);
    r = a;
    poly_reduce(&r);
    for (i = 0; i < N; i++) {
      CHECK(modq(r.coeffs[i]) == modq(a.coeffs[i]));
#ifdef KAIBURR_TEST_AVX2
      CHECK(r.coeffs[i] >= 0 && r.coeffs[i] <= Q); /* q itself can occur */
#else
      CHECK(r.coeffs[i] >= -(Q-1)/2 && r.coeffs[i] <= (Q-1)/2);
#endif
    }
    r = a;
    poly_tomont(&r);
    for (i = 0; i < N; i++)
      CHECK(modq(r.coeffs[i]) == modq((int64_t)a.coeffs[i]*65536)
            && r.coeffs[i] > -Q && r.coeffs[i] < Q);
  }
}

/* Every value that poly_reduce() can return encodes as its residue. */
static void test_encoding(void)
{
  uint8_t bytes[KYBER_POLYBYTES], standard[KYBER_POLYBYTES];
  int value[N], raw, i;
  poly a, b;

  for (raw = -Q; raw <= Q; raw++) {
    for (i = 0; i < N; i++)
      a.coeffs[i] = (int16_t)((raw + 17*i) % Q);
    poly_reduce(&a);
#ifdef KAIBURR_TEST_AVX2
    a.coeffs[raw & (N-1)] = Q; /* poly_reduce() returns q for some inputs */
#endif
    for (i = 0; i < N; i++)
      value[i] = modq(a.coeffs[i]);
    encode(bytes, value);
    poly_tobytes_standard(standard, &a);
    CHECK(memcmp(bytes, standard, sizeof(bytes)) == 0);
    poly_frombytes_standard(&b, standard);
    for (i = 0; i < N; i++)
      CHECK(b.coeffs[i] == value[i]);
    /* The NTT-order encoding may permute, but must round-trip. */
    poly_tobytes(bytes, &a);
    poly_frombytes(&b, bytes);
    for (i = 0; i < N; i++)
      CHECK(b.coeffs[i] == value[i]);
  }
  /* Decoding keeps all 12 bits; canonicality is checked elsewhere. */
  for (raw = 0; raw < 4096; raw++) {
    for (i = 0; i < N; i++)
      value[i] = (raw + i) & 0xFFF;
    encode(bytes, value);
    poly_frombytes_standard(&b, bytes);
    for (i = 0; i < N; i++)
      CHECK(b.coeffs[i] == value[i]);
  }
}

/* A coefficient decodes to 1 exactly if it is closer to q/2 than to 0. */
static void test_message(void)
{
  uint8_t msg[KYBER_INDCPA_MSGBYTES], out[KYBER_INDCPA_MSGBYTES];
  int value, i, bit;
  poly a;

  for (value = 0; value <= Q; value++) {
    const int x = modq(value), d0 = x < Q - x ? x : Q - x;
    const int d1 = abs(x - (Q+1)/2) < Q - abs(x - (Q+1)/2)
                   ? abs(x - (Q+1)/2) : Q - abs(x - (Q+1)/2);

    for (i = 0; i < N; i++)
      a.coeffs[i] = (int16_t)value;
#ifndef KAIBURR_TEST_AVX2
    poly_reduce(&a); /* this backend decodes the centered representation */
#endif
    poly_tomsg(out, &a);
    for (i = 0; i < KYBER_INDCPA_MSGBYTES; i++)
      CHECK(out[i] == (d1 < d0 ? 0xFF : 0x00));
  }
  for (bit = 0; bit < 8*KYBER_INDCPA_MSGBYTES; bit++) {
    for (i = 0; i < KYBER_INDCPA_MSGBYTES; i++)
      msg[i] = (uint8_t)rnd();
    poly_frommsg(&a, msg);
    for (i = 0; i < N; i++)
      CHECK(a.coeffs[i] == (((msg[i/8] >> (i%8)) & 1) ? (Q+1)/2 : 0));
    poly_reduce(&a);
    poly_tomsg(out, &a);
    CHECK(memcmp(msg, out, sizeof(msg)) == 0);
  }
}

/* All 2^t bit patterns in every position, against the paper's formula. */
static void test_noise(void)
{
  uint8_t bytes[KAIBURR_PRF_BYTES];
  int counts[5] = {0}, pattern, i, j;
  poly a;

  for (pattern = 0; pattern < (1 << KAIBURR_T); pattern++) {
    int product = 1, expected[N], p;

    memset(bytes, 0, sizeof(bytes));
    for (i = 0; i < N; i++) {
      /* Neighbouring fields differ, so that fields cannot be mixed up. */
      p = (pattern + 37*i) & ((1 << KAIBURR_T) - 1);
      product = 1;
      for (j = 0; j < KAIBURR_T; j++)
        if ((p >> j) & 1)
          bytes[(KAIBURR_T*i + j)/8] |= (uint8_t)(1 << ((KAIBURR_T*i + j)%8));
      for (j = 0; j < KAIBURR_T - 1; j++)
        product *= (p >> j) & 1;
      expected[i] = (2*((p >> (KAIBURR_T-1)) & 1) - 1)
                    * (1 - (p & 1) + 2*product);
    }
    poly_from_prf(&a, bytes);
    for (i = 0; i < N; i++)
      CHECK(a.coeffs[i] == expected[i]);
    counts[a.coeffs[0] + 2]++;
  }
  /* Pr[+-2] = 2^-t and Pr[+-1] = 1/4, each sign alone. */
  CHECK(counts[0] == 1 && counts[4] == 1
        && counts[1] == 1 << (KAIBURR_T-2) && counts[3] == 1 << (KAIBURR_T-2)
        && counts[2] == (1 << KAIBURR_T) - 2 - (1 << (KAIBURR_T-1)));
}

/* Compare batched sampling with the definition, SHAKE256(seed || nonce). */
static void test_noise_vector(void)
{
  uint8_t seed[KYBER_SYMBYTES], bytes[KAIBURR_PRF_BYTES], in[KYBER_SYMBYTES+1];
  static polyvec v;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  poly a, b;
  int i, j, first;

  CHECK(ctx != NULL);
  for (first = 0; first <= 2*K; first += K) {
    for (i = 0; i < KYBER_SYMBYTES; i++)
      seed[i] = (uint8_t)rnd();
    polyvec_sample_noise(&v, seed, (uint8_t)first);
    for (i = 0; i < K; i++) {
      memcpy(in, seed, KYBER_SYMBYTES);
      in[KYBER_SYMBYTES] = (uint8_t)(first + i);
      CHECK(EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1
            && EVP_DigestUpdate(ctx, in, sizeof(in)) == 1
            && EVP_DigestFinalXOF(ctx, bytes, sizeof(bytes)) == 1);
      poly_from_prf(&a, bytes);
      poly_sample_noise(&b, seed, (uint8_t)(first + i));
      for (j = 0; j < N; j++)
        CHECK(v.vec[i].coeffs[j] == a.coeffs[j] && b.coeffs[j] == a.coeffs[j]);
    }
  }
  EVP_MD_CTX_free(ctx);
}

#ifdef KAIBURR_TEST_AVX2
/* Match the broadcast at level 0 and the two half-tables in ntt.S.
 * Each signed high twiddle is centered. Its low partner is zeta/q mod 2^16. */
static void check_twiddles(const int16_t *low, const int16_t *high, size_t lanes)
{
  size_t i;

  for (i = 0; i < lanes; i++) {
    CHECK(abs(high[i]) <= Q / 2);
    CHECK((uint16_t)((int32_t)low[i] * Q) == (uint16_t)high[i]);
  }
}

static void test_forward_twiddles(void)
{
  const int16_t *table = qdata.coeffs + _ZETAS_EXP;
  size_t half, high;

  check_twiddles(table, table + 4, 4);
  for (half = 0; half < 2; half++)
    for (high = 32; high <= 224; high += 32) {
      const int16_t *zeta = table + 224 * half + high;
      check_twiddles(zeta - 16, zeta, 16);
    }
}
#endif

/* NTT multiplication against schoolbook multiplication mod X^256 + 1. */
static void test_ntt(void)
{
  int64_t expected[N];
  int round, i, j;
  poly a, b, r;

  for (round = 0; round < 40; round++) {
    for (i = 0; i < N; i++) {
      /* Every 12-bit value can occur in a ciphertext, +-2 in noise. */
      a.coeffs[i] = round == 0 ? 4095 : round == 1 ? 0 : (int16_t)(rnd() & 0xFFF);
      b.coeffs[i] = round < 2 ? 2 : (int16_t)((int)(rnd() % 5) - 2);
    }
    memset(expected, 0, sizeof(expected));
    for (i = 0; i < N; i++)
      for (j = 0; j < N; j++) {
        const int64_t p = (int64_t)a.coeffs[i]*b.coeffs[j];

        if (i + j < N)
          expected[i+j] += p;
        else
          expected[i+j-N] -= p;
      }
    r = a;
    poly_ntt(&r);
#ifdef KAIBURR_TEST_AVX2
    for (i = 0; i < N; i++)
      CHECK(abs(r.coeffs[i]) <= 17465);
#endif
    poly_invntt_tomont(&r);
    for (i = 0; i < N; i++)
      CHECK(modq(r.coeffs[i]) == modq((int64_t)a.coeffs[i]*65536));
    poly_ntt(&a);
    poly_ntt(&b);
    poly_basemul_montgomery(&r, &a, &b);
    poly_reduce(&r);
    poly_invntt_tomont(&r);
    for (i = 0; i < N; i++)
      CHECK(modq(r.coeffs[i]) == modq(expected[i]));
  }
}

/* k equal terms add up instead of averaging out. */
static void test_dot_product(void)
{
  static polyvec a, b;
  poly r, one;
  int round, i, j;

  for (round = 0; round < 200; round++) {
    for (i = 0; i < N; i++) {
      a.vec[0].coeffs[i] = (int16_t)(rnd() % (round & 1 ? 4096 : Q));
      b.vec[0].coeffs[i] = round & 2 ? (int16_t)(rnd() & 0xFFF)
                                     : (int16_t)((int)(rnd() % 5) - 2);
    }
    poly_ntt(&b.vec[0]);
    for (j = 1; j < K; j++) {
      a.vec[j] = a.vec[0];
      b.vec[j] = b.vec[0];
    }
    poly_basemul_montgomery(&one, &a.vec[0], &b.vec[0]);
    polyvec_basemul_acc_montgomery(&r, &a, &b);
    for (i = 0; i < N; i++)
      CHECK(modq(r.coeffs[i]) == modq((int64_t)K*one.coeffs[i]));
  }
}

/* One matrix entry in standard NTT order, from its definition. */
static void expand_entry(int out[N], const uint8_t seed[KYBER_SYMBYTES],
                         int x, int y)
{
  uint8_t in[KYBER_SYMBYTES+2], bytes[168*10];
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  int count = 0, pos = 0;

  memcpy(in, seed, KYBER_SYMBYTES);
  in[KYBER_SYMBYTES] = (uint8_t)x;
  in[KYBER_SYMBYTES+1] = (uint8_t)y;
  CHECK(ctx != NULL && EVP_DigestInit_ex(ctx, EVP_shake128(), NULL) == 1
        && EVP_DigestUpdate(ctx, in, sizeof(in)) == 1
        && EVP_DigestFinalXOF(ctx, bytes, sizeof(bytes)) == 1);
  EVP_MD_CTX_free(ctx);
  while (count < N) {
    const int d1 = bytes[pos] | ((bytes[pos+1] & 0xF) << 8);
    const int d2 = (bytes[pos+1] >> 4) | (bytes[pos+2] << 4);

    pos += 3;
    CHECK(pos + 3 <= (int)sizeof(bytes));
    if (d1 < Q)
      out[count++] = d1;
    if (d2 < Q && count < N)
      out[count++] = d2;
  }
}

/* Montgomery product as the backends compute it: a*b/2^16, centered. */
static int montgomery(int a, int b)
{
  const int32_t product = (int32_t)a*b;
  const int16_t m = (int16_t)((int16_t)product*-3327);

  return (product - (int32_t)m*Q) >> 16;
}

/* Reduced coefficients of secrets: the range poly_reduce() produces. */
#ifdef KAIBURR_TEST_AVX2
# define SECRET_MIN 0
#else
# define SECRET_MIN (-(Q-1)/2)
#endif

/* The secret coefficient whose product with a (then zeta) is largest. */
static int largest_product(int a, int zeta)
{
  int candidate, best = SECRET_MIN, best_product = -2*Q;

  for (candidate = SECRET_MIN; candidate < SECRET_MIN + Q; candidate++) {
    int product = montgomery(a, candidate);

    if (zeta != 0)
      product = montgomery(product, zeta);
    if (product > best_product) {
      best_product = product;
      best = candidate;
    }
  }
  return modq(best);
}

static void test_matrix(void)
{
  static int entry[K][N], secret[K][N];
  static polyvec s, r;
  uint8_t seed[KYBER_SYMBYTES], bytes[KYBER_POLYBYTES];
  int got[N], gamma[N/2], zeta[N/2], round, i, j, c;

  for (c = 0; c < N/2; c++) {
    gamma[c] = gamma_of(c);
    zeta[c] = modq((int64_t)gamma[c]*65536);
    if (zeta[c] > (Q-1)/2)
      zeta[c] -= Q;
  }
  for (round = 0; round < 6; round++) {
    const int transposed = round & 1;
    const int row = round == 0 ? 0 : round == 1 ? K-1 : (int)(rnd() % K);
    const int adversarial = round < 4;

    for (i = 0; i < KYBER_SYMBYTES; i++)
      seed[i] = (uint8_t)rnd();
    for (j = 0; j < K; j++) {
      expand_entry(entry[j], seed, transposed ? row : j, transposed ? j : row);
      /*
       * In this row, make every even coefficient a sum of 2k Montgomery
       * products that are all close to their maximum, about q/2.
       */
      for (c = 0; c < N/2; c++) {
        secret[j][2*c] = adversarial ? largest_product(entry[j][2*c], 0)
                                     : (int)(rnd() % Q);
        secret[j][2*c+1] = adversarial
                           ? largest_product(entry[j][2*c+1], zeta[c])
                           : (int)(rnd() % Q);
      }
      encode(bytes, secret[j]);
      poly_frombytes(&s.vec[j], bytes);
      poly_reduce(&s.vec[j]);
    }

    matrix_mul(&r, &s, seed, transposed);
    ntt_coeffs(got, &r.vec[row]);
    for (c = 0; c < N/2; c++) {
      int64_t even = 0, odd = 0;

      for (j = 0; j < K; j++) {
        const int64_t a0 = entry[j][2*c], a1 = entry[j][2*c+1];
        const int64_t b0 = secret[j][2*c], b1 = secret[j][2*c+1];

        even += modq(a0*b0 + (int64_t)modq(a1*b1)*gamma[c]);
        odd += modq(a0*b1 + a1*b0);
      }
      /* The result carries the usual Montgomery factor 2^-16. */
      CHECK(modq((int64_t)got[2*c]*65536) == modq(even)
            && modq((int64_t)got[2*c+1]*65536) == modq(odd));
    }
  }
}

static void test_compare(void)
{
  static uint8_t a[KYBER_CIPHERTEXTBYTES], b[KYBER_CIPHERTEXTBYTES];
  uint8_t r[33], x[33];
  size_t i, j;

  for (i = 0; i < sizeof(a); i++)
    a[i] = b[i] = (uint8_t)rnd();
  CHECK(verify(a, b, sizeof(a)) == 0);
  for (i = 0; i < sizeof(a); i++) {
    for (j = 0; j < 8; j += 7) {
      b[i] ^= (uint8_t)(1 << j);
      CHECK(verify(a, b, sizeof(a)) == 1);
      b[i] ^= (uint8_t)(1 << j);
    }
  }
  for (i = 0; i < sizeof(r); i++) {
    r[i] = (uint8_t)i;
    x[i] = (uint8_t)(0xF0 - i);
  }
  cmov(r, x, 32, 0);
  for (i = 0; i < sizeof(r); i++)
    CHECK(r[i] == i);
  cmov(r, x, 32, 1);
  for (i = 0; i < 32; i++)
    CHECK(r[i] == x[i]);
  CHECK(r[32] == 32);
  kaiburr_cleanse(r, 32);
  for (i = 0; i < 32; i++)
    CHECK(r[i] == 0);
  CHECK(r[32] == 32);
}

int main(void)
{
#ifdef KAIBURR_TEST_AVX2
  if (!kaiburr_cpu_has_avx2()) {
    puts("AVX2/BMI2/POPCNT unavailable; skipping arithmetic tests");
    return 77;
  }
#endif
  test_reduction();
  test_encoding();
  test_message();
  test_noise();
  test_noise_vector();
#ifdef KAIBURR_TEST_AVX2
  test_forward_twiddles();
#endif
  test_ntt();
  test_dot_product();
  test_matrix();
  test_compare();
  printf("Kaiburr-%d arithmetic tests passed\n", KAIBURR_DIMENSION);
  return 0;
}
