/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: added a compiler barrier to the 16-bit conditional
 * move and a zeroization helper, and shared the file between backends.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "verify.h"

/*************************************************
* Name:        verify
*
* Description: Compare two arrays for equality in constant time.
*
* Arguments:   const uint8_t *a: pointer to first byte array
*              const uint8_t *b: pointer to second byte array
*              size_t len:       length of the byte arrays
*
* Returns 0 if the byte arrays are equal, 1 otherwise
**************************************************/
int verify(const uint8_t *a, const uint8_t *b, size_t len)
{
  size_t i;
  uint8_t r = 0;

  for(i=0;i<len;i++)
    r |= a[i] ^ b[i];

  return (-(uint64_t)r) >> 63;
}

/*************************************************
* Name:        cmov
*
* Description: Copy len bytes from x to r if b is 1;
*              don't modify x if b is 0. Requires b to be in {0,1};
*              assumes two's complement representation of negative integers.
*              Runs in constant time.
*
* Arguments:   uint8_t *r:       pointer to output byte array
*              const uint8_t *x: pointer to input byte array
*              size_t len:       Amount of bytes to be copied
*              uint8_t b:        Condition bit; has to be in {0,1}
**************************************************/
void cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b)
{
  size_t i;

#if defined(__GNUC__) || defined(__clang__)
  // Prevent the compiler from
  //    1) inferring that b is 0/1-valued, and
  //    2) handling the two cases with a branch.
  // This is not necessary when verify.c and kem.c are separate translation
  // units, but we expect that downstream consumers will copy this code and/or
  // change how it is built.
  __asm__("" : "+r"(b) : /* no inputs */);
#endif

  b = -b;
  for(i=0;i<len;i++)
    r[i] ^= b & (r[i] ^ x[i]);
}


/*************************************************
* Name:        cmov_int16
*
* Description: Copy input v to *r if b is 1, don't modify *r if b is 0.
*              Requires b to be in {0,1};
*              Runs in constant time.
*
* Arguments:   int16_t *r:       pointer to output int16_t
*              int16_t v:        input int16_t
*              uint8_t b:        Condition bit; has to be in {0,1}
**************************************************/
void cmov_int16(int16_t *r, int16_t v, uint16_t b)
{
#if defined(__GNUC__) || defined(__clang__)
  /* Keep the compiler from turning the conditional move into a branch. */
  __asm__("" : "+r"(b) : /* no inputs */);
#endif

  b = -b;
  *r ^= b & ((*r) ^ v);
}

void kaiburr_cleanse(void *ptr, size_t len)
{
#if defined(__GNUC__) || defined(__clang__)
  memset(ptr, 0, len);
  /* The compiler must assume that the cleared memory is read here. */
  __asm__ __volatile__("" : : "r"(ptr) : "memory");
#else
  volatile uint8_t *p = ptr;

  while(len-- > 0)
    *p++ = 0;
#endif
}
