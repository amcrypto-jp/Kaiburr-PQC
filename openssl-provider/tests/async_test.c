/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/*
 * TLS 1.3 handshakes in OpenSSL's async mode (SSL_MODE_ASYNC). libssl then
 * runs the key exchange in an async job, on a stack that OpenSSL allocates
 * from the heap with only 32 KiB and no guard page, so an overflow silently
 * corrupts the heap. Here every job stack gets the size that OpenSSL asks
 * for and a PROT_NONE guard page below it, so that an overflow faults. A
 * Kaiburr group may use at most ALLOWANCE bytes more of it than X25519: how
 * much libssl itself needs depends on the OpenSSL version.
 *
 * usage: kaiburr_async_test MODULE...
 */
#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <openssl/async.h>
#include <openssl/obj_mac.h>
#include "evp_common.h"
#include "tls_common.h"

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
# define KAIBURR_SANITIZED 1
#elif defined(__has_feature)
# if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer) \
     || __has_feature(memory_sanitizer)
#  define KAIBURR_SANITIZED 1
# endif
#endif

#define MAX_STACKS 64
#define FILL 0xA5
/* Equal to the per-operation budget of tests/stack_usage.sh. */
#define ALLOWANCE 8192

typedef struct {
  unsigned char *base;
  size_t size;
} STACK;

static STACK stacks[MAX_STACKS];
static size_t stack_count, allocations, requested, peak, page;

/* Bytes used so far: the fill pattern is intact below the deepest frame. */
static size_t stack_used(const STACK *stack)
{
  size_t untouched = 0;

  while (untouched < stack->size && stack->base[untouched] == FILL)
    untouched++;
  return stack->size - untouched;
}

static void *guarded_alloc(size_t *num)
{
  size_t size = (*num + page - 1) / page * page;
  unsigned char *map;

  if (stack_count == MAX_STACKS)
    return NULL;
  map = mmap(NULL, size + page, PROT_READ | PROT_WRITE,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (map == MAP_FAILED)
    return NULL;
  if (mprotect(map, page, PROT_NONE) != 0) {
    munmap(map, size + page);
    return NULL;
  }
  memset(map + page, FILL, size);
  stacks[stack_count].base = map + page;
  stacks[stack_count].size = size;
  stack_count++;
  allocations++;
  requested = *num;
  *num = size;
  return map + page;
}

static void guarded_free(void *addr)
{
  size_t i, used;

  for (i = 0; i < stack_count; i++) {
    if (stacks[i].base != addr)
      continue;
    used = stack_used(&stacks[i]);
    if (used > peak)
      peak = used;
    munmap(stacks[i].base - page, stacks[i].size + page);
    stacks[i] = stacks[--stack_count];
    return;
  }
}

/* One async connection; the job pool is emptied afterwards. */
static int async_connection(OSSL_LIB_CTX *libctx, const char *group,
                            unsigned int group_id, size_t *used)
{
  TLS_PAIR pair = {0};
  size_t before = allocations;
  int side, ok = 0;

  peak = 0;
  TEST_CHECK(tls_pair_init(&pair, libctx, group, group, -1));
  for (side = 0; side < 2; side++)
    SSL_set_mode(pair.ssl[side], SSL_MODE_ASYNC);
  TEST_CHECK(tls_pair_handshake(&pair)
             && tls_pair_negotiated(&pair, group, group_id)
             && tls_pair_echo(&pair));
  tls_pair_free(&pair);
  ASYNC_cleanup_thread();
  /* Without a job stack the connection would not have tested anything. */
  TEST_CHECK(allocations > before && stack_count == 0);
  *used = peak;
  printf("%-26s deepest async stack use %5zu of %zu bytes\n", group, peak,
         requested);
  ok = 1;

err:
  tls_pair_free(&pair);
  return ok;
}

static int test_module(const char *module)
{
  TEST_PROVIDERS providers = {0};
  size_t i, reference, used;
  int ok = 0;

  TEST_CHECK(test_providers_init(&providers, module));
  /* libssl reports built-in groups by NID and provider groups by code point. */
  TEST_CHECK(async_connection(providers.libctx, "x25519", NID_X25519,
                              &reference));
  for (i = 0; i < ALG_COUNT; i++) {
    TEST_CHECK(async_connection(providers.libctx, algs[i].group,
                                algs[i].group_id, &used));
    TEST_CHECK(used <= reference + ALLOWANCE);
  }
  ok = 1;

err:
  if (!ok)
    ERR_print_errors_fp(stderr);
  test_providers_cleanup(&providers);
  return ok;
}

int main(int argc, char **argv)
{
  int i;

  if (argc < 2) {
    fprintf(stderr, "usage: %s /path/to/kaiburr.so...\n", argv[0]);
    return 2;
  }
#ifdef KAIBURR_SANITIZED
  puts("Async jobs switch stacks, which sanitizers do not follow; skipping");
  return 77;
#endif
  if (!ASYNC_is_capable()) {
    puts("OpenSSL async jobs are not supported here; skipping");
    return 77;
  }
  page = (size_t)sysconf(_SC_PAGESIZE);
  /* Must happen before OpenSSL creates its first job. */
  if (!ASYNC_set_mem_functions(guarded_alloc, guarded_free)) {
    fputs("ASYNC_set_mem_functions failed\n", stderr);
    return 1;
  }
  for (i = 1; i < argc; i++) {
    printf("%s:\n", argv[i]);
    if (!test_module(argv[i]))
      return 1;
  }
  return 0;
}
