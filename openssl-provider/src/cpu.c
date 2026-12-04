/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
#include "kem_api.h"

int kaiburr_cpu_has_avx2(void)
{
#if defined(__GNUC__) || defined(__clang__)
  __builtin_cpu_init();
  return __builtin_cpu_supports("avx2") != 0
         && __builtin_cpu_supports("bmi2") != 0
         && __builtin_cpu_supports("popcnt") != 0;
#else
  return 0;
#endif
}
