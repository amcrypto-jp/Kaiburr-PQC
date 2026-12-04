/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright 2026 Mounir IDRASSI */
/* Preincluded for hardened non-Debug C builds before system headers. */
#undef _FORTIFY_SOURCE
#if defined(__OPTIMIZE__) && __OPTIMIZE__ > 0
# define _FORTIFY_SOURCE 3
#endif
