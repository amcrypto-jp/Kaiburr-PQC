/* SPDX-License-Identifier: Apache-2.0 */
/* Derived from pq-crystals/kyber commit 4768bd37c02f9c40a46cb49d4d1f4d5e612bb882.
 * Modified for Kaiburr: added KAIBURR_ASM_GLOBAL to select assembly symbol
 * visibility by platform, and marked the objects as CET compatible.
 * Modifications Copyright 2026 Mounir IDRASSI
 * See third_party/kyber/LICENSE and third_party/kyber/NOTICE.md.
 */
#ifndef CONSTS_H
#define CONSTS_H

#include "params.h"

#define _16XQ            0
#define _16XQINV        16
#define _16XV           32
#define _16XFLO         48
#define _16XFHI         64
#define _16XMONTSQLO    80
#define _16XMONTSQHI    96
#define _16XMASK       112
#define _REVIDXB       128
#define _REVIDXD       144
#define _ZETAS_EXP     160
#define	_16XSHIFT      624

/* The C ABI on MacOS exports all symbols with a leading
 * underscore. This means that any symbols we refer to from
 * C files (functions) can't be found, and all symbols we
 * refer to from ASM also can't be found.
 *
 * This define helps us get around this
 */
#ifdef __ASSEMBLER__
#ifdef _WIN32
#error The Kaiburr AVX2 assembly requires the x86-64 System V ABI
#endif
#ifdef __APPLE__
#define decorate(s) _##s
#define cdecl2(s) decorate(s)
#define cdecl(s) cdecl2(KYBER_NAMESPACE(##s))
#define KAIBURR_ASM_GLOBAL(s) .globl s; .private_extern s
#else
#define cdecl(s) KYBER_NAMESPACE(##s)
#if defined(__ELF__)
#define KAIBURR_ASM_GLOBAL(s) .globl s; .hidden s
#else
#define KAIBURR_ASM_GLOBAL(s) .globl s
#endif
#endif

/* With CET enabled, emit the IBT/SHSTK property note. One object without it
 * makes the linker drop the property for the entire module. */
#if defined(__CET__) && defined(__ELF__)
#include <cet.h>
#else
#define _CET_ENDBR
#endif
#endif

#ifndef __ASSEMBLER__
#include "align.h"
typedef ALIGNED_INT16(640) qdata_t;
#define qdata KYBER_NAMESPACE(qdata)
extern const qdata_t qdata;
#endif

#endif
