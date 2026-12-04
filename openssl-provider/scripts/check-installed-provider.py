# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Mounir IDRASSI
"""Exercise the installed module using the release ABI, without development headers."""

import ctypes as C
import os
import sys
from contextlib import ExitStack


def load_crypto(major):
    lib = C.CDLL(f'libcrypto.so.{major}')
    ptr, string, size = C.c_void_p, C.c_char_p, C.c_size_t
    length = C.POINTER(size)
    for name, result, arguments in (
        ('OpenSSL_version', string, [C.c_int]),
        ('OSSL_PARAM_BLD_new', ptr, []),
        ('OSSL_PARAM_BLD_free', None, [ptr]),
        ('OSSL_PARAM_BLD_push_utf8_string', C.c_int, [ptr, string, string, size]),
        ('OSSL_PARAM_BLD_to_param', ptr, [ptr]),
        ('OSSL_PARAM_free', None, [ptr]),
        ('OSSL_PROVIDER_load', ptr, [ptr, string]),
        ('OSSL_PROVIDER_load_ex', ptr, [ptr, string, ptr]),
        ('OSSL_PROVIDER_unload', C.c_int, [ptr]),
        ('OSSL_PROVIDER_self_test', C.c_int, [ptr]),
        ('EVP_PKEY_CTX_new_from_name', ptr, [ptr, string, string]),
        ('EVP_PKEY_CTX_new_from_pkey', ptr, [ptr, ptr, string]),
        ('EVP_PKEY_CTX_free', None, [ptr]),
        ('EVP_PKEY_CTX_get0_provider', ptr, [ptr]),
        ('EVP_PKEY_keygen_init', C.c_int, [ptr]),
        ('EVP_PKEY_generate', C.c_int, [ptr, C.POINTER(ptr)]),
        ('EVP_PKEY_free', None, [ptr]),
        ('EVP_PKEY_encapsulate_init', C.c_int, [ptr, ptr]),
        ('EVP_PKEY_encapsulate', C.c_int, [ptr, ptr, length, ptr, length]),
        ('EVP_PKEY_decapsulate_init', C.c_int, [ptr, ptr]),
        ('EVP_PKEY_decapsulate', C.c_int, [ptr, ptr, length, ptr, size]),
        ('CRYPTO_memcmp', C.c_int, [ptr, ptr, size]),
    ):
        fn = getattr(lib, name)
        fn.restype, fn.argtypes = result, arguments
    return lib


def require(result, operation):
    if not result:
        raise ValueError(f'{operation} failed')


def owned(stack, value, free, operation):
    require(value, operation)
    stack.callback(free, value)
    return value


def round_trip(lib, provider, name, ct_size, ss_size):
    props = b'provider=kaiburr'
    with ExitStack() as stack:
        gen = owned(stack, lib.EVP_PKEY_CTX_new_from_name(None, name, props),
                    lib.EVP_PKEY_CTX_free, 'keygen context')
        key = C.c_void_p()
        stack.callback(lib.EVP_PKEY_free, key)
        require(lib.EVP_PKEY_keygen_init(gen) > 0 and lib.EVP_PKEY_generate(gen, C.byref(key)) > 0
                and key.value, 'key generation')
        ctx = owned(stack, lib.EVP_PKEY_CTX_new_from_pkey(None, key, props),
                    lib.EVP_PKEY_CTX_free, 'KEM context')
        ct = C.create_string_buffer(ct_size)
        ss, recovered = (C.create_string_buffer(ss_size) for _ in range(2))
        # A partial or missing write must not compare equal on zero-filled buffers.
        C.memset(recovered, 0xa5, ss_size)
        for secret in (ss, recovered):
            stack.callback(C.memset, secret, 0, ss_size)
        ctlen, sslen, outlen = map(C.c_size_t, (ct_size, ss_size, ss_size))
        require(lib.EVP_PKEY_encapsulate_init(ctx, None) > 0
                and lib.EVP_PKEY_CTX_get0_provider(ctx) == provider
                and lib.EVP_PKEY_encapsulate(ctx, ct, C.byref(ctlen), ss, C.byref(sslen)) > 0
                and (ctlen.value, sslen.value) == (ct_size, ss_size), 'encapsulation')
        require(lib.EVP_PKEY_decapsulate_init(ctx, None) > 0
                and lib.EVP_PKEY_CTX_get0_provider(ctx) == provider
                and lib.EVP_PKEY_decapsulate(ctx, recovered, C.byref(outlen), ct, ct_size) > 0
                and outlen.value == ss_size and lib.CRYPTO_memcmp(ss, recovered, ss_size) == 0,
                'decapsulation or shared secret comparison')


def check(module, major, cli_version):
    lib = load_crypto(major)
    version = lib.OpenSSL_version(0).decode().split()
    if len(version) < 2 or version[1] != cli_version:
        raise ValueError(f'EVP probe loaded {" ".join(version)}, expected OpenSSL {cli_version}')
    with ExitStack() as stack:
        owned(stack, lib.OSSL_PROVIDER_load(None, b'default'), lib.OSSL_PROVIDER_unload,
              'loading the default provider')
        builder = owned(stack, lib.OSSL_PARAM_BLD_new(), lib.OSSL_PARAM_BLD_free, 'parameter builder')
        require(lib.OSSL_PARAM_BLD_push_utf8_string(builder, b'enable-hybrid', b'1', 0) == 1,
                'setting enable-hybrid')
        params = owned(stack, lib.OSSL_PARAM_BLD_to_param(builder), lib.OSSL_PARAM_free, 'parameters')
        provider = owned(stack, lib.OSSL_PROVIDER_load_ex(None, os.fsencode(module), params),
                         lib.OSSL_PROVIDER_unload, 'loading the installed provider')
        require(lib.OSSL_PROVIDER_self_test(provider) == 1, 'installed provider self-test')
        for name, ct_size, ss_size in (('Kaiburr-1792', 3072, 32),
                                       ('Kaiburr1792X25519Draft01', 3104, 64)):
            try:
                round_trip(lib, provider, name.encode(), ct_size, ss_size)
            except ValueError as error:
                raise ValueError(f'{name}: {error}') from error


if __name__ == '__main__':
    try:
        check(*sys.argv[1:])
    except (AttributeError, OSError, ValueError) as error:
        sys.exit(str(error))
