/* SPDX-License-Identifier: Apache-2.0 */
/* Test-vector peer for SPEC.md. One operation per process, raw bytes on stdin/stdout.
 * The caller supplies deterministic test seeds. Use the age plugin for real files. */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { KPK = 2720, KCT = 3072, PUB = 1 + KPK + 32, ID = 97, BODY = KCT + 32 + 32 };
static const char label[] = "amcrypto.jp/age/kaiburr-1792-x25519-v1";
static const char kem_name[] = "Kaiburr-1792";
static const char kem_prop[] = "provider=kaiburr";
static const char def_prop[] = "provider=default";

static void require(int ok)
{
    if (!ok) {
        fputs("invalid input or OpenSSL operation failed\n", stderr);
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }
}

static void read_bytes(unsigned char *buf, size_t n)
{
    require(fread(buf, 1, n, stdin) == n);
}

static void write_result(const unsigned char *buf, size_t n)
{
    require(getc(stdin) == EOF && !ferror(stdin));
    require(fwrite(buf, 1, n, stdout) == n && fflush(stdout) == 0);
}

static void check_x(const unsigned char *x)
{
    /* Unique representative in [0, 2^255 - 19). */
    for (int i = 31; i >= 0; --i) {
        unsigned int p = i == 31 ? 0x7f : i == 0 ? 0xed : 0xff;
        if (x[i] < p)
            return;
        require(x[i] == p);
    }
    require(0);
}

static EVP_PKEY *x_private(const unsigned char *raw, unsigned char *public)
{
    size_t n = 32;
    EVP_PKEY *key = EVP_PKEY_new_raw_private_key_ex(NULL, "X25519", def_prop, raw, 32);
    require(key && EVP_PKEY_get_raw_public_key(key, public, &n) == 1 && n == 32);
    return key;
}

static void dh(EVP_PKEY *key, const unsigned char *pub, unsigned char *out)
{
    size_t n = 32;
    const unsigned char zero[32] = {0};
    check_x(pub);
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(NULL, "X25519", def_prop, pub, 32);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, def_prop);
    require(ctx && peer && EVP_PKEY_derive_init(ctx) == 1
            && EVP_PKEY_derive_set_peer(ctx, peer) == 1
            && EVP_PKEY_derive(ctx, out, &n) == 1 && n == 32
            && CRYPTO_memcmp(out, zero, 32) != 0);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
}

static EVP_PKEY *kem_private(unsigned char *seed, unsigned char *pub)
{
    EVP_PKEY *key = NULL;
    size_t n = KPK;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64),
        OSSL_PARAM_construct_end()
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, kem_name, kem_prop);
    require(ctx && EVP_PKEY_fromdata_init(ctx) == 1
            && EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) == 1
            && EVP_PKEY_get_raw_public_key(key, pub, &n) == 1 && n == KPK);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void combine(const unsigned char *ss, const unsigned char *xs,
                    const unsigned char *body, const unsigned char *pub, unsigned char *out)
{
    unsigned int n;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_MD *sha3 = EVP_MD_fetch(NULL, "SHA3-256", def_prop);
    require(ctx && sha3 && EVP_DigestInit_ex2(ctx, sha3, NULL) == 1
            && EVP_DigestUpdate(ctx, ss, 32) == 1 && EVP_DigestUpdate(ctx, xs, 32) == 1
            && EVP_DigestUpdate(ctx, body, KCT + 32) == 1
            && EVP_DigestUpdate(ctx, pub + 1, KPK + 32) == 1
            && EVP_DigestUpdate(ctx, label, sizeof(label) - 1) == 1
            && EVP_DigestFinal_ex(ctx, out, &n) == 1 && n == 32);
    EVP_MD_free(sha3);
    EVP_MD_CTX_free(ctx);
}

static void crypt_file_key(int wrap, const unsigned char *key, unsigned char *file_key,
                           unsigned char *wrapped)
{
    const unsigned char nonce[12] = {0};
    int n, final_len;
    unsigned char *out = wrap ? wrapped : file_key;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "CHACHA20-POLY1305", def_prop);
    require(ctx && cipher && EVP_CipherInit_ex2(ctx, cipher, key, nonce, wrap, NULL) == 1);
    if (!wrap)
        require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, wrapped + 16) == 1);
    require(EVP_CipherUpdate(ctx, out, &n, wrap ? file_key : wrapped, 16) == 1 && n == 16
            && EVP_CipherFinal_ex(ctx, out + n, &final_len) == 1 && final_len == 0);
    if (wrap)
        require(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, wrapped + 16) == 1);
    EVP_CIPHER_free(cipher);
    EVP_CIPHER_CTX_free(ctx);
}

int main(int argc, char **argv)
{
    unsigned char id[ID], pub[PUB], body[BODY], coins[64], file_key[16 + EVP_MAX_BLOCK_LENGTH];
    unsigned char ss[32], xs[32], key[32];
    size_t ctlen = KCT, sslen = sizeof(ss);
    EVP_PKEY *kem = NULL, *x = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    require(argc == 2);
    int wrap = strcmp(argv[1], "wrap") == 0;
    int derive = strcmp(argv[1], "derive") == 0;
    require(wrap || derive || strcmp(argv[1], "unwrap") == 0);
    OSSL_PROVIDER *def = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER *kaiburr = OSSL_PROVIDER_load(NULL, "kaiburr");
    require(def && kaiburr);

    if (wrap) {
        read_bytes(pub, PUB);
        require(pub[0] == 1);
        read_bytes(coins, 64);
        read_bytes(file_key, 16);
        kem = EVP_PKEY_new_raw_public_key_ex(NULL, kem_name, kem_prop, pub + 1, KPK);
        require(kem != NULL);
        ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem, kem_prop);
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, coins, 32),
            OSSL_PARAM_construct_end()
        };
        require(ctx && EVP_PKEY_encapsulate_init(ctx, params) == 1
                && EVP_PKEY_encapsulate(ctx, body, &ctlen, ss, &sslen) == 1
                && ctlen == KCT && sslen == 32);
        x = x_private(coins + 32, body + KCT);
        dh(x, pub + 1 + KPK, xs);
    } else {
        read_bytes(id, ID);
        require(id[0] == 1);
        pub[0] = 1;
        kem = kem_private(id + 1, pub + 1);
        x = x_private(id + 65, pub + 1 + KPK);
        if (!derive) {
            read_bytes(body, BODY);
            dh(x, body + KCT, xs);
            ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem, kem_prop);
            require(ctx && EVP_PKEY_decapsulate_init(ctx, NULL) == 1
                    && EVP_PKEY_decapsulate(ctx, ss, &sslen, body, KCT) == 1 && sslen == 32);
        }
    }
    if (derive) {
        write_result(pub, PUB);
    } else {
        combine(ss, xs, body, pub, key);
        crypt_file_key(wrap, key, file_key, body + KCT + 32);
        write_result(wrap ? body : file_key, wrap ? BODY : 16);
    }
    OPENSSL_cleanse(id, sizeof(id));
    OPENSSL_cleanse(coins, sizeof(coins));
    OPENSSL_cleanse(file_key, sizeof(file_key));
    OPENSSL_cleanse(ss, sizeof(ss));
    OPENSSL_cleanse(xs, sizeof(xs));
    OPENSSL_cleanse(key, sizeof(key));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(kem);
    EVP_PKEY_free(x);
    OSSL_PROVIDER_unload(kaiburr);
    OSSL_PROVIDER_unload(def);
    return EXIT_SUCCESS;
}
