/* SPDX-License-Identifier: Apache-2.0 */
/* One independent three-request trial on a single libcurl easy handle. */
#include <curl/curl.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct observation {
    CURL *easy;
    char group[96];
    int resumed;
    int tls13;
    int server_resumed;
    int client_verified;
    size_t bytes;
};

static size_t body(char *data, size_t size, size_t nmemb, void *opaque)
{
    struct observation *o = opaque;
    struct curl_tlssessioninfo *session = NULL;
    size_t n = size * nmemb;

    if (curl_easy_getinfo(o->easy, CURLINFO_TLS_SSL_PTR, &session) != CURLE_OK
        || session == NULL || session->backend != CURLSSLBACKEND_OPENSSL || session->internals == NULL)
        return 0;
    SSL *ssl = session->internals;
    const char *name = SSL_get0_group_name(ssl);
    if (name == NULL || strlen(name) >= sizeof(o->group))
        return 0;
    strcpy(o->group, name);
    o->resumed = SSL_session_reused(ssl);
    o->tls13 = SSL_version(ssl) == TLS1_3_VERSION;
    for (size_t i = 0; i < n; ++i)
        if (data[i] != 'K')
            return 0;
    o->bytes += n;
    return n;
}

static int line_equals(const char *data, size_t length, const char *value)
{
    return length == strlen(value) && strncasecmp(data, value, length) == 0;
}

static size_t header(char *data, size_t size, size_t nmemb, void *opaque)
{
    struct observation *o = opaque;
    size_t n = size * nmemb;
    if (line_equals(data, n, "x-lab-session: Initial\r\n"))
        o->server_resumed = 0;
    if (line_equals(data, n, "x-lab-session: Resumed\r\n"))
        o->server_resumed = 1;
    if (line_equals(data, n, "x-lab-verify: SUCCESS\r\n"))
        o->client_verified = 1;
    return n;
}

#define TRY(call) do { CURLcode code_ = (call); if (code_ != CURLE_OK) { \
    fprintf(stderr, "%s: %s\n", #call, curl_easy_strerror(code_)); goto done; } } while (0)
#define SET(key, value) TRY(curl_easy_setopt(easy, key, value))
#define GET(key, value) TRY(curl_easy_getinfo(easy, key, value))

int main(int argc, char **argv)
{
    CURL *easy = NULL;
    struct curl_slist *resolve = NULL;
    curl_off_t previous_conn = -1;
    int status = EXIT_FAILURE;
    char endpoint[256];
    const char *states[] = {"cold", "resumed", "reused"};

    if (argc != 3 || snprintf(endpoint, sizeof(endpoint), "server:8444:%s", argv[2]) >= (int)sizeof(endpoint))
        return EXIT_FAILURE;
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return EXIT_FAILURE;
    easy = curl_easy_init();
    resolve = curl_slist_append(NULL, endpoint);
    if (easy == NULL || resolve == NULL)
        goto done;
    SET(CURLOPT_URL, "https://server:8444/probe.bin");
    SET(CURLOPT_RESOLVE, resolve);
    SET(CURLOPT_NOPROXY, "*");
    SET(CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_2TLS);
    SET(CURLOPT_SSLVERSION, (long)(CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3));
    SET(CURLOPT_CAINFO, "/run/lab/ca.pem");
    SET(CURLOPT_SSLCERT, "/run/lab/client.pem");
    SET(CURLOPT_SSLKEY, "/run/lab/client.key");
    SET(CURLOPT_SSL_EC_CURVES, argv[1]);
    SET(CURLOPT_SSL_SESSIONID_CACHE, 1L);
    SET(CURLOPT_TIMEOUT_MS, 10000L);
    SET(CURLOPT_WRITEFUNCTION, body);
    SET(CURLOPT_HEADERFUNCTION, header);

    for (int i = 0; i < 3; ++i) {
        struct observation o = {.easy = easy, .resumed = -1, .server_resumed = -1};
        long http, version, verify, connects;
        curl_off_t conn, tcp, handshake, first_byte, total;
        SET(CURLOPT_WRITEDATA, &o);
        SET(CURLOPT_HEADERDATA, &o);
        SET(CURLOPT_FORBID_REUSE, i == 0 ? 1L : 0L);
        SET(CURLOPT_FRESH_CONNECT, i < 2 ? 1L : 0L);
        TRY(curl_easy_perform(easy));
        GET(CURLINFO_RESPONSE_CODE, &http);
        GET(CURLINFO_HTTP_VERSION, &version);
        GET(CURLINFO_SSL_VERIFYRESULT, &verify);
        GET(CURLINFO_NUM_CONNECTS, &connects);
        GET(CURLINFO_CONN_ID, &conn);
        GET(CURLINFO_CONNECT_TIME_T, &tcp);
        GET(CURLINFO_APPCONNECT_TIME_T, &handshake);
        GET(CURLINFO_STARTTRANSFER_TIME_T, &first_byte);
        GET(CURLINFO_TOTAL_TIME_T, &total);
        if (http != 200 || version != CURL_HTTP_VERSION_2_0 || verify != 0 || o.bytes != 1024
            || !o.tls13 || strcasecmp(o.group, argv[1]) != 0 || !o.client_verified
            || o.resumed != (i != 0) || o.server_resumed != o.resumed
            || conn < 0 || connects != (i != 2) || (conn == previous_conn) != (i == 2)) {
            fprintf(stderr, "%s: http=%ld h2=%d verify=%ld bytes=%zu tls13=%d group=%s "
                    "client_verified=%d resumed=%d server_resumed=%d connects=%ld conn=%" CURL_FORMAT_CURL_OFF_T "\n",
                    states[i], http, version == CURL_HTTP_VERSION_2_0, verify, o.bytes, o.tls13, o.group,
                    o.client_verified, o.resumed, o.server_resumed, connects, conn);
            goto done;
        }
        printf("%s,%s,%d,%d,%ld,%" CURL_FORMAT_CURL_OFF_T ",%" CURL_FORMAT_CURL_OFF_T
               ",%" CURL_FORMAT_CURL_OFF_T ",%" CURL_FORMAT_CURL_OFF_T ",%" CURL_FORMAT_CURL_OFF_T "\n",
               states[i], o.group, o.resumed, o.server_resumed, connects, conn, tcp, handshake, first_byte, total);
        previous_conn = conn;
    }
    status = EXIT_SUCCESS;
done:
    curl_easy_cleanup(easy);
    curl_slist_free_all(resolve);
    curl_global_cleanup();
    return status;
}
