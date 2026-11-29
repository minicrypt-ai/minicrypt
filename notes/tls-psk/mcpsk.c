/* Reference TLS 1.3 external-PSK peer on OpenSSL.
 * usage: mcpsk server|client dhe|ke PORT PSKHEX IDENTITY [sha256|sha384]
 * Prints one line: OK cipher=<..> group=<..> | FAIL <reason>
 */
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned char psk[64]; static size_t psklen;
static const char *ident; static int sha384 = 1;

static SSL_SESSION *mksess(SSL *ssl) {
    const unsigned char id384[2] = {0x13, 0x02}, id256[2] = {0x13, 0x01};
    const SSL_CIPHER *c = SSL_CIPHER_find(ssl, sha384 ? id384 : id256);
    SSL_SESSION *s = SSL_SESSION_new();
    SSL_SESSION_set1_master_key(s, psk, psklen);
    SSL_SESSION_set_cipher(s, c);
    SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION);
    return s;
}
static int find_cb(SSL *ssl, const unsigned char *id, size_t len, SSL_SESSION **out) {
    if (len != strlen(ident) || memcmp(id, ident, len)) { fprintf(stderr, "unknown identity %.*s\n", (int)len, id); *out = NULL; return 1; }
    *out = mksess(ssl); return 1;
}
static int use_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id, size_t *len, SSL_SESSION **out) {
    *id = (const unsigned char *)ident; *len = strlen(ident); *out = mksess(ssl); return 1;
}

int main(int argc, char **argv) {
    if (argc < 6) return 2;
    int server = !strcmp(argv[1], "server"), ke = !strcmp(argv[2], "ke");
    int port = atoi(argv[3]); ident = argv[5];
    if (argc > 6) sha384 = !strcmp(argv[6], "sha384");
    psklen = strlen(argv[4]) / 2;
    for (size_t i = 0; i < psklen; i++) sscanf(argv[4] + 2 * i, "%2hhx", &psk[i]);

    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(ctx, sha384 ? "TLS_AES_256_GCM_SHA384" : "TLS_AES_128_GCM_SHA256");
    SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");
    SSL_CTX_set_num_tickets(ctx, 0);
    if (ke) SSL_CTX_set_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX | SSL_OP_PREFER_NO_DHE_KEX);
    if (server) SSL_CTX_set_psk_find_session_callback(ctx, find_cb);
    else SSL_CTX_set_psk_use_session_callback(ctx, use_cb);

    int fd;
    struct sockaddr_in a = {0}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (server) {
        int l = socket(AF_INET, SOCK_STREAM, 0), one = 1;
        setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (bind(l, (void *)&a, sizeof a) || listen(l, 1)) { puts("FAIL bind"); return 1; }
        printf("LISTENING\n"); fflush(stdout);
        fd = accept(l, NULL, NULL);
    } else {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(fd, (void *)&a, sizeof a)) { puts("FAIL connect"); return 1; }
    }
    SSL *ssl = SSL_new(ctx); SSL_set_fd(ssl, fd);
    int r = server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (r != 1) { unsigned long e = ERR_get_error(); printf("FAIL %s\n", e ? ERR_error_string(e, NULL) : "handshake"); return 1; }
    char buf[64] = {0};
    if (server) { int n = SSL_read(ssl, buf, sizeof buf - 1); if (n > 0) SSL_write(ssl, buf, n); }
    else { SSL_write(ssl, "ping", 4); SSL_read(ssl, buf, sizeof buf - 1); }
    const char *g = SSL_get0_group_name(ssl);
    printf("OK cipher=%s group=%s reused=%d echo=%s\n", SSL_CIPHER_get_name(SSL_get_current_cipher(ssl)),
           g ? g : "none(psk_ke)", SSL_session_reused(ssl), buf);
    SSL_shutdown(ssl); return 0;
}
