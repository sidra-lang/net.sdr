// Pure non-blocking OpenSSL 3 TLS 1.2/1.3 state machine over `BIO_new_bio_pair`
// for Sidra `net.tls` (`native/sdr_tls.c`).
//
// Design invariants:
// - Zero OS sockets or blocking syscalls (`connect`/`accept`/`poll`/`read`/`write`):
//   all network I/O and timeouts run in pure Sidra over `sys.net.TcpStream` /
//   `sys.net.TcpListener`, automatically leveraging Sidra's M:N Fiber Netpoller.
// - Zero `_Thread_local` error buffers: creation calls write errors to a caller-supplied
//   stack buffer, and active sessions store errors in `sdr_tls_session_t->last_err`.
//   OpenSSL's per-thread error queue is drained & cleared within every FFI call.
// - Zero fixed global connection slot limits: sessions are heap-allocated and owned
//   by `MVar`-guarded `TlsStream` handles in Sidra.

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define SDR_TLS_BIO_BUF_SIZE 65536

#define SDR_TLS_OK          1
#define SDR_TLS_EOF         0
#define SDR_TLS_ERR        -1
#define SDR_TLS_WANT_READ  -2
#define SDR_TLS_WANT_WRITE -3

typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;
    BIO *net_bio;      // external end of BIO_new_bio_pair; internal end owned by ssl
    int is_server;
    int handshake_done;
    char last_err[512];
} sdr_tls_session_t;

static void sdr_tls_copy_str(char *dst, int32_t cap, const char *src)
{
    if (dst == NULL || cap <= 0) return;
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    snprintf(dst, (size_t)cap, "%s", src);
}

static void sdr_tls_fmt_ssl_err(char *dst, int32_t cap, const char *prefix)
{
    unsigned long code = ERR_get_error();
    if (dst != NULL && cap > 0) {
        if (code != 0) {
            char buf[256];
            ERR_error_string_n(code, buf, sizeof(buf));
            snprintf(dst, (size_t)cap, "%s: %s", prefix, buf);
        } else {
            snprintf(dst, (size_t)cap, "%s", prefix);
        }
    }
    ERR_clear_error();
}

static int sdr_tls_reject_password(char *buf, int size, int rwflag, void *arg)
{
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)arg;
    return 0;
}

static int sdr_tls_attach_bio_pair(SSL *ssl, BIO **out_net_bio, char *err_buf, int32_t err_cap)
{
    BIO *int_bio = NULL;
    BIO *ext_bio = NULL;
    if (BIO_new_bio_pair(&int_bio, SDR_TLS_BIO_BUF_SIZE, &ext_bio, SDR_TLS_BIO_BUF_SIZE) != 1) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "BIO_new_bio_pair failed");
        return 0;
    }
    SSL_set_bio(ssl, int_bio, int_bio);
    SSL_set_mode(ssl,
        SSL_MODE_ENABLE_PARTIAL_WRITE |
        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER |
        SSL_MODE_AUTO_RETRY);
    *out_net_bio = ext_bio;
    return 1;
}

int64_t sdr_tls_server_ctx_new(const char *chain, const char *key, char *err_buf, int32_t err_cap)
{
    sdr_tls_copy_str(err_buf, err_cap, "");
    if (!chain || !*chain || !key || !*key) {
        sdr_tls_copy_str(err_buf, err_cap, "invalid TLS certificate chain or key path");
        return 0;
    }
    ERR_clear_error();
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_CTX_new failed");
        return 0;
    }
    SSL_CTX_set_default_passwd_cb(ctx, sdr_tls_reject_password);
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_early_data(ctx, 0) ||
        SSL_CTX_use_certificate_chain_file(ctx, chain) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "TLS server context setup failed");
        SSL_CTX_free(ctx);
        return 0;
    }
    ERR_clear_error();
    return (int64_t)(intptr_t)ctx;
}

int32_t sdr_tls_ctx_up_ref(int64_t ctx_handle)
{
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)ctx_handle;
    if (!ctx) return 0;
    return SSL_CTX_up_ref(ctx) == 1 ? 1 : 0;
}

void sdr_tls_ctx_free(int64_t ctx_handle)
{
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)ctx_handle;
    if (ctx) {
        SSL_CTX_free(ctx);
    }
}

int64_t sdr_tls_client_session_new(const char *host, int32_t verify, char *err_buf, int32_t err_cap)
{
    sdr_tls_copy_str(err_buf, err_cap, "");
    if (!host || !*host) {
        sdr_tls_copy_str(err_buf, err_cap, "invalid TLS host");
        return 0;
    }
    ERR_clear_error();
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_CTX_new failed");
        return 0;
    }
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_CTX_set_min_proto_version failed");
        SSL_CTX_free(ctx);
        return 0;
    }
    if (verify != 0) {
        if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
            sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_CTX_set_default_verify_paths failed");
            SSL_CTX_free(ctx);
            return 0;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_new failed");
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL_set_tlsext_host_name(ssl, host);
    if (verify != 0) {
        if (SSL_set1_host(ssl, host) != 1) {
            sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_set1_host failed");
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return 0;
        }
    }

    BIO *net_bio = NULL;
    if (!sdr_tls_attach_bio_pair(ssl, &net_bio, err_buf, err_cap)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL_set_connect_state(ssl);

    sdr_tls_session_t *s = (sdr_tls_session_t *)calloc(1, sizeof(sdr_tls_session_t));
    if (!s) {
        sdr_tls_copy_str(err_buf, err_cap, "out of memory");
        BIO_free(net_bio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 0;
    }
    s->ctx = ctx;
    s->ssl = ssl;
    s->net_bio = net_bio;
    s->is_server = 0;
    ERR_clear_error();
    return (int64_t)(intptr_t)s;
}

// Consumes one `SSL_CTX` reference owned by the caller (frees it on failure too).
int64_t sdr_tls_server_session_new(int64_t ctx_handle, char *err_buf, int32_t err_cap)
{
    sdr_tls_copy_str(err_buf, err_cap, "");
    SSL_CTX *ctx = (SSL_CTX *)(intptr_t)ctx_handle;
    if (!ctx) {
        sdr_tls_copy_str(err_buf, err_cap, "invalid TLS server context");
        return 0;
    }
    ERR_clear_error();
    SSL *ssl = SSL_new(ctx);
    if (!ssl) {
        sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_new failed");
        SSL_CTX_free(ctx);
        return 0;
    }

    BIO *net_bio = NULL;
    if (!sdr_tls_attach_bio_pair(ssl, &net_bio, err_buf, err_cap)) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 0;
    }
    SSL_set_accept_state(ssl);

    sdr_tls_session_t *s = (sdr_tls_session_t *)calloc(1, sizeof(sdr_tls_session_t));
    if (!s) {
        sdr_tls_copy_str(err_buf, err_cap, "out of memory");
        BIO_free(net_bio);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return 0;
    }
    s->ctx = ctx;
    s->ssl = ssl;
    s->net_bio = net_bio;
    s->is_server = 1;
    ERR_clear_error();
    return (int64_t)(intptr_t)s;
}

void sdr_tls_session_free(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s) return;
    if (s->ssl) SSL_free(s->ssl);
    if (s->net_bio) BIO_free(s->net_bio);
    if (s->ctx) SSL_CTX_free(s->ctx);
    free(s);
}

int32_t sdr_tls_handshake_step(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl) return SDR_TLS_ERR;
    s->last_err[0] = '\0';
    ERR_clear_error();
    int rc = SSL_do_handshake(s->ssl);
    if (rc == 1) {
        s->handshake_done = 1;
        ERR_clear_error();
        return SDR_TLS_OK;
    }
    int err = SSL_get_error(s->ssl, rc);
    if (err == SSL_ERROR_WANT_READ) {
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        return SDR_TLS_WANT_WRITE;
    }
    sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), "TLS handshake failed");
    return SDR_TLS_ERR;
}

int32_t sdr_tls_read_step(int64_t sess_handle, void *buf, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || !buf || cap <= 0) {
        if (s) sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "invalid TLS handle or buffer");
        return SDR_TLS_ERR;
    }
    s->last_err[0] = '\0';
    ERR_clear_error();
    int n = SSL_read(s->ssl, buf, cap);
    if (n > 0) {
        ERR_clear_error();
        return (int32_t)n;
    }
    int err = SSL_get_error(s->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) {
        ERR_clear_error();
        return SDR_TLS_EOF;
    }
    if (err == SSL_ERROR_WANT_READ) {
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        return SDR_TLS_WANT_WRITE;
    }
    sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), "TLS read failed");
    return SDR_TLS_ERR;
}

int32_t sdr_tls_peek_step(int64_t sess_handle, void *buf, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || !buf || cap <= 0) {
        if (s) sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "invalid TLS handle or buffer");
        return SDR_TLS_ERR;
    }
    s->last_err[0] = '\0';
    ERR_clear_error();
    int n = SSL_peek(s->ssl, buf, cap);
    if (n > 0) {
        ERR_clear_error();
        return (int32_t)n;
    }
    int err = SSL_get_error(s->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) {
        ERR_clear_error();
        return SDR_TLS_EOF;
    }
    if (err == SSL_ERROR_WANT_READ) {
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        return SDR_TLS_WANT_WRITE;
    }
    sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), "TLS peek failed");
    return SDR_TLS_ERR;
}

int32_t sdr_tls_write_step(int64_t sess_handle, const void *buf, int32_t len)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || (buf == NULL && len > 0) || len < 0) {
        if (s) sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "invalid TLS handle or buffer");
        return SDR_TLS_ERR;
    }
    if (len == 0) return 0;
    s->last_err[0] = '\0';
    ERR_clear_error();
    int n = SSL_write(s->ssl, buf, len);
    if (n > 0) {
        ERR_clear_error();
        return (int32_t)n;
    }
    int err = SSL_get_error(s->ssl, n);
    if (err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        return SDR_TLS_WANT_WRITE;
    }
    if (err == SSL_ERROR_WANT_READ) {
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), "TLS write failed");
    return SDR_TLS_ERR;
}

int32_t sdr_tls_write_str_step(int64_t sess_handle, const char *str, int32_t off, int32_t len)
{
    if (!str || off < 0 || len < 0) return SDR_TLS_ERR;
    return sdr_tls_write_step(sess_handle, (const void *)(str + off), len);
}

int32_t sdr_tls_shutdown_step(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl) return 0;
    ERR_clear_error();
    int rc = SSL_shutdown(s->ssl);
    ERR_clear_error();
    return (int32_t)rc;
}

int32_t sdr_tls_bio_pending_out(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio) return 0;
    size_t n = BIO_ctrl_pending(s->net_bio);
    return n > (size_t)INT32_MAX ? INT32_MAX : (int32_t)n;
}

int32_t sdr_tls_bio_drain_out(int64_t sess_handle, void *buf, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio || !buf || cap <= 0) return -1;
    size_t pending = BIO_ctrl_pending(s->net_bio);
    if (pending == 0) return 0;
    int to_read = pending < (size_t)cap ? (int)pending : (int)cap;
    int n = BIO_read(s->net_bio, buf, to_read);
    return n < 0 ? 0 : (int32_t)n;
}

int32_t sdr_tls_bio_write_space(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio) return 0;
    size_t n = BIO_ctrl_get_write_guarantee(s->net_bio);
    return n > (size_t)INT32_MAX ? INT32_MAX : (int32_t)n;
}

int32_t sdr_tls_bio_feed_in(int64_t sess_handle, const void *buf, int32_t len)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio || (buf == NULL && len > 0) || len < 0) return -1;
    if (len == 0) return 0;
    int n = BIO_write(s->net_bio, buf, len);
    return n < 0 ? -1 : (int32_t)n;
}

int32_t sdr_tls_session_error(int64_t sess_handle, char *dst, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!dst || cap <= 0) return 0;
    if (!s || s->last_err[0] == '\0') {
        dst[0] = '\0';
        return 0;
    }
    int n = snprintf(dst, (size_t)cap, "%s", s->last_err);
    if (n < 0) {
        dst[0] = '\0';
        return 0;
    }
    return n >= cap ? (cap - 1) : (int32_t)n;
}
