// OpenSSL 3.6+ QUIC leaf adapter for Sidra `net.quic` (`native/sdr_quic.c`).
// Uses `OSSL_QUIC_server_method` / `OSSL_QUIC_client_method` over `BIO_new_bio_dgram_pair`
// so pure-Sidra `net.udp` owns the underlying UDP socket and demultiplexes STUN (0..3)
// and QUIC (>= 64) on the exact same port (RFC 9443).
//
// Thread-safety: every QUIC endpoint owns a dedicated mutex (`SRWLOCK` on Windows,
// `pthread_mutex_t` on POSIX) serializing all OpenSSL calls on its listener/connections/streams.
// All QUIC SSL objects run in non-blocking mode so reads/writes never block while holding
// the endpoint lock.

#if !defined(_WIN32)
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#undef X509_NAME
#undef X509_EXTENSIONS
#undef X509_CERT_PAIR
#undef PKCS7_ISSUER_AND_SERIAL
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#if defined(__APPLE__)
#include <TargetConditionals.h>
#if TARGET_OS_IPHONE
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#endif
#endif
#endif

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#define SDR_QUIC_MAX_EPS     128
#define SDR_QUIC_MAX_CONNS   512
#define SDR_QUIC_MAX_STREAMS 4096
#define SDR_QUIC_DGRAM_BUF   (256 * 1024)

#if defined(_MSC_VER) && !defined(__clang__)
#define SDR_QUIC_TLS __declspec(thread)
#else
#define SDR_QUIC_TLS _Thread_local
#endif

#if defined(_WIN32)
typedef SRWLOCK sdr_quic_mu_t;
#define SDR_QUIC_MU_INIT SRWLOCK_INIT
static void q_mu_init(sdr_quic_mu_t *m)    { InitializeSRWLock(m); }
static void q_mu_destroy(sdr_quic_mu_t *m) { (void)m; }
static void q_mu_lock(sdr_quic_mu_t *m)    { AcquireSRWLockExclusive(m); }
static void q_mu_unlock(sdr_quic_mu_t *m)  { ReleaseSRWLockExclusive(m); }

static void q_load_windows_roots(SSL_CTX *ctx) {
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (!store) return;
    HCERTSTORE hStore = CertOpenSystemStoreA(0, "ROOT");
    if (!hStore) return;
    PCCERT_CONTEXT pCtx = NULL;
    while ((pCtx = CertEnumCertificatesInStore(hStore, pCtx)) != NULL) {
        const unsigned char *der = pCtx->pbCertEncoded;
        X509 *x = d2i_X509(NULL, &der, (long)pCtx->cbCertEncoded);
        if (x) {
            (void)X509_STORE_add_cert(store, x);
            X509_free(x);
        }
    }
    CertCloseStore(hStore, 0);
    ERR_clear_error();
}
#else
typedef pthread_mutex_t sdr_quic_mu_t;
#define SDR_QUIC_MU_INIT PTHREAD_MUTEX_INITIALIZER
static void q_mu_init(sdr_quic_mu_t *m)    { pthread_mutex_init(m, NULL); }
static void q_mu_destroy(sdr_quic_mu_t *m) { pthread_mutex_destroy(m); }
static void q_mu_lock(sdr_quic_mu_t *m)    { pthread_mutex_lock(m); }
static void q_mu_unlock(sdr_quic_mu_t *m)  { pthread_mutex_unlock(m); }

#if defined(__ANDROID__)
static int q_reject_password(char *buf, int size, int rwflag, void *arg) {
    (void)buf; (void)size; (void)rwflag; (void)arg;
    return 0;
}

static int q_load_android_dir(SSL_CTX *ctx, X509_STORE *store, const char *dir_path) {
    DIR *dp = opendir(dir_path);
    if (!dp) return 0;
    int loaded = 0;
    struct dirent *ent = NULL;
    char full[1024];
    while ((ent = readdir(dp)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        int n = snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;
        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        FILE *fp = fopen(full, "rb");
        if (!fp) continue;
        for (;;) {
            X509 *cert = PEM_read_X509(fp, NULL, q_reject_password, NULL);
            if (!cert) break;
            if (X509_STORE_add_cert(store, cert) == 1) loaded++;
            else ERR_clear_error();
            X509_free(cert);
        }
        ERR_clear_error();
        fclose(fp);
    }
    closedir(dp);
    if (loaded > 0) {
        (void)SSL_CTX_load_verify_locations(ctx, NULL, dir_path);
        X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_hash_dir());
        if (lookup) (void)X509_LOOKUP_add_dir(lookup, dir_path, X509_FILETYPE_PEM);
    }
    ERR_clear_error();
    return loaded;
}

static void q_load_android_roots(SSL_CTX *ctx) {
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (!store) return;
    if (q_load_android_dir(ctx, store, "/apex/com.android.conscrypt/cacerts") <= 0) {
        (void)q_load_android_dir(ctx, store, "/system/etc/security/cacerts");
    }
}
#endif

#if defined(__APPLE__) && TARGET_OS_IPHONE
static int q_append_x509_cf(X509 *cert, CFMutableArrayRef arr) {
    if (!cert || !arr) return 0;
    unsigned char *der = NULL;
    int len = i2d_X509(cert, &der);
    if (len <= 0 || !der) return 0;
    CFDataRef data = CFDataCreate(NULL, der, (CFIndex)len);
    OPENSSL_free(der);
    if (!data) return 0;
    SecCertificateRef sec_cert = SecCertificateCreateWithData(NULL, data);
    CFRelease(data);
    if (!sec_cert) return 0;
    CFArrayAppendValue(arr, sec_cert);
    CFRelease(sec_cert);
    return 1;
}

static int q_apple_sectrust_verify_cb(X509_STORE_CTX *xsc, void *arg) {
    (void)arg;
    if (!xsc) return 0;
    X509 *leaf = X509_STORE_CTX_get0_cert(xsc);
    if (!leaf) {
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY);
        return 0;
    }
    X509_VERIFY_PARAM *param = X509_STORE_CTX_get0_param(xsc);
    const char *host = param ? X509_VERIFY_PARAM_get0_host(param, 0) : NULL;
    char *ip_alloc = (!host && param) ? X509_VERIFY_PARAM_get1_ip_asc(param) : NULL;
    const char *check_name = host ? host : ip_alloc;
    if (!check_name || !check_name[0]) {
        if (ip_alloc) OPENSSL_free(ip_alloc);
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_HOSTNAME_MISMATCH);
        return 0;
    }
    CFMutableArrayRef certs = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    if (!certs || !q_append_x509_cf(leaf, certs)) {
        if (certs) CFRelease(certs);
        if (ip_alloc) OPENSSL_free(ip_alloc);
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    STACK_OF(X509) *chain = X509_STORE_CTX_get0_untrusted(xsc);
    if (chain) {
        int count = sk_X509_num(chain);
        for (int i = 0; i < count; i++) {
            X509 *c = sk_X509_value(chain, i);
            if (c && X509_cmp(c, leaf) != 0) (void)q_append_x509_cf(c, certs);
        }
    }
    CFStringRef cf_host = CFStringCreateWithCString(NULL, check_name, kCFStringEncodingUTF8);
    if (ip_alloc) OPENSSL_free(ip_alloc);
    if (!cf_host) {
        CFRelease(certs);
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    SecPolicyRef policy = SecPolicyCreateSSL(true, cf_host);
    CFRelease(cf_host);
    if (!policy) {
        CFRelease(certs);
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    SecTrustRef trust = NULL;
    OSStatus st = SecTrustCreateWithCertificates(certs, policy, &trust);
    CFRelease(policy);
    CFRelease(certs);
    if (st != errSecSuccess || !trust) {
        if (trust) CFRelease(trust);
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    CFErrorRef err = NULL;
    bool ok = SecTrustEvaluateWithError(trust, &err);
    if (err) CFRelease(err);
    CFRelease(trust);
    if (!ok) {
        X509_STORE_CTX_set_error(xsc, X509_V_ERR_CERT_REJECTED);
        return 0;
    }
    X509_STORE_CTX_set_error(xsc, X509_V_OK);
    return 1;
}
#endif
#endif

static SDR_QUIC_TLS char g_quic_err[512];

static void q_set_err(const char *msg) {
    if (!msg) { g_quic_err[0] = '\0'; return; }
    snprintf(g_quic_err, sizeof(g_quic_err), "%s", msg);
}

static void q_set_ssl_err(const char *prefix) {
    unsigned long code = ERR_get_error();
    if (code != 0) {
        char buf[256];
        ERR_error_string_n(code, buf, sizeof(buf));
        snprintf(g_quic_err, sizeof(g_quic_err), "%s: %s", prefix, buf);
    } else {
        snprintf(g_quic_err, sizeof(g_quic_err), "%s", prefix);
    }
    ERR_clear_error();
}

const char *sdr_quic_last_error(void) {
    return g_quic_err;
}

typedef struct sdr_quic_ep sdr_quic_ep_t;
typedef struct sdr_quic_conn sdr_quic_conn_t;
typedef struct sdr_quic_stream sdr_quic_stream_t;

struct sdr_quic_ep {
    int64_t handle;
    sdr_quic_mu_t mu;
    int is_server;
    int closed;
    int ref_count;
    SSL_CTX *ctx;
    SSL *root;          // listener (server) or client conn (client)
    BIO *ext_bio;       // external end of dgram pair
    unsigned char alpn_wire[128];
    unsigned int alpn_len;
    char expected_fp[128]; // normalized uppercase hex without colons, or empty
    char local_fp[128];    // uppercase colon-separated SHA-256 fingerprint
    int client_connected;
    int client_verified;
};

struct sdr_quic_conn {
    int64_t handle;
    sdr_quic_ep_t *ep;
    SSL *ssl;           // owned if is_server; borrowed alias of ep->root if client
    int owns_ssl;
    int closed;
    int ref_count;
};

struct sdr_quic_stream {
    int64_t handle;
    sdr_quic_conn_t *conn;
    SSL *ssl;
    int closed;
    int users;
    int eof;
};

static sdr_quic_mu_t g_tbl_mu = SDR_QUIC_MU_INIT;
static sdr_quic_ep_t     *g_eps[SDR_QUIC_MAX_EPS];
static sdr_quic_conn_t   *g_conns[SDR_QUIC_MAX_CONNS];
static sdr_quic_stream_t *g_streams[SDR_QUIC_MAX_STREAMS];

static void format_fp_colon(const unsigned char fp[32], char out[96]) {
    static const char hex[] = "0123456789ABCDEF";
    char *p = out;
    for (int i = 0; i < 32; i++) {
        if (i > 0) *p++ = ':';
        *p++ = hex[(fp[i] >> 4) & 0xF];
        *p++ = hex[fp[i] & 0xF];
    }
    *p = '\0';
}

static void normalize_fp_hex(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    if (!src) { if (cap > 0) dst[0] = '\0'; return; }
    for (size_t i = 0; src[i] != '\0' && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (isxdigit(c)) dst[j++] = (char)toupper(c);
    }
    if (cap > 0) dst[j] = '\0';
}

static int encode_alpn_wire(const char *alpn, unsigned char *out, unsigned int cap) {
    size_t n = alpn ? strlen(alpn) : 0;
    if (n == 0 || n > 120 || n + 1 > cap) return 0;
    out[0] = (unsigned char)n;
    memcpy(out + 1, alpn, n);
    return (int)(n + 1);
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl;
    sdr_quic_ep_t *ep = (sdr_quic_ep_t *)arg;
    if (!ep || ep->alpn_len == 0) return SSL_TLSEXT_ERR_NOACK;
    unsigned char *sel = NULL;
    unsigned char sellen = 0;
    if (SSL_select_next_proto(&sel, &sellen, ep->alpn_wire, ep->alpn_len, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = sel;
        *outlen = sellen;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

static int verify_any_cb(int preverify, X509_STORE_CTX *ctx) {
    (void)preverify; (void)ctx;
    return 1;
}

static void q_configure_pq_groups(SSL_CTX *ctx) {
    if (!ctx) return;
    // Explicitly prioritize FIPS 203 Hybrid PQ key exchange (X25519MLKEM768)
    // on OpenSSL 3.5+ / 4.x, with classical fallback for older peers.
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256:P-384") != 1) {
        ERR_clear_error();
        (void)SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384");
        ERR_clear_error();
    }
}

static int make_ephemeral_cert(EVP_PKEY **out_key, X509 **out_cert, char fp_colon[96]) {
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!pctx) { q_set_ssl_err("EVP_PKEY_CTX_new_id"); return 0; }
    if (EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        q_set_ssl_err("EC P-256 keygen setup");
        return 0;
    }
    EVP_PKEY *key = NULL;
    if (EVP_PKEY_keygen(pctx, &key) <= 0 || !key) {
        EVP_PKEY_CTX_free(pctx);
        q_set_ssl_err("EC P-256 keygen");
        return 0;
    }
    EVP_PKEY_CTX_free(pctx);

    X509 *cert = X509_new();
    if (!cert) { EVP_PKEY_free(key); q_set_ssl_err("X509_new"); return 0; }
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), -60);
    X509_gmtime_adj(X509_getm_notAfter(cert), 86400L * 365L);
    X509_set_pubkey(cert, key);
    X509_NAME *name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)"sidra-quic", -1, -1, 0);
    X509_set_issuer_name(cert, name);
    if (!X509_sign(cert, key, EVP_sha256())) {
        X509_free(cert); EVP_PKEY_free(key);
        q_set_ssl_err("X509_sign");
        return 0;
    }
    unsigned char fp[32];
    unsigned int fplen = 0;
    if (!X509_digest(cert, EVP_sha256(), fp, &fplen) || fplen != 32) {
        X509_free(cert); EVP_PKEY_free(key);
        q_set_ssl_err("X509_digest");
        return 0;
    }
    format_fp_colon(fp, fp_colon);
    *out_key = key;
    *out_cert = cert;
    return 1;
}

static BIO_ADDR *make_bio_addr(const char *ip, int32_t port) {
    if (!ip || port < 0 || port > 65535) return NULL;
    BIO_ADDR *ba = BIO_ADDR_new();
    if (!ba) return NULL;
    uint16_t net_port = htons((uint16_t)port);
    struct in_addr a4;
    if (inet_pton(AF_INET, ip, &a4) == 1) {
        if (BIO_ADDR_rawmake(ba, AF_INET, &a4, sizeof(a4), net_port)) return ba;
        BIO_ADDR_free(ba);
        return NULL;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, ip, &a6) == 1) {
        if (BIO_ADDR_rawmake(ba, AF_INET6, &a6, sizeof(a6), net_port)) return ba;
        BIO_ADDR_free(ba);
        return NULL;
    }
    BIO_ADDR_free(ba);
    return NULL;
}

static int extract_bio_addr(const BIO_ADDR *ba, char *ip_out, int32_t ip_cap, int32_t *port_out) {
    if (!ba || !ip_out || ip_cap < 46 || !port_out) return 0;
    int fam = BIO_ADDR_family(ba);
    *port_out = (int32_t)ntohs(BIO_ADDR_rawport(ba));
    if (fam == AF_INET) {
        struct in_addr a4;
        size_t len = sizeof(a4);
        if (!BIO_ADDR_rawaddress(ba, &a4, &len)) return 0;
#if defined(_WIN32)
        return inet_ntop(AF_INET, &a4, ip_out, (size_t)ip_cap) != NULL;
#else
        return inet_ntop(AF_INET, &a4, ip_out, (socklen_t)ip_cap) != NULL;
#endif
    } else if (fam == AF_INET6) {
        struct in6_addr a6;
        size_t len = sizeof(a6);
        if (!BIO_ADDR_rawaddress(ba, &a6, &len)) return 0;
#if defined(_WIN32)
        return inet_ntop(AF_INET6, &a6, ip_out, (size_t)ip_cap) != NULL;
#else
        return inet_ntop(AF_INET6, &a6, ip_out, (socklen_t)ip_cap) != NULL;
#endif
    }
    return 0;
}

static int setup_dgram_pair(BIO **out_int, BIO **out_ext) {
    BIO *b_int = NULL, *b_ext = NULL;
    if (!BIO_new_bio_dgram_pair(&b_int, SDR_QUIC_DGRAM_BUF, &b_ext, SDR_QUIC_DGRAM_BUF)) {
        q_set_ssl_err("BIO_new_bio_dgram_pair");
        return 0;
    }
    uint32_t caps = BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_HANDLES_SRC_ADDR
                  | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR | BIO_DGRAM_CAP_PROVIDES_DST_ADDR;
    BIO_dgram_set_caps(b_int, caps);
    BIO_dgram_set_caps(b_ext, caps);
    BIO_dgram_set_local_addr_enable(b_int, 1);
    BIO_dgram_set_local_addr_enable(b_ext, 1);
    *out_int = b_int;
    *out_ext = b_ext;
    return 1;
}

static void ep_unref_locked_tbl(sdr_quic_ep_t *ep) {
    if (!ep) return;
    ep->ref_count--;
    if (ep->ref_count > 0) return;
    if (ep->root) { SSL_free(ep->root); ep->root = NULL; }
    if (ep->ext_bio) { BIO_free(ep->ext_bio); ep->ext_bio = NULL; }
    if (ep->ctx) { SSL_CTX_free(ep->ctx); ep->ctx = NULL; }
    q_mu_destroy(&ep->mu);
    free(ep);
}

static void conn_unref_locked_tbl(sdr_quic_conn_t *c) {
    if (!c) return;
    c->ref_count--;
    if (c->ref_count > 0) return;
    sdr_quic_ep_t *ep = c->ep;
    if (c->owns_ssl && c->ssl) {
        q_mu_lock(&ep->mu);
        SSL_free(c->ssl);
        c->ssl = NULL;
        q_mu_unlock(&ep->mu);
    }
    free(c);
    ep_unref_locked_tbl(ep);
}

static int64_t alloc_ep_slot(sdr_quic_ep_t *ep) {
    q_mu_lock(&g_tbl_mu);
    for (int i = 1; i < SDR_QUIC_MAX_EPS; i++) {
        if (!g_eps[i]) {
            g_eps[i] = ep;
            static uint64_t generation;
            int64_t handle = (int64_t)((++generation & 0x7ffffffffffffULL) << 12) | i;
            ep->handle = handle;
            q_mu_unlock(&g_tbl_mu);
            return handle;
        }
    }
    q_mu_unlock(&g_tbl_mu);
    return -1;
}

static sdr_quic_ep_t *get_ep_ref(int64_t h) {
    if (h <= 0 || (h & 4095) >= SDR_QUIC_MAX_EPS) return NULL;
    q_mu_lock(&g_tbl_mu);
    sdr_quic_ep_t *ep = g_eps[h & 4095];
    if (ep && ep->handle != h) ep = NULL;
    if (ep && !ep->closed) ep->ref_count++;
    else ep = NULL;
    q_mu_unlock(&g_tbl_mu);
    return ep;
}

static void release_ep_ref(sdr_quic_ep_t *ep) {
    if (!ep) return;
    q_mu_lock(&g_tbl_mu);
    ep_unref_locked_tbl(ep);
    q_mu_unlock(&g_tbl_mu);
}

static int64_t alloc_conn_slot(sdr_quic_conn_t *c) {
    q_mu_lock(&g_tbl_mu);
    for (int i = 1; i < SDR_QUIC_MAX_CONNS; i++) {
        if (!g_conns[i]) {
            g_conns[i] = c;
            static uint64_t generation;
            int64_t handle = (int64_t)((++generation & 0x7ffffffffffffULL) << 12) | i;
            c->handle = handle;
            q_mu_unlock(&g_tbl_mu);
            return handle;
        }
    }
    q_mu_unlock(&g_tbl_mu);
    return -1;
}

static sdr_quic_conn_t *get_conn_ref(int64_t h) {
    if (h <= 0 || (h & 4095) >= SDR_QUIC_MAX_CONNS) return NULL;
    q_mu_lock(&g_tbl_mu);
    sdr_quic_conn_t *c = g_conns[h & 4095];
    if (c && c->handle != h) c = NULL;
    if (c && !c->closed && !c->ep->closed) c->ref_count++;
    else c = NULL;
    q_mu_unlock(&g_tbl_mu);
    return c;
}

static void release_conn_ref(sdr_quic_conn_t *c) {
    if (!c) return;
    q_mu_lock(&g_tbl_mu);
    conn_unref_locked_tbl(c);
    q_mu_unlock(&g_tbl_mu);
}

static int64_t alloc_stream_slot(sdr_quic_stream_t *s) {
    q_mu_lock(&g_tbl_mu);
    for (int i = 1; i < SDR_QUIC_MAX_STREAMS; i++) {
        if (!g_streams[i]) {
            s->users = 1;
            g_streams[i] = s;
            static uint64_t generation;
            int64_t handle = (int64_t)((++generation & 0x7ffffffffffffULL) << 12) | i;
            s->handle = handle;
            q_mu_unlock(&g_tbl_mu);
            return handle;
        }
    }
    q_mu_unlock(&g_tbl_mu);
    return -1;
}

static sdr_quic_stream_t *get_stream_locked(int64_t h, sdr_quic_conn_t **out_conn) {
    if (h <= 0 || (h & 4095) >= SDR_QUIC_MAX_STREAMS) return NULL;
    q_mu_lock(&g_tbl_mu);
    sdr_quic_stream_t *s = g_streams[h & 4095];
    if (s && s->handle != h) s = NULL;
    if (!s || s->closed || !s->conn || s->conn->closed || s->conn->ep->closed) {
        q_mu_unlock(&g_tbl_mu);
        return NULL;
    }
    s->users++;
    *out_conn = s->conn;
    q_mu_unlock(&g_tbl_mu);
    return s;
}

// ============================================================================
// Public C ABI called by `net.quic`
// ============================================================================

int64_t sdr_quic_server_new(const char *alpn, char *fp_out, int32_t fp_cap) {
    sdr_quic_ep_t *ep = (sdr_quic_ep_t *)calloc(1, sizeof(sdr_quic_ep_t));
    if (!ep) { q_set_err("OOM allocating QUIC server endpoint"); return -1; }
    q_mu_init(&ep->mu);
    ep->is_server = 1;
    ep->ref_count = 1;

    int aw = encode_alpn_wire(alpn ? alpn : "sidra-quic/1", ep->alpn_wire, sizeof(ep->alpn_wire));
    if (aw <= 0) {
        q_mu_destroy(&ep->mu); free(ep);
        q_set_err("invalid ALPN string");
        return -1;
    }
    ep->alpn_len = (unsigned int)aw;

    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    if (!make_ephemeral_cert(&key, &cert, ep->local_fp)) {
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }

    ep->ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (!ep->ctx) {
        q_set_ssl_err("SSL_CTX_new(OSSL_QUIC_server_method)");
        X509_free(cert); EVP_PKEY_free(key);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    if (SSL_CTX_use_certificate(ep->ctx, cert) <= 0 || SSL_CTX_use_PrivateKey(ep->ctx, key) <= 0) {
        q_set_ssl_err("SSL_CTX_use_certificate/PrivateKey");
        X509_free(cert); EVP_PKEY_free(key);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    X509_free(cert);
    EVP_PKEY_free(key);
    q_configure_pq_groups(ep->ctx);
    SSL_CTX_set_alpn_select_cb(ep->ctx, alpn_select_cb, ep);

    BIO *b_int = NULL, *b_ext = NULL;
    if (!setup_dgram_pair(&b_int, &b_ext)) {
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    ep->ext_bio = b_ext;

    ep->root = SSL_new_listener(ep->ctx, 0);
    if (!ep->root) {
        q_set_ssl_err("SSL_new_listener");
        BIO_free(b_int); BIO_free(b_ext);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    SSL_set_bio(ep->root, b_int, b_int);
    if (!SSL_set_blocking_mode(ep->root, 0) || !SSL_listen(ep->root)) {
        q_set_ssl_err("SSL_listen");
        SSL_free(ep->root); BIO_free(b_ext);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }

    int64_t h = alloc_ep_slot(ep);
    if (h < 0) {
        SSL_free(ep->root); BIO_free(b_ext);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        q_set_err("QUIC endpoint table full");
        return -1;
    }
    if (fp_out && fp_cap > 0) {
        snprintf(fp_out, (size_t)fp_cap, "%s", ep->local_fp);
    }
    return h;
}

int64_t sdr_quic_client_new(const char *alpn, const char *remote_ip, int32_t remote_port, const char *expected_fp) {
    sdr_quic_ep_t *ep = (sdr_quic_ep_t *)calloc(1, sizeof(sdr_quic_ep_t));
    if (!ep) { q_set_err("OOM allocating QUIC client endpoint"); return -1; }
    q_mu_init(&ep->mu);
    ep->is_server = 0;
    ep->ref_count = 1;

    int aw = encode_alpn_wire(alpn ? alpn : "sidra-quic/1", ep->alpn_wire, sizeof(ep->alpn_wire));
    if (aw <= 0) {
        q_mu_destroy(&ep->mu); free(ep);
        q_set_err("invalid ALPN string");
        return -1;
    }
    ep->alpn_len = (unsigned int)aw;
    normalize_fp_hex(expected_fp, ep->expected_fp, sizeof(ep->expected_fp));

    BIO_ADDR *peer = make_bio_addr(remote_ip, remote_port);
    if (!peer) {
        q_mu_destroy(&ep->mu); free(ep);
        q_set_err("invalid QUIC remote IP or port");
        return -1;
    }

    ep->ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (!ep->ctx) {
        q_set_ssl_err("SSL_CTX_new(OSSL_QUIC_client_method)");
        BIO_ADDR_free(peer);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    if (ep->expected_fp[0] != '\0') {
        SSL_CTX_set_verify(ep->ctx, SSL_VERIFY_PEER, verify_any_cb);
    } else {
#if defined(__APPLE__) && TARGET_OS_IPHONE
        SSL_CTX_set_cert_verify_callback(ep->ctx, q_apple_sectrust_verify_cb, NULL);
#else
        SSL_CTX_set_default_verify_paths(ep->ctx);
#if defined(_WIN32)
        q_load_windows_roots(ep->ctx);
#elif defined(__ANDROID__)
        q_load_android_roots(ep->ctx);
#endif
#endif
        SSL_CTX_set_verify(ep->ctx, SSL_VERIFY_PEER, NULL);
    }
    q_configure_pq_groups(ep->ctx);

    BIO *b_int = NULL, *b_ext = NULL;
    if (!setup_dgram_pair(&b_int, &b_ext)) {
        BIO_ADDR_free(peer);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    ep->ext_bio = b_ext;

    ep->root = SSL_new(ep->ctx);
    if (!ep->root) {
        q_set_ssl_err("SSL_new(client)");
        BIO_ADDR_free(peer);
        BIO_free(b_int); BIO_free(b_ext);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    SSL_set_bio(ep->root, b_int, b_int);
    if (SSL_set_alpn_protos(ep->root, ep->alpn_wire, ep->alpn_len) != 0 ||
        !SSL_set1_initial_peer_addr(ep->root, peer) ||
        !SSL_set_blocking_mode(ep->root, 0) ||
        !SSL_set_incoming_stream_policy(ep->root, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0)) {
        q_set_ssl_err("QUIC client configuration");
        BIO_ADDR_free(peer);
        SSL_free(ep->root); BIO_free(b_ext);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        return -1;
    }
    BIO_ADDR_free(peer);

    int64_t h = alloc_ep_slot(ep);
    if (h < 0) {
        SSL_free(ep->root); BIO_free(b_ext);
        SSL_CTX_free(ep->ctx);
        q_mu_destroy(&ep->mu); free(ep);
        q_set_err("QUIC endpoint table full");
        return -1;
    }
    return h;
}

int32_t sdr_quic_ep_feed_dgram(int64_t ep_h, const void *data, int32_t len, const char *src_ip, int32_t src_port) {
    if (!data || len <= 0) return 0;
    sdr_quic_ep_t *ep = get_ep_ref(ep_h);
    if (!ep) return -1;
    BIO_ADDR *src = make_bio_addr(src_ip, src_port);
    if (!src) { release_ep_ref(ep); return -1; }

    q_mu_lock(&ep->mu);
    BIO_MSG msg;
    memset(&msg, 0, sizeof(msg));
    msg.data = (void *)data;
    msg.data_len = (size_t)len;
    msg.local = src; // dgram_pair: sender's local becomes receiver's peer
    size_t sent = 0;
    int ok = BIO_sendmmsg(ep->ext_bio, &msg, sizeof(msg), 1, 0, &sent);
    if (!ok) ERR_clear_error();
    SSL_handle_events(ep->root);
    q_mu_unlock(&ep->mu);

    BIO_ADDR_free(src);
    release_ep_ref(ep);
    return (ok && sent == 1) ? 1 : 0;
}

int32_t sdr_quic_ep_drain_dgram(int64_t ep_h, void *out_buf, int32_t out_cap,
                                char *dst_ip_out, int32_t dst_ip_cap, int32_t *dst_port_out) {
    if (!out_buf || out_cap <= 0 || !dst_ip_out || !dst_port_out) return -1;
    sdr_quic_ep_t *ep = get_ep_ref(ep_h);
    if (!ep) return -1;

    BIO_ADDR *src = BIO_ADDR_new();
    BIO_ADDR *dst = BIO_ADDR_new();
    if (!src || !dst) {
        if (src) BIO_ADDR_free(src);
        if (dst) BIO_ADDR_free(dst);
        release_ep_ref(ep);
        return -1;
    }

    int32_t ret = 0;
    q_mu_lock(&ep->mu);
    SSL_handle_events(ep->root);
    BIO_MSG msg;
    memset(&msg, 0, sizeof(msg));
    msg.data = out_buf;
    msg.data_len = (size_t)out_cap;
    msg.peer = src;
    msg.local = dst; // dgram_pair: sender's peer (target) arrives in receiver's local
    size_t recvd = 0;
    if (BIO_recvmmsg(ep->ext_bio, &msg, sizeof(msg), 1, 0, &recvd) && recvd == 1) {
        if (extract_bio_addr(dst, dst_ip_out, dst_ip_cap, dst_port_out)) {
            ret = (int32_t)msg.data_len;
        }
    } else {
        ERR_clear_error();
    }
    q_mu_unlock(&ep->mu);

    BIO_ADDR_free(src);
    BIO_ADDR_free(dst);
    release_ep_ref(ep);
    return ret;
}

int32_t sdr_quic_ep_tick(int64_t ep_h) {
    sdr_quic_ep_t *ep = get_ep_ref(ep_h);
    if (!ep) return -1;
    q_mu_lock(&ep->mu);
    SSL_handle_events(ep->root);
    struct timeval tv;
    int is_inf = 0;
    int32_t ms = 10;
    if (SSL_get_event_timeout(ep->root, &tv, &is_inf)) {
        if (is_inf) ms = 50;
        else {
            int64_t calc = (int64_t)tv.tv_sec * 1000 + (int64_t)(tv.tv_usec / 1000);
            if (calc < 1) calc = 1;
            if (calc > 50) calc = 50;
            ms = (int32_t)calc;
        }
    }
    q_mu_unlock(&ep->mu);
    release_ep_ref(ep);
    return ms;
}

int32_t sdr_quic_client_step_connect(int64_t ep_h) {
    sdr_quic_ep_t *ep = get_ep_ref(ep_h);
    if (!ep || ep->is_server) { release_ep_ref(ep); q_set_err("not a client endpoint"); return -1; }

    int32_t result = 0;
    q_mu_lock(&ep->mu);
    if (ep->client_connected) {
        result = ep->client_verified ? 1 : -1;
    } else {
        int rc = SSL_connect(ep->root);
        if (rc == 1) {
            ep->client_connected = 1;
            if (ep->expected_fp[0] != '\0') {
                X509 *cert = SSL_get1_peer_certificate(ep->root);
                if (!cert) {
                    q_set_err("QUIC peer did not present certificate");
                    ep->client_verified = 0;
                    result = -1;
                } else {
                    unsigned char fp[32];
                    unsigned int fplen = 0;
                    if (!X509_digest(cert, EVP_sha256(), fp, &fplen) || fplen != 32) {
                        X509_free(cert);
                        q_set_ssl_err("peer X509_digest");
                        ep->client_verified = 0;
                        result = -1;
                    } else {
                        X509_free(cert);
                        char got_colon[96], got_hex[96];
                        format_fp_colon(fp, got_colon);
                        normalize_fp_hex(got_colon, got_hex, sizeof(got_hex));
                        if (strcmp(got_hex, ep->expected_fp) == 0) {
                            ep->client_verified = 1;
                            result = 1;
                        } else {
                            q_set_err("QUIC peer certificate SHA-256 fingerprint mismatch");
                            ep->client_verified = 0;
                            SSL_shutdown(ep->root);
                            result = -1;
                        }
                    }
                }
            } else {
                ep->client_verified = 1;
                result = 1;
            }
        } else {
            int err = SSL_get_error(ep->root, rc);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
                result = 0;
            } else {
                q_set_ssl_err("SSL_connect(QUIC)");
                result = -1;
            }
        }
    }
    q_mu_unlock(&ep->mu);
    release_ep_ref(ep);
    return result;
}

int64_t sdr_quic_client_conn_handle(int64_t ep_h) {
    sdr_quic_ep_t *ep = get_ep_ref(ep_h);
    if (!ep || ep->is_server) { release_ep_ref(ep); q_set_err("not a client endpoint"); return -1; }

    sdr_quic_conn_t *c = (sdr_quic_conn_t *)calloc(1, sizeof(sdr_quic_conn_t));
    if (!c) { release_ep_ref(ep); q_set_err("OOM allocating client conn"); return -1; }
    c->ep = ep;
    c->ssl = ep->root;
    c->owns_ssl = 0;
    c->ref_count = 1;

    int64_t ch = alloc_conn_slot(c);
    if (ch < 0) {
        free(c);
        release_ep_ref(ep);
        q_set_err("QUIC connection table full");
        return -1;
    }
    return ch;
}

int64_t sdr_quic_server_accept_conn(int64_t ep_h) {
    sdr_quic_ep_t *ep = get_ep_ref(ep_h);
    if (!ep || !ep->is_server) { release_ep_ref(ep); q_set_err("not a server endpoint"); return -1; }

    q_mu_lock(&ep->mu);
    SSL_handle_events(ep->root);
    SSL *conn_ssl = SSL_accept_connection(ep->root, SSL_ACCEPT_CONNECTION_NO_BLOCK);
    if (conn_ssl) {
        SSL_set_blocking_mode(conn_ssl, 0);
        SSL_set_incoming_stream_policy(conn_ssl, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
    } else {
        ERR_clear_error();
    }
    q_mu_unlock(&ep->mu);

    if (!conn_ssl) {
        release_ep_ref(ep);
        return 0;
    }

    sdr_quic_conn_t *c = (sdr_quic_conn_t *)calloc(1, sizeof(sdr_quic_conn_t));
    if (!c) {
        q_mu_lock(&ep->mu);
        SSL_free(conn_ssl);
        q_mu_unlock(&ep->mu);
        release_ep_ref(ep);
        q_set_err("OOM allocating accepted conn");
        return -1;
    }
    c->ep = ep;
    c->ssl = conn_ssl;
    c->owns_ssl = 1;
    c->ref_count = 1;

    int64_t ch = alloc_conn_slot(c);
    if (ch < 0) {
        q_mu_lock(&ep->mu);
        SSL_free(conn_ssl);
        q_mu_unlock(&ep->mu);
        free(c);
        release_ep_ref(ep);
        q_set_err("QUIC connection table full");
        return -1;
    }
    return ch;
}

int64_t sdr_quic_conn_open_stream(int64_t conn_h) {
    sdr_quic_conn_t *c = get_conn_ref(conn_h);
    if (!c) { q_set_err("QUIC connection closed"); return -1; }

    q_mu_lock(&c->ep->mu);
    SSL_handle_events(c->ssl);
    SSL *st = SSL_new_stream(c->ssl, 0);
    if (st) SSL_set_blocking_mode(st, 0);
    else q_set_ssl_err("SSL_new_stream");
    q_mu_unlock(&c->ep->mu);

    if (!st) { release_conn_ref(c); return -1; }

    sdr_quic_stream_t *s = (sdr_quic_stream_t *)calloc(1, sizeof(sdr_quic_stream_t));
    if (!s) {
        q_mu_lock(&c->ep->mu);
        SSL_free(st);
        q_mu_unlock(&c->ep->mu);
        release_conn_ref(c);
        q_set_err("OOM allocating QUIC stream");
        return -1;
    }
    s->conn = c;
    s->ssl = st;

    int64_t sh = alloc_stream_slot(s);
    if (sh < 0) {
        q_mu_lock(&c->ep->mu);
        SSL_free(st);
        q_mu_unlock(&c->ep->mu);
        free(s);
        release_conn_ref(c);
        q_set_err("QUIC stream table full");
        return -1;
    }
    return sh;
}

int64_t sdr_quic_conn_accept_stream(int64_t conn_h) {
    sdr_quic_conn_t *c = get_conn_ref(conn_h);
    if (!c) { q_set_err("QUIC connection closed"); return -1; }

    q_mu_lock(&c->ep->mu);
    SSL_handle_events(c->ssl);
    SSL *st = SSL_accept_stream(c->ssl, SSL_ACCEPT_STREAM_NO_BLOCK | SSL_ACCEPT_STREAM_BIDI);
    if (st) SSL_set_blocking_mode(st, 0);
    else ERR_clear_error();
    q_mu_unlock(&c->ep->mu);

    if (!st) { release_conn_ref(c); return 0; }

    sdr_quic_stream_t *s = (sdr_quic_stream_t *)calloc(1, sizeof(sdr_quic_stream_t));
    if (!s) {
        q_mu_lock(&c->ep->mu);
        SSL_free(st);
        q_mu_unlock(&c->ep->mu);
        release_conn_ref(c);
        q_set_err("OOM allocating accepted stream");
        return -1;
    }
    s->conn = c;
    s->ssl = st;

    int64_t sh = alloc_stream_slot(s);
    if (sh < 0) {
        q_mu_lock(&c->ep->mu);
        SSL_free(st);
        q_mu_unlock(&c->ep->mu);
        free(s);
        release_conn_ref(c);
        q_set_err("QUIC stream table full");
        return -1;
    }
    return sh;
}

// RFC 9266, empty context. Never substitute certificate bytes or an early exporter.
int32_t sdr_quic_conn_channel_binding(int64_t conn_h, unsigned char *out) {
    static const char label[] = "EXPORTER-Channel-Binding";
    sdr_quic_conn_t *c = get_conn_ref(conn_h);
    if (!c) return 0;
    q_mu_lock(&c->ep->mu);
    int ok = SSL_is_init_finished(c->ssl) && !SSL_get_shutdown(c->ssl) &&
        SSL_export_keying_material(c->ssl, out, 32, label, sizeof(label)-1, NULL, 0, 1) == 1;
    q_mu_unlock(&c->ep->mu);
    release_conn_ref(c);
    return ok;
}

int32_t sdr_quic_conn_peer_fp(int64_t conn_h, char *out_buf, int32_t out_cap) {
    if (!out_buf || out_cap < 96) return 0;
    sdr_quic_conn_t *c = get_conn_ref(conn_h);
    if (!c) return 0;
    int32_t ok = 0;
    q_mu_lock(&c->ep->mu);
    X509 *cert = SSL_get1_peer_certificate(c->ssl);
    if (cert) {
        unsigned char fp[32];
        unsigned int fplen = 0;
        if (X509_digest(cert, EVP_sha256(), fp, &fplen) && fplen == 32) {
            format_fp_colon(fp, out_buf);
            ok = 1;
        }
        X509_free(cert);
    }
    q_mu_unlock(&c->ep->mu);
    release_conn_ref(c);
    return ok;
}

int32_t sdr_quic_conn_negotiated_group(int64_t conn_h, char *out_buf, int32_t out_cap) {
    if (!out_buf || out_cap < 16) return 0;
    out_buf[0] = '\0';
    sdr_quic_conn_t *c = get_conn_ref(conn_h);
    if (!c) return 0;
    int32_t ok = 0;
    q_mu_lock(&c->ep->mu);
    if (c->ssl && SSL_is_init_finished(c->ssl)) {
        int gid = (int)SSL_get_negotiated_group(c->ssl);
        if (gid != NID_undef && gid > 0) {
            const char *name = SSL_group_to_name(c->ssl, gid);
            if (!name || !*name) name = OBJ_nid2sn(gid);
            if (name && *name) {
                snprintf(out_buf, (size_t)out_cap, "%s", name);
                ok = 1;
            }
        }
    }
    q_mu_unlock(&c->ep->mu);
    release_conn_ref(c);
    return ok;
}

int32_t sdr_quic_conn_is_closed(int64_t conn_h) {
    sdr_quic_conn_t *c = get_conn_ref(conn_h);
    if (!c) return 1;
    q_mu_lock(&c->ep->mu);
    SSL_handle_events(c->ssl);
    int sh = SSL_get_shutdown(c->ssl);
    q_mu_unlock(&c->ep->mu);
    release_conn_ref(c);
    return (sh & SSL_RECEIVED_SHUTDOWN) ? 1 : 0;
}

static void release_stream_ref(sdr_quic_stream_t *s) {
    q_mu_lock(&g_tbl_mu);
    if (--s->users) { q_mu_unlock(&g_tbl_mu); return; }
    sdr_quic_conn_t *c = s->conn;
    SSL *st = s->ssl;
    s->ssl = NULL;
    q_mu_unlock(&g_tbl_mu);

    if (c && st) {
        q_mu_lock(&c->ep->mu);
        SSL_stream_conclude(st, 0);
        SSL_handle_events(c->ssl);
        SSL_free(st);
        q_mu_unlock(&c->ep->mu);
    }
    free(s);
    if (c) release_conn_ref(c);
}

int32_t sdr_quic_stream_read_ex(int64_t stream_h, void *buf, int32_t cap, int32_t is_peek) {
    if (!buf || cap <= 0) return 0;
    sdr_quic_conn_t *c = NULL;
    sdr_quic_stream_t *s = get_stream_locked(stream_h, &c);
    if (!s) { q_set_err("QUIC stream closed"); return -1; }

    int32_t ret = -1;
    q_mu_lock(&c->ep->mu);
    SSL_handle_events(c->ssl);
    if (s->eof) {
        ret = 0;
    } else {
        int rc = is_peek ? SSL_peek(s->ssl, buf, cap) : SSL_read(s->ssl, buf, cap);
        if (rc > 0) {
            ret = (int32_t)rc;
        } else {
            int err = SSL_get_error(s->ssl, rc);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                ERR_clear_error();
                ret = -2;
            } else if (err == SSL_ERROR_ZERO_RETURN) {
                ERR_clear_error();
                if (!is_peek) s->eof = 1;
                ret = 0;
            } else {
                q_set_ssl_err(is_peek ? "SSL_peek(QUIC)" : "SSL_read(QUIC)");
                ret = -1;
            }
        }
    }
    q_mu_unlock(&c->ep->mu);
    release_stream_ref(s);
    return ret;
}

int32_t sdr_quic_stream_write(int64_t stream_h, const void *buf, int32_t len) {
    if (!buf || len <= 0) return 0;
    sdr_quic_conn_t *c = NULL;
    sdr_quic_stream_t *s = get_stream_locked(stream_h, &c);
    if (!s) { q_set_err("QUIC stream closed"); return -1; }

    int32_t ret = -1;
    q_mu_lock(&c->ep->mu);
    SSL_handle_events(c->ssl);
    int rc = SSL_write(s->ssl, buf, len);
    if (rc > 0) {
        SSL_handle_events(c->ssl);
        ret = (int32_t)rc;
    } else {
        int err = SSL_get_error(s->ssl, rc);
        if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
            ERR_clear_error();
            ret = -2;
        } else {
            q_set_ssl_err("SSL_write(QUIC)");
            ret = -1;
        }
    }
    q_mu_unlock(&c->ep->mu);
    release_stream_ref(s);
    return ret;
}

int32_t sdr_quic_stream_conclude(int64_t stream_h) {
    sdr_quic_conn_t *c = NULL;
    sdr_quic_stream_t *s = get_stream_locked(stream_h, &c);
    if (!s) { q_set_err("QUIC stream closed"); return -1; }

    q_mu_lock(&c->ep->mu);
    int ok = SSL_stream_conclude(s->ssl, 0);
    if (ok) SSL_handle_events(c->ssl);
    else q_set_ssl_err("SSL_stream_conclude");
    q_mu_unlock(&c->ep->mu);
    release_stream_ref(s);
    return ok ? 1 : -1;
}

void sdr_quic_stream_close(int64_t stream_h) {
    if (stream_h <= 0 || (stream_h & 4095) >= SDR_QUIC_MAX_STREAMS) return;
    q_mu_lock(&g_tbl_mu);
    sdr_quic_stream_t *s = g_streams[stream_h & 4095];
    if (s && s->handle != stream_h) s = NULL;
    if (!s) { q_mu_unlock(&g_tbl_mu); return; }
    g_streams[stream_h & 4095] = NULL;
    s->closed = 1;
    q_mu_unlock(&g_tbl_mu);
    release_stream_ref(s);
}

void sdr_quic_conn_close(int64_t conn_h) {
    if (conn_h <= 0 || (conn_h & 4095) >= SDR_QUIC_MAX_CONNS) return;
    q_mu_lock(&g_tbl_mu);
    sdr_quic_conn_t *c = g_conns[conn_h & 4095];
    if (c && c->handle != conn_h) c = NULL;
    if (!c) { q_mu_unlock(&g_tbl_mu); return; }
    g_conns[conn_h & 4095] = NULL;
    c->closed = 1;
    q_mu_unlock(&g_tbl_mu);

    q_mu_lock(&c->ep->mu);
    if (c->ssl) {
        SSL_shutdown(c->ssl);
        SSL_handle_events(c->ssl);
    }
    q_mu_unlock(&c->ep->mu);
    release_conn_ref(c);
}

void sdr_quic_ep_close(int64_t ep_h) {
    if (ep_h <= 0 || (ep_h & 4095) >= SDR_QUIC_MAX_EPS) return;
    q_mu_lock(&g_tbl_mu);
    sdr_quic_ep_t *ep = g_eps[ep_h & 4095];
    if (ep && ep->handle != ep_h) ep = NULL;
    if (!ep) { q_mu_unlock(&g_tbl_mu); return; }
    g_eps[ep_h & 4095] = NULL;
    ep->closed = 1;
    ep_unref_locked_tbl(ep);
    q_mu_unlock(&g_tbl_mu);
}
