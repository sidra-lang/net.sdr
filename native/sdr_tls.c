// Pure non-blocking OpenSSL 3 TLS 1.2/1.3 state machine over `BIO_new_bio_pair`
// plus non-blocking dual-stack (IPv4/IPv6) POSIX & WinSock2 socket helpers for Sidra `net.tls`.
//
// Design invariants:
// - Zero blocking syscalls (`poll()`, blocking `connect`/`accept`/`read`/`write`):
//   every socket is non-blocking and non-inheritable (`O_NONBLOCK | FD_CLOEXEC` on POSIX,
//   `FIONBIO` + `WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT` on Windows); readiness
//   waits run in pure Sidra via `sys.poll` (`TlsReactor`) or `sys.net` (for caller-supplied
//   `TcpStream`), so M:N Fiber OS worker threads never block on network waits.
//   (Note: `getaddrinfo` DNS resolution and PEM file loading remain synchronous.)
// - Zero `_Thread_local` error buffers: setup calls write errors to a caller-supplied
//   buffer, active sessions store errors in `sdr_tls_session_t->last_err`, and every
//   fallible OpenSSL call clears the thread-local error queue before returning.
// - Zero fixed global connection slot limits: sessions are heap-allocated.
// - 64-bit socket handle ABI (`int64_t`) so Windows 64-bit `SOCKET` handles never truncate.
// - Exact outbound ciphertext staging (`tx_buf[tx_off..tx_len]`): bytes drained from
//   `net_bio` are never discarded before the transport accepts them.

#if !defined(_WIN32)
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <errno.h>
#include <limits.h>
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
// Avoid WinCrypt macro collisions with OpenSSL X509/PKCS7/OCSP headers.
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
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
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
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#define SDR_TLS_BIO_BUF_SIZE 65536
#define SDR_TLS_TX_BUF_SIZE  32768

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
    int eof_in;        // 1 once BIO_shutdown_wr(net_bio) has been signaled
    int fatal_seen;    // 1 once any fatal OpenSSL/BIO error occurred (guards against post-fatal SSL I/O)
    uint8_t tx_buf[SDR_TLS_TX_BUF_SIZE];
    int32_t tx_off;
    int32_t tx_len;
    char last_err[512];
} sdr_tls_session_t;

typedef struct {
    struct addrinfo *res;
    struct addrinfo *cur;
    int last_errno;
} sdr_tls_connect_iter_t;

// ---- Platform Synchronization & WinSock2 Initialization ----

#if defined(_WIN32)
static SRWLOCK g_tls_reactor_mu = SRWLOCK_INIT;
static INIT_ONCE g_tls_wsa_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK sdr_tls_wsa_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? TRUE : FALSE;
}

static int sdr_tls_ensure_wsa(void)
{
    return InitOnceExecuteOnce(&g_tls_wsa_once, sdr_tls_wsa_init_cb, NULL, NULL) ? 1 : 0;
}

static void sdr_tls_lock_reactor(void)   { AcquireSRWLockExclusive(&g_tls_reactor_mu); }
static void sdr_tls_unlock_reactor(void) { ReleaseSRWLockExclusive(&g_tls_reactor_mu); }

static void sdr_tls_load_windows_roots(SSL_CTX *ctx)
{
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

static int sdr_tls_reject_password(char *buf, int size, int rwflag, void *arg);

static int sdr_tls_load_pem_dir_into_store(SSL_CTX *ctx, const char *dir_path)
{
    if (!ctx || !dir_path || !*dir_path) return -1;
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (!store) return -1;

    char pattern[1024];
    int pn = snprintf(pattern, sizeof(pattern), "%s\\*", dir_path);
    if (pn <= 0 || (size_t)pn >= sizeof(pattern)) return -1;

    WIN32_FIND_DATAA fd;
    HANDLE hFind = FindFirstFileA(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return -1;

    int loaded = 0;
    char full[1024];
    do {
        if (fd.cFileName[0] == '.') continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        int n = snprintf(full, sizeof(full), "%s\\%s", dir_path, fd.cFileName);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;
        FILE *fp = fopen(full, "rb");
        if (!fp) continue;
        for (;;) {
            X509 *cert = PEM_read_X509(fp, NULL, sdr_tls_reject_password, NULL);
            if (!cert) break;
            if (X509_STORE_add_cert(store, cert) == 1) {
                loaded++;
            } else {
                unsigned long err = ERR_peek_last_error();
                if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                    loaded++;
                }
                ERR_clear_error();
            }
            X509_free(cert);
        }
        ERR_clear_error();
        fclose(fp);
    } while (FindNextFileA(hFind, &fd));
    FindClose(hFind);

    (void)SSL_CTX_load_verify_locations(ctx, NULL, dir_path);
    ERR_clear_error();
    return loaded;
}
#else
static pthread_mutex_t g_tls_reactor_mu = PTHREAD_MUTEX_INITIALIZER;
static int sdr_tls_ensure_wsa(void)      { return 1; }
static void sdr_tls_lock_reactor(void)   { pthread_mutex_lock(&g_tls_reactor_mu); }
static void sdr_tls_unlock_reactor(void) { pthread_mutex_unlock(&g_tls_reactor_mu); }

static int sdr_tls_reject_password(char *buf, int size, int rwflag, void *arg);

// Load all PEM certificates from `dir_path` directly into `ctx`'s `X509_STORE`.
// Direct `opendir` + `PEM_read_X509` + `X509_STORE_add_cert` handles Android's
// MD5 (`subject_hash_old`) hashed CA filenames cleanly under OpenSSL 3 (whose
// `X509_LOOKUP_hash_dir` uses SHA-1 `X509_NAME_hash`), and also registers the
// directory via `SSL_CTX_load_verify_locations` + `X509_LOOKUP_hash_dir`.
static int sdr_tls_load_pem_dir_into_store(SSL_CTX *ctx, const char *dir_path)
{
    if (!ctx || !dir_path || !*dir_path) return -1;
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (!store) return -1;

    DIR *dp = opendir(dir_path);
    if (!dp) return -1;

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
            X509 *cert = PEM_read_X509(fp, NULL, sdr_tls_reject_password, NULL);
            if (!cert) break;
            if (X509_STORE_add_cert(store, cert) == 1) {
                loaded++;
            } else {
                // Duplicate cert in store is harmless; still counts as present.
                unsigned long err = ERR_peek_last_error();
                if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                    loaded++;
                }
                ERR_clear_error();
            }
            X509_free(cert);
        }
        ERR_clear_error();
        fclose(fp);
    }
    closedir(dp);

    (void)SSL_CTX_load_verify_locations(ctx, NULL, dir_path);
    X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_hash_dir());
    if (lookup) {
        (void)X509_LOOKUP_add_dir(lookup, dir_path, X509_FILETYPE_PEM);
    }
    ERR_clear_error();
    return loaded;
}

#if defined(__ANDROID__)
static pthread_mutex_t g_android_ca_mu = PTHREAD_MUTEX_INITIALIZER;
static X509 **g_android_ca_certs = NULL;
static size_t g_android_ca_count = 0;
static const char *g_android_ca_dir = NULL;
static int g_android_ca_loaded = 0;

static void sdr_tls_read_android_ca_dir_cache(const char *dir_path)
{
    DIR *dp = opendir(dir_path);
    if (!dp) return;
    size_t cap = 256;
    X509 **arr = (X509 **)malloc(cap * sizeof(X509 *));
    if (!arr) {
        closedir(dp);
        return;
    }
    size_t count = 0;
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
            X509 *cert = PEM_read_X509(fp, NULL, sdr_tls_reject_password, NULL);
            if (!cert) break;
            if (count == cap) {
                size_t ncap = cap * 2;
                X509 **narr = (X509 **)realloc(arr, ncap * sizeof(X509 *));
                if (!narr) {
                    X509_free(cert);
                    break;
                }
                arr = narr;
                cap = ncap;
            }
            arr[count++] = cert;
        }
        ERR_clear_error();
        fclose(fp);
    }
    closedir(dp);
    if (count > 0) {
        g_android_ca_certs = arr;
        g_android_ca_count = count;
        g_android_ca_dir = dir_path;
    } else {
        free(arr);
    }
}

static int sdr_tls_load_android_roots(SSL_CTX *ctx)
{
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    if (!store) return 0;

    pthread_mutex_lock(&g_android_ca_mu);
    if (!g_android_ca_loaded) {
        // Android 14+ Conscrypt APEX CA store takes priority; fall back to legacy system store.
        sdr_tls_read_android_ca_dir_cache("/apex/com.android.conscrypt/cacerts");
        if (g_android_ca_count == 0) {
            sdr_tls_read_android_ca_dir_cache("/system/etc/security/cacerts");
        }
        g_android_ca_loaded = 1;
    }
    int added = 0;
    for (size_t i = 0; i < g_android_ca_count; i++) {
        if (X509_STORE_add_cert(store, g_android_ca_certs[i]) == 1) {
            added++;
        } else {
            unsigned long err = ERR_peek_last_error();
            if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                added++;
            }
            ERR_clear_error();
        }
    }
    const char *dir_used = g_android_ca_dir;
    pthread_mutex_unlock(&g_android_ca_mu);

    if (dir_used) {
        (void)SSL_CTX_load_verify_locations(ctx, NULL, dir_used);
        X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_hash_dir());
        if (lookup) {
            (void)X509_LOOKUP_add_dir(lookup, dir_used, X509_FILETYPE_PEM);
        }
    }
    ERR_clear_error();
    return added;
}
#endif

#if defined(__APPLE__) && TARGET_OS_IPHONE
static int sdr_tls_append_x509_cf(X509 *cert, CFMutableArrayRef arr)
{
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

static int sdr_tls_apple_sectrust_verify_cb(X509_STORE_CTX *xsc, void *arg)
{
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
    if (!certs || !sdr_tls_append_x509_cf(leaf, certs)) {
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
            if (c && X509_cmp(c, leaf) != 0) {
                (void)sdr_tls_append_x509_cf(c, certs);
            }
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

// ---- Singleton GC handle storage for Sidra `TlsReactor` ----

static int64_t g_tls_reactor_handle = 0;

int64_t sdr_tls_reactor_get(void)
{
    sdr_tls_lock_reactor();
    int64_t h = g_tls_reactor_handle;
    sdr_tls_unlock_reactor();
    return h;
}

int64_t sdr_tls_reactor_cas(int64_t new_handle)
{
    sdr_tls_lock_reactor();
    if (g_tls_reactor_handle == 0) {
        g_tls_reactor_handle = new_handle;
    }
    int64_t cur = g_tls_reactor_handle;
    sdr_tls_unlock_reactor();
    return cur;
}

// ---- Error & Host Helpers ----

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

// Strip optional `[...]` brackets from IPv6 literals like `[::1]`.
static int sdr_tls_clean_host(const char *host, char *out, size_t cap)
{
    if (!host || !*host || cap < 2) return 0;
    size_t len = strlen(host);
    if (len >= 2 && host[0] == '[' && host[len - 1] == ']') {
        host += 1;
        len -= 2;
    }
    if (len == 0 || len >= cap) return 0;
    memcpy(out, host, len);
    out[len] = '\0';
    return 1;
}

static int sdr_tls_is_ip_literal(const char *host)
{
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return 1;
    if (inet_pton(AF_INET6, host, &a6) == 1) return 1;
    return 0;
}

static int sdr_tls_reject_password(char *buf, int size, int rwflag, void *arg)
{
    (void)buf;
    (void)size;
    (void)rwflag;
    (void)arg;
    return 0;
}

// ---- Platform Socket Helpers ----

#if defined(_WIN32)

static int64_t sdr_tls_create_nb_socket(int family, int socktype, int protocol, int *out_err)
{
    SOCKET s = WSASocketW(
        family, socktype, protocol, NULL, 0,
        WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT
    );
    if (s == INVALID_SOCKET) {
        if (out_err) *out_err = WSAGetLastError();
        return -1;
    }
    return (int64_t)(uintptr_t)s;
}

static int sdr_tls_configure_nb_sock(int64_t fd, int set_nodelay, int *out_err)
{
    SOCKET s = (SOCKET)(uintptr_t)fd;
    (void)SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) {
        if (out_err) *out_err = WSAGetLastError();
        return -1;
    }
    if (set_nodelay) {
        int one = 1;
        (void)setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, (int)sizeof(one));
    }
    return 0;
}

static void sdr_tls_close_raw_sock(int64_t fd)
{
    if (fd >= 0) {
        (void)closesocket((SOCKET)(uintptr_t)fd);
    }
}

#else

static int64_t sdr_tls_create_nb_socket(int family, int socktype, int protocol, int *out_err)
{
    int type = socktype;
#ifdef SOCK_NONBLOCK
    type |= SOCK_NONBLOCK;
#endif
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    int fd = socket(family, type, protocol);
    if (fd < 0) {
        if (out_err) *out_err = errno;
        return -1;
    }
    return (int64_t)fd;
}

static int sdr_tls_configure_nb_sock(int64_t fd64, int set_nodelay, int *out_err)
{
    (void)out_err;
    int fd = (int)fd64;
#ifndef SOCK_CLOEXEC
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0 || fcntl(fd, F_SETFD, flags | FD_CLOEXEC) < 0) {
        if (out_err) *out_err = errno;
        return -1;
    }
#endif
#ifndef SOCK_NONBLOCK
    int fl = fcntl(fd, F_GETFL);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        if (out_err) *out_err = errno;
        return -1;
    }
#endif
    int one = 1;
    if (set_nodelay) {
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    return 0;
}

static void sdr_tls_close_raw_sock(int64_t fd)
{
    if (fd >= 0) {
        (void)close((int)fd);
    }
}

#endif

// ---- Non-Blocking Dual-Stack Socket Primitives (64-bit Handle ABI) ----

int64_t sdr_tls_sock_listen(const char *host, int32_t port, int32_t backlog, char *err_buf, int32_t err_cap)
{
    sdr_tls_copy_str(err_buf, err_cap, "");
    if (!sdr_tls_ensure_wsa()) {
        sdr_tls_copy_str(err_buf, err_cap, "WSAStartup failed");
        return -1;
    }
    if (!host || port < 0 || port > 65535) {
        sdr_tls_copy_str(err_buf, err_cap, "invalid listen host or port");
        return -1;
    }
    char clean[256];
    const char *bind_host = host;
    if (host[0] == '\0') {
        bind_host = "0.0.0.0";
    } else if (sdr_tls_clean_host(host, clean, sizeof(clean))) {
        bind_host = clean;
    } else {
        sdr_tls_copy_str(err_buf, err_cap, "invalid listen host");
        return -1;
    }

    char service[16];
    snprintf(service, sizeof(service), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;

    struct addrinfo *ai = NULL;
    int rc = getaddrinfo(bind_host, service, &hints, &ai);
    if (rc != 0 || !ai) {
#if defined(_WIN32)
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "invalid bind address %s (err=%d)", bind_host, rc);
#else
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "invalid bind address %s: %s", bind_host, gai_strerror(rc));
#endif
        return -1;
    }

    int err_code = 0;
    int64_t fd = sdr_tls_create_nb_socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol, &err_code);
    if (fd < 0) {
        freeaddrinfo(ai);
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "socket failed (errno=%d)", err_code);
        return -1;
    }

    int one = 1;
#if defined(_WIN32)
    (void)setsockopt((SOCKET)(uintptr_t)fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, (int)sizeof(one));
#else
    (void)setsockopt((int)fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
    if (sdr_tls_configure_nb_sock(fd, 0, &err_code) != 0) {
        sdr_tls_close_raw_sock(fd);
        freeaddrinfo(ai);
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "nonblock setup failed (errno=%d)", err_code);
        return -1;
    }
    int q = backlog > 0 ? backlog : 128;
#if defined(_WIN32)
    if (bind((SOCKET)(uintptr_t)fd, ai->ai_addr, (int)ai->ai_addrlen) != 0 ||
        listen((SOCKET)(uintptr_t)fd, q) != 0) {
        err_code = WSAGetLastError();
        sdr_tls_close_raw_sock(fd);
        freeaddrinfo(ai);
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "bind/listen failed on %s:%d (errno=%d)", bind_host, port, err_code);
        return -1;
    }
#else
    if (bind((int)fd, ai->ai_addr, ai->ai_addrlen) != 0 || listen((int)fd, q) != 0) {
        err_code = errno;
        sdr_tls_close_raw_sock(fd);
        freeaddrinfo(ai);
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "bind/listen failed on %s:%d (errno=%d)", bind_host, port, err_code);
        return -1;
    }
#endif
    freeaddrinfo(ai);
    return fd;
}

int32_t sdr_tls_sock_local_port(int64_t fd)
{
    if (fd < 0) return -1;
    struct sockaddr_storage addr;
#if defined(_WIN32)
    int n = (int)sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (getsockname((SOCKET)(uintptr_t)fd, (struct sockaddr *)&addr, &n) != 0) return -1;
#else
    socklen_t n = sizeof(addr);
    memset(&addr, 0, sizeof(addr));
    if (getsockname((int)fd, (struct sockaddr *)&addr, &n) != 0) return -1;
#endif
    if (addr.ss_family == AF_INET6) {
        return (int32_t)ntohs(((struct sockaddr_in6 *)&addr)->sin6_port);
    }
    if (addr.ss_family == AF_INET) {
        return (int32_t)ntohs(((struct sockaddr_in *)&addr)->sin_port);
    }
    return -1;
}

int64_t sdr_tls_sock_try_accept(int64_t listen_fd)
{
    if (listen_fd < 0) return -1;
#if defined(_WIN32)
    SOCKET cfd = accept((SOCKET)(uintptr_t)listen_fd, NULL, NULL);
    if (cfd != INVALID_SOCKET) {
        int64_t h = (int64_t)(uintptr_t)cfd;
        if (sdr_tls_configure_nb_sock(h, 1, NULL) != 0) {
            sdr_tls_close_raw_sock(h);
            return -1;
        }
        return h;
    }
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK) return -2;
    return -1;
#else
    for (;;) {
#if defined(__linux__) && defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
        int fd = accept4((int)listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
#else
        int fd = accept((int)listen_fd, NULL, NULL);
#endif
        if (fd >= 0) {
            if (sdr_tls_configure_nb_sock((int64_t)fd, 1, NULL) != 0) {
                close(fd);
                return -1;
            }
            return (int64_t)fd;
        }
        int e = errno;
        if (e == EINTR) continue;
        if (e == EAGAIN || e == EWOULDBLOCK) return -2;
        return -1;
    }
#endif
}

int64_t sdr_tls_sock_connect_iter_open(const char *host, int32_t port, char *err_buf, int32_t err_cap)
{
    sdr_tls_copy_str(err_buf, err_cap, "");
    if (!sdr_tls_ensure_wsa()) {
        sdr_tls_copy_str(err_buf, err_cap, "WSAStartup failed");
        return 0;
    }
    if (!host || !*host || port <= 0 || port > 65535) {
        sdr_tls_copy_str(err_buf, err_cap, "invalid host or port");
        return 0;
    }
    char clean[256];
    if (!sdr_tls_clean_host(host, clean, sizeof(clean))) {
        sdr_tls_copy_str(err_buf, err_cap, "invalid host");
        return 0;
    }
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int rc = getaddrinfo(clean, port_str, &hints, &res);
    if (rc != 0 || !res) {
#if defined(_WIN32)
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "DNS lookup failed for %s (err=%d)", clean, rc);
#else
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "DNS lookup failed for %s: %s", clean, gai_strerror(rc));
#endif
        return 0;
    }
    sdr_tls_connect_iter_t *it = (sdr_tls_connect_iter_t *)calloc(1, sizeof(*it));
    if (!it) {
        freeaddrinfo(res);
        sdr_tls_copy_str(err_buf, err_cap, "out of memory");
        return 0;
    }
    it->res = res;
    it->cur = res;
    return (int64_t)(intptr_t)it;
}

int64_t sdr_tls_sock_connect_iter_next(int64_t iter_handle, int32_t *out_in_progress, char *err_buf, int32_t err_cap)
{
    if (out_in_progress) *out_in_progress = 0;
    sdr_tls_copy_str(err_buf, err_cap, "");
    sdr_tls_connect_iter_t *it = (sdr_tls_connect_iter_t *)(intptr_t)iter_handle;
    if (!it) return -1;

    while (it->cur != NULL) {
        struct addrinfo *p = it->cur;
        it->cur = p->ai_next;

        int err_code = 0;
        int64_t fd = sdr_tls_create_nb_socket(p->ai_family, p->ai_socktype, p->ai_protocol, &err_code);
        if (fd < 0) {
            it->last_errno = err_code;
            continue;
        }
        if (sdr_tls_configure_nb_sock(fd, 1, &err_code) != 0) {
            it->last_errno = err_code;
            sdr_tls_close_raw_sock(fd);
            continue;
        }
#if defined(_WIN32)
        int rc = connect((SOCKET)(uintptr_t)fd, p->ai_addr, (int)p->ai_addrlen);
        if (rc == 0) {
            if (out_in_progress) *out_in_progress = 0;
            return fd;
        }
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS || e == WSAEALREADY) {
            if (out_in_progress) *out_in_progress = 1;
            return fd;
        }
#else
        int rc = connect((int)fd, p->ai_addr, p->ai_addrlen);
        if (rc == 0) {
            if (out_in_progress) *out_in_progress = 0;
            return fd;
        }
        int e = errno;
        if (e == EINPROGRESS || e == EALREADY || e == EWOULDBLOCK) {
            if (out_in_progress) *out_in_progress = 1;
            return fd;
        }
#endif
        it->last_errno = e;
        sdr_tls_close_raw_sock(fd);
    }

    if (it->last_errno != 0) {
        snprintf(err_buf, (size_t)(err_cap > 0 ? err_cap : 0), "TCP connect failed (errno=%d)", it->last_errno);
    } else {
        sdr_tls_copy_str(err_buf, err_cap, "TCP connect failed");
    }
    return -1;
}

void sdr_tls_sock_connect_iter_close(int64_t iter_handle)
{
    sdr_tls_connect_iter_t *it = (sdr_tls_connect_iter_t *)(intptr_t)iter_handle;
    if (!it) return;
    if (it->res) freeaddrinfo(it->res);
    free(it);
}

int32_t sdr_tls_sock_take_error(int64_t fd)
{
    if (fd < 0) return EINVAL;
    int so_err = 0;
#if defined(_WIN32)
    int len = (int)sizeof(so_err);
    if (getsockopt((SOCKET)(uintptr_t)fd, SOL_SOCKET, SO_ERROR, (char *)&so_err, &len) != 0) {
        int e = WSAGetLastError();
        return e != 0 ? (int32_t)e : EIO;
    }
#else
    socklen_t len = sizeof(so_err);
    if (getsockopt((int)fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0) {
        int e = errno;
        return e != 0 ? (int32_t)e : EIO;
    }
#endif
    return (int32_t)so_err;
}

int32_t sdr_tls_sock_try_read(int64_t fd, void *buf, int32_t cap)
{
    if (fd < 0 || !buf || cap <= 0) return -1;
#if defined(_WIN32)
    int n = recv((SOCKET)(uintptr_t)fd, (char *)buf, (int)cap, 0);
    if (n >= 0) return (int32_t)n;
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK) return -2;
    return -1;
#else
    for (;;) {
        ssize_t n = recv((int)fd, buf, (size_t)cap, 0);
        if (n >= 0) return (int32_t)n;
        int e = errno;
        if (e == EINTR) continue;
        if (e == EAGAIN || e == EWOULDBLOCK) return -2;
        return -1;
    }
#endif
}

int32_t sdr_tls_sock_try_write(int64_t fd, const void *buf, int32_t len)
{
    if (fd < 0 || (!buf && len > 0) || len < 0) return -1;
    if (len == 0) return 0;
#if defined(_WIN32)
    int n = send((SOCKET)(uintptr_t)fd, (const char *)buf, (int)len, 0);
    if (n > 0) return (int32_t)n;
    if (n == 0) return -1;
    int e = WSAGetLastError();
    if (e == WSAEWOULDBLOCK) return -2;
    return -1;
#else
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#endif
    for (;;) {
        ssize_t n = send((int)fd, buf, (size_t)len, flags);
        if (n > 0) return (int32_t)n;
        if (n == 0) return -1;
        int e = errno;
        if (e == EINTR) continue;
        if (e == EAGAIN || e == EWOULDBLOCK) return -2;
        return -1;
    }
#endif
}

void sdr_tls_sock_shutdown(int64_t fd)
{
    if (fd >= 0) {
#if defined(_WIN32)
        (void)shutdown((SOCKET)(uintptr_t)fd, SD_BOTH);
#else
        (void)shutdown((int)fd, SHUT_RDWR);
#endif
    }
}

void sdr_tls_sock_close(int64_t fd)
{
    sdr_tls_close_raw_sock(fd);
}

// ---- Non-Blocking OpenSSL BIO_pair State Machine ----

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

static void sdr_tls_configure_pq_groups(SSL_CTX *ctx)
{
    if (!ctx) return;
    if (SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256:P-384") != 1) {
        ERR_clear_error();
        (void)SSL_CTX_set1_groups_list(ctx, "X25519:P-256:P-384");
        ERR_clear_error();
    }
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
    sdr_tls_configure_pq_groups(ctx);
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

int64_t sdr_tls_client_session_new_ca_dir(const char *host, int32_t verify, const char *ca_dir, char *err_buf, int32_t err_cap)
{
    sdr_tls_copy_str(err_buf, err_cap, "");
    char clean[256];
    if (!sdr_tls_clean_host(host, clean, sizeof(clean))) {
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
    sdr_tls_configure_pq_groups(ctx);
    if (verify != 0) {
        if (ca_dir && ca_dir[0] != '\0') {
            if (sdr_tls_load_pem_dir_into_store(ctx, ca_dir) <= 0) {
                sdr_tls_copy_str(err_buf, err_cap, "failed to load CA certificates from directory");
                SSL_CTX_free(ctx);
                return 0;
            }
        } else {
#if defined(__APPLE__) && TARGET_OS_IPHONE
            SSL_CTX_set_cert_verify_callback(ctx, sdr_tls_apple_sectrust_verify_cb, NULL);
#else
            if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
                sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_CTX_set_default_verify_paths failed");
                SSL_CTX_free(ctx);
                return 0;
            }
#if defined(_WIN32)
            sdr_tls_load_windows_roots(ctx);
#elif defined(__ANDROID__)
            if (sdr_tls_load_android_roots(ctx) <= 0) {
                sdr_tls_copy_str(err_buf, err_cap, "failed to load Android system CA certificates");
                SSL_CTX_free(ctx);
                return 0;
            }
#endif
#endif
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
    if (sdr_tls_is_ip_literal(clean)) {
        if (verify != 0) {
            X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
            if (!param || X509_VERIFY_PARAM_set1_ip_asc(param, clean) != 1) {
                sdr_tls_fmt_ssl_err(err_buf, err_cap, "X509_VERIFY_PARAM_set1_ip_asc failed");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return 0;
            }
        }
    } else {
        if (SSL_set_tlsext_host_name(ssl, clean) != 1) {
            sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_set_tlsext_host_name failed");
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            return 0;
        }
        if (verify != 0) {
            if (SSL_set1_host(ssl, clean) != 1) {
                sdr_tls_fmt_ssl_err(err_buf, err_cap, "SSL_set1_host failed");
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return 0;
            }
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

int64_t sdr_tls_client_session_new(const char *host, int32_t verify, char *err_buf, int32_t err_cap)
{
    return sdr_tls_client_session_new_ca_dir(host, verify, NULL, err_buf, err_cap);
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

void sdr_tls_bio_eof_in(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio) return;
    if (!s->eof_in) {
        s->eof_in = 1;
        (void)BIO_shutdown_wr(s->net_bio);
    }
}

int32_t sdr_tls_handshake_step(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || s->fatal_seen) return SDR_TLS_ERR;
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
        if (s->eof_in) {
            s->fatal_seen = 1;
            sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "unexpected EOF during TLS handshake");
            ERR_clear_error();
            return SDR_TLS_ERR;
        }
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        return SDR_TLS_WANT_WRITE;
    }
    s->fatal_seen = 1;
    if (s->eof_in && ERR_peek_error() == 0) {
        sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "unexpected EOF during TLS handshake");
        ERR_clear_error();
    } else {
        sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), "TLS handshake failed");
    }
    return SDR_TLS_ERR;
}

static int32_t sdr_tls_classify_read_err(sdr_tls_session_t *s, int n, const char *prefix)
{
    int err = SSL_get_error(s->ssl, n);
    if (err == SSL_ERROR_ZERO_RETURN) {
        ERR_clear_error();
        return SDR_TLS_EOF;
    }
    if (err == SSL_ERROR_WANT_READ) {
        if (s->eof_in) {
            if ((SSL_get_shutdown(s->ssl) & SSL_RECEIVED_SHUTDOWN) != 0) {
                ERR_clear_error();
                return SDR_TLS_EOF;
            }
            s->fatal_seen = 1;
            sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "unexpected EOF on TLS stream (missing close_notify)");
            ERR_clear_error();
            return SDR_TLS_ERR;
        }
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    if (err == SSL_ERROR_WANT_WRITE) {
        ERR_clear_error();
        return SDR_TLS_WANT_WRITE;
    }
    if (s->eof_in && ERR_peek_error() == 0) {
        if ((SSL_get_shutdown(s->ssl) & SSL_RECEIVED_SHUTDOWN) != 0) {
            ERR_clear_error();
            return SDR_TLS_EOF;
        }
        s->fatal_seen = 1;
        sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "unexpected EOF on TLS stream (missing close_notify)");
        ERR_clear_error();
        return SDR_TLS_ERR;
    }
    s->fatal_seen = 1;
    sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), prefix);
    return SDR_TLS_ERR;
}

int32_t sdr_tls_read_step(int64_t sess_handle, void *buf, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || s->fatal_seen || !buf || cap <= 0) {
        if (s && !s->fatal_seen) sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "invalid TLS handle or buffer");
        return SDR_TLS_ERR;
    }
    s->last_err[0] = '\0';
    ERR_clear_error();
    int n = SSL_read(s->ssl, buf, cap);
    if (n > 0) {
        ERR_clear_error();
        return (int32_t)n;
    }
    return sdr_tls_classify_read_err(s, n, "TLS read failed");
}

int32_t sdr_tls_peek_step(int64_t sess_handle, void *buf, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || s->fatal_seen || !buf || cap <= 0) {
        if (s && !s->fatal_seen) sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "invalid TLS handle or buffer");
        return SDR_TLS_ERR;
    }
    s->last_err[0] = '\0';
    ERR_clear_error();
    int n = SSL_peek(s->ssl, buf, cap);
    if (n > 0) {
        ERR_clear_error();
        return (int32_t)n;
    }
    return sdr_tls_classify_read_err(s, n, "TLS peek failed");
}

int32_t sdr_tls_write_step(int64_t sess_handle, const void *buf, int32_t len)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl || s->fatal_seen || (buf == NULL && len > 0) || len < 0) {
        if (s && !s->fatal_seen) sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "invalid TLS handle or buffer");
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
        if (s->eof_in) {
            s->fatal_seen = 1;
            sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "unexpected EOF during TLS write");
            ERR_clear_error();
            return SDR_TLS_ERR;
        }
        ERR_clear_error();
        return SDR_TLS_WANT_READ;
    }
    s->fatal_seen = 1;
    sdr_tls_fmt_ssl_err(s->last_err, (int32_t)sizeof(s->last_err), "TLS write failed");
    return SDR_TLS_ERR;
}

int32_t sdr_tls_write_str_step(int64_t sess_handle, const char *str, int64_t off, int32_t len)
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

int32_t sdr_tls_ssl_pending(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->ssl) return 0;
    int n = SSL_pending(s->ssl);
    return n > 0 ? (int32_t)n : 0;
}

int32_t sdr_tls_tx_has_pending(int64_t sess_handle)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio) return 0;
    if (s->tx_len > s->tx_off) return 1;
    return BIO_ctrl_pending(s->net_bio) > 0 ? 1 : 0;
}

// Stage outbound ciphertext into `s->tx_buf` and copy up to `cap` bytes into `dst`
// WITHOUT discarding them until `sdr_tls_tx_consume` advances `tx_off`.
// Returns >0 bytes copied, 0 if empty, or -1 if BIO_read failed while pending > 0.
int32_t sdr_tls_tx_peek(int64_t sess_handle, void *dst, int32_t cap)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || !s->net_bio || !dst || cap <= 0) return -1;
    if (s->tx_off >= s->tx_len) {
        s->tx_off = 0;
        s->tx_len = 0;
        size_t pending = BIO_ctrl_pending(s->net_bio);
        if (pending == 0) return 0;
        int to_read = pending < (size_t)SDR_TLS_TX_BUF_SIZE ? (int)pending : SDR_TLS_TX_BUF_SIZE;
        int n = BIO_read(s->net_bio, s->tx_buf, to_read);
        if (n <= 0) {
            sdr_tls_copy_str(s->last_err, (int32_t)sizeof(s->last_err), "TLS BIO drain returned zero while pending > 0");
            return -1;
        }
        s->tx_len = (int32_t)n;
        s->tx_off = 0;
    }
    int32_t avail = s->tx_len - s->tx_off;
    int32_t take = avail < cap ? avail : cap;
    memcpy(dst, s->tx_buf + s->tx_off, (size_t)take);
    return take;
}

void sdr_tls_tx_consume(int64_t sess_handle, int32_t count)
{
    sdr_tls_session_t *s = (sdr_tls_session_t *)(intptr_t)sess_handle;
    if (!s || count <= 0) return;
    int32_t avail = s->tx_len - s->tx_off;
    if (count >= avail) {
        s->tx_off = 0;
        s->tx_len = 0;
    } else {
        s->tx_off += count;
    }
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

// ---- LLP64-Safe 64-Bit Wrappers for OpenSSL C `long` APIs Used by `net.dtls` ----

int64_t sdr_dtls_ssl_ctx_ctrl(SSL_CTX *ctx, int32_t cmd, int64_t larg, void *parg)
{
    return (int64_t)SSL_CTX_ctrl(ctx, (int)cmd, (long)larg, parg);
}

int64_t sdr_dtls_ssl_ctrl(SSL *ssl, int32_t cmd, int64_t larg, void *parg)
{
    return (int64_t)SSL_ctrl(ssl, (int)cmd, (long)larg, parg);
}

int64_t sdr_dtls_bio_ctrl(BIO *bio, int32_t cmd, int64_t larg, void *parg)
{
    return (int64_t)BIO_ctrl(bio, (int)cmd, (long)larg, parg);
}

int32_t sdr_dtls_x509_set_version(X509 *x, int64_t version)
{
    return (int32_t)X509_set_version(x, (long)version);
}

int32_t sdr_dtls_asn1_integer_set(ASN1_INTEGER *a, int64_t v)
{
    return (int32_t)ASN1_INTEGER_set(a, (long)v);
}

ASN1_TIME *sdr_dtls_x509_gmtime_adj(ASN1_TIME *s, int64_t adj)
{
    return X509_gmtime_adj(s, (long)adj);
}
