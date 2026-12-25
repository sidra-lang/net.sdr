// Thin cross-platform UDP socket, poll, getaddrinfo, and interface-enumeration PAL
// for Sidra `net.udp` (`native/sdr_udp.c`).
//
// Supports macOS / iOS (Darwin), Linux, and Windows (WinSock2 + WSAPoll + IP Helper).
// All IPv4/IPv6 text parsing, canonical formatting, NAT64 tracking, RFC 6724 ranking,
// and RFC 1035 DNS protocol logic remain in pure Sidra (`src/udp.sdr`).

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
#include <iphlpapi.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#if defined(__has_include) && __has_include(<netinet6/in6_var.h>)
#include <netinet6/in6_var.h>
#else
#ifndef SIOCGIFAFLAG_IN6
#define SIOCGIFAFLAG_IN6 0xc1206949UL
#endif
struct sdr_darwin_in6_ifreq {
    char ifr_name[IFNAMSIZ];
    union {
        struct sockaddr_in6 ifru_addr;
        int ifru_flags6;
        uint8_t ifru_pad[272];
    } ifr_ifru;
};
#define in6_ifreq sdr_darwin_in6_ifreq
#endif
#endif
#endif

#if defined(_WIN32)
static INIT_ONCE g_udp_wsa_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK sdr_udp_wsa_init_cb(PINIT_ONCE once, PVOID param, PVOID *ctx)
{
    (void)once; (void)param; (void)ctx;
    WSADATA wsa;
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? TRUE : FALSE;
}

static int sdr_udp_ensure_wsa(void)
{
    return InitOnceExecuteOnce(&g_udp_wsa_once, sdr_udp_wsa_init_cb, NULL, NULL) ? 1 : 0;
}

static int64_t sdr_udp_monotonic_ms(void)
{
    return (int64_t)GetTickCount64();
}
#else
static int sdr_udp_ensure_wsa(void) { return 1; }

static int64_t sdr_udp_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}
#endif

static void sdr_udp_fill_sa4(struct sockaddr_in *sa, const uint8_t *addr4, int32_t port)
{
    memset(sa, 0, sizeof(*sa));
#if defined(__APPLE__)
    sa->sin_len = (uint8_t)sizeof(*sa);
#endif
    sa->sin_family = AF_INET;
    sa->sin_port = htons((uint16_t)port);
    memcpy(&sa->sin_addr, addr4, 4);
}

static void sdr_udp_fill_sa6(struct sockaddr_in6 *sa, const uint8_t *addr16, int32_t port)
{
    memset(sa, 0, sizeof(*sa));
#if defined(__APPLE__)
    sa->sin6_len = (uint8_t)sizeof(*sa);
#endif
    sa->sin6_family = AF_INET6;
    sa->sin6_port = htons((uint16_t)port);
    memcpy(&sa->sin6_addr, addr16, 16);
}

int64_t sdr_udp_bind(
    int32_t is_v6,
    const uint8_t *addr_bytes,
    int32_t port,
    int32_t reuse_addr,
    int32_t reuse_port,
    int32_t v6_dual_stack
)
{
    if (!addr_bytes || port < 0 || port > 65535) return -1;
    if (!sdr_udp_ensure_wsa()) return -1;

    int af = is_v6 ? AF_INET6 : AF_INET;
#if defined(_WIN32)
    SOCKET s = WSASocketW(af, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return -1;
    (void)SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0);
    int one = 1;
    if (reuse_addr || reuse_port) {
        (void)setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, (int)sizeof(one));
    }
    if (is_v6 && v6_dual_stack) {
        int zero = 0;
        (void)setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&zero, (int)sizeof(zero));
    }
    // Disable Windows UDP ICMP Port Unreachable WSAECONNRESET spurious errors on recvfrom.
    BOOL new_behavior = FALSE;
    DWORD bytes_ret = 0;
    (void)WSAIoctl(s, (DWORD)0x9800000C /* SIO_UDP_CONNRESET */,
                   &new_behavior, sizeof(new_behavior), NULL, 0, &bytes_ret, NULL, NULL);

    int rc;
    if (is_v6) {
        struct sockaddr_in6 sa6;
        sdr_udp_fill_sa6(&sa6, addr_bytes, port);
        rc = bind(s, (const struct sockaddr *)&sa6, (int)sizeof(sa6));
    } else {
        struct sockaddr_in sa4;
        sdr_udp_fill_sa4(&sa4, addr_bytes, port);
        rc = bind(s, (const struct sockaddr *)&sa4, (int)sizeof(sa4));
    }
    if (rc != 0) {
        closesocket(s);
        return -1;
    }
    return (int64_t)(uintptr_t)s;
#else
    int type = SOCK_DGRAM;
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    int fd = socket(af, type, 0);
    if (fd < 0) return -1;
#ifndef SOCK_CLOEXEC
    int fl = fcntl(fd, F_GETFD);
    if (fl < 0 || fcntl(fd, F_SETFD, fl | FD_CLOEXEC) < 0) {
        close(fd);
        return -1;
    }
#endif
    int one = 1;
    if (reuse_addr) {
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    }
#ifdef SO_REUSEPORT
    if (reuse_port) {
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
    }
#else
    (void)reuse_port;
#endif
    if (is_v6 && v6_dual_stack) {
        int zero = 0;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    }
    int rc;
    if (is_v6) {
        struct sockaddr_in6 sa6;
        sdr_udp_fill_sa6(&sa6, addr_bytes, port);
        rc = bind(fd, (const struct sockaddr *)&sa6, sizeof(sa6));
    } else {
        struct sockaddr_in sa4;
        sdr_udp_fill_sa4(&sa4, addr_bytes, port);
        rc = bind(fd, (const struct sockaddr *)&sa4, sizeof(sa4));
    }
    if (rc != 0) {
        close(fd);
        return -1;
    }
    return (int64_t)fd;
#endif
}

int32_t sdr_udp_local_port(int64_t sock_h)
{
    if (sock_h < 0) return -1;
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
#if defined(_WIN32)
    int len = (int)sizeof(ss);
    if (getsockname((SOCKET)(uintptr_t)sock_h, (struct sockaddr *)&ss, &len) != 0) return -1;
#else
    socklen_t len = sizeof(ss);
    if (getsockname((int)sock_h, (struct sockaddr *)&ss, &len) != 0) return -1;
#endif
    if (ss.ss_family == AF_INET) {
        return (int32_t)ntohs(((const struct sockaddr_in *)&ss)->sin_port);
    }
    if (ss.ss_family == AF_INET6) {
        return (int32_t)ntohs(((const struct sockaddr_in6 *)&ss)->sin6_port);
    }
    return -1;
}

int32_t sdr_udp_is_cloexec(int64_t sock_h)
{
    if (sock_h < 0) return -1;
#if defined(_WIN32)
    DWORD flags = 0;
    if (!GetHandleInformation((HANDLE)(uintptr_t)sock_h, &flags)) return -1;
    return (flags & HANDLE_FLAG_INHERIT) == 0 ? 1 : 0;
#else
    int fl = fcntl((int)sock_h, F_GETFD);
    if (fl < 0) return -1;
    return (fl & FD_CLOEXEC) ? 1 : 0;
#endif
}

void sdr_udp_close(int64_t sock_h)
{
    if (sock_h < 0) return;
#if defined(_WIN32)
    (void)closesocket((SOCKET)(uintptr_t)sock_h);
#else
    (void)close((int)sock_h);
#endif
}

int64_t sdr_udp_send_to(
    int64_t sock_h,
    const void *buf,
    int64_t len,
    int32_t is_v6,
    const uint8_t *addr_bytes,
    int32_t port
)
{
    if (sock_h < 0 || !addr_bytes || len < 0 || port <= 0 || port > 65535) return -1;
    char dummy = 0;
    const char *ptr = (len == 0 && !buf) ? &dummy : (const char *)buf;
    struct sockaddr_storage ss;
    int sa_len;
    if (is_v6) {
        struct sockaddr_in6 sa6;
        sdr_udp_fill_sa6(&sa6, addr_bytes, port);
        memcpy(&ss, &sa6, sizeof(sa6));
        sa_len = (int)sizeof(sa6);
    } else {
        struct sockaddr_in sa4;
        sdr_udp_fill_sa4(&sa4, addr_bytes, port);
        memcpy(&ss, &sa4, sizeof(sa4));
        sa_len = (int)sizeof(sa4);
    }
#if defined(_WIN32)
    int n = sendto((SOCKET)(uintptr_t)sock_h, ptr, (int)len, 0, (const struct sockaddr *)&ss, sa_len);
    return n < 0 ? -1 : (int64_t)n;
#else
    for (;;) {
        ssize_t n = sendto((int)sock_h, ptr, (size_t)len, 0, (const struct sockaddr *)&ss, (socklen_t)sa_len);
        if (n >= 0) return (int64_t)n;
        if (errno == EINTR) continue;
        return -1;
    }
#endif
}

// Returns >= 0 bytes copied into `buf` (including 0 for valid 0-byte datagram),
// -2 on timeout, or -1 on error. Caller must provide `buf` with capacity >= `max_bytes + 1`.
int32_t sdr_udp_recv_timeout(
    int64_t sock_h,
    void *buf,
    int32_t max_bytes,
    int32_t timeout_ms,
    int32_t *out_is_v6,
    uint8_t *out_addr16,
    int32_t *out_port,
    int32_t *out_truncated
)
{
    if (sock_h < 0 || !buf || max_bytes < 0 || max_bytes > 65535 || !out_is_v6 || !out_addr16 || !out_port || !out_truncated) {
        return -1;
    }
    int32_t eff_to = timeout_ms < 0 ? 0 : timeout_ms;
    int64_t deadline = sdr_udp_monotonic_ms() + (int64_t)eff_to;
    int cap = max_bytes + 1;

    for (;;) {
        int rem = 0;
        if (eff_to > 0) {
            int64_t diff = deadline - sdr_udp_monotonic_ms();
            if (diff > 0) rem = diff > 2147483647 ? 2147483647 : (int)diff;
        }
#if defined(_WIN32)
        WSAPOLLFD pfd;
        pfd.fd = (SOCKET)(uintptr_t)sock_h;
        pfd.events = POLLRDNORM;
        pfd.revents = 0;
        int ready = WSAPoll(&pfd, 1, rem);
        if (ready == 0) return -2;
        if (ready < 0) return -1;
        if ((pfd.revents & POLLRDNORM) == 0) {
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return -1;
            return -2;
        }
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        int slen = (int)sizeof(ss);
        int n = recvfrom((SOCKET)(uintptr_t)sock_h, (char *)buf, cap, 0, (struct sockaddr *)&ss, &slen);
        int trunc = 0;
        int keep = 0;
        if (n == SOCKET_ERROR) {
            int err = WSAGetLastError();
            if (err == WSAEMSGSIZE) {
                trunc = 1;
                keep = max_bytes;
            } else {
                return -1;
            }
        } else {
            trunc = (n > max_bytes) ? 1 : 0;
            keep = trunc ? max_bytes : n;
        }
#else
        struct pollfd pfd;
        pfd.fd = (int)sock_h;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int ready = poll(&pfd, 1, rem);
        if (ready == 0) return -2;
        if (ready < 0) {
            if (errno == EINTR && sdr_udp_monotonic_ms() < deadline) continue;
            return -1;
        }
        if ((pfd.revents & POLLIN) == 0) {
            if ((pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) return -1;
            return -2;
        }
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        socklen_t slen = sizeof(ss);
        ssize_t n = recvfrom((int)sock_h, buf, (size_t)cap, 0, (struct sockaddr *)&ss, &slen);
        if (n < 0) {
            if (errno == EINTR && sdr_udp_monotonic_ms() < deadline) continue;
            return -1;
        }
        int trunc = (n > max_bytes) ? 1 : 0;
        int keep = trunc ? max_bytes : (int)n;
#endif
        memset(out_addr16, 0, 16);
        if (ss.ss_family == AF_INET6) {
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&ss;
            *out_is_v6 = 1;
            memcpy(out_addr16, &sa6->sin6_addr, 16);
            *out_port = (int32_t)ntohs(sa6->sin6_port);
        } else {
            const struct sockaddr_in *sa4 = (const struct sockaddr_in *)&ss;
            *out_is_v6 = 0;
            memcpy(out_addr16, &sa4->sin_addr, 4);
            *out_port = (int32_t)ntohs(sa4->sin_port);
        }
        *out_truncated = trunc;
        return (int32_t)keep;
    }
}

int32_t sdr_udp_outbound_ipv6(uint8_t *out_addr16)
{
    if (!out_addr16) return 0;
    if (!sdr_udp_ensure_wsa()) return 0;
    uint8_t dst16[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};
    struct sockaddr_in6 dst;
    sdr_udp_fill_sa6(&dst, dst16, 53);

#if defined(_WIN32)
    SOCKET s = WSASocketW(AF_INET6, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (s == INVALID_SOCKET) return 0;
    int ok = 0;
    if (connect(s, (const struct sockaddr *)&dst, (int)sizeof(dst)) == 0) {
        struct sockaddr_storage src;
        int slen = (int)sizeof(src);
        memset(&src, 0, sizeof(src));
        if (getsockname(s, (struct sockaddr *)&src, &slen) == 0 && src.ss_family == AF_INET6) {
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&src;
            const uint8_t *b = (const uint8_t *)&sa6->sin6_addr;
            if ((b[0] & 0xE0) == 0x20) {
                memcpy(out_addr16, b, 16);
                ok = 1;
            }
        }
    }
    closesocket(s);
    return ok;
#else
    int type = SOCK_DGRAM;
#ifdef SOCK_CLOEXEC
    type |= SOCK_CLOEXEC;
#endif
    int fd = socket(AF_INET6, type, 0);
    if (fd < 0) return 0;
    int ok = 0;
    if (connect(fd, (const struct sockaddr *)&dst, sizeof(dst)) == 0) {
        struct sockaddr_storage src;
        socklen_t slen = sizeof(src);
        memset(&src, 0, sizeof(src));
        if (getsockname(fd, (struct sockaddr *)&src, &slen) == 0 && src.ss_family == AF_INET6) {
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)&src;
            const uint8_t *b = (const uint8_t *)&sa6->sin6_addr;
            if ((b[0] & 0xE0) == 0x20) {
                memcpy(out_addr16, b, 16);
                ok = 1;
            }
        }
    }
    close(fd);
    return ok;
#endif
}

// Each entry is 17 bytes: [family (4 or 6), addr_bytes (4 or 16 bytes, zero-padded)].
int32_t sdr_udp_getaddrinfo_ips(
    const char *host,
    int32_t want_family,
    int32_t darwin_nat64_flags,
    uint8_t *out_buf,
    int32_t max_entries
)
{
    if (!host || !*host || !out_buf || max_entries <= 0) return 0;
    if (!sdr_udp_ensure_wsa()) return 0;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_DGRAM;
    if (want_family == 4) hints.ai_family = AF_INET;
    else if (want_family == 6) hints.ai_family = AF_INET6;
    else hints.ai_family = AF_UNSPEC;
#if defined(__APPLE__)
    if (darwin_nat64_flags) {
        hints.ai_flags = AI_DEFAULT;
    }
#else
    (void)darwin_nat64_flags;
#endif

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, "0", &hints, &res) != 0 || !res) return 0;

    int32_t count = 0;
    for (struct addrinfo *p = res; p && count < max_entries; p = p->ai_next) {
        if (!p->ai_addr) continue;
        uint8_t *dst = out_buf + (size_t)count * 17;
        if (p->ai_family == AF_INET) {
            const struct sockaddr_in *sa4 = (const struct sockaddr_in *)p->ai_addr;
            memset(dst, 0, 17);
            dst[0] = 4;
            memcpy(dst + 1, &sa4->sin_addr, 4);
            count++;
        } else if (p->ai_family == AF_INET6) {
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)p->ai_addr;
            dst[0] = 6;
            memcpy(dst + 1, &sa6->sin6_addr, 16);
            count++;
        }
    }
    freeaddrinfo(res);
    return count;
}

// Each entry is 20 bytes: [family (4 or 6), flags_byte, 0, 0, addr_bytes[16]]
// flags_byte:
//   bit 0 (1): is_temporary (RFC 4941)
//   bit 1 (2): is_usable (1 = passed OS DAD/deprecated checks; on Linux caller also checks /proc/net/if_inet6)
//   bit 2 (4): is_allowed_host (passed IFF_UP, non-loopback, non-P2P/cellular check)
int32_t sdr_udp_list_if_addrs(int32_t want_family, uint8_t *out_buf, int32_t max_entries)
{
    if (!out_buf || max_entries <= 0) return 0;
    if (!sdr_udp_ensure_wsa()) return 0;
    int32_t count = 0;

#if defined(_WIN32)
    ULONG af = AF_UNSPEC;
    if (want_family == 4) af = AF_INET;
    else if (want_family == 6 || want_family == 7) af = AF_INET6;
    ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    ULONG buf_len = 16384;
    PIP_ADAPTER_ADDRESSES addrs = NULL;
    for (int attempt = 0; attempt < 3; attempt++) {
        addrs = (PIP_ADAPTER_ADDRESSES)malloc(buf_len);
        if (!addrs) return 0;
        DWORD rc = GetAdaptersAddresses(af, flags, NULL, addrs, &buf_len);
        if (rc == NO_ERROR) break;
        free(addrs);
        addrs = NULL;
        if (rc != ERROR_BUFFER_OVERFLOW) return 0;
    }
    if (!addrs) return 0;

    for (PIP_ADAPTER_ADDRESSES aa = addrs; aa && count < max_entries; aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp) continue;
        if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        int is_tunnel = (aa->IfType == IF_TYPE_TUNNEL || aa->IfType == IF_TYPE_PPP);
        for (PIP_ADAPTER_UNICAST_ADDRESS ua = aa->FirstUnicastAddress; ua && count < max_entries; ua = ua->Next) {
            if (!ua->Address.lpSockaddr) continue;
            int fam = ua->Address.lpSockaddr->sa_family;
            uint8_t *dst = out_buf + (size_t)count * 20;
            if (fam == AF_INET && (want_family == 0 || want_family == 4)) {
                const struct sockaddr_in *sa4 = (const struct sockaddr_in *)ua->Address.lpSockaddr;
                memset(dst, 0, 20);
                dst[0] = 4;
                dst[1] = (uint8_t)(2 | (is_tunnel ? 0 : 4));
                memcpy(dst + 4, &sa4->sin_addr, 4);
                count++;
            } else if (fam == AF_INET6 && (want_family == 0 || want_family == 6 || want_family == 7)) {
                const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)ua->Address.lpSockaddr;
                int usable = (ua->DadState == IpDadStatePreferred) && (ua->PreferredLifetime > 0);
                int is_temp = (ua->SuffixOrigin == IpSuffixOriginRandom) ? 1 : 0;
                memset(dst, 0, 20);
                dst[0] = 6;
                dst[1] = (uint8_t)((is_temp ? 1 : 0) | (usable ? 2 : 0) | (is_tunnel ? 0 : 4));
                memcpy(dst + 4, &sa6->sin6_addr, 16);
                count++;
            }
        }
    }
    free(addrs);
    return count;
#else
    struct ifaddrs *head = NULL;
    if (getifaddrs(&head) != 0 || !head) return 0;

#if defined(__APPLE__)
    int ctl_fd = (want_family == 6 || want_family == 7) ? socket(AF_INET6, SOCK_DGRAM, 0) : -1;
#endif

    for (struct ifaddrs *ifa = head; ifa && count < max_entries; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr) continue;
        unsigned int fl = ifa->ifa_flags;
        int is_up_non_lo = ((fl & (IFF_UP | IFF_LOOPBACK)) == IFF_UP);
        int is_p2p = ((fl & IFF_POINTOPOINT) != 0);
        int is_cellular = (ifa->ifa_name && strncmp(ifa->ifa_name, "pdp_ip", 6) == 0);
        int fam = ifa->ifa_addr->sa_family;
        uint8_t *dst = out_buf + (size_t)count * 20;

        if (fam == AF_INET && (want_family == 0 || want_family == 4)) {
            int allowed = is_up_non_lo && !is_p2p;
            const struct sockaddr_in *sa4 = (const struct sockaddr_in *)ifa->ifa_addr;
            memset(dst, 0, 20);
            dst[0] = 4;
            dst[1] = (uint8_t)(2 | (allowed ? 4 : 0));
            memcpy(dst + 4, &sa4->sin_addr, 4);
            count++;
        } else if (fam == AF_INET6 && (want_family == 0 || want_family == 6 || want_family == 7)) {
            int allowed = is_up_non_lo && (!is_p2p || (want_family == 6 && is_cellular));
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            int usable = 1;
            int is_temp = 0;
#if defined(__APPLE__)
            if (ctl_fd >= 0 && ifa->ifa_name) {
                struct in6_ifreq ifr6;
                memset(&ifr6, 0, sizeof(ifr6));
                snprintf(ifr6.ifr_name, sizeof(ifr6.ifr_name), "%s", ifa->ifa_name);
                memcpy(&ifr6.ifr_ifru.ifru_addr, sa6, sizeof(*sa6));
                if (ioctl(ctl_fd, SIOCGIFAFLAG_IN6, &ifr6) == 0) {
                    int f6 = ifr6.ifr_ifru.ifru_flags6;
                    usable = ((f6 & 31) == 0) ? 1 : 0;
                    is_temp = ((f6 & 128) != 0) ? 1 : 0;
                }
            }
#endif
            memset(dst, 0, 20);
            dst[0] = 6;
            dst[1] = (uint8_t)((is_temp ? 1 : 0) | (usable ? 2 : 0) | (allowed ? 4 : 0));
            memcpy(dst + 4, &sa6->sin6_addr, 16);
            count++;
        }
    }

#if defined(__APPLE__)
    if (ctl_fd >= 0) close(ctl_fd);
#endif
    freeifaddrs(head);
    return count;
#endif
}

int32_t sdr_udp_getpid(void)
{
#if defined(_WIN32)
    return (int32_t)GetCurrentProcessId();
#else
    return (int32_t)getpid();
#endif
}
