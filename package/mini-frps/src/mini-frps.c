/*
 * mini-frps.c - 极小 frp 服务端 (TCP), 兼容 mini-frpc 的 frp 0.72 wire protocol v2
 * 仅支持 tcp 代理 + token 鉴权 + AES-256-GCM 控制通道; 无 Web/面板/QUIC/其他协议
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/types.h>
#ifdef _WIN32
/* Windows 测试构建：仅替换 socket/信号等平台层，协议与转发逻辑与 Linux 版完全共用 */
#  ifndef _WIN32_WINNT
#    define _WIN32_WINNT 0x0601
#  endif
#  ifndef FD_SETSIZE
#    define FD_SETSIZE 512
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <bcrypt.h>
#  include <process.h>
#  define close closesocket
#  define getpid _getpid
#  ifndef SHUT_WR
#    define SHUT_WR SD_SEND
#  endif
#  ifndef MSG_NOSIGNAL
#    define MSG_NOSIGNAL 0
#  endif
#  define SOCK_EINTR()  (WSAGetLastError() == WSAEINTR)
#  define SOCK_EAGAIN() (WSAGetLastError() == WSAEWOULDBLOCK)
#else
#  include <unistd.h>
#  include <sys/socket.h>
#  include <sys/select.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <arpa/inet.h>
#  include <fcntl.h>
#  define SOCK_EINTR()  (errno == EINTR)
#  define SOCK_EAGAIN() (errno == EAGAIN || errno == EWOULDBLOCK)
#endif
#include "frp_crypto.h"

#define V2_MAGIC "\x46\x52\x50\x00\x02\x0d\x0a"
#define V2_MAGIC_LEN 7
#define FRAME_MSG 16
#define FCT_CH 1
#define FCT_SH 2

#define MT_LOGIN 1
#define MT_LOGIN_RESP 2
#define MT_NEW_PROXY 3
#define MT_NEW_PROXY_RESP 4
#define MT_NEW_WORK 6
#define MT_REQ_WORK 7
#define MT_START_WORK 8
#define MT_PING 11
#define MT_PONG 12

#define MAX_BODY 2048
#define AEAD_MAX 2048
#define MAX_CONTROLS 8
#define MAX_PROXIES 32
#define MAX_RELAYS 32
#define BUF_SIZE 8192

typedef struct {
    int fd, v2, enc;
    GCM256 wg, rg;
    unsigned char c2s_key[32], s2c_key[32];
    unsigned char w_nonce[12], w_stream[12], r_nonce[12], r_stream[12];
    int w_sent, r_read;
    unsigned char buf[AEAD_MAX + 32];
    int blen, boff;
} Link;

typedef struct Control Control;
typedef struct Proxy Proxy;

typedef struct Pending {
    int fd;
    Proxy *proxy;
    struct Pending *next;
} Pending;

struct Proxy {
    int used;
    char name[64];
    int remote_port;
    int listen_fd;
    Control *owner;
};

struct Control {
    int used;
    int fd;
    Link link;
    char run_id[64];
    Proxy *proxies[MAX_PROXIES];
    int nproxies;
    Pending *phead, *ptail;
    int req_inflight;
};

typedef struct {
    int used;
    int a, b; /* a = external, b = work */
    unsigned char ab[BUF_SIZE]; int off_ab, len_ab;
    unsigned char ba[BUF_SIZE]; int off_ba, len_ba;
    int eof_a, eof_b, shut_a, shut_b;
} Relay;

static Control controls[MAX_CONTROLS];
static Proxy proxies[MAX_PROXIES];
static Relay relays[MAX_RELAYS];
static int bind_fd = -1;
static int bind_port = 7000;
static char token[128] = "112233";
static volatile sig_atomic_t g_stop = 0;

static void logmsg(const char *fmt, ...) {
    va_list ap;
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    fprintf(stderr, "%02d-%02d %02d:%02d:%02d ", tm->tm_mon + 1, tm->tm_mday,
            tm->tm_hour, tm->tm_min, tm->tm_sec);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static void on_signal(int sig) { (void)sig; g_stop = 1; }

static void trim(char *s) {
    char *d = s, *o = s;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    while (*s) *d++ = *s++;
    *d = 0;
    while (d > o && (d[-1] == ' ' || d[-1] == '\t' || d[-1] == '\r' || d[-1] == '\n')) *--d = 0;
}

static const char *sock_strerror(void) {
#ifdef _WIN32
    static char b[48];
    snprintf(b, sizeof(b), "winsock error %d", WSAGetLastError());
    return b;
#else
    return strerror(errno);
#endif
}

static int write_all(int fd, const void *vp, int n) {
    const char *p = (const char *)vp;
    int d = 0;
    while (d < n) {
        ssize_t r = send(fd, p + d, (size_t)(n - d), MSG_NOSIGNAL);
        if (r < 0) {
            if (SOCK_EINTR()) continue;
            return -1;
        }
        if (!r) return -1;
        d += (int)r;
    }
    return 0;
}

static int read_exact(int fd, void *vp, int n) {
    char *p = (char *)vp;
    int d = 0;
    while (d < n) {
        ssize_t r = recv(fd, p + d, (size_t)(n - d), 0);
        if (r < 0) {
            if (SOCK_EINTR()) continue;
            return -1;
        }
        if (!r) return -1;
        d += (int)r;
    }
    return 0;
}

static void set_nonblock(int fd) {
#ifdef _WIN32
    u_long m = 1;
    ioctlsocket(fd, FIONBIO, &m);
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
#endif
}

/* Windows 上 accept() 自非阻塞监听套接字返回的连接会继承非阻塞属性，握手前需显式切回阻塞 */
static void set_blocking(int fd) {
#ifdef _WIN32
    u_long m = 0;
    ioctlsocket(fd, FIONBIO, &m);
#else
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
#endif
}

static void set_timeout(int fd, int sec) {
#ifdef _WIN32
    DWORD tv = (DWORD)sec * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
    struct timeval tv;
    tv.tv_sec = sec;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static void get_random(unsigned char *out, int n) {
#ifdef _WIN32
    /* Windows: 用系统 CSPRNG，避免退化为按时间/pid 播种的伪随机导致 run_id/nonce 重复 */
    if (BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        return;
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (f && fread(out, 1, (size_t)n, f) == (size_t)n) {
        fclose(f);
        return;
    }
    if (f) fclose(f);
#endif
    {
        int i;
        uint32_t x = (uint32_t)time(NULL) ^ (uint32_t)getpid() ^ (uint32_t)(uintptr_t)out;
        for (i = 0; i < n; i++) {
            x = x * 1103515245u + 12345u;
            out[i] = (unsigned char)(x >> 16);
        }
    }
}

/* ---------- MD5 for frp token auth key ---------- */
typedef struct { uint32_t s[4], n[2]; unsigned char b[64]; } MD5C;
static const uint32_t KMD5[64] = {
    0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
    0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
    0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
    0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
    0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
    0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
    0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
    0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
};
static const int RMD5[64] = {
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
};
static void md5_xform(MD5C *c, const unsigned char *p) {
    uint32_t a = c->s[0], b = c->s[1], d = c->s[2], e = c->s[3], t, w[16];
    int i;
    for (i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i * 4] | ((uint32_t)p[i * 4 + 1] << 8) |
               ((uint32_t)p[i * 4 + 2] << 16) | ((uint32_t)p[i * 4 + 3] << 24);
    for (i = 0; i < 64; i++) {
        uint32_t f; int g;
        if (i < 16) { f = (b & d) | (~b & e); g = i; }
        else if (i < 32) { f = (e & b) | (~e & d); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ d ^ e; g = (3 * i + 5) % 16; }
        else { f = d ^ (b | ~e); g = (7 * i) % 16; }
        f += a + KMD5[i] + w[g];
        a = e; e = d; d = b;
        b += ((f << RMD5[i]) | (f >> (32 - RMD5[i])));
    }
    c->s[0] += a; c->s[1] += b; c->s[2] += d; c->s[3] += e;
}
static void md5_init(MD5C *c) {
    c->s[0] = 0x67452301; c->s[1] = 0xefcdab89;
    c->s[2] = 0x98badcfe; c->s[3] = 0x10325476;
    c->n[0] = c->n[1] = 0;
}
static void md5_update(MD5C *c, const unsigned char *p, uint32_t n) {
    uint32_t i = c->n[0] % 64;
    c->n[0] += n;
    if (c->n[0] < n) c->n[1]++;
    while (i && n) { c->b[i++] = *p++; n--; if (i == 64) { md5_xform(c, c->b); i = 0; } }
    while (n >= 64) { md5_xform(c, p); p += 64; n -= 64; }
    while (n) { c->b[i++] = *p++; n--; }
}
static void md5_final(MD5C *c, unsigned char out[16]) {
    uint64_t bits = (((uint64_t)c->n[1] << 32) | c->n[0]) * 8;
    unsigned char pad[8], z[8];
    int i;
    memset(z, 0, 8);
    for (i = 0; i < 8; i++) pad[i] = (unsigned char)(bits >> (8 * i));
    md5_update(c, (const unsigned char *)"\200", 1);
    while (c->n[0] % 64 != 56) md5_update(c, z, 1);
    md5_update(c, pad, 8);
    for (i = 0; i < 4; i++) {
        out[i * 4] = (unsigned char)c->s[i];
        out[i * 4 + 1] = (unsigned char)(c->s[i] >> 8);
        out[i * 4 + 2] = (unsigned char)(c->s[i] >> 16);
        out[i * 4 + 3] = (unsigned char)(c->s[i] >> 24);
    }
}
static void auth_key(const char *tok, int64_t ts, char out[33]) {
    MD5C c; unsigned char d[16]; char s[32]; int i;
    snprintf(s, sizeof(s), "%lld", (long long)ts);
    md5_init(&c);
    md5_update(&c, (const unsigned char *)tok, (uint32_t)strlen(tok));
    md5_update(&c, (const unsigned char *)s, (uint32_t)strlen(s));
    md5_final(&c, d);
    for (i = 0; i < 16; i++) snprintf(out + i * 2, 3, "%02x", d[i]);
    out[32] = 0;
}

/* ---------- Link: v2 frames + optional AES-GCM stream ---------- */
static int link_write(Link *l, const void *vp, int n) {
    const unsigned char *p = (const unsigned char *)vp;
    if (!l->enc) return write_all(l->fd, p, n);
    if (!l->w_sent) {
        if (write_all(l->fd, l->w_nonce, 12) < 0) return -1;
        l->w_sent = 1;
    }
    while (n > 0) {
        int chunk = n > AEAD_MAX ? AEAD_MAX : n;
        int clen = chunk + 16, i;
        unsigned char h[4], aad[16], ct[AEAD_MAX], tag[16];
        h[0] = (unsigned char)(clen >> 24); h[1] = (unsigned char)(clen >> 16);
        h[2] = (unsigned char)(clen >> 8); h[3] = (unsigned char)clen;
        memcpy(aad, l->w_stream, 12);
        memcpy(aad + 12, h, 4);
        gcm_seal(&l->wg, l->w_nonce, aad, 16, p, chunk, ct, tag);
        if (write_all(l->fd, h, 4) < 0 || write_all(l->fd, ct, chunk) < 0 ||
            write_all(l->fd, tag, 16) < 0)
            return -1;
        for (i = 11; i >= 0; i--) if (++l->w_nonce[i]) break;
        p += chunk; n -= chunk;
    }
    return 0;
}

static int link_read(Link *l, void *vp, int n) {
    unsigned char *out = (unsigned char *)vp;
    if (!l->enc) return read_exact(l->fd, out, n);
    if (!l->r_read) {
        if (read_exact(l->fd, l->r_nonce, 12) < 0) return -1;
        memcpy(l->r_stream, l->r_nonce, 12);
        l->r_read = 1;
    }
    while (n > 0) {
        if (l->boff >= l->blen) {
            unsigned char h[4], aad[16];
            int clen, i;
            if (read_exact(l->fd, h, 4) < 0) return -1;
            clen = ((int)h[0] << 24) | ((int)h[1] << 16) | ((int)h[2] << 8) | h[3];
            if (clen < 16 || clen > (int)sizeof(l->buf)) {
                logmsg("bad aead frame len %d", clen);
                return -1;
            }
            if (read_exact(l->fd, l->buf, clen) < 0) return -1;
            memcpy(aad, l->r_stream, 12);
            memcpy(aad + 12, h, 4);
            if (gcm_open(&l->rg, l->r_nonce, aad, 16, l->buf, clen - 16,
                         l->buf + clen - 16, l->buf) < 0) {
                logmsg("aead auth failed");
                return -1;
            }
            for (i = 11; i >= 0; i--) if (++l->r_nonce[i]) break;
            l->blen = clen - 16;
            l->boff = 0;
        }
        {
            int t = l->blen - l->boff;
            if (t > n) t = n;
            memcpy(out, l->buf + l->boff, (size_t)t);
            out += t; n -= t; l->boff += t;
        }
    }
    return 0;
}

static int frame_write(Link *l, uint16_t type, const void *vp, int n) {
    unsigned char h[8];
    h[0] = (unsigned char)(type >> 8); h[1] = (unsigned char)type;
    h[2] = h[3] = 0;
    h[4] = (unsigned char)(n >> 24); h[5] = (unsigned char)(n >> 16);
    h[6] = (unsigned char)(n >> 8); h[7] = (unsigned char)n;
    if (link_write(l, h, 8) < 0) return -1;
    if (n && link_write(l, vp, n) < 0) return -1;
    return 0;
}

static int frame_read(Link *l, uint16_t *type, void *vp, int max, int *plen) {
    unsigned char h[8];
    int n;
    uint32_t len;
    if (link_read(l, h, 8) < 0) return -1;
    *type = (uint16_t)((h[0] << 8) | h[1]);
    if (h[2] || h[3]) { logmsg("unsupported frame flags"); return -1; }
    len = ((uint32_t)h[4] << 24) | ((uint32_t)h[5] << 16) |
          ((uint32_t)h[6] << 8) | (uint32_t)h[7];
    if (len > (uint32_t)max) { logmsg("frame too large %u", (unsigned)len); return -1; }
    n = (int)len;
    if (n && link_read(l, vp, n) < 0) return -1;
    *plen = n;
    return 0;
}

static int msg_write(Link *l, uint16_t mt, const char *json) {
    int n = (int)strlen(json);
    unsigned char tmp[MAX_BODY + 4];
    if (n < 0 || n > MAX_BODY - 4) return -1;
    tmp[0] = (unsigned char)(mt >> 8);
    tmp[1] = (unsigned char)mt;
    memcpy(tmp + 2, json, (size_t)n);
    return frame_write(l, FRAME_MSG, tmp, n + 2);
}

static int msg_read(Link *l, uint16_t *mt, char *json, int max) {
    unsigned char body[MAX_BODY + 4];
    uint16_t ft;
    int n;
    if (max < 2) return -1;
    if (max > MAX_BODY) max = MAX_BODY;
    if (frame_read(l, &ft, body, max + 2, &n) < 0) return -1;
    if (ft != FRAME_MSG || n < 2) {
        logmsg("unexpected frame type=%u len=%d", (unsigned)ft, n);
        return -1;
    }
    *mt = (uint16_t)((body[0] << 8) | body[1]);
    n -= 2;
    if (n > max) n = max;
    memcpy(json, body + 2, (size_t)n);
    json[n] = 0;
    return n;
}

/* ---------- tiny JSON helpers ---------- */
static int json_str(const char *j, const char *key, char *out, int olen) {
    char pat[96];
    const char *p;
    int i = 0;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(j, pat);
    if (!p) return 0;
    p = strchr(p, ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return 0;
    p++;
    while (*p && *p != '"' && i < olen - 1) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') out[i++] = '\n';
            else if (*p == 't') out[i++] = '\t';
            else if (*p == 'r') out[i++] = '\r';
            else out[i++] = *p;
            p++;
        } else {
            out[i++] = *p++;
        }
    }
    out[i] = 0;
    return 1;
}

static int json_ll(const char *j, const char *key, long long *out) {
    char pat[96];
    const char *p;
    long long v = 0;
    int neg = 0, any = 0;
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(j, pat);
    if (!p) return 0;
    p = strchr(p, ':');
    if (!p) return 0;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p == '"') { p++; } /* tolerate quoted numbers? no, stop below */
    if (*p == '-') { neg = 1; p++; }
    while (*p >= '0' && *p <= '9') { v = v * 10 + (*p - '0'); p++; any = 1; }
    if (!any) return 0;
    *out = neg ? -v : v;
    return 1;
}

static void json_escape(const char *s, char *out, int n) {
    int i = 0, j = 0;
    while (s[i] && j < n - 6) {
        unsigned char c = (unsigned char)s[i++];
        if (c == '"' || c == '\\') { out[j++] = '\\'; out[j++] = (char)c; }
        else if (c == '\n') { out[j++] = '\\'; out[j++] = 'n'; }
        else if (c == '\r') { out[j++] = '\\'; out[j++] = 'r'; }
        else if (c == '\t') { out[j++] = '\\'; out[j++] = 't'; }
        else if (c < 32) { snprintf(out + j, (size_t)(n - j), "\\u%04x", c); j += 6; }
        else out[j++] = (char)c;
    }
    out[j] = 0;
}

/* ---------- helpers ---------- */
static Control *find_control_by_runid(const char *rid) {
    int i;
    for (i = 0; i < MAX_CONTROLS; i++)
        if (controls[i].used && !strcmp(controls[i].run_id, rid))
            return &controls[i];
    return NULL;
}

static Control *alloc_control(void) {
    int i;
    for (i = 0; i < MAX_CONTROLS; i++)
        if (!controls[i].used) return &controls[i];
    return NULL;
}

static Proxy *alloc_proxy(void) {
    int i;
    for (i = 0; i < MAX_PROXIES; i++)
        if (!proxies[i].used) return &proxies[i];
    return NULL;
}

static Relay *alloc_relay(void) {
    int i;
    for (i = 0; i < MAX_RELAYS; i++)
        if (!relays[i].used) return &relays[i];
    return NULL;
}

static void cleanup_control(Control *c) {
    int i;
    Pending *p = c->phead;
    if (!c->used) return;
    if (c->fd >= 0) close(c->fd);
    for (i = 0; i < c->nproxies; i++) {
        Proxy *px = c->proxies[i];
        if (px) {
            if (px->listen_fd >= 0) close(px->listen_fd);
            px->used = 0;
            px->listen_fd = -1;
            px->owner = NULL;
        }
    }
    while (p) {
        Pending *n = p->next;
        if (p->fd >= 0) close(p->fd);
        free(p);
        p = n;
    }
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    logmsg("control disconnected");
}

static void free_relay(Relay *r, const char *why) {
    if (!r->used) return;
    if (r->a >= 0) close(r->a);
    if (r->b >= 0) close(r->b);
    memset(r, 0, sizeof(*r));
    r->a = r->b = -1;
    if (why) logmsg("relay closed: %s", why);
}

static int add_relay(int a, int b) {
    Relay *r = alloc_relay();
    if (!r) {
        logmsg("too many relays");
        return -1;
    }
    memset(r, 0, sizeof(*r));
    r->used = 1;
    r->a = a;
    r->b = b;
    set_nonblock(a);
    set_nonblock(b);
    return 0;
}

/* ---------- request work connection ---------- */
static void cleanup_control(Control *c);

static void send_req_work(Control *c) {
    char body[256], esc[160];
    Proxy *px;
    if (!c->used || c->req_inflight || !c->phead) return;
    px = c->phead->proxy;
    json_escape(px->name, esc, sizeof(esc));
    snprintf(body, sizeof(body), "{\"proxy_name\":\"%s\"}", esc);
    if (msg_write(&c->link, MT_REQ_WORK, body) < 0) {
        logmsg("send ReqWorkConn failed");
        cleanup_control(c);
        return;
    }
    c->req_inflight = 1;
    logmsg("request work conn for proxy [%s]", px->name);
}

static void add_pending(Control *c, Proxy *px, int fd) {
    Pending *p = (Pending *)calloc(1, sizeof(Pending));
    if (!p) { close(fd); return; }
    p->fd = fd;
    p->proxy = px;
    p->next = NULL;
    if (c->ptail) c->ptail->next = p;
    else c->phead = p;
    c->ptail = p;
    logmsg("external connection for [%s], pending", px->name);
    send_req_work(c);
}

/* ---------- control handshake / work handshake ---------- */
static void transcript_part(SHA256Ctx *c, const char *label, const unsigned char *p, int n) {
    unsigned char lb[8];
    uint64_t q = (uint64_t)n;
    int i;
    sha256_update(c, "\0", 1);
    sha256_update(c, label, (int)strlen(label));
    sha256_update(c, "\0", 1);
    for (i = 0; i < 8; i++) lb[i] = (unsigned char)(q >> (8 * (7 - i)));
    sha256_update(c, lb, 8);
    sha256_update(c, p, n);
}

static void gen_run_id(char *out, int n) {
    unsigned char r[8];
    int i;
    get_random(r, 8);
    for (i = 0; i < 8 && i * 2 + 1 < n; i++)
        snprintf(out + i * 2, (size_t)(n - i * 2), "%02x", r[i]);
    out[n - 1] = 0;
}

static void handle_control_handshake(int cfd, Link *raw, const char *ch, int ch_len) {
    unsigned char sr[32], th[32], cr[32];
    char crb64[64], srb64[64], sh[1024], key_hex[33], resp[512];
    char body[MAX_BODY + 1], err[256], alg[64], srb64_in[96], pkey[128];
    long long ts = 0;
    int n;
    uint16_t ftype, mt;
    unsigned char payload[MAX_BODY + 4];
    SHA256Ctx hc;
    static const char info_c2s[] = "frp wire v2 control aead aes-256-gcm client-to-server";
    static const char info_s2c[] = "frp wire v2 control aead aes-256-gcm server-to-client";
    Link tmp;
    Control *c;
    char run_id[32];

    (void)ch_len;
    (void)cr;
    (void)crb64;
    (void)alg;
    (void)srb64_in;
    (void)pkey;

    get_random(sr, 32);
    b64_encode(sr, 32, srb64);
    snprintf(sh, sizeof(sh),
             "{\"selected\":{\"crypto\":{\"algorithm\":\"aes-256-gcm\",\"serverRandom\":\"%s\"},"
             "\"message\":{\"codecs\":[\"json\"],\"udpPacketCodecs\":[\"binary-v1\"]}}}",
             srb64);
    if (frame_write(raw, FCT_SH, sh, (int)strlen(sh)) < 0) {
        logmsg("write ServerHello failed");
        close(cfd);
        return;
    }

    /* 客户端在收到 ServerHello 前已流水线发送 Login(明文) */
    if (frame_read(raw, &ftype, payload, sizeof(payload) - 1, &n) < 0 ||
        ftype != FRAME_MSG || n < 2) {
        logmsg("read Login frame failed");
        close(cfd);
        return;
    }
    mt = (uint16_t)((payload[0] << 8) | payload[1]);
    if (mt != MT_LOGIN || n - 2 > MAX_BODY) {
        logmsg("unexpected first msg %u", (unsigned)mt);
        close(cfd);
        return;
    }
    memcpy(body, payload + 2, (size_t)(n - 2));
    body[n - 2] = 0;

    if (!json_ll(body, "timestamp", &ts)) {
        snprintf(resp, sizeof(resp),
                 "{\"version\":\"0.72.1\",\"run_id\":\"\",\"error\":\"missing timestamp\"}");
        msg_write(raw, MT_LOGIN_RESP, resp);
        close(cfd);
        return;
    }
    auth_key(token, (int64_t)ts, key_hex);
    if (!json_str(body, "privilege_key", pkey, sizeof(pkey)) || strcmp(pkey, key_hex)) {
        logmsg("login auth failed (bad token)");
        snprintf(resp, sizeof(resp),
                 "{\"version\":\"0.72.1\",\"run_id\":\"\",\"error\":\"token mismatch\"}");
        msg_write(raw, MT_LOGIN_RESP, resp);
        close(cfd);
        return;
    }

    gen_run_id(run_id, sizeof(run_id));
    snprintf(resp, sizeof(resp),
             "{\"version\":\"0.72.1\",\"run_id\":\"%s\",\"error\":\"\"}", run_id);
    if (msg_write(raw, MT_LOGIN_RESP, resp) < 0) {
        logmsg("write LoginResp failed");
        close(cfd);
        return;
    }

    c = alloc_control();
    if (!c) {
        logmsg("too many controls");
        close(cfd);
        return;
    }
    memset(c, 0, sizeof(*c));
    c->used = 1;
    c->fd = cfd;
    c->link = *raw;
    c->link.fd = cfd;
    c->link.v2 = 1;
    c->link.enc = 1;

    sha256_init(&hc);
    sha256_update(&hc, "frp wire v2 crypto transcript", 29);
    transcript_part(&hc, "client hello", (const unsigned char *)ch, (int)strlen(ch));
    transcript_part(&hc, "server hello", (const unsigned char *)sh, (int)strlen(sh));
    sha256_final(&hc, th);
    hkdf_sha256((const unsigned char *)token, (int)strlen(token), th, 32,
                (const unsigned char *)info_c2s, (int)strlen(info_c2s), c->link.c2s_key);
    hkdf_sha256((const unsigned char *)token, (int)strlen(token), th, 32,
                (const unsigned char *)info_s2c, (int)strlen(info_s2c), c->link.s2c_key);
    gcm_init(&c->link.rg, c->link.c2s_key);
    gcm_init(&c->link.wg, c->link.s2c_key);
    get_random(c->link.w_nonce, 12);
    memcpy(c->link.w_stream, c->link.w_nonce, 12);
    c->link.w_sent = 0;
    c->link.r_read = 0;
    c->link.blen = c->link.boff = 0;
    c->link.enc = 1;
    snprintf(c->run_id, sizeof(c->run_id), "%s", run_id);
    (void)err;
    (void)tmp;
    logmsg("client login ok, run_id=%s", c->run_id);
}

static void handle_work_handshake(int cfd, const unsigned char *payload, int n) {
    char body[MAX_BODY + 1], run_id[64], pkey[128], key_hex[33];
    long long ts = 0;
    uint16_t mt;
    Control *c;
    Pending *p;
    Link raw;
    char resp[512], pname[128], esc[256];

    if (n < 2) { close(cfd); return; }
    mt = (uint16_t)((payload[0] << 8) | payload[1]);
    if (mt != MT_NEW_WORK || n - 2 > MAX_BODY) {
        logmsg("work conn unexpected msg %u", (unsigned)mt);
        close(cfd);
        return;
    }
    memcpy(body, payload + 2, (size_t)(n - 2));
    body[n - 2] = 0;
    if (!json_str(body, "run_id", run_id, sizeof(run_id))) {
        logmsg("work conn no run_id");
        close(cfd);
        return;
    }
    if (json_ll(body, "timestamp", &ts)) {
        auth_key(token, (int64_t)ts, key_hex);
        if (!json_str(body, "privilege_key", pkey, sizeof(pkey)) || strcmp(pkey, key_hex)) {
            logmsg("work conn auth failed");
            close(cfd);
            return;
        }
    }
    c = find_control_by_runid(run_id);
    if (!c || !c->phead) {
        logmsg("work conn for unknown run_id or no pending external: %s", run_id);
        memset(&raw, 0, sizeof(raw));
        raw.fd = cfd; raw.v2 = 1; raw.enc = 0;
        snprintf(resp, sizeof(resp), "{\"error\":\"no pending work\"}");
        msg_write(&raw, MT_START_WORK, resp);
        close(cfd);
        return;
    }
    p = c->phead;
    c->phead = p->next;
    if (!c->phead) c->ptail = NULL;
    c->req_inflight = 0;

    memset(&raw, 0, sizeof(raw));
    raw.fd = cfd; raw.v2 = 1; raw.enc = 0;
    json_escape(p->proxy->name, esc, sizeof(esc));
    snprintf(resp, sizeof(resp), "{\"proxy_name\":\"%s\",\"error\":\"\"}", esc);
    if (msg_write(&raw, MT_START_WORK, resp) < 0) {
        logmsg("write StartWorkConn failed");
        close(p->fd);
        close(cfd);
        free(p);
        send_req_work(c);
        return;
    }
    logmsg("work conn ready for [%s]", p->proxy->name);
    if (add_relay(p->fd, cfd) < 0) {
        close(p->fd);
        close(cfd);
    }
    free(p);
    if (c->phead) send_req_work(c);
    (void)pname;
}

static void handle_new_conn(int cfd) {
    unsigned char magic[8];
    unsigned char payload[MAX_BODY + 4];
    Link raw;
    uint16_t ft;
    int n;

    set_blocking(cfd);
    set_timeout(cfd, 5);
    if (read_exact(cfd, magic, V2_MAGIC_LEN) < 0 || memcmp(magic, V2_MAGIC, V2_MAGIC_LEN)) {
        logmsg("new conn bad magic");
        close(cfd);
        return;
    }
    memset(&raw, 0, sizeof(raw));
    raw.fd = cfd; raw.v2 = 1; raw.enc = 0;
    if (frame_read(&raw, &ft, payload, sizeof(payload) - 1, &n) < 0) {
        logmsg("new conn frame read failed");
        close(cfd);
        return;
    }
    payload[n] = 0;
    if (ft == FCT_CH) {
        handle_control_handshake(cfd, &raw, (const char *)payload, n);
    } else if (ft == FRAME_MSG) {
        handle_work_handshake(cfd, payload, n);
    } else {
        logmsg("new conn unknown frame %u", (unsigned)ft);
        close(cfd);
    }
}

/* ---------- control messages ---------- */
static int create_proxy_listener(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in sa;
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)port);
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        logmsg("bind remote port %d failed: %s", port, sock_strerror());
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    set_nonblock(fd);
    return fd;
}

static void handle_new_proxy(Control *c, const char *body) {
    char name[64] = "", esc[192], resp[512];
    long long port_ll = 0;
    int port, i;
    Proxy *px;
    int fd;

    if (!json_str(body, "proxy_name", name, sizeof(name)) || !name[0] ||
        !json_ll(body, "remote_port", &port_ll) || port_ll < 1 || port_ll > 65535) {
        logmsg("invalid NewProxy message");
        msg_write(&c->link, MT_NEW_PROXY_RESP, "{\"error\":\"invalid proxy\"}");
        return;
    }
    port = (int)port_ll;
    for (i = 0; i < MAX_PROXIES; i++) {
        if (proxies[i].used &&
            (proxies[i].remote_port == port || !strcmp(proxies[i].name, name))) {
            json_escape(name, esc, sizeof(esc));
            snprintf(resp, sizeof(resp),
                     "{\"proxy_name\":\"%s\",\"remote_port\":%d,\"error\":\"proxy/port already exists\"}",
                     esc, port);
            msg_write(&c->link, MT_NEW_PROXY_RESP, resp);
            return;
        }
    }
    px = alloc_proxy();
    if (!px || c->nproxies >= MAX_PROXIES) {
        msg_write(&c->link, MT_NEW_PROXY_RESP,
                  "{\"error\":\"too many proxies\"}");
        return;
    }
    fd = create_proxy_listener(port);
    if (fd < 0) {
        json_escape(name, esc, sizeof(esc));
        snprintf(resp, sizeof(resp),
                 "{\"proxy_name\":\"%s\",\"remote_port\":%d,\"error\":\"bind failed\"}",
                 esc, port);
        msg_write(&c->link, MT_NEW_PROXY_RESP, resp);
        return;
    }
    memset(px, 0, sizeof(*px));
    px->used = 1;
    snprintf(px->name, sizeof(px->name), "%s", name);
    px->remote_port = port;
    px->listen_fd = fd;
    px->owner = c;
    c->proxies[c->nproxies++] = px;
    json_escape(name, esc, sizeof(esc));
    snprintf(resp, sizeof(resp),
             "{\"proxy_name\":\"%s\",\"remote_port\":%d,\"error\":\"\"}", esc, port);
    if (msg_write(&c->link, MT_NEW_PROXY_RESP, resp) < 0) {
        cleanup_control(c);
        return;
    }
    logmsg("proxy [%s] registered on remote port %d", px->name, port);
}

static void handle_control_readable(Control *c) {
    char body[MAX_BODY + 1];
    uint16_t mt;
    int n = msg_read(&c->link, &mt, body, sizeof(body) - 1);
    if (n < 0) {
        cleanup_control(c);
        return;
    }
    switch (mt) {
    case MT_NEW_PROXY:
        handle_new_proxy(c, body);
        break;
    case MT_PING: {
        long long ts = (long long)time(NULL);
        char key[33], reqts[256];
        json_ll(body, "timestamp", &ts);
        auth_key(token, ts, key);
        snprintf(reqts, sizeof(reqts), "{\"timestamp\":%lld,\"privilege_key\":\"%s\"}",
                 ts, key);
        if (msg_write(&c->link, MT_PONG, reqts) < 0) cleanup_control(c);
        break;
    }
    case MT_PONG:
        break;
    case MT_LOGIN:
        /* already logged in; ignore duplicate */
        break;
    default:
        logmsg("control unexpected msg %u", (unsigned)mt);
        break;
    }
}

/* ---------- relay loop helpers ---------- */
static int flush_buf(int fd, unsigned char *buf, int *off, int *len) {
    while (*len > *off) {
        ssize_t n = send(fd, buf + *off, (size_t)(*len - *off), MSG_NOSIGNAL);
        if (n > 0) *off += (int)n;
        else if (n < 0 && SOCK_EAGAIN()) return 0;
        else if (n < 0 && SOCK_EINTR()) continue;
        else return -1;
    }
    *off = *len = 0;
    return 0;
}

static int relay_finished(Relay *r) {
    return r->eof_a && r->eof_b && r->len_ab == 0 && r->len_ba == 0;
}

static void setup_accept(int lfd, int is_bind) {
    (void)is_bind;
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) break;
        {
            int one = 1;
            setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }
        handle_new_conn(cfd);
    }
}

static void accept_proxy_conn(Proxy *px) {
    for (;;) {
        int cfd = accept(px->listen_fd, NULL, NULL);
        if (cfd < 0) break;
        if (px->owner && px->owner->used) add_pending(px->owner, px, cfd);
        else close(cfd);
    }
}

static void parse_config(const char *path) {
    FILE *f = fopen(path, "r");
    char line[512];
    if (!f) return;
    while (fgets(line, sizeof(line), f)) {
        char *p = strchr(line, '=');
        if (!p || line[0] == '#') continue;
        *p++ = 0;
        trim(line);
        trim(p);
        if (!strcmp(line, "bind_port") || !strcmp(line, "server_port")) {
            int v = atoi(p);
            if (v > 0 && v < 65536) bind_port = v;
        } else if (!strcmp(line, "token")) {
            snprintf(token, sizeof(token), "%s", p);
        }
    }
    fclose(f);
}

int main(int argc, char **argv) {
    const char *conf = "/etc/frp/frps-mini.conf";
    int i;
    struct sockaddr_in sa;
    int one = 1;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-c") && i + 1 < argc) conf = argv[++i];
        else if (!strcmp(argv[i], "-p") && i + 1 < argc) bind_port = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-t") && i + 1 < argc)
            snprintf(token, sizeof(token), "%s", argv[++i]);
        else if (!strcmp(argv[i], "-h")) {
            fprintf(stderr, "usage: %s [-c /etc/frp/frps-mini.conf] [-p 7000] [-t token]\n",
                    argv[0]);
            return 0;
        }
    }
    parse_config(conf);
    if (bind_port < 1 || bind_port > 65535) bind_port = 7000;
    if (!token[0]) snprintf(token, sizeof(token), "112233");

#ifdef _WIN32
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            logmsg("WSAStartup failed");
            return 1;
        }
    }
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    bind_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (bind_fd < 0) { logmsg("socket failed: %s", sock_strerror()); return 1; }
    setsockopt(bind_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons((uint16_t)bind_port);
    if (bind(bind_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        logmsg("bind %d failed: %s", bind_port, sock_strerror());
        return 1;
    }
    if (listen(bind_fd, 64) < 0) {
        logmsg("listen failed: %s", sock_strerror());
        return 1;
    }
    set_nonblock(bind_fd);
    for (i = 0; i < MAX_CONTROLS; i++) controls[i].fd = -1;
    for (i = 0; i < MAX_PROXIES; i++) proxies[i].listen_fd = -1;
    for (i = 0; i < MAX_RELAYS; i++) relays[i].a = relays[i].b = -1;
    logmsg("mini-frps listening on 0.0.0.0:%d", bind_port);

    while (!g_stop) {
        fd_set rfds, wfds;
        int maxfd = bind_fd;
        int rv;
        FD_ZERO(&rfds);
        FD_ZERO(&wfds);
        FD_SET(bind_fd, &rfds);
        if (bind_fd > maxfd) maxfd = bind_fd;
        for (i = 0; i < MAX_PROXIES; i++) {
            if (proxies[i].used && proxies[i].listen_fd >= 0) {
                int fd = proxies[i].listen_fd;
                FD_SET(fd, &rfds);
                if (fd > maxfd) maxfd = fd;
            }
        }
        for (i = 0; i < MAX_CONTROLS; i++) {
            if (controls[i].used && controls[i].fd >= 0) {
                int fd = controls[i].fd;
                FD_SET(fd, &rfds);
                if (fd > maxfd) maxfd = fd;
            }
        }
        for (i = 0; i < MAX_RELAYS; i++) {
            Relay *r = &relays[i];
            if (!r->used) continue;
            if (!r->eof_a && r->len_ab < (int)sizeof(r->ab)) {
                FD_SET(r->a, &rfds);
                if (r->a > maxfd) maxfd = r->a;
            }
            if (!r->eof_b && r->len_ba < (int)sizeof(r->ba)) {
                FD_SET(r->b, &rfds);
                if (r->b > maxfd) maxfd = r->b;
            }
            if (r->len_ab > r->off_ab) {
                FD_SET(r->b, &wfds);
                if (r->b > maxfd) maxfd = r->b;
            }
            if (r->len_ba > r->off_ba) {
                FD_SET(r->a, &wfds);
                if (r->a > maxfd) maxfd = r->a;
            }
        }
        rv = select(maxfd + 1, &rfds, &wfds, NULL, NULL);
        if (rv < 0) {
            if (SOCK_EINTR()) continue;
            logmsg("select error: %s", sock_strerror());
            break;
        }
        if (FD_ISSET(bind_fd, &rfds)) setup_accept(bind_fd, 1);
        for (i = 0; i < MAX_PROXIES; i++) {
            if (proxies[i].used && proxies[i].listen_fd >= 0 &&
                FD_ISSET(proxies[i].listen_fd, &rfds))
                accept_proxy_conn(&proxies[i]);
        }
        for (i = 0; i < MAX_CONTROLS; i++) {
            if (controls[i].used && controls[i].fd >= 0 &&
                FD_ISSET(controls[i].fd, &rfds))
                handle_control_readable(&controls[i]);
        }
        for (i = 0; i < MAX_RELAYS; i++) {
            Relay *r = &relays[i];
            if (!r->used) continue;
            /* read from a */
            if (!r->eof_a && FD_ISSET(r->a, &rfds)) {
                ssize_t n = recv(r->a, r->ab + r->len_ab,
                                 (size_t)((int)sizeof(r->ab) - r->len_ab), 0);
                if (n > 0) r->len_ab += (int)n;
                else if (n == 0) r->eof_a = 1;
                else if (!SOCK_EAGAIN() && !SOCK_EINTR()) {
                    free_relay(r, "external read error");
                    continue;
                }
            }
            if (!r->eof_b && FD_ISSET(r->b, &rfds)) {
                ssize_t n = recv(r->b, r->ba + r->len_ba,
                                 (size_t)((int)sizeof(r->ba) - r->len_ba), 0);
                if (n > 0) r->len_ba += (int)n;
                else if (n == 0) r->eof_b = 1;
                else if (!SOCK_EAGAIN() && !SOCK_EINTR()) {
                    free_relay(r, "work read error");
                    continue;
                }
            }
            /* flush a->b */
            if (r->len_ab > r->off_ab) {
                if (flush_buf(r->b, r->ab, &r->off_ab, &r->len_ab) < 0) {
                    free_relay(r, "work write error");
                    continue;
                }
            }
            /* flush b->a */
            if (r->len_ba > r->off_ba) {
                if (flush_buf(r->a, r->ba, &r->off_ba, &r->len_ba) < 0) {
                    free_relay(r, "external write error");
                    continue;
                }
            }
            if (r->eof_a && r->len_ab == 0 && !r->shut_b) {
                shutdown(r->b, SHUT_WR);
                r->shut_b = 1;
            }
            if (r->eof_b && r->len_ba == 0 && !r->shut_a) {
                shutdown(r->a, SHUT_WR);
                r->shut_a = 1;
            }
            if (relay_finished(r)) {
                free_relay(r, "done");
                continue;
            }
        }
    }
    for (i = 0; i < MAX_CONTROLS; i++)
        if (controls[i].used) cleanup_control(&controls[i]);
    if (bind_fd >= 0) close(bind_fd);
    return 0;
}
