#include "netio.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET sock_t;
#define BAD_SOCK INVALID_SOCKET
#define sock_errno() WSAGetLastError()
#define E_WOULDBLOCK WSAEWOULDBLOCK
#define E_INPROGRESS WSAEWOULDBLOCK
#define E_INTR WSAEINTR
#define close_sock closesocket
#define SEND_FLAGS 0
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int sock_t;
#define BAD_SOCK (-1)
#define sock_errno() errno
#define E_WOULDBLOCK EWOULDBLOCK
#define E_INPROGRESS EINPROGRESS
#define E_INTR EINTR
#define close_sock close
#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif
#endif

#define RECV_BUDGET (256u * 1024u) /* bytes per pump: bounds per-frame latency */
#define RECV_CHUNK 16384u

int nb_net_init(void)
{
#ifdef _WIN32
    WSADATA d;
    return WSAStartup(MAKEWORD(2, 2), &d) == 0 ? 0 : -1;
#else
    signal(SIGPIPE, SIG_IGN);
    return 0;
#endif
}

void nb_net_shutdown(void)
{
#ifdef _WIN32
    WSACleanup();
#endif
}

uint64_t nb_now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000);
#endif
}

static void fail(NbConn *c, const char *what, int code)
{
    snprintf(c->err, sizeof c->err, "%s (error %d)", what, code);
    if (c->fd != (intptr_t)BAD_SOCK) {
        close_sock((sock_t)c->fd);
        c->fd = (intptr_t)BAD_SOCK;
    }
    c->state = NB_ERROR;
}

static int set_nonblocking(sock_t s)
{
#ifdef _WIN32
    u_long on = 1;
    return ioctlsocket(s, FIONBIO, &on) == 0 ? 0 : -1;
#else
    int fl = fcntl(s, F_GETFL, 0);
    return (fl < 0 || fcntl(s, F_SETFL, fl | O_NONBLOCK) < 0) ? -1 : 0;
#endif
}

void nb_close(NbConn *c)
{
    if (c->fd != (intptr_t)BAD_SOCK && c->fd != 0) close_sock((sock_t)c->fd);
    free(c->out);
    free(c->in);
    c->fd = (intptr_t)BAD_SOCK;
    c->out = c->in = NULL;
    c->out_len = c->out_off = c->out_cap = 0;
    c->in_len = c->in_off = c->in_cap = 0;
    if (c->state == NB_OPEN || c->state == NB_CONNECTING) c->state = NB_CLOSED;
}

int nb_host_is_loopback(const char *host)
{
    struct in_addr a;
    if (!host) return 0;
    if (strcmp(host, "localhost") == 0) return 1;
    return inet_pton(AF_INET, host, &a) == 1 && (ntohl(a.s_addr) >> 24) == 127;
}

int nb_open(NbConn *c, const char *host, int port)
{
    struct sockaddr_in sa;
    sock_t s;
    int rc;

    memset(c, 0, sizeof *c);
    c->fd = (intptr_t)BAD_SOCK;

    if (port < 1 || port > 65535) {
        snprintf(c->err, sizeof c->err, "bad port %d", port);
        c->state = NB_ERROR;
        return -1;
    }
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((unsigned short)port);
    if (strcmp(host, "localhost") == 0) host = "127.0.0.1";
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1 || (ntohl(sa.sin_addr.s_addr) >> 24) != 127) {
        snprintf(c->err, sizeof c->err, "refusing non-loopback host '%s'", host);
        c->state = NB_ERROR;
        return -1;
    }
    s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == BAD_SOCK) {
        fail(c, "socket() failed", sock_errno());
        return -1;
    }
    c->fd = (intptr_t)s;
    if (set_nonblocking(s) < 0) {
        fail(c, "cannot set non-blocking", sock_errno());
        return -1;
    }
    {
        int one = 1;
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    }
    rc = connect(s, (struct sockaddr *)&sa, sizeof sa);
    if (rc == 0) {
        c->state = NB_OPEN;
    } else if (sock_errno() == E_INPROGRESS || sock_errno() == E_WOULDBLOCK) {
        c->state = NB_CONNECTING;
    } else {
        fail(c, "connect() failed", sock_errno());
        return -1;
    }
    return 0;
}

static int buf_reserve(char **buf, size_t *cap, size_t need)
{
    char *p;
    size_t n;
    if (need <= *cap) return 0;
    if (need > NB_MAX_BUF) return -1;
    n = *cap ? *cap : 4096;
    while (n < need) n *= 2;
    p = (char *)realloc(*buf, n);
    if (!p) return -1;
    *buf = p;
    *cap = n;
    return 0;
}

int nb_send(NbConn *c, const void *data, size_t n)
{
    if (c->out_off == c->out_len) c->out_off = c->out_len = 0;
    if (buf_reserve(&c->out, &c->out_cap, c->out_len + n) < 0) return -1;
    memcpy(c->out + c->out_len, data, n);
    c->out_len += n;
    return 0;
}

static void poll_connect(NbConn *c)
{
    fd_set wr, ex;
    struct timeval tv = {0, 0};
    int rc, soerr = 0;
#ifdef _WIN32
    int len = sizeof soerr;
#else
    socklen_t len = sizeof soerr;
#endif
    sock_t s = (sock_t)c->fd;

    FD_ZERO(&wr);
    FD_ZERO(&ex);
    FD_SET(s, &wr);
    FD_SET(s, &ex); /* Winsock reports connect failure via the except set */
    rc = select((int)s + 1, NULL, &wr, &ex, &tv);
    if (rc < 0) {
        if (sock_errno() != E_INTR) fail(c, "select() failed", sock_errno());
        return;
    }
    if (rc == 0) return; /* still connecting */
    getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &len);
    if (soerr != 0 || FD_ISSET(s, &ex))
        fail(c, "connection refused (is the service running?)", soerr);
    else
        c->state = NB_OPEN;
}

static void flush_out(NbConn *c)
{
    while (c->out_off < c->out_len) {
        int n = (int)send((sock_t)c->fd, c->out + c->out_off, (int)(c->out_len - c->out_off), SEND_FLAGS);
        if (n > 0) {
            c->out_off += (size_t)n;
            continue;
        }
        if (n < 0 && sock_errno() == E_INTR) continue;
        if (n < 0 && sock_errno() == E_WOULDBLOCK) return;
        fail(c, "send failed", sock_errno());
        return;
    }
    c->out_off = c->out_len = 0;
}

static void drain_in(NbConn *c)
{
    size_t budget = RECV_BUDGET;
    while (budget > 0 && c->state == NB_OPEN) {
        int n;
        if (c->in_off == c->in_len) c->in_off = c->in_len = 0;
        else if (c->in_off > c->in_cap / 2) {
            memmove(c->in, c->in + c->in_off, c->in_len - c->in_off);
            c->in_len -= c->in_off;
            c->in_off = 0;
        }
        if (buf_reserve(&c->in, &c->in_cap, c->in_len + RECV_CHUNK + 1) < 0) {
            fail(c, "receive buffer limit exceeded", 0);
            return;
        }
        n = (int)recv((sock_t)c->fd, c->in + c->in_len, RECV_CHUNK, 0);
        if (n > 0) {
            c->in_len += (size_t)n;
            c->in[c->in_len] = '\0';
            budget = budget > (size_t)n ? budget - (size_t)n : 0;
            continue;
        }
        if (n == 0) { /* orderly shutdown by peer; buffered data stays readable */
            close_sock((sock_t)c->fd);
            c->fd = (intptr_t)BAD_SOCK;
            c->state = NB_CLOSED;
            return;
        }
        if (sock_errno() == E_INTR) continue;
        if (sock_errno() == E_WOULDBLOCK) return;
        fail(c, "connection lost", sock_errno());
        return;
    }
}

void nb_pump(NbConn *c)
{
    if (c->state == NB_CONNECTING) poll_connect(c);
    if (c->state == NB_OPEN) flush_out(c);
    if (c->state == NB_OPEN) drain_in(c);
}

const char *nb_rx_data(NbConn *c, size_t *len)
{
    *len = c->in_len - c->in_off;
    return c->in ? c->in + c->in_off : "";
}

void nb_rx_consume(NbConn *c, size_t n)
{
    c->in_off += n;
    if (c->in_off > c->in_len) c->in_off = c->in_len;
}

char *nb_take_line(NbConn *c, size_t *len)
{
    size_t avail;
    const char *d = nb_rx_data(c, &avail);
    const char *nl = avail ? (const char *)memchr(d, '\n', avail) : NULL;
    size_t n;
    char *line;
    if (!nl) return NULL;
    n = (size_t)(nl - d);
    line = (char *)malloc(n + 1);
    if (!line) return NULL;
    memcpy(line, d, n);
    if (n && line[n - 1] == '\r') n--;
    line[n] = '\0';
    nb_rx_consume(c, (size_t)(nl - d) + 1);
    if (len) *len = n;
    return line;
}
