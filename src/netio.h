/* netio: tiny non-blocking, loopback-only TCP connection.
 *
 * Nothing here ever blocks. The owner calls nb_pump() once per UI frame; it
 * advances the connect, flushes queued output and drains available input using
 * select() with a zero timeout. Winsock on Windows, BSD sockets elsewhere
 * (the latter only so the protocol layers can be unit-tested on Linux CI).
 */
#ifndef NETIO_H
#define NETIO_H

#include <stddef.h>
#include <stdint.h>

typedef enum { NB_IDLE = 0, NB_CONNECTING, NB_OPEN, NB_CLOSED, NB_ERROR } NbState;

typedef struct {
    intptr_t fd;
    NbState state;
    char *out;
    size_t out_len, out_off, out_cap;
    char *in;
    size_t in_len, in_off, in_cap;
    char err[160];
} NbConn;

int nb_net_init(void);
void nb_net_shutdown(void);
uint64_t nb_now_ms(void); /* monotonic */

/* Starts a non-blocking connect. Only loopback IPv4 ("127.x.x.x"/"localhost")
 * is accepted: decompiled code and prompts must never leave the machine. */
int nb_open(NbConn *c, const char *host, int port);
int nb_host_is_loopback(const char *host); /* "localhost" or a 127.x.x.x literal */
void nb_close(NbConn *c); /* idempotent; keeps err text, resets buffers */

int nb_send(NbConn *c, const void *data, size_t n); /* queue; 0 ok, -1 overflow */
void nb_pump(NbConn *c);                            /* progress I/O, never blocks */

/* Received bytes: pointer is valid until the next nb_pump/nb_rx_consume. The
 * buffer is always NUL-terminated at data[len]. */
const char *nb_rx_data(NbConn *c, size_t *len);
void nb_rx_consume(NbConn *c, size_t n);
/* Pops one '\n'-terminated line (CR stripped) as a malloc'd string, or NULL. */
char *nb_take_line(NbConn *c, size_t *len);

#define NB_MAX_BUF ((size_t)64 << 20)

#endif
