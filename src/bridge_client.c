#include "bridge_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bridge_init(BridgeClient *b, const char *host, int port)
{
    memset(b, 0, sizeof *b);
    snprintf(b->host, sizeof b->host, "%s", host);
    b->port = port;
    b->next_id = 1;
    b->conn.fd = -1;
}

void bridge_shutdown(BridgeClient *b)
{
    nb_close(&b->conn);
    b->n_pending = 0;
}

int bridge_is_connected(const BridgeClient *b)
{
    return b->conn.state == NB_OPEN;
}

int bridge_request(BridgeClient *b, BrKind kind, const char *method, cJSON *params, const char *tag)
{
    BrPending *p;
    char *line;
    int id;
    if (b->conn.state != NB_OPEN || b->n_pending >= BR_MAX_PENDING) {
        cJSON_Delete(params);
        return -1;
    }
    id = b->next_id++;
    line = jr_make_request(id, method, params);
    if (!line) return -1;
    if (nb_send(&b->conn, line, strlen(line)) < 0) {
        free(line);
        return -1;
    }
    free(line);
    p = &b->pending[b->n_pending++];
    p->id = id;
    p->kind = kind;
    p->sent_ms = nb_now_ms();
    b->last_sent_ms = p->sent_ms;
    snprintf(p->tag, sizeof p->tag, "%s", tag ? tag : "");
    return id;
}

static int take_pending(BridgeClient *b, int id, BrPending *out)
{
    int i;
    for (i = 0; i < b->n_pending; i++) {
        if (b->pending[i].id == id) {
            *out = b->pending[i];
            b->pending[i] = b->pending[--b->n_pending];
            return 1;
        }
    }
    return 0;
}

static void synth_error(BrEvent *ev, const BrPending *p, const char *msg)
{
    ev->type = BR_EV_RESPONSE;
    ev->id = p->id;
    ev->kind = p->kind;
    snprintf(ev->tag, sizeof ev->tag, "%s", p->tag);
    snprintf(ev->msg, sizeof ev->msg, "%s", msg);
    ev->resp.is_error = 1;
    ev->resp.code = -1;
    ev->resp.message = ev->msg;
}

int bridge_poll(BridgeClient *b, BrEvent *ev)
{
    uint64_t now = nb_now_ms();
    char *line;
    memset(ev, 0, sizeof *ev);

    if (b->conn.state == NB_IDLE || b->conn.state == NB_CLOSED || b->conn.state == NB_ERROR) {
        /* (Re)connect on a timer; surface the loss once. */
        if (b->announced_open) {
            b->announced_open = 0;
            ev->type = BR_EV_DISCONNECTED;
            snprintf(ev->msg, sizeof ev->msg, "%s",
                     b->conn.err[0] ? b->conn.err : "bridge closed the connection");
            b->n_pending = 0;
            nb_close(&b->conn);
            b->next_try_ms = now + BR_RECONNECT_MS;
            return 1;
        }
        if (now >= b->next_try_ms) {
            if (b->conn.err[0]) snprintf(b->last_err, sizeof b->last_err, "%s", b->conn.err);
            nb_close(&b->conn);
            nb_open(&b->conn, b->host, b->port);
            b->next_try_ms = now + BR_RECONNECT_MS;
        }
        return 0;
    }

    nb_pump(&b->conn);

    if (b->conn.state == NB_OPEN && !b->announced_open) {
        b->announced_open = 1;
        b->last_sent_ms = now;
        ev->type = BR_EV_CONNECTED;
        return 1;
    }

    /* Drain complete lines even if the peer has just closed. */
    while ((line = nb_take_line(&b->conn, NULL)) != NULL) {
        JrResponse r;
        BrPending p;
        if (jr_parse_response(line, &r) == 0 && take_pending(b, r.id, &p)) {
            free(line);
            ev->type = BR_EV_RESPONSE;
            ev->id = p.id;
            ev->kind = p.kind;
            snprintf(ev->tag, sizeof ev->tag, "%s", p.tag);
            ev->resp = r;
            return 1;
        }
        if (r.root) jr_free(&r); /* unsolicited / malformed: ignore */
        free(line);
    }

    /* Expire requests the bridge never answered. */
    {
        int i;
        for (i = 0; i < b->n_pending; i++) {
            if (now - b->pending[i].sent_ms > BR_REQUEST_TIMEOUT_MS) {
                BrPending p = b->pending[i];
                b->pending[i] = b->pending[--b->n_pending];
                synth_error(ev, &p, "request timed out");
                return 1;
            }
        }
    }
    return 0;
}

void bridge_event_free(BrEvent *ev)
{
    jr_free(&ev->resp);
}

int bridge_keepalive(BridgeClient *b, unsigned interval_ms)
{
    uint64_t now = nb_now_ms();
    if (b->conn.state != NB_OPEN || !b->announced_open) return 0;
    if (b->last_sent_ms == 0) b->last_sent_ms = now; /* first call on this connection: the clock starts now */
    if (now - b->last_sent_ms < interval_ms) return 0;
    return bridge_request(b, BR_REQ_PING, "ping", NULL, "") >= 0;
}
