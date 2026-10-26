#include "probe.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"

void probe_cancel(Probe *p)
{
    nb_close(&p->conn);
    p->conn.state = NB_IDLE;
    p->state = PROBE_IDLE;
}

void probe_models_path(const LlmConfig *cfg, char *out, size_t n)
{
    static const char suffix[] = "/chat/completions";
    size_t len = strlen(cfg->path), sl = sizeof suffix - 1;
    if (cfg->provider == LLM_PROVIDER_OLLAMA) {
        snprintf(out, n, "/api/tags");
    } else if (len >= sl && strcmp(cfg->path + len - sl, suffix) == 0) {
        snprintf(out, n, "%.*s/models", (int)(len - sl), cfg->path);
    } else {
        snprintf(out, n, "/v1/models");
    }
}

static void begin(Probe *p)
{
    probe_cancel(p);
    p->ok = 0;
    p->nmodels = 0;
    p->message[0] = '\0';
    p->started_ms = nb_now_ms();
}

static void fail_now(Probe *p, const char *msg)
{
    snprintf(p->message, sizeof p->message, "%s", msg);
    p->ok = 0;
    p->state = PROBE_DONE;
}

void probe_start_models(Probe *p, const LlmConfig *cfg)
{
    char path[128], req[640], auth[200] = "";
    begin(p);
    p->bridge = 0;
    p->provider = cfg->provider;
    probe_models_path(cfg, path, sizeof path);
    if (llm_provider_is_openai(cfg->provider) && cfg->api_key[0])
        snprintf(auth, sizeof auth, "Authorization: Bearer %s\r\n", cfg->api_key);
    if (nb_open(&p->conn, cfg->host, cfg->port) < 0) {
        fail_now(p, p->conn.err);
        return;
    }
    snprintf(req, sizeof req, "GET %s HTTP/1.0\r\nHost: %s:%d\r\n%sConnection: close\r\n\r\n", path, cfg->host,
             cfg->port, auth);
    nb_send(&p->conn, req, strlen(req));
    p->state = PROBE_RUNNING;
}

void probe_start_bridge(Probe *p, const char *host, int port)
{
    static const char ping[] = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"workspace_status\"}\n";
    begin(p);
    p->bridge = 1;
    if (nb_open(&p->conn, host, port) < 0) {
        fail_now(p, p->conn.err);
        return;
    }
    nb_send(&p->conn, ping, sizeof ping - 1);
    p->state = PROBE_RUNNING;
}

/* Decodes a complete chunked body in place; returns its length. */
static size_t dechunk(char *body, size_t len)
{
    size_t in = 0, out = 0;
    while (in < len) {
        char *end;
        size_t sz = (size_t)strtoul(body + in, &end, 16);
        const char *crlf = (const char *)memchr(end, '\n', len - (size_t)(end - body));
        if (!crlf || sz == 0) break;
        in = (size_t)(crlf - body) + 1;
        if (in + sz > len) sz = len - in;
        memmove(body + out, body + in, sz);
        out += sz;
        in += sz + 2; /* chunk's trailing CRLF */
    }
    body[out] = '\0';
    return out;
}

static const char *json_error_text(const cJSON *o)
{
    const cJSON *e = cJSON_GetObjectItemCaseSensitive(o, "error");
    if (cJSON_IsString(e) && e->valuestring) return e->valuestring;
    if (cJSON_IsObject(e)) {
        const cJSON *m = cJSON_GetObjectItemCaseSensitive(e, "message");
        if (cJSON_IsString(m) && m->valuestring) return m->valuestring;
    }
    return NULL;
}

static void finish_models(Probe *p, const char *data, size_t n)
{
    char *copy = (char *)malloc(n + 1), *body;
    int status = 0, chunked = 0;
    const char *name = llm_provider_name(p->provider);
    cJSON *o;
    const cJSON *list, *m;
    if (!copy) return fail_now(p, "out of memory");
    memcpy(copy, data, n);
    copy[n] = '\0';
    body = strstr(copy, "\r\n\r\n");
    if (!body) {
        free(copy);
        return fail_now(p, "no valid HTTP response (is this really a model server?)");
    }
    *body = '\0';
    body += 4;
    {
        const char *sp = strchr(copy, ' ');
        status = sp ? atoi(sp + 1) : 0;
        for (char *c = copy; *c; c++) *c = (char)((*c >= 'A' && *c <= 'Z') ? *c + 32 : *c);
        chunked = strstr(copy, "transfer-encoding: chunked") != NULL;
    }
    if (chunked) dechunk(body, strlen(body));
    o = cJSON_Parse(body);
    if (status != 200) {
        const char *msg = json_error_text(o);
        char buf[sizeof p->message];
        if (msg) snprintf(buf, sizeof buf, "%s answered HTTP %d: %s", name, status, msg);
        else snprintf(buf, sizeof buf, "%s answered HTTP %d", name, status);
        cJSON_Delete(o);
        free(copy);
        return fail_now(p, buf);
    }
    list = cJSON_GetObjectItemCaseSensitive(o, p->provider == LLM_PROVIDER_OLLAMA ? "models" : "data");
    if (!cJSON_IsArray(list)) {
        cJSON_Delete(o);
        free(copy);
        return fail_now(p, "connected, but the reply is not a model list");
    }
    cJSON_ArrayForEach(m, list)
    {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(m, p->provider == LLM_PROVIDER_OLLAMA ? "name" : "id");
        if (cJSON_IsString(id) && id->valuestring && strlen(id->valuestring) < sizeof p->models[0] &&
            p->nmodels < PROBE_MODELS_MAX)
            snprintf(p->models[p->nmodels++], sizeof p->models[0], "%s", id->valuestring);
    }
    cJSON_Delete(o);
    free(copy);
    p->ok = 1;
    snprintf(p->message, sizeof p->message, "Connected to %s: %d model%s available.", name, p->nmodels,
             p->nmodels == 1 ? "" : "s");
    p->state = PROBE_DONE;
}

static void finish_bridge(Probe *p)
{
    char *line = nb_take_line(&p->conn, NULL);
    cJSON *o;
    const cJSON *res, *root, *state;
    if (!line) return fail_now(p, "the bridge closed the connection without answering");
    o = cJSON_Parse(line);
    free(line);
    res = cJSON_GetObjectItemCaseSensitive(o, "result");
    if (!cJSON_IsObject(res)) {
        const cJSON *e = cJSON_GetObjectItemCaseSensitive(o, "error");
        const cJSON *m = cJSON_GetObjectItemCaseSensitive(e, "message");
        char buf[sizeof p->message];
        snprintf(buf, sizeof buf, "bridge replied with an error: %s",
                 cJSON_IsString(m) && m->valuestring ? m->valuestring : "not a Jix bridge?");
        cJSON_Delete(o);
        return fail_now(p, buf);
    }
    root = cJSON_GetObjectItemCaseSensitive(res, "root");
    state = cJSON_GetObjectItemCaseSensitive(res, "state");
    p->ok = 1;
    snprintf(p->message, sizeof p->message, "Bridge reachable (%s%s%s).",
             cJSON_IsString(state) && state->valuestring ? state->valuestring : "ok",
             cJSON_IsString(root) && root->valuestring ? ", workspace " : ", no workspace open",
             cJSON_IsString(root) && root->valuestring ? root->valuestring : "");
    cJSON_Delete(o);
    p->state = PROBE_DONE;
}

int probe_poll(Probe *p)
{
    size_t n;
    const char *d;
    if (p->state == PROBE_DONE) { /* failed before it started: report that once */
        if (p->reported) return 0;
        p->reported = 1;
        return 1;
    }
    if (p->state != PROBE_RUNNING) return 0;
    nb_pump(&p->conn);
    d = nb_rx_data(&p->conn, &n);
    if (p->conn.state == NB_ERROR && n == 0) {
        char buf[sizeof p->message];
        snprintf(buf, sizeof buf, "cannot connect: %s", p->conn.err);
        fail_now(p, buf);
    } else if (p->bridge) {
        if (memchr(d, '\n', n)) finish_bridge(p);
        else if (p->conn.state == NB_CLOSED || p->conn.state == NB_ERROR) fail_now(p, "the bridge closed the connection");
    } else if (p->conn.state == NB_CLOSED || p->conn.state == NB_ERROR) {
        if (n == 0) fail_now(p, "the server closed the connection without answering");
        else finish_models(p, d, n);
    }
    if (p->state == PROBE_RUNNING && nb_now_ms() - p->started_ms > PROBE_TIMEOUT_MS) fail_now(p, "timed out");
    if (p->state != PROBE_DONE) return 0;
    nb_close(&p->conn);
    p->conn.state = NB_IDLE;
    p->reported = 1;
    return 1;
}
