#include "llm.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EVQ_MAX 64
#define EVQ_HEADROOM 24 /* one stream line yields <=10 events (8 tool calls + text), finish_ok <=10 more */
#define MAX_HEADER_BYTES 65536u

typedef enum { S_IDLE, S_HEADERS, S_BODY, S_FINISHED } State;
typedef enum { CH_NONE, CH_SIZE, CH_DATA, CH_CRLF, CH_END } ChunkState;

struct LlmClient {
    LlmConfig cfg;
    NbConn conn;
    State state;
    int status;
    ChunkState chunk;
    size_t chunk_left;
    char *body;
    size_t body_len, body_cap, body_off;
    char *full_text; /* accumulated assistant content, for the plain-text fallback */
    size_t full_len, full_cap;
    const McpTool *tool;
    struct {           /* OpenAI streams each tool call as fragments: id + name + argument text pieces */
        char id[64];
        char name[64];
        char *args;
        size_t len, cap;
        int used;
    } tc[LLM_MAX_CALLS];
    int tc_any;        /* some tool-call fragment arrived */
    int call_seq;      /* numbers synthesised call ids within a run */
    int tool_call_seen;
    int done_seen;
    int truncated; /* finish_reason / done_reason was "length" */
    uint64_t last_activity_ms;
    LlmEvent q[EVQ_MAX];
    int q_head, q_len;
    char err[256];
};

const char *llm_provider_name(LlmProvider p)
{
    switch (p) {
    case LLM_PROVIDER_LMSTUDIO: return "LM Studio";
    case LLM_PROVIDER_CUSTOM: return "Custom server";
    case LLM_PROVIDER_BUILTIN: return "Built-in model";
    default: return "Ollama";
    }
}

int llm_provider_is_openai(LlmProvider p) { return p != LLM_PROVIDER_OLLAMA; }

int llm_provider_default_port(LlmProvider p)
{
    return p == LLM_PROVIDER_OLLAMA ? 11434 : p == LLM_PROVIDER_BUILTIN ? 8088 : 1234;
}

const char *llm_provider_default_path(LlmProvider p)
{
    return p == LLM_PROVIDER_OLLAMA ? "/api/chat" : "/v1/chat/completions";
}

void llm_config_set_provider(LlmConfig *c, LlmProvider p)
{
    if (c->port == llm_provider_default_port(c->provider)) c->port = llm_provider_default_port(p);
    if (!c->path[0] || strcmp(c->path, llm_provider_default_path(c->provider)) == 0)
        snprintf(c->path, sizeof c->path, "%s", llm_provider_default_path(p));
    c->provider = p;
}

void llm_config_defaults(LlmConfig *c)
{
    memset(c, 0, sizeof *c);
    c->provider = LLM_PROVIDER_OLLAMA;
    snprintf(c->host, sizeof c->host, "127.0.0.1");
    c->port = 11434;
    snprintf(c->path, sizeof c->path, "%s", llm_provider_default_path(LLM_PROVIDER_OLLAMA));
    snprintf(c->model, sizeof c->model, "qwen3:8b");
    c->num_ctx = 8192;
    c->max_tokens = 3072;
    c->temperature = 0.2;
    c->think = -1;
    c->stall_timeout_ms = 300000;
}

LlmClient *llm_create(const LlmConfig *cfg)
{
    LlmClient *c = (LlmClient *)calloc(1, sizeof *c);
    if (!c) return NULL;
    c->cfg = *cfg;
    c->conn.fd = -1;
    return c;
}

LlmConfig *llm_config(LlmClient *c) { return &c->cfg; }
int llm_busy(const LlmClient *c) { return c->state != S_IDLE || c->q_len > 0; }
const char *llm_last_error(const LlmClient *c) { return c->err; }

void llm_event_free(LlmEvent *ev)
{
    free(ev->text);
    cJSON_Delete(ev->args);
    memset(ev, 0, sizeof *ev);
}

static void reset_run(LlmClient *c)
{
    nb_close(&c->conn);
    c->conn.state = NB_IDLE;
    free(c->body);
    free(c->full_text);
    {
        int i;
        for (i = 0; i < LLM_MAX_CALLS; i++) {
            free(c->tc[i].args);
            memset(&c->tc[i], 0, sizeof c->tc[i]);
        }
    }
    c->body = c->full_text = NULL;
    c->body_len = c->body_cap = c->body_off = 0;
    c->full_len = c->full_cap = 0;
    c->tc_any = 0;
    c->call_seq = 0;
    c->state = S_IDLE;
    c->status = 0;
    c->chunk = CH_NONE;
    c->chunk_left = 0;
    c->tool_call_seen = c->done_seen = c->truncated = 0;
}

static void q_clear(LlmClient *c)
{
    while (c->q_len > 0) {
        llm_event_free(&c->q[c->q_head]);
        c->q_head = (c->q_head + 1) % EVQ_MAX;
        c->q_len--;
    }
}

void llm_destroy(LlmClient *c)
{
    if (!c) return;
    reset_run(c);
    q_clear(c);
    free(c);
}

void llm_cancel(LlmClient *c)
{
    reset_run(c);
    q_clear(c);
}

static LlmEvent *q_push(LlmClient *c, LlmEventType type)
{
    LlmEvent *e;
    if (c->q_len >= EVQ_MAX) return NULL;
    e = &c->q[(c->q_head + c->q_len) % EVQ_MAX];
    memset(e, 0, sizeof *e);
    e->type = type;
    c->q_len++;
    return e;
}

static char *dup_n(const char *s, size_t n)
{
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static void push_error(LlmClient *c, const char *msg)
{
    LlmEvent *e = q_push(c, LLM_EV_ERROR);
    if (e) e->text = dup_n(msg, strlen(msg));
    snprintf(c->err, sizeof c->err, "%s", msg);
    reset_run(c);
}

static int append(char **buf, size_t *len, size_t *cap, const char *d, size_t n)
{
    if (*len + n + 1 > *cap) {
        size_t nc = *cap ? *cap : 4096;
        char *p;
        while (nc < *len + n + 1) nc *= 2;
        if (nc > NB_MAX_BUF) return -1;
        p = (char *)realloc(*buf, nc);
        if (!p) return -1;
        *buf = p;
        *cap = nc;
    }
    memcpy(*buf + *len, d, n);
    *len += n;
    (*buf)[*len] = '\0';
    return 0;
}

/* ---- request ------------------------------------------------------------ */

static int start_request(LlmClient *c, cJSON *messages, const McpTool *tool, cJSON *tools_json)
{
    cJSON *req, *opts, *tools;
    char *json, *http;
    char auth[200] = "";
    size_t jl, hl;
    int openai = llm_provider_is_openai(c->cfg.provider);

    if (llm_busy(c)) {
        cJSON_Delete(messages);
        cJSON_Delete(tools_json);
        snprintf(c->err, sizeof c->err, "a request is already running");
        return -1;
    }
    reset_run(c);
    c->err[0] = '\0';
    c->tool = tool;

    req = cJSON_CreateObject();
    cJSON_AddStringToObject(req, "model", c->cfg.model);
    cJSON_AddItemToObject(req, "messages", messages);
    cJSON_AddBoolToObject(req, "stream", 1);
    if (openai) {
        cJSON_AddNumberToObject(req, "temperature", c->cfg.temperature);
        if (c->cfg.provider == LLM_PROVIDER_BUILTIN && c->cfg.think >= 0) { /* llama-server: Qwen3 and friends switch reasoning in the chat template */
            cJSON *kw = cJSON_AddObjectToObject(req, "chat_template_kwargs");
            cJSON_AddBoolToObject(kw, "enable_thinking", c->cfg.think);
        }
    } else {
        if (c->cfg.think >= 0) cJSON_AddBoolToObject(req, "think", c->cfg.think);
        opts = cJSON_AddObjectToObject(req, "options");
        cJSON_AddNumberToObject(opts, "temperature", c->cfg.temperature);
        cJSON_AddNumberToObject(opts, "num_ctx", c->cfg.num_ctx);
    }
    {
        /* an agent turn is a short step; the Refactor / Overflow runs write whole functions, so they get more room */
        int limit = c->cfg.max_tokens;
        if (limit > 0 && !tools_json) limit = limit * 3 > 8192 ? limit * 3 : 8192;
        if (limit > 0) {
            if (openai) cJSON_AddNumberToObject(req, "max_tokens", limit);
            else cJSON_AddNumberToObject(cJSON_GetObjectItemCaseSensitive(req, "options"), "num_predict", limit);
        }
    }
    if (tools_json) {
        cJSON_AddItemToObject(req, "tools", tools_json);
    } else if (tool) {
        tools = cJSON_AddArrayToObject(req, "tools");
        cJSON_AddItemToArray(tools, mcp_to_ollama_tool(tool));
    }
    json = cJSON_PrintUnformatted(req);
    cJSON_Delete(req);
    if (!json) {
        snprintf(c->err, sizeof c->err, "out of memory building request");
        return -1;
    }
    jl = strlen(json);
    if (openai && c->cfg.api_key[0]) snprintf(auth, sizeof auth, "Authorization: Bearer %s\r\n", c->cfg.api_key);
    http = (char *)malloc(jl + 640);
    if (!http) {
        free(json);
        snprintf(c->err, sizeof c->err, "out of memory");
        return -1;
    }
    hl = (size_t)snprintf(http, 640,
                          "POST %s HTTP/1.0\r\nHost: %s:%d\r\n"
                          "Content-Type: application/json\r\n%sContent-Length: %zu\r\n"
                          "Connection: close\r\n\r\n",
                          c->cfg.path[0] ? c->cfg.path : llm_provider_default_path(c->cfg.provider), c->cfg.host,
                          c->cfg.port, auth, jl);
    if (hl >= 640) { /* path/key too long for the header buffer */
        free(http);
        free(json);
        snprintf(c->err, sizeof c->err, "request path or API key too long");
        return -1;
    }
    memcpy(http + hl, json, jl);
    free(json);

    if (nb_open(&c->conn, c->cfg.host, c->cfg.port) < 0) {
        snprintf(c->err, sizeof c->err, "%s", c->conn.err);
        free(http);
        c->conn.state = NB_IDLE;
        return -1;
    }
    if (nb_send(&c->conn, http, hl + jl) < 0) {
        snprintf(c->err, sizeof c->err, "request too large");
        free(http);
        reset_run(c);
        return -1;
    }
    free(http);
    c->state = S_HEADERS;
    c->last_activity_ms = nb_now_ms();
    return 0;
}

int llm_start(LlmClient *c, cJSON *messages, const McpTool *tool)
{
    return start_request(c, messages, tool, NULL);
}

int llm_start_tools(LlmClient *c, cJSON *messages, cJSON *tools)
{
    return start_request(c, messages, NULL, tools);
}

cJSON *llm_assistant_calls_message(LlmProvider p, const char *content, const LlmCall *calls, int n)
{
    cJSON *msg = cJSON_CreateObject(), *arr = cJSON_AddArrayToObject(msg, "tool_calls");
    int i;
    cJSON_AddStringToObject(msg, "role", "assistant");
    cJSON_AddStringToObject(msg, "content", content ? content : "");
    for (i = 0; i < n; i++) {
        cJSON *call = cJSON_CreateObject(), *fn = cJSON_AddObjectToObject(call, "function");
        cJSON_AddStringToObject(fn, "name", calls[i].name);
        if (llm_provider_is_openai(p)) { /* OpenAI: id + type, arguments as a JSON *string* */
            char *txt = cJSON_PrintUnformatted(calls[i].args ? calls[i].args : cJSON_CreateObject());
            cJSON_AddStringToObject(call, "id", calls[i].id);
            cJSON_AddStringToObject(call, "type", "function");
            cJSON_AddStringToObject(fn, "arguments", txt ? txt : "{}");
            free(txt);
        } else { /* Ollama: arguments as an object */
            cJSON_AddItemToObject(fn, "arguments", calls[i].args ? cJSON_Duplicate(calls[i].args, 1) : cJSON_CreateObject());
        }
        cJSON_AddItemToArray(arr, call);
    }
    return msg;
}

cJSON *llm_tool_result_message(LlmProvider p, const char *call_id, const char *name, const char *content)
{
    cJSON *msg = cJSON_CreateObject();
    cJSON_AddStringToObject(msg, "role", "tool");
    if (llm_provider_is_openai(p)) cJSON_AddStringToObject(msg, "tool_call_id", call_id);
    else cJSON_AddStringToObject(msg, "tool_name", name);
    cJSON_AddStringToObject(msg, "content", content ? content : "");
    return msg;
}

/* ---- response parsing --------------------------------------------------- */

static int ci_contains(const char *hay, size_t n, const char *needle)
{
    size_t m = strlen(needle), i, j;
    if (m > n) return 0;
    for (i = 0; i + m <= n; i++) {
        for (j = 0; j < m && tolower((unsigned char)hay[i + j]) == needle[j]; j++) {}
        if (j == m) return 1;
    }
    return 0;
}

static const char *find_str(const char *d, size_t n, const char *needle)
{
    size_t m = strlen(needle), i;
    for (i = 0; i + m <= n; i++)
        if (memcmp(d + i, needle, m) == 0) return d + i;
    return NULL;
}

/* Returns 1 when headers were consumed, 0 if more data is needed, -1 on error. */
static int parse_headers(LlmClient *c)
{
    size_t n;
    const char *d = nb_rx_data(&c->conn, &n), *end, *sp;
    size_t hdr_len;
    end = find_str(d, n, "\r\n\r\n");
    if (!end) return n > MAX_HEADER_BYTES ? -1 : 0;
    hdr_len = (size_t)(end - d);
    sp = (const char *)memchr(d, ' ', hdr_len);
    c->status = sp ? atoi(sp + 1) : 0;
    c->chunk = ci_contains(d, hdr_len, "transfer-encoding: chunked") ? CH_SIZE : CH_NONE;
    nb_rx_consume(&c->conn, hdr_len + 4);
    return c->status > 0 ? 1 : -1;
}

/* Moves bytes from the socket buffer into c->body, de-chunking if needed. */
static int decode_body(LlmClient *c)
{
    for (;;) {
        size_t n;
        const char *d = nb_rx_data(&c->conn, &n);
        if (n == 0) return 0;
        if (c->chunk == CH_NONE) {
            if (append(&c->body, &c->body_len, &c->body_cap, d, n) < 0) return -1;
            nb_rx_consume(&c->conn, n);
            return 0;
        }
        if (c->chunk == CH_SIZE) {
            const char *crlf = find_str(d, n, "\r\n");
            if (!crlf) return n > 64 ? -1 : 0;
            c->chunk_left = (size_t)strtoul(d, NULL, 16);
            nb_rx_consume(&c->conn, (size_t)(crlf - d) + 2);
            c->chunk = c->chunk_left ? CH_DATA : CH_END;
        } else if (c->chunk == CH_DATA) {
            size_t take = n < c->chunk_left ? n : c->chunk_left;
            if (append(&c->body, &c->body_len, &c->body_cap, d, take) < 0) return -1;
            nb_rx_consume(&c->conn, take);
            c->chunk_left -= take;
            if (c->chunk_left == 0) c->chunk = CH_CRLF;
        } else if (c->chunk == CH_CRLF) {
            if (n < 2) return 0;
            nb_rx_consume(&c->conn, 2);
            c->chunk = CH_SIZE;
        } else { /* CH_END: trailers, ignore */
            nb_rx_consume(&c->conn, n);
            return 0;
        }
    }
}

/* Recover a tool call the model wrote as plain text (some small models do). */
static cJSON *extract_json_object(const char *text)
{
    const char *a = strchr(text, '{'), *b = strrchr(text, '}');
    cJSON *obj, *args;
    char *tmp;
    if (!a || !b || b < a) return NULL;
    tmp = dup_n(a, (size_t)(b - a + 1));
    if (!tmp) return NULL;
    obj = cJSON_Parse(tmp);
    free(tmp);
    if (!cJSON_IsObject(obj)) {
        cJSON_Delete(obj);
        return NULL;
    }
    /* {"name":"tool","arguments":{...}} wrapper -> unwrap */
    args = cJSON_GetObjectItemCaseSensitive(obj, "arguments");
    if (cJSON_IsObject(args) && cJSON_IsString(cJSON_GetObjectItemCaseSensitive(obj, "name"))) {
        cJSON *detached = cJSON_DetachItemFromObjectCaseSensitive(obj, "arguments");
        cJSON_Delete(obj);
        return detached;
    }
    return obj;
}

static void handle_tool_calls(LlmClient *c, const cJSON *calls)
{
    const cJSON *call;
    int n = 0;
    cJSON_ArrayForEach(call, calls)
    {
        const cJSON *fn = cJSON_GetObjectItemCaseSensitive(call, "function");
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(fn, "name");
        const cJSON *args = cJSON_GetObjectItemCaseSensitive(fn, "arguments");
        LlmEvent *e;
        if (!cJSON_IsString(name) || !name->valuestring || n++ >= LLM_MAX_CALLS) continue;
        e = q_push(c, LLM_EV_TOOL_CALL);
        if (!e) return;
        snprintf(e->tool_name, sizeof e->tool_name, "%s", name->valuestring);
        snprintf(e->call_id, sizeof e->call_id, "call_%d", ++c->call_seq);
        if (cJSON_IsString(args) && args->valuestring) /* some servers send JSON text */
            e->args = cJSON_Parse(args->valuestring);
        else if (args)
            e->args = cJSON_Duplicate(args, 1);
        if (!e->args) e->args = cJSON_CreateObject();
        c->tool_call_seen = 1;
    }
}

/* OpenAI-style streams deliver the tool call in pieces; emit it once the stream is complete. */
static void flush_stream_tool_call(LlmClient *c)
{
    int i;
    if (!c->tc_any || c->tool_call_seen) return;
    for (i = 0; i < LLM_MAX_CALLS; i++) {
        cJSON *args;
        LlmEvent *e;
        if (!c->tc[i].used) continue;
        args = c->tc[i].args ? cJSON_Parse(c->tc[i].args) : cJSON_CreateObject();
        if (!cJSON_IsObject(args)) { /* unparseable arguments: skip (the plain-text fallback may still apply) */
            cJSON_Delete(args);
            continue;
        }
        e = q_push(c, LLM_EV_TOOL_CALL);
        if (!e) {
            cJSON_Delete(args);
            continue;
        }
        snprintf(e->tool_name, sizeof e->tool_name, "%s",
                 c->tc[i].name[0] ? c->tc[i].name : (c->tool ? c->tool->name : ""));
        if (c->tc[i].id[0]) snprintf(e->call_id, sizeof e->call_id, "%s", c->tc[i].id);
        else snprintf(e->call_id, sizeof e->call_id, "call_%d", ++c->call_seq);
        e->args = args;
        c->tool_call_seen = 1;
    }
}

static void finish_ok(LlmClient *c)
{
    flush_stream_tool_call(c);
    if (c->tool && !c->tool_call_seen && c->full_text) {
        cJSON *args = extract_json_object(c->full_text);
        if (args) {
            LlmEvent *e = q_push(c, LLM_EV_TOOL_CALL);
            if (e) {
                snprintf(e->tool_name, sizeof e->tool_name, "%s", c->tool->name);
                e->args = args;
                e->from_fallback = 1;
            } else
                cJSON_Delete(args);
        }
    }
    {
        LlmEvent *e = q_push(c, LLM_EV_DONE);
        if (e) e->truncated = c->truncated;
    }
    reset_run(c);
}

/* Handles one NDJSON object from Ollama. */
static void handle_line(LlmClient *c, const char *line)
{
    cJSON *o = cJSON_Parse(line);
    const cJSON *err, *msg, *content, *thinking, *calls, *done;
    if (!o) return; /* ignore keep-alive blanks / garbage */
    err = cJSON_GetObjectItemCaseSensitive(o, "error");
    if (cJSON_IsString(err) && err->valuestring) {
        char buf[256];
        snprintf(buf, sizeof buf, "%s: %s", llm_provider_name(c->cfg.provider), err->valuestring);
        cJSON_Delete(o);
        push_error(c, buf);
        return;
    }
    msg = cJSON_GetObjectItemCaseSensitive(o, "message");
    content = cJSON_GetObjectItemCaseSensitive(msg, "content");
    thinking = cJSON_GetObjectItemCaseSensitive(msg, "thinking");
    calls = cJSON_GetObjectItemCaseSensitive(msg, "tool_calls");
    if (cJSON_IsString(thinking) && thinking->valuestring && *thinking->valuestring) {
        LlmEvent *e = q_push(c, LLM_EV_THINKING);
        if (e) e->text = dup_n(thinking->valuestring, strlen(thinking->valuestring));
    }
    if (cJSON_IsString(content) && content->valuestring && *content->valuestring) {
        size_t n = strlen(content->valuestring);
        LlmEvent *e = q_push(c, LLM_EV_TOKEN);
        if (e) e->text = dup_n(content->valuestring, n);
        append(&c->full_text, &c->full_len, &c->full_cap, content->valuestring, n);
    }
    if (cJSON_IsArray(calls)) handle_tool_calls(c, calls);
    done = cJSON_GetObjectItemCaseSensitive(o, "done");
    if (cJSON_IsTrue(done)) c->done_seen = 1;
    {
        const cJSON *why = cJSON_GetObjectItemCaseSensitive(o, "done_reason");
        if (cJSON_IsString(why) && why->valuestring && !strcmp(why->valuestring, "length")) c->truncated = 1;
    }
    cJSON_Delete(o);
}

/* Message text of an {"error": "..."} or {"error": {"message": "..."}} object, or NULL. */
static const char *error_text(const cJSON *o)
{
    const cJSON *e = cJSON_GetObjectItemCaseSensitive(o, "error");
    if (cJSON_IsString(e) && e->valuestring) return e->valuestring;
    if (cJSON_IsObject(e)) {
        const cJSON *m = cJSON_GetObjectItemCaseSensitive(e, "message");
        if (cJSON_IsString(m) && m->valuestring) return m->valuestring;
    }
    return NULL;
}

/* Handles one line of an OpenAI-style server-sent-event stream ("data: {json}" / "data: [DONE]"). */
static void handle_sse_line(LlmClient *c, const char *line)
{
    cJSON *o;
    const cJSON *choices, *choice, *delta, *content, *reasoning, *calls, *finish, *call;
    const char *msg;
    if (strncmp(line, "data:", 5) != 0) return; /* comments, event:, blank separators */
    line += 5;
    while (*line == ' ') line++;
    if (strcmp(line, "[DONE]") == 0) {
        c->done_seen = 1;
        return;
    }
    o = cJSON_Parse(line);
    if (!o) return;
    msg = error_text(o);
    if (msg) {
        char buf[256];
        snprintf(buf, sizeof buf, "%s: %s", llm_provider_name(c->cfg.provider), msg);
        cJSON_Delete(o);
        push_error(c, buf);
        return;
    }
    choices = cJSON_GetObjectItemCaseSensitive(o, "choices");
    choice = cJSON_IsArray(choices) ? cJSON_GetArrayItem(choices, 0) : NULL;
    delta = cJSON_GetObjectItemCaseSensitive(choice, "delta");
    content = cJSON_GetObjectItemCaseSensitive(delta, "content");
    reasoning = cJSON_GetObjectItemCaseSensitive(delta, "reasoning_content");
    if (!cJSON_IsString(reasoning)) reasoning = cJSON_GetObjectItemCaseSensitive(delta, "reasoning");
    if (cJSON_IsString(reasoning) && reasoning->valuestring && *reasoning->valuestring) {
        LlmEvent *e = q_push(c, LLM_EV_THINKING);
        if (e) e->text = dup_n(reasoning->valuestring, strlen(reasoning->valuestring));
    }
    if (cJSON_IsString(content) && content->valuestring && *content->valuestring) {
        size_t n = strlen(content->valuestring);
        LlmEvent *e = q_push(c, LLM_EV_TOKEN);
        if (e) e->text = dup_n(content->valuestring, n);
        append(&c->full_text, &c->full_len, &c->full_cap, content->valuestring, n);
    }
    calls = cJSON_GetObjectItemCaseSensitive(delta, "tool_calls");
    cJSON_ArrayForEach(call, calls)
    {
        const cJSON *idx = cJSON_GetObjectItemCaseSensitive(call, "index");
        const cJSON *fn = cJSON_GetObjectItemCaseSensitive(call, "function");
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(fn, "name");
        const cJSON *args = cJSON_GetObjectItemCaseSensitive(fn, "arguments");
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(call, "id");
        int slot = cJSON_IsNumber(idx) ? idx->valueint : 0;
        if (slot < 0 || slot >= LLM_MAX_CALLS) continue;
        c->tc_any = 1;
        c->tc[slot].used = 1;
        if (cJSON_IsString(id) && id->valuestring && *id->valuestring && !c->tc[slot].id[0])
            snprintf(c->tc[slot].id, sizeof c->tc[slot].id, "%s", id->valuestring);
        if (cJSON_IsString(name) && name->valuestring && *name->valuestring)
            snprintf(c->tc[slot].name, sizeof c->tc[slot].name, "%s", name->valuestring);
        if (cJSON_IsString(args) && args->valuestring)
            append(&c->tc[slot].args, &c->tc[slot].len, &c->tc[slot].cap, args->valuestring, strlen(args->valuestring));
        else if (cJSON_IsObject(args)) { /* a few servers send the arguments as an object */
            char *txt = cJSON_PrintUnformatted(args);
            if (txt) append(&c->tc[slot].args, &c->tc[slot].len, &c->tc[slot].cap, txt, strlen(txt));
            free(txt);
        }
    }
    finish = cJSON_GetObjectItemCaseSensitive(choice, "finish_reason");
    if (cJSON_IsString(finish) && finish->valuestring && *finish->valuestring) {
        c->done_seen = 1;
        if (!strcmp(finish->valuestring, "length")) c->truncated = 1;
    }
    cJSON_Delete(o);
}

static void error_from_body(LlmClient *c)
{
    char buf[256];
    cJSON *o = c->body ? cJSON_Parse(c->body) : NULL;
    const char *msg = error_text(o);
    if (msg)
        snprintf(buf, sizeof buf, "%s HTTP %d: %s", llm_provider_name(c->cfg.provider), c->status, msg);
    else
        snprintf(buf, sizeof buf, "%s HTTP %d", llm_provider_name(c->cfg.provider), c->status);
    cJSON_Delete(o);
    push_error(c, buf);
}

int llm_poll(LlmClient *c, LlmEvent *ev)
{
    if (c->q_len == 0 && c->state != S_IDLE) {
        uint64_t now = nb_now_ms();
        size_t before_rx;
        size_t tmp;
        nb_rx_data(&c->conn, &before_rx);
        nb_pump(&c->conn);
        nb_rx_data(&c->conn, &tmp);
        if (tmp > before_rx) c->last_activity_ms = now; /* bytes arrived */

        if (c->conn.state == NB_ERROR) {
            char buf[256];
            if (c->state == S_HEADERS && c->status == 0 && c->conn.in_len == 0)
                snprintf(buf, sizeof buf, "cannot reach %s at %s:%d - %s", llm_provider_name(c->cfg.provider),
                         c->cfg.host, c->cfg.port, c->conn.err);
            else
                snprintf(buf, sizeof buf, "network error: %s", c->conn.err);
            push_error(c, buf);
        } else {
            if (c->state == S_HEADERS) {
                int r = parse_headers(c);
                if (r < 0)
                    push_error(c, "malformed HTTP response from the model server");
                else if (r > 0)
                    c->state = S_BODY;
            }
            if (c->state == S_BODY) {
                if (decode_body(c) < 0) {
                    push_error(c, "response too large or corrupt");
                } else if (c->status == 200) {
                    while (c->q_len + EVQ_HEADROOM <= EVQ_MAX && c->state == S_BODY && !c->done_seen) {
                        char *nl = c->body ? (char *)memchr(c->body + c->body_off, '\n',
                                                            c->body_len - c->body_off)
                                           : NULL;
                        if (!nl) break;
                        *nl = '\0';
                        if (nl > c->body + c->body_off && nl[-1] == '\r') nl[-1] = '\0';
                        if (llm_provider_is_openai(c->cfg.provider)) handle_sse_line(c, c->body + c->body_off);
                        else handle_line(c, c->body + c->body_off);
                        if (c->state != S_BODY) break; /* handle_line may have reset the run */
                        c->body_off = (size_t)(nl - c->body) + 1;
                    }
                    if (c->state == S_BODY) {
                        if (c->body_off > 0 && c->body_off == c->body_len)
                            c->body_len = c->body_off = 0; /* fully consumed: recycle */
                        if (c->done_seen)
                            finish_ok(c);
                        else if (c->conn.state == NB_CLOSED && c->conn.in_len == c->conn.in_off &&
                                 !(c->body && c->body_off < c->body_len)) {
                            /* Stream ended without a done:true record. Keep what we got. */
                            if (c->full_len > 0 || c->tool_call_seen || c->tc_any)
                                finish_ok(c);
                            else
                                push_error(c, "the model server closed the stream without a response");
                        }
                    }
                } else if (c->conn.state == NB_CLOSED && c->conn.in_len == c->conn.in_off) {
                    error_from_body(c);
                }
            } else if (c->state == S_HEADERS && c->conn.state == NB_CLOSED &&
                       c->conn.in_len == c->conn.in_off) {
                push_error(c, "the model server closed the connection before responding");
            }
        }

        if (c->state != S_IDLE && now - c->last_activity_ms > c->cfg.stall_timeout_ms)
            push_error(c, "timed out waiting for the model (is it still loading?)");
    }
    if (c->q_len == 0) return 0;
    *ev = c->q[c->q_head];
    c->q_head = (c->q_head + 1) % EVQ_MAX;
    c->q_len--;
    return 1;
}
