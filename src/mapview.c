#include "mapview.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bridge_client.h"

#define STATUS_MS 700u
#define JOB_MS 1000u
#define SEARCH_MS 300u
#define PLAN_MS 350u
#define REVEAL_TRIES 80
#define REFRESH_MAX 24

/* ---- small helpers ------------------------------------------------------ */

static void copy(char *dst, size_t n, const char *s)
{
    snprintf(dst, n, "%s", s ? s : "");
}

static const char *jstr(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsString(v) && v->valuestring ? v->valuestring : "";
}

static double jnum(const cJSON *o, const char *key, double def)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsNumber(v) ? v->valuedouble : def;
}

static int jint(const cJSON *o, const char *key)
{
    return (int)jnum(o, key, 0);
}

static int jbool(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsTrue(v);
}

const char *mv_state_name(MvState s)
{
    switch (s) {
    case MV_IDLE: return "idle";
    case MV_BUILDING: return "building";
    case MV_READY: return "ready";
    case MV_ERROR: return "error";
    default: return "unknown";
    }
}

void mv_format_duration(double seconds, char *out, size_t n)
{
    long s = seconds < 0 ? 0 : (long)(seconds + 0.5);
    if (s < 90) snprintf(out, n, "%ld s", s);
    else if (s < 90 * 60) snprintf(out, n, "%ld min", (s + 30) / 60);
    else if (s < 48 * 3600) snprintf(out, n, "%ld h %ld min", s / 3600, (s % 3600) / 60);
    else snprintf(out, n, "%ld days", (s + 43200) / 86400);
}

void mv_base_url(const LlmConfig *llm, char *out, size_t n)
{
    char path[96];
    char *cut;
    copy(path, sizeof path, llm->path);
    cut = strstr(path, "/chat/completions");
    if (cut) *cut = '\0';
    else copy(path, sizeof path, "/v1");     /* Ollama and anything unusual: the OpenAI-compatible endpoint */
    if (path[0] != '/') copy(path, sizeof path, "/v1");
    snprintf(out, n, "http://%s:%d%s", llm->host[0] ? llm->host : "127.0.0.1", llm->port > 0 ? llm->port : 1234, path);
}

/* ---- request table ------------------------------------------------------ */

static int bridge_send(void *user, const char *method, cJSON *params, const char *tag)
{
    return bridge_request((BridgeClient *)user, BR_REQ_MAP, method, params, tag);
}

static int mv_send(MapView *mv, MvReq kind, const char *method, cJSON *params, const char *id, int offset, unsigned aux)
{
    MvCtx *c;
    char tag[24];
    unsigned seq;
    if (!mv->send || !mv->active) {
        cJSON_Delete(params);
        return -1;
    }
    seq = ++mv->next_seq;
    if (seq == 0) seq = ++mv->next_seq;
    c = &mv->ctx[seq % MV_CTX];
    memset(c, 0, sizeof *c);
    c->seq = seq;
    c->kind = kind;
    c->offset = offset;
    c->aux = aux;
    copy(c->id, sizeof c->id, id);
    snprintf(tag, sizeof tag, "m%u", seq);
    if (mv->send(mv->send_user, method, params, tag) < 0) {
        c->seq = 0;
        return -1;
    }
    return 0;
}

/* ---- lifecycle ---------------------------------------------------------- */

void mv_init(MapView *mv)
{
    memset(mv, 0, sizeof *mv);
    mv->scroll_row = -1;
    mv->opts.scope = MV_SCOPE_APP;
    mv->opts.kinds = MV_K_FUNCS | MV_K_CLASSES | MV_K_FOLDERS | MV_K_OVERVIEW;
    mv->opts.limit = 100;        /* a first run that finishes in minutes; the window shows the estimate for "all" */
    mv->job.eta = -1;
    copy(mv->job.state, sizeof mv->job.state, "idle");
}

void mv_free(MapView *mv)
{
    free(mv->rows);
    mv->rows = NULL;
    mv->nrows = mv->cap = 0;
}

void mv_reset(MapView *mv)
{
    MvOpts opts = mv->opts;
    MvSendFn send = mv->send;
    void *user = mv->send_user;
    int active = mv->active;
    char search[64];
    unsigned next = mv->next_seq, rev = mv->opts_rev + 1;
    MvRow *rows = mv->rows;
    int cap = mv->cap;
    copy(search, sizeof search, mv->search);
    memset(mv, 0, sizeof *mv);
    mv->rows = rows;
    mv->cap = cap;
    mv->send = send;
    mv->send_user = user;
    mv->active = active;
    mv->opts = opts;
    mv->next_seq = next;
    mv->opts_rev = rev;
    mv->scroll_row = -1;
    mv->job.eta = -1;
    copy(mv->job.state, sizeof mv->job.state, "idle");
    copy(mv->search, sizeof mv->search, search);
}

void mv_attach_bridge(MapView *mv, void *bridge_client)
{
    mv->send = bridge_send;
    mv->send_user = bridge_client;
}

void mv_set_active(MapView *mv, int active)
{
    active = active ? 1 : 0;
    if (mv->active == active) return;
    mv_reset(mv);
    mv->active = active;
}

/* ---- rows --------------------------------------------------------------- */

static int rows_reserve(MapView *mv, int extra)
{
    if (mv->nrows + extra <= mv->cap) return 1;
    {
        int cap = mv->cap ? mv->cap : 256;
        MvRow *p;
        while (cap < mv->nrows + extra) cap *= 2;
        p = (MvRow *)realloc(mv->rows, (size_t)cap * sizeof *p);
        if (!p) return 0;
        mv->rows = p;
        mv->cap = cap;
    }
    return 1;
}

static int find_row(const MapView *mv, const char *id)
{
    int i;
    for (i = 0; i < mv->nrows; i++)
        if (mv->rows[i].kind != MVK_MORE && strcmp(mv->rows[i].id, id) == 0) return i;
    return -1;
}

static int block_end(const MapView *mv, int idx)
{
    int e = idx + 1;
    while (e < mv->nrows && mv->rows[e].depth > mv->rows[idx].depth) e++;
    return e;
}

static MvKind kind_of(const char *k)
{
    if (strcmp(k, "dir") == 0) return MVK_DIR;
    if (strcmp(k, "file") == 0) return MVK_FILE;
    if (strcmp(k, "import") == 0) return MVK_IMPORT;
    return MVK_FUNC;
}

static void parse_row(MvRow *r, const cJSON *o)
{
    const cJSON *flags, *f;
    memset(r, 0, sizeof *r);
    copy(r->id, sizeof r->id, jstr(o, "id"));
    copy(r->name, sizeof r->name, jstr(o, "name"));
    copy(r->path, sizeof r->path, jstr(o, "path"));
    copy(r->addr, sizeof r->addr, jstr(o, "address"));
    copy(r->role, sizeof r->role, jstr(o, "role"));
    copy(r->summary, sizeof r->summary, jstr(o, "summary"));
    r->kind = kind_of(jstr(o, "kind"));
    r->size = (unsigned)jnum(o, "size", 0);
    r->children = jint(o, "children");
    r->library = (unsigned char)jbool(o, "library");
    r->has_summary = r->summary[0] ? 1 : 0;
    flags = cJSON_GetObjectItemCaseSensitive(o, "flags");
    cJSON_ArrayForEach(f, flags)
    {
        if (cJSON_IsString(f) && f->valuestring) {
            if (strcmp(f->valuestring, "stale") == 0) r->stale = 1;
            if (strcmp(f->valuestring, "unverified") == 0) r->unverified = 1;
        }
    }
}

static void remove_rows(MapView *mv, int from, int to)   /* [from, to) */
{
    if (to <= from) return;
    memmove(&mv->rows[from], &mv->rows[to], (size_t)(mv->nrows - to) * sizeof(MvRow));
    mv->nrows -= to - from;
}

static void clear_tree(MapView *mv)
{
    mv->nrows = 0;
    mv->tree_requested = 0;
    mv->scroll_row = -1;
    mv->reveal.active = 0;
}

static void request_children(MapView *mv, int idx, int limit)
{
    MvRow *r = &mv->rows[idx];
    cJSON *p;
    if (r->loading) return;
    if (limit < 1) limit = 1;
    if (limit > 1000) limit = 1000;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "id", r->id);
    cJSON_AddNumberToObject(p, "offset", r->fetched);
    cJSON_AddNumberToObject(p, "limit", limit);
    if (mv_send(mv, MVR_CHILDREN, "map_children", p, r->id, r->fetched, 0) == 0) {
        r->loading = 1;
        r->expanded = 1;
    }
}

static void request_root(MapView *mv)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "id", "d:.");
    cJSON_AddNumberToObject(p, "offset", 0);
    cJSON_AddNumberToObject(p, "limit", MV_PAGE);
    if (mv_send(mv, MVR_CHILDREN, "map_children", p, "d:.", 0, 0) == 0) mv->tree_requested = 1;
}

static void apply_children(MapView *mv, const MvCtx *c, const cJSON *res)
{
    const cJSON *kids = cJSON_GetObjectItemCaseSensitive(res, "children"), *k;
    int total = jint(res, "total"), parent, depth, end, count, pos;
    if (strcmp(c->id, "d:.") == 0 && find_row(mv, "d:.") < 0) {    /* the first answer makes the root row */
        MvRow *root;
        if (!rows_reserve(mv, 1)) return;
        root = &mv->rows[mv->nrows++];
        memset(root, 0, sizeof *root);
        copy(root->id, sizeof root->id, "d:.");
        copy(root->name, sizeof root->name, jstr(res, "name"));
        root->kind = MVK_DIR;
        root->children = total;
        root->expanded = 1;
    }
    parent = find_row(mv, c->id);
    if (parent < 0) return;                       /* collapsed away while the answer was on its way */
    {
        MvRow *p = &mv->rows[parent];
        p->loading = 0;
        if (!p->expanded || c->offset != p->fetched) return;
        p->total = total;
        p->children = total;
        depth = p->depth + 1;
    }
    end = block_end(mv, parent);
    if (c->offset > 0 && end - 1 > parent && mv->rows[end - 1].kind == MVK_MORE) {
        remove_rows(mv, end - 1, end);
        end--;
    }
    count = cJSON_GetArraySize(kids);
    if (!rows_reserve(mv, count + 1)) return;
    memmove(&mv->rows[end + count], &mv->rows[end], (size_t)(mv->nrows - end) * sizeof(MvRow));
    mv->nrows += count;
    pos = end;
    cJSON_ArrayForEach(k, kids)
    {
        MvRow *r = &mv->rows[pos++];
        parse_row(r, k);
        r->depth = depth;
    }
    mv->rows[parent].fetched = c->offset + count;
    if (mv->rows[parent].fetched < total && count > 0) {          /* a "more" row closes an unfinished list */
        MvRow *m;
        if (!rows_reserve(mv, 1)) return;
        memmove(&mv->rows[pos + 1], &mv->rows[pos], (size_t)(mv->nrows - pos) * sizeof(MvRow));
        mv->nrows++;
        m = &mv->rows[pos];
        memset(m, 0, sizeof *m);
        m->kind = MVK_MORE;
        copy(m->id, sizeof m->id, c->id);
        snprintf(m->name, sizeof m->name, "%d more...", total - mv->rows[parent].fetched);
        m->depth = depth;
    }
}

static void apply_refresh(MapView *mv, const MvCtx *c, const cJSON *res)   /* new summaries into the rows already shown */
{
    const cJSON *kids = cJSON_GetObjectItemCaseSensitive(res, "children"), *k;
    int parent = find_row(mv, c->id), end, i;
    if (parent < 0) return;
    end = block_end(mv, parent);
    cJSON_ArrayForEach(k, kids)
    {
        const char *id = jstr(k, "id");
        for (i = parent + 1; i < end; i++) {
            if (mv->rows[i].kind != MVK_MORE && strcmp(mv->rows[i].id, id) == 0) {
                MvRow fresh;
                parse_row(&fresh, k);
                copy(mv->rows[i].summary, sizeof mv->rows[i].summary, fresh.summary);
                mv->rows[i].has_summary = fresh.has_summary;
                mv->rows[i].stale = fresh.stale;
                mv->rows[i].unverified = fresh.unverified;
                break;
            }
        }
    }
}

static void refresh_tree(MapView *mv)
{
    int i, sent = 0;
    for (i = 0; i < mv->nrows && sent < REFRESH_MAX; i++) {
        MvRow *r = &mv->rows[i];
        cJSON *p;
        if (r->kind == MVK_MORE || !r->expanded || r->fetched <= 0) continue;
        p = cJSON_CreateObject();
        cJSON_AddStringToObject(p, "id", r->id);
        cJSON_AddNumberToObject(p, "offset", 0);
        cJSON_AddNumberToObject(p, "limit", r->fetched > 1000 ? 1000 : r->fetched);
        if (mv_send(mv, MVR_REFRESH, "map_children", p, r->id, 0, 0) == 0) sent++;
    }
}

void mv_toggle(MapView *mv, int idx)
{
    MvRow *r;
    if (idx < 0 || idx >= mv->nrows) return;
    r = &mv->rows[idx];
    if (r->kind == MVK_MORE) {
        int parent = find_row(mv, r->id);
        if (parent >= 0) request_children(mv, parent, MV_PAGE);
        return;
    }
    if (r->kind != MVK_DIR && r->kind != MVK_FILE) return;
    if (r->expanded) {
        remove_rows(mv, idx + 1, block_end(mv, idx));
        r->expanded = 0;
        r->fetched = 0;
        r->loading = 0;
    } else if (r->children > 0) {
        request_children(mv, idx, MV_PAGE);
    }
}

/* ---- details ------------------------------------------------------------ */

static void parse_refs(MvRef *out, int *n, const cJSON *arr)
{
    const cJSON *e;
    *n = 0;
    cJSON_ArrayForEach(e, arr)
    {
        MvRef *r;
        if (*n >= MV_REFS) break;
        r = &out[(*n)++];
        copy(r->id, sizeof r->id, jstr(e, "id"));
        copy(r->name, sizeof r->name, jstr(e, "name"));
        copy(r->addr, sizeof r->addr, jstr(e, "address"));
        r->library = (unsigned char)jbool(e, "library");
    }
}

static void apply_node(MapView *mv, const cJSON *res)
{
    MvDetail *d = &mv->detail;
    const cJSON *flags, *f;
    memset(d, 0, sizeof *d);
    parse_row(&d->row, res);
    copy(d->summary, sizeof d->summary, jstr(res, "summary"));
    copy(d->model, sizeof d->model, jstr(res, "summary_model"));
    copy(d->parent, sizeof d->parent, jstr(res, "parent"));
    d->row.has_summary = d->summary[0] ? 1 : 0;
    flags = cJSON_GetObjectItemCaseSensitive(res, "flags");
    cJSON_ArrayForEach(f, flags)
    {
        if (cJSON_IsString(f) && f->valuestring) {
            if (strcmp(f->valuestring, "stale") == 0) d->row.stale = 1;
            if (strcmp(f->valuestring, "unverified") == 0) d->row.unverified = 1;
        }
    }
    parse_refs(d->callers, &d->ncallers, cJSON_GetObjectItemCaseSensitive(res, "callers"));
    parse_refs(d->callees, &d->ncallees, cJSON_GetObjectItemCaseSensitive(res, "callees"));
    d->caller_total = jint(res, "caller_total");
    d->callee_total = jint(res, "callee_total");
    d->children_total = jint(res, "children_total");
    d->valid = 1;
}

void mv_select(MapView *mv, const char *id)
{
    cJSON *p;
    if (!id || !id[0]) return;
    if (id != mv->sel_id) copy(mv->sel_id, sizeof mv->sel_id, id);   /* mv_poll passes sel_id itself */
    mv->sel_rev++;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "id", id);
    mv_send(mv, MVR_NODE, "map_node", p, id, 0, mv->sel_rev);
}

/* ---- finding an item in the tree ---------------------------------------- */

static void reveal_stop(MapView *mv, const char *why)
{
    mv->reveal.active = 0;
    mv->reveal.waiting = 0;
    if (why) copy(mv->msg, sizeof mv->msg, why);
}

void mv_reveal(MapView *mv, const char *id)
{
    cJSON *p;
    if (!id || !id[0] || mv->state != MV_READY) return;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "id", id);
    mv->reveal.active = 1;
    mv->reveal.waiting = 1;
    mv->reveal.tries = 0;
    mv->reveal.n = 0;
    if (mv_send(mv, MVR_PATH, "map_path", p, id, 0, 0) < 0) reveal_stop(mv, NULL);
}

void mv_reveal_function(MapView *mv, const char *addr)
{
    cJSON *p;
    if (!addr || !addr[0] || mv->state != MV_READY) return;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "function", addr);
    mv->reveal.active = 1;
    mv->reveal.waiting = 1;
    mv->reveal.tries = 0;
    mv->reveal.n = 0;
    if (mv_send(mv, MVR_PATH, "map_path", p, addr, 0, 0) < 0) reveal_stop(mv, NULL);
}

static void apply_path(MapView *mv, const cJSON *res)
{
    const cJSON *steps = cJSON_GetObjectItemCaseSensitive(res, "path"), *s;
    int n = 0;
    cJSON_ArrayForEach(s, steps)
    {
        if (n >= MV_REVEAL_MAX) break;
        copy(mv->reveal.step[n].id, MV_ID, jstr(s, "id"));
        mv->reveal.step[n].index = jint(s, "index");
        n++;
    }
    mv->reveal.n = n;
    mv->reveal.pos = 0;
    mv->reveal.waiting = 0;
    if (n == 0) reveal_stop(mv, NULL);
}

static void reveal_step(MapView *mv)
{
    if (!mv->reveal.active || mv->reveal.waiting || mv->reveal.n == 0) return;
    for (;;) {
        int pos = mv->reveal.pos, idx;
        idx = find_row(mv, mv->reveal.step[pos].id);
        if (idx < 0) {
            int parent;
            if (pos == 0) {                       /* the tree is still loading: try again next frame */
                if (!mv->tree_requested) request_root(mv);
                return;
            }
            if (++mv->reveal.tries > REVEAL_TRIES) {
                reveal_stop(mv, "Could not open the map down to that item.");
                return;
            }
            parent = find_row(mv, mv->reveal.step[pos - 1].id);
            if (parent < 0 || mv->rows[parent].fetched >= mv->rows[parent].total) {
                reveal_stop(mv, "That item is not in the map.");
                return;
            }
            {
                int need = mv->reveal.step[pos].index + 40 - mv->rows[parent].fetched;
                request_children(mv, parent, need < MV_PAGE ? MV_PAGE : need);
            }
            mv->reveal.waiting = mv->rows[parent].loading;
            return;
        }
        if (pos == mv->reveal.n - 1) {
            mv->scroll_row = idx;
            reveal_stop(mv, NULL);
            mv_select(mv, mv->rows[idx].id);
            return;
        }
        if (!mv->rows[idx].expanded || mv->rows[idx].loading) {
            if (!mv->rows[idx].loading) {
                if (++mv->reveal.tries > REVEAL_TRIES) {
                    reveal_stop(mv, "Could not open the map down to that item.");
                    return;
                }
                int need = mv->reveal.step[pos + 1].index + 40;
                request_children(mv, idx, need < MV_PAGE ? MV_PAGE : need);
            }
            mv->reveal.waiting = mv->rows[idx].loading;
            return;
        }
        mv->reveal.pos++;
    }
}

/* ---- search ------------------------------------------------------------- */

static void apply_hits(MapView *mv, const cJSON *res)
{
    const cJSON *list = cJSON_GetObjectItemCaseSensitive(res, "results"), *h;
    mv->nhits = 0;
    cJSON_ArrayForEach(h, list)
    {
        if (mv->nhits >= MV_HITS) break;
        parse_row(&mv->hits[mv->nhits++], h);
    }
    mv->hits_total = jint(res, "total");
}

static void search_tick(MapView *mv)
{
    if (strcmp(mv->search, mv->search_sent) != 0) {
        copy(mv->search_sent, sizeof mv->search_sent, mv->search);
        mv->search_at = mv->now + SEARCH_MS;
        mv->searching = mv->search[0] ? 1 : 0;
        mv->search_rev++;
        if (!mv->search[0]) {
            mv->nhits = mv->hits_total = 0;
            return;
        }
    }
    if (mv->searching == 1 && mv->now >= mv->search_at && mv->state == MV_READY) {
        cJSON *p = cJSON_CreateObject();
        cJSON_AddStringToObject(p, "query", mv->search_sent);
        cJSON_AddNumberToObject(p, "limit", MV_HITS);
        if (mv_send(mv, MVR_FIND, "map_find", p, mv->search_sent, 0, mv->search_rev) == 0) mv->searching = 2;
    }
}

/* ---- status, build, jobs ------------------------------------------------ */

static void adopt_job(MapView *mv, const cJSON *o)
{
    MvJob *j = &mv->job;
    int was_running = j->running;
    copy(j->state, sizeof j->state, jstr(o, "state"));
    if (!j->state[0]) copy(j->state, sizeof j->state, "idle");
    j->running = strcmp(j->state, "running") == 0;
    j->total = jint(o, "total");
    j->done = jint(o, "done");
    j->failed = jint(o, "failed");
    j->skipped = jint(o, "skipped");
    j->unverified = jint(o, "unverified");
    j->elapsed = jint(o, "elapsed");
    j->eta = cJSON_IsNumber(cJSON_GetObjectItemCaseSensitive(o, "eta")) ? jnum(o, "eta", -1) : -1;
    copy(j->current, sizeof j->current, jstr(o, "current"));
    copy(j->message, sizeof j->message, jstr(o, "message"));
    if (was_running && !j->running) mv->refresh_after_job = 1;
}

static void request_status(MapView *mv)
{
    if (mv->status_inflight) return;
    if (mv_send(mv, MVR_STATUS, "map_status", cJSON_CreateObject(), "", 0, 0) == 0) mv->status_inflight = 1;
    mv->status_at = mv->now + STATUS_MS;
}

static void request_codeline(MapView *mv);

static void apply_status(MapView *mv, const cJSON *res)
{
    MvState old = mv->state;
    const char *st = jstr(res, "state");
    const cJSON *stats = cJSON_GetObjectItemCaseSensitive(res, "stats"), *prog = cJSON_GetObjectItemCaseSensitive(res, "progress");
    const cJSON *job = cJSON_GetObjectItemCaseSensitive(res, "job"), *program = cJSON_GetObjectItemCaseSensitive(res, "program");
    mv->state = strcmp(st, "ready") == 0 ? MV_READY : strcmp(st, "building") == 0 ? MV_BUILDING
              : strcmp(st, "error") == 0 ? MV_ERROR : MV_IDLE;
    copy(mv->error, sizeof mv->error, jstr(res, "error"));
    copy(mv->built_at, sizeof mv->built_at, jstr(res, "built_at"));
    copy(mv->program, sizeof mv->program, jstr(program, "name"));
    mv->from_cache = jbool(res, "from_cache");
    mv->saved = jbool(res, "saved");
    mv->stale_names = jbool(res, "stale_names");
    mv->progress_done = jint(prog, "done");
    mv->progress_total = jint(prog, "total");
    if (cJSON_IsObject(stats)) {
        mv->functions = jint(stats, "symbols");
        mv->classes = jint(stats, "files");
        mv->folders = jint(stats, "dirs");
        mv->imports = jint(stats, "imports");
        mv->library_functions = jint(stats, "library_functions");
        mv->calls = jint(cJSON_GetObjectItemCaseSensitive(stats, "edges"), "calls");
    }
    mv->summaries = jint(res, "summaries");
    mv->targets = jint(res, "targets");
    mv->to_write = jint(res, "to_write");
    if (cJSON_IsObject(job)) adopt_job(mv, job);

    if (mv->state == MV_READY) {
        if (strcmp(mv->tree_built_at, mv->built_at) != 0) {      /* a different map than the tree on screen */
            clear_tree(mv);
            copy(mv->tree_built_at, sizeof mv->tree_built_at, mv->built_at);
        }
        if (!mv->tree_requested) request_root(mv);
        if (old != MV_READY) {
            mv_opts_changed(mv);
            request_codeline(mv);
        }
    } else {
        if (old == MV_READY) clear_tree(mv);
        if (mv->state == MV_IDLE && mv->saved && !mv->auto_tried) {   /* a map saved earlier loads by itself */
            mv->auto_tried = 1;
            mv_build(mv, 0);
        }
    }
}

void mv_build(MapView *mv, int force)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddBoolToObject(p, "force", force ? 1 : 0);
    mv->auto_tried = 1;
    mv->msg[0] = '\0';
    if (force) {
        clear_tree(mv);
        mv->tree_built_at[0] = '\0';
        mv->detail.valid = 0;
    }
    if (mv_send(mv, MVR_BUILD, "map_build", p, "", 0, 0) == 0) {
        mv->state = MV_BUILDING;
        mv->progress_done = mv->progress_total = 0;
        mv->status_at = mv->now + STATUS_MS;
    }
}

static void job_tick(MapView *mv)
{
    if (!mv->job.running || mv->job_inflight || mv->now < mv->job_at) return;
    if (mv_send(mv, MVR_JOB, "map_job", cJSON_CreateObject(), "", 0, 0) == 0) mv->job_inflight = 1;
    mv->job_at = mv->now + JOB_MS;
}

/* ---- summaries ---------------------------------------------------------- */

const char *mv_scope_path(const MapView *mv, char *out, size_t n)
{
    out[0] = '\0';
    if (mv->opts.scope != MV_SCOPE_SELECTED) {
        copy(out, n, ".");
        return out;
    }
    if (!mv->detail.valid) return out;
    if (mv->detail.row.kind == MVK_FUNC) {            /* a function is written about as part of its class */
        const char *parent = mv->detail.parent;
        copy(out, n, parent[0] && parent[1] == ':' ? parent + 2 : "");
    } else if (mv->detail.row.kind == MVK_DIR || mv->detail.row.kind == MVK_FILE) {
        copy(out, n, mv->detail.row.path);
    }
    return out;
}

void mv_scope_label(const MapView *mv, char *out, size_t n)
{
    char path[160];
    if (mv->opts.scope == MV_SCOPE_APP) {
        copy(out, n, "the program's own code (well-known libraries left out)");
    } else if (mv->opts.scope == MV_SCOPE_ALL) {
        copy(out, n, "the whole program, libraries included");
    } else {
        mv_scope_path(mv, path, sizeof path);
        if (!path[0]) copy(out, n, "nothing selected - pick a folder or class in the Map tab");
        else if (strcmp(path, ".") == 0) copy(out, n, "the whole program");
        else snprintf(out, n, "%s", path);
    }
}

int mv_can_start(const MapView *mv)
{
    char path[160];
    if (!mv->active || mv->state != MV_READY || mv->job.running || !mv->opts.kinds) return 0;
    if (mv->opts.scope == MV_SCOPE_SELECTED) return mv_scope_path(mv, path, sizeof path)[0] != '\0';
    return 1;
}

cJSON *mv_plan_params(const MapView *mv)
{
    cJSON *p = cJSON_CreateObject(), *kinds = cJSON_CreateArray();
    char path[160];
    if (mv->opts.kinds & MV_K_FUNCS) cJSON_AddItemToArray(kinds, cJSON_CreateString("symbols"));
    if (mv->opts.kinds & MV_K_CLASSES) cJSON_AddItemToArray(kinds, cJSON_CreateString("files"));
    if (mv->opts.kinds & MV_K_FOLDERS) cJSON_AddItemToArray(kinds, cJSON_CreateString("dirs"));
    if (mv->opts.kinds & MV_K_OVERVIEW) cJSON_AddItemToArray(kinds, cJSON_CreateString("project"));
    cJSON_AddItemToObject(p, "kinds", kinds);
    if (mv->opts.scope == MV_SCOPE_APP) cJSON_AddBoolToObject(p, "exclude_libraries", 1);
    if (mv->opts.scope == MV_SCOPE_SELECTED) {
        mv_scope_path(mv, path, sizeof path);
        if (path[0] && strcmp(path, ".") != 0) cJSON_AddStringToObject(p, "scope", path);
    }
    if (mv->opts.limit > 0) cJSON_AddNumberToObject(p, "limit", mv->opts.limit);
    if (mv->opts.force) cJSON_AddBoolToObject(p, "force", 1);
    return p;
}

void mv_opts_changed(MapView *mv)
{
    mv->opts_rev++;
    mv->plan.valid = 0;
    mv->plan_at = mv->now + PLAN_MS;
}

static void plan_tick(MapView *mv)
{
    char path[160];
    if (mv->state != MV_READY || mv->plan.inflight || mv->plan.rev == mv->opts_rev || mv->now < mv->plan_at) return;
    if (!mv->opts.kinds || (mv->opts.scope == MV_SCOPE_SELECTED && !mv_scope_path(mv, path, sizeof path)[0])) {
        memset(&mv->plan, 0, sizeof mv->plan);       /* nothing to count */
        mv->plan.rev = mv->opts_rev;
        return;
    }
    if (mv_send(mv, MVR_PLAN, "map_plan", mv_plan_params(mv), "", 0, mv->opts_rev) == 0) mv->plan.inflight = 1;
}

static void apply_plan(MapView *mv, const MvCtx *c, const cJSON *res)
{
    const cJSON *counts = cJSON_GetObjectItemCaseSensitive(res, "counts");
    MvPlan *p = &mv->plan;
    p->inflight = 0;
    p->rev = c->aux;
    p->valid = c->aux == mv->opts_rev;
    p->to_write = jint(res, "to_write");
    p->up_to_date = jint(res, "up_to_date");
    p->dirs = jint(counts, "dir");
    p->files = jint(counts, "file") + jint(counts, "class");
    p->symbols = jint(counts, "symbol");
    p->project = jint(counts, "project");
    p->estimate_s = jnum(res, "estimate_seconds", 0);
    p->group_count = jint(res, "group_count");
    p->generated = jint(res, "generated_skipped");
    p->retries = jint(res, "retries");
    p->ngroups = 0;
    {
        const cJSON *g, *list = cJSON_GetObjectItemCaseSensitive(res, "groups");
        cJSON_ArrayForEach(g, list)
        {
            if (p->ngroups >= (int)(sizeof p->group / sizeof p->group[0])) break;
            copy(p->group[p->ngroups].name, sizeof p->group[0].name, jstr(g, "name"));
            p->group[p->ngroups].count = jint(g, "count");
            p->ngroups++;
        }
    }
    p->error[0] = '\0';
}

void mv_start_summaries(MapView *mv, const LlmConfig *llm)
{
    cJSON *p;
    char base[200];
    if (!mv_can_start(mv)) return;
    p = mv_plan_params(mv);
    mv_base_url(llm, base, sizeof base);
    cJSON_AddStringToObject(p, "base_url", base);
    cJSON_AddStringToObject(p, "model", llm->model[0] ? llm->model : "auto");
    mv->msg[0] = '\0';
    if (mv_send(mv, MVR_SUMMARIZE, "map_summarize", p, "", 0, 0) == 0) {
        copy(mv->job.state, sizeof mv->job.state, "running");
        mv->job.running = 1;
        mv->job.total = mv->job.done = mv->job.failed = mv->job.skipped = mv->job.unverified = 0;
        mv->job.eta = -1;
        mv->job.current[0] = '\0';
        copy(mv->job.message, sizeof mv->job.message, "Starting...");
        mv->job_at = mv->now + JOB_MS;
    } else {
        copy(mv->msg, sizeof mv->msg, "Could not reach the bridge.");
    }
}

void mv_stop(MapView *mv)
{
    if (mv_send(mv, MVR_STOP, "map_stop", cJSON_CreateObject(), "", 0, 0) == 0 && mv->job.running)
        copy(mv->job.message, sizeof mv->job.message, "Stopping after the current item...");
}

void mv_export(MapView *mv)
{
    if (mv->state != MV_READY) return;
    copy(mv->msg, sizeof mv->msg, "Writing map.html...");
    mv_send(mv, MVR_EXPORT, "map_export", cJSON_CreateObject(), "", 0, 0);
}

void mv_pin(MapView *mv)
{
    cJSON *p;
    if (!mv->detail.valid || mv->detail.row.kind != MVK_FUNC || !mv->detail.summary[0]) return;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "id", mv->detail.row.id);
    mv_send(mv, MVR_PIN, "map_pin", p, mv->detail.row.id, 0, 0);
}

int mv_take_open_path(MapView *mv, char *out, size_t n)
{
    if (!mv->open_ready) return 0;
    mv->open_ready = 0;
    copy(out, n, mv->open_path);
    return 1;
}

/* ---- the code pane's one line ------------------------------------------- */

static void request_codeline(MapView *mv)
{
    cJSON *p;
    if (!mv->code_addr[0] || mv->state != MV_READY) return;
    p = cJSON_CreateObject();
    cJSON_AddStringToObject(p, "function", mv->code_addr);
    mv_send(mv, MVR_CODELINE, "map_node", p, mv->code_addr, 0, mv->code_rev);
}

void mv_function_selected(MapView *mv, const char *addr)
{
    mv->code_rev++;
    mv->code_summary[0] = '\0';
    mv->code_id[0] = '\0';
    mv->code_stale = mv->code_unverified = mv->code_in_map = 0;
    copy(mv->code_addr, sizeof mv->code_addr, addr);
    request_codeline(mv);
}

/* ---- the frame loop and the answers ------------------------------------- */

void mv_poll(MapView *mv, uint64_t now)
{
    mv->now = now;
    if (!mv->active) return;
    if (mv->state == MV_UNKNOWN || (mv->state == MV_BUILDING && now >= mv->status_at)) request_status(mv);
    if (mv->refresh_after_job) {
        mv->refresh_after_job = 0;
        if (!mv->status_inflight) request_status(mv);
        refresh_tree(mv);
        if (mv->sel_id[0]) mv_select(mv, mv->sel_id);
        request_codeline(mv);
        mv_opts_changed(mv);
    }
    if (mv->state == MV_READY) {
        reveal_step(mv);
        search_tick(mv);
        plan_tick(mv);
    }
    job_tick(mv);
}

static void failed(MapView *mv, const MvCtx *c, const JrResponse *resp)
{
    const char *why = resp->message && resp->message[0] ? resp->message : "request failed";
    switch (c->kind) {
    case MVR_STATUS: mv->status_inflight = 0; if (mv->state == MV_UNKNOWN) mv->state = MV_IDLE; break;
    case MVR_JOB: mv->job_inflight = 0; break;
    case MVR_PLAN:
        mv->plan.inflight = 0;
        mv->plan.rev = c->aux;                   /* do not ask again for the same options */
        copy(mv->plan.error, sizeof mv->plan.error, why);
        return;
    case MVR_FIND: mv->searching = 0; return;
    case MVR_CODELINE: return;                   /* a function the map does not have: no line */
    case MVR_CHILDREN: case MVR_REFRESH: {
        int i = find_row(mv, c->id);
        if (i >= 0) {
            mv->rows[i].loading = 0;
            if (c->kind == MVR_CHILDREN && mv->rows[i].fetched == 0) mv->rows[i].expanded = 0;   /* it never opened */
        }
        if (c->kind == MVR_CHILDREN && strcmp(c->id, "d:.") == 0) mv->tree_requested = 0;
        reveal_stop(mv, NULL);
        break;
    }
    case MVR_PATH: reveal_stop(mv, NULL); break;
    case MVR_BUILD:
        mv->state = MV_ERROR;
        copy(mv->error, sizeof mv->error, why);
        return;
    case MVR_SUMMARIZE:
        mv->job.running = 0;
        copy(mv->job.state, sizeof mv->job.state, "error");
        copy(mv->job.message, sizeof mv->job.message, why);
        break;
    default: break;
    }
    copy(mv->msg, sizeof mv->msg, why);
}

int mv_busy(const MapView *mv)
{
    return mv->active && (mv->state == MV_UNKNOWN || mv->state == MV_BUILDING || mv->job.running || mv->reveal.active ||
                          mv->searching || mv->plan.inflight || mv->status_inflight ||
                          (mv->state == MV_READY && mv->plan.rev != mv->opts_rev) ||
                          strcmp(mv->search, mv->search_sent) != 0 || mv->refresh_after_job);
}

void mv_on_response(MapView *mv, const char *tag, const JrResponse *resp)
{
    MvCtx c;
    unsigned seq;
    const cJSON *res = resp->result;
    if (!tag || tag[0] != 'm') return;
    seq = (unsigned)strtoul(tag + 1, NULL, 10);
    if (seq == 0 || mv->ctx[seq % MV_CTX].seq != seq) return;     /* the program changed since: forget it */
    c = mv->ctx[seq % MV_CTX];
    mv->ctx[seq % MV_CTX].seq = 0;
    if (resp->is_error || !res) {
        failed(mv, &c, resp);
        return;
    }
    switch (c.kind) {
    case MVR_STATUS: mv->status_inflight = 0; apply_status(mv, res); break;
    case MVR_BUILD: apply_status(mv, res); break;
    case MVR_CHILDREN: apply_children(mv, &c, res); mv->reveal.waiting = 0; break;
    case MVR_REFRESH: apply_refresh(mv, &c, res); break;
    case MVR_NODE:
        if (c.aux == mv->sel_rev) {
            apply_node(mv, res);
            if (mv->opts.scope == MV_SCOPE_SELECTED) mv_opts_changed(mv);
        }
        break;
    case MVR_FIND:
        if (c.aux == mv->search_rev) {
            apply_hits(mv, res);
            mv->searching = 0;
        }
        break;
    case MVR_PLAN: apply_plan(mv, &c, res); break;
    case MVR_SUMMARIZE: adopt_job(mv, res); break;
    case MVR_JOB: mv->job_inflight = 0; adopt_job(mv, res); break;
    case MVR_STOP: break;
    case MVR_EXPORT: {
        const cJSON *files = cJSON_GetObjectItemCaseSensitive(res, "files");
        const char *html = jstr(cJSON_GetObjectItemCaseSensitive(files, "map.html"), "path");
        if (html[0]) {
            copy(mv->open_path, sizeof mv->open_path, html);
            mv->open_ready = 1;
            copy(mv->msg, sizeof mv->msg, "Opened map.html in your browser.");
        } else {
            copy(mv->msg, sizeof mv->msg, "The map was exported but map.html was not written.");
        }
        break;
    }
    case MVR_PIN: copy(mv->msg, sizeof mv->msg, "Saved the summary as a note on that function."); break;
    case MVR_PATH: apply_path(mv, res); break;
    case MVR_CODELINE:
        if (c.aux == mv->code_rev) {
            copy(mv->code_summary, sizeof mv->code_summary, jstr(res, "summary"));
            copy(mv->code_id, sizeof mv->code_id, jstr(res, "id"));
            mv->code_in_map = 1;
            mv->code_stale = mv->code_unverified = 0;
            {
                const cJSON *flags = cJSON_GetObjectItemCaseSensitive(res, "flags"), *f;
                cJSON_ArrayForEach(f, flags)
                {
                    if (cJSON_IsString(f) && f->valuestring) {
                        if (strcmp(f->valuestring, "stale") == 0) mv->code_stale = 1;
                        if (strcmp(f->valuestring, "unverified") == 0) mv->code_unverified = 1;
                    }
                }
            }
        }
        break;
    }
}
