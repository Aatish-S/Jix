#include "activity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *str_of(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsString(v) && v->valuestring ? v->valuestring : "";
}

static double num_of(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return cJSON_IsNumber(v) ? v->valuedouble : 0.0;
}

static void copy(char *dst, size_t n, const char *src)
{
    snprintf(dst, n, "%s", src ? src : "");
}

static char *dup_str(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char *)malloc(n);
    if (p) memcpy(p, s, n);
    return p;
}

void al_init(AlLog *a)
{
    memset(a, 0, sizeof *a);
    a->calls = (AlCall *)calloc(AL_MAX_CALLS, sizeof(AlCall));
    a->follow = 1;
}

static void free_calls(AlLog *a)
{
    int i;
    for (i = 0; i < a->n; i++) free(a->calls[i].preview);
    a->n = 0;
}

void al_free(AlLog *a)
{
    free_calls(a);
    free(a->calls);
    a->calls = NULL;
    tv_free(&a->detail);
}

void al_forget(AlLog *a)
{
    free_calls(a);
    a->epoch[0] = '\0';
    a->rev = 0;
    a->primed = 0;
    a->fresh = a->edits_done = a->notes_done = 0;
    a->detail_call[0] = '\0';
    a->detail_rev = 0;
    tv_clear(&a->detail);
}

cJSON *al_poll_params(const AlLog *a)
{
    cJSON *p = cJSON_CreateObject();
    cJSON_AddNumberToObject(p, "since", (double)a->rev);
    cJSON_AddStringToObject(p, "epoch", a->epoch);
    cJSON_AddNumberToObject(p, "limit", AL_MAX_CALLS);
    return p;
}

static AlState state_of(const char *s)
{
    return !strcmp(s, "ok") ? AL_OK : !strcmp(s, "error") ? AL_ERROR : AL_RUNNING;
}

static AlKind kind_of(const char *s)
{
    return !strcmp(s, "edit") ? AK_EDIT : !strcmp(s, "notes") ? AK_NOTES : !strcmp(s, "open") ? AK_OPEN : AK_READ;
}

static int find_index(const AlLog *a, const char *call)
{
    int i;
    for (i = a->n - 1; i >= 0; i--)
        if (!strcmp(a->calls[i].call, call)) return i;
    return -1;
}

const AlCall *al_find(const AlLog *a, const char *call)
{
    int i = call && call[0] ? find_index(a, call) : -1;
    return i >= 0 ? &a->calls[i] : NULL;
}

static void fill(AlCall *c, const cJSON *e)
{
    const char *preview = str_of(e, "preview");
    copy(c->call, sizeof c->call, str_of(e, "call"));
    copy(c->tool, sizeof c->tool, str_of(e, "tool"));
    copy(c->client, sizeof c->client, str_of(e, "client"));
    copy(c->args, sizeof c->args, str_of(e, "args"));
    c->state = state_of(str_of(e, "state"));
    c->kind = kind_of(str_of(e, "kind"));
    c->t = num_of(e, "t");
    c->ms = (int)num_of(e, "ms");
    c->size = (int)num_of(e, "size");
    c->rev = (long)num_of(e, "rev");
    if (!c->preview || strcmp(c->preview, preview) != 0) {
        free(c->preview);
        c->preview = dup_str(preview);
    }
}

int al_apply(AlLog *a, const cJSON *r)
{
    const cJSON *events, *e;
    int changed = 0, added = 0;
    if (!cJSON_IsObject(r) || !a->calls) return -1;
    events = cJSON_GetObjectItemCaseSensitive(r, "events");
    if (!cJSON_IsArray(events)) return -1;
    if (strcmp(str_of(r, "epoch"), a->epoch) != 0) { /* another bridge session (or the first look): start over */
        free_calls(a);
        copy(a->epoch, sizeof a->epoch, str_of(r, "epoch"));
        a->primed = 0;
        a->fresh = a->edits_done = a->notes_done = 0; /* whatever was pending belonged to the old session */
    }
    cJSON_ArrayForEach(e, events)
    {
        const char *id = str_of(e, "call");
        AlState before = AL_RUNNING;
        int i, is_new = 0;
        if (!id[0]) continue;
        i = find_index(a, id);
        if (i < 0) {
            if (a->n == AL_MAX_CALLS) { /* the bridge keeps as many; drop the oldest */
                free(a->calls[0].preview);
                memmove(&a->calls[0], &a->calls[1], (size_t)(AL_MAX_CALLS - 1) * sizeof(AlCall));
                a->n--;
            }
            i = a->n++;
            memset(&a->calls[i], 0, sizeof a->calls[i]);
            is_new = 1;
            added++;
        } else {
            before = a->calls[i].state;
        }
        fill(&a->calls[i], e);
        changed++;
        if (a->primed) {
            if (is_new) a->fresh++;
            if ((is_new || before == AL_RUNNING) && a->calls[i].state == AL_OK) {
                if (a->calls[i].kind == AK_EDIT) a->edits_done++;
                else if (a->calls[i].kind == AK_NOTES) a->notes_done++;
            }
        }
    }
    if (added > 0) { /* calls reported after they finished can arrive out of order: keep them by start time */
        int i, j;
        for (i = 1; i < a->n; i++)
            for (j = i; j > 0 && a->calls[j - 1].t > a->calls[j].t; j--) {
                AlCall tmp = a->calls[j - 1];
                a->calls[j - 1] = a->calls[j];
                a->calls[j] = tmp;
            }
    }
    a->rev = (long)num_of(r, "rev");
    a->primed = 1;
    return changed;
}

void al_take(AlLog *a, int *fresh, int *edits, int *notes)
{
    if (fresh) *fresh = a->fresh;
    if (edits) *edits = a->edits_done;
    if (notes) *notes = a->notes_done;
    a->fresh = a->edits_done = a->notes_done = 0;
}

int al_running(const AlLog *a)
{
    int i, n = 0;
    for (i = 0; i < a->n; i++) n += a->calls[i].state == AL_RUNNING;
    return n;
}

int al_errors(const AlLog *a)
{
    int i, n = 0;
    for (i = 0; i < a->n; i++) n += a->calls[i].state == AL_ERROR;
    return n;
}

int al_changes(const AlLog *a)
{
    int i, n = 0;
    for (i = 0; i < a->n; i++) n += a->calls[i].state == AL_OK && (a->calls[i].kind == AK_EDIT || a->calls[i].kind == AK_NOTES);
    return n;
}

int al_visible(const AlLog *a, const AlCall *c)
{
    if (a->filter == AL_SHOW_CHANGES) return c->kind == AK_EDIT || c->kind == AK_NOTES;
    if (a->filter == AL_SHOW_ERRORS) return c->state == AL_ERROR;
    return 1;
}

int al_count_visible(const AlLog *a)
{
    int i, n = 0;
    for (i = 0; i < a->n; i++) n += al_visible(a, &a->calls[i]);
    return n;
}

const AlCall *al_newest_visible(const AlLog *a)
{
    int i;
    for (i = a->n - 1; i >= 0; i--)
        if (al_visible(a, &a->calls[i])) return &a->calls[i];
    return NULL;
}

const char *al_filter_label(int filter)
{
    static const char *const labels[AL_FILTERS] = {"Every call", "Changes only (edits and notes)", "Failed calls only"};
    return filter >= 0 && filter < AL_FILTERS ? labels[filter] : labels[0];
}

const char *al_kind_label(AlKind k)
{
    switch (k) {
    case AK_NOTES: return "note";
    case AK_EDIT: return "EDIT";
    case AK_OPEN: return "open";
    default: return "read";
    }
}

static void clock_text(double t, char *out, size_t n)
{
    time_t tt = (time_t)t;
    struct tm *tm = t > 0 ? localtime(&tt) : NULL;
    if (!tm || !strftime(out, n, "%H:%M:%S", tm)) snprintf(out, n, "--:--:--");
}

void al_row_text(const AlCall *c, char *out, size_t n)
{
    char clock[16], result[40];
    clock_text(c->t, clock, sizeof clock);
    if (c->state == AL_RUNNING) snprintf(result, sizeof result, "running...");
    else snprintf(result, sizeof result, "%s, %d ms", c->state == AL_OK ? "ok" : "FAILED", c->ms);
    snprintf(out, n, "%s  %-4s  %s  %s   -> %s", clock, al_kind_label(c->kind), c->tool, c->args, result);
}

void al_summary(const AlLog *a, char *out, size_t n)
{
    const char *who = "";
    int i;
    for (i = a->n - 1; i >= 0 && !who[0]; i--) who = a->calls[i].client;
    if (a->unsupported) {
        snprintf(out, n, "This Jix bridge is too old to report agent activity: restart Jix from the updated folder.");
        return;
    }
    snprintf(out, n, "%s%s%d calls, %d running, %d failed, %d changes", who, who[0] ? ": " : "", a->n, al_running(a), al_errors(a), al_changes(a));
}

TextView *al_detail(AlLog *a)
{
    const AlCall *c = al_find(a, a->sel);
    if (!c) {
        if (a->detail.len) tv_clear(&a->detail);
        a->detail_call[0] = '\0';
        return &a->detail;
    }
    if (!strcmp(a->detail_call, c->call) && a->detail_rev == c->rev && a->detail.len) return &a->detail;
    {
        char clock[16], head[200];
        tv_clear(&a->detail);
        clock_text(c->t, clock, sizeof clock);
        snprintf(head, sizeof head, "%s  (%s)%s%s\n", c->tool, al_kind_label(c->kind), c->client[0] ? "   asked by " : "", c->client);
        tv_append(&a->detail, head, strlen(head));
        if (c->state == AL_RUNNING) tv_appendf(&a->detail, "Started %s and still working.\n", clock);
        else
            tv_appendf(&a->detail, "Started %s, %s in %d ms, %d characters in the answer.\n", clock, c->state == AL_OK ? "answered" : "FAILED", c->ms,
                       c->size);
        tv_append(&a->detail, "\nIt asked for:\n", 15);
        tv_appendf(&a->detail, "  %s\n", c->args[0] ? c->args : "(no arguments)");
        if (c->state != AL_RUNNING) {
            tv_appendf(&a->detail, "\n%s:\n", c->state == AL_OK ? "Jix answered" : "Jix refused or failed");
            tv_append(&a->detail, c->preview ? c->preview : "", c->preview ? strlen(c->preview) : 0);
            if (c->preview && c->size > (int)strlen(c->preview)) tv_appendf(&a->detail, "\n[%d more characters not shown]", c->size - (int)strlen(c->preview));
            tv_append(&a->detail, "\n", 1);
        }
        copy(a->detail_call, sizeof a->detail_call, c->call);
        a->detail_rev = c->rev;
    }
    return &a->detail;
}
