#include "annotate_ui.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void copy(char *dst, size_t n, const char *src)
{
    if (!n) return;
    snprintf(dst, n, "%s", src ? src : "");
}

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

void annotate_options_defaults(AnnOptions *o)
{
    o->max_functions = 25; /* a first try, not an overnight run */
    o->min_size = 16;
    o->dry_run = 0;
    o->comments = 1;
    o->resume = 0;
    o->name_mode = ANN_NAMES_AUTO; /* FUN_ names first; minified names (a, b1) when there are none - what Android/DEX programs have */
}

const char *annotate_name_mode_id(int mode)
{
    static const char *const ids[ANN_NAME_MODES] = {"auto", "unnamed", "obfuscated", "all"};
    return mode >= 0 && mode < ANN_NAME_MODES ? ids[mode] : ids[0];
}

const char *annotate_name_mode_label(int mode)
{
    static const char *const labels[ANN_NAME_MODES] = {"Auto (FUN_ first, then a/b1 style)", "Generated only (FUN_xxxx)",
                                                       "Obfuscated (FUN_xxxx and a, b1 ...)", "All functions, even named"};
    return mode >= 0 && mode < ANN_NAME_MODES ? labels[mode] : labels[0];
}

cJSON *annotate_build_start(const LlmConfig *llm, const AnnOptions *o, char *err, size_t errn)
{
    cJSON *p, *l, *opt;
    if (!llm->model[0]) {
        snprintf(err, errn, "Choose a model first (Settings > Connections).");
        return NULL;
    }
    p = cJSON_CreateObject();
    l = cJSON_AddObjectToObject(p, "llm");
    cJSON_AddStringToObject(l, "model", llm->model);
    cJSON_AddStringToObject(l, "dialect", llm->provider == LLM_PROVIDER_OLLAMA ? "ollama" : "openai");
    cJSON_AddStringToObject(l, "host", llm->host);
    cJSON_AddNumberToObject(l, "port", llm->port);
    if (llm->provider == LLM_PROVIDER_CUSTOM && llm->path[0]) cJSON_AddStringToObject(l, "path", llm->path);
    if (llm->api_key[0]) cJSON_AddStringToObject(l, "api_key", llm->api_key);
    if (llm->num_ctx > 0) cJSON_AddNumberToObject(l, "num_ctx", llm->num_ctx);
    opt = cJSON_AddObjectToObject(p, "options");
    cJSON_AddNumberToObject(opt, "max_functions", o->max_functions < 0 ? 0 : o->max_functions);
    cJSON_AddNumberToObject(opt, "min_size", o->min_size < 0 ? 0 : o->min_size);
    cJSON_AddStringToObject(opt, "name_mode", annotate_name_mode_id(o->name_mode));
    cJSON_AddBoolToObject(opt, "apply", !o->dry_run);
    cJSON_AddBoolToObject(opt, "comments", o->comments != 0);
    cJSON_AddBoolToObject(p, "resume", o->resume != 0);
    return p;
}

int annotate_parse_status(const cJSON *r, AnnStatus *st)
{
    memset(st, 0, sizeof *st);
    if (!cJSON_IsObject(r)) return -1;
    copy(st->state, sizeof st->state, str_of(r, "state"));
    copy(st->phase, sizeof st->phase, str_of(r, "phase"));
    copy(st->stopped, sizeof st->stopped, str_of(r, "stopped"));
    copy(st->error, sizeof st->error, str_of(r, "error"));
    st->done = (int)num_of(r, "done");
    st->total = (int)num_of(r, "total");
    st->elapsed_s = num_of(r, "elapsed_s");
    {
        /* the counts sit at the top level while running and under "counts" once finished */
        const cJSON *c = cJSON_GetObjectItemCaseSensitive(r, "counts");
        const cJSON *src = cJSON_IsObject(c) ? c : r;
        const cJSON *u = cJSON_GetObjectItemCaseSensitive(r, "model_usage");
        st->renamed = (int)num_of(src, "renamed");
        st->proposed = (int)num_of(src, "proposed");
        st->abstained = (int)num_of(src, "abstained");
        st->failed = (int)num_of(src, "failed");
        st->skipped = (int)num_of(src, "skipped");
        if (cJSON_IsObject(u)) {
            st->requests = (long)num_of(u, "requests");
            st->prompt_tokens = (long)num_of(u, "prompt_tokens");
            st->completion_tokens = (long)num_of(u, "completion_tokens");
        }
    }
    return 0;
}

int annotate_is_running(const AnnStatus *st)
{
    return strcmp(st->state, "running") == 0;
}

void annotate_progress_text(const AnnStatus *st, char *out, size_t n)
{
    if (st->total > 0) snprintf(out, n, "%d / %d", st->done, st->total);
    else if (st->phase[0]) snprintf(out, n, "%s", st->phase);
    else snprintf(out, n, "%s", st->state[0] ? st->state : "idle");
}

float annotate_fraction(const AnnStatus *st)
{
    float f;
    if (st->total <= 0) return strcmp(st->state, "done") == 0 ? 1.0f : 0.0f;
    f = (float)st->done / (float)st->total;
    return f < 0.0f ? 0.0f : f > 1.0f ? 1.0f : f;
}

void annotate_format_entry(const cJSON *e, char *out, size_t n)
{
    const char *name = str_of(e, "name"), *summary = str_of(e, "summary");
    char tail[200];
    tail[0] = '\0';
    if (summary[0]) snprintf(tail, sizeof tail, "  %.150s", summary);
    if (name[0])
        snprintf(out, n, "%s %s -> %s (%.2f)%s", str_of(e, "address"), str_of(e, "old_name"), name, num_of(e, "confidence"), tail);
    else
        snprintf(out, n, "%s %s [%s: %.80s]%s", str_of(e, "address"), str_of(e, "old_name"), str_of(e, "status")[0] ? str_of(e, "status") : "skipped",
                 str_of(e, "reason"), tail);
}

int annotate_parse_count(const char *text, int fallback)
{
    char *end;
    long v;
    if (!text) return fallback;
    while (*text && isspace((unsigned char)*text)) text++;
    if (!*text) return fallback;
    v = strtol(text, &end, 10);
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end || v < 0 || v > 1000000) return fallback;
    return (int)v;
}
