#include "analysis.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *dup_str(const char *s)
{
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

static void set_err(char *err, size_t n, const char *msg)
{
    if (err && n) snprintf(err, n, "%s", msg);
}

/* String field, or "" when absent / wrong type. Always malloc'd. */
static char *str_field(const cJSON *o, const char *key)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    return dup_str(cJSON_IsString(v) && v->valuestring ? v->valuestring : "");
}

/* Models often return arrays as a JSON-encoded string. Parses it if so;
 * *owned receives the parsed tree that the caller must delete. */
static const cJSON *array_field(const cJSON *o, const char *key, cJSON **owned)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    *owned = NULL;
    if (cJSON_IsString(v) && v->valuestring) {
        *owned = cJSON_Parse(v->valuestring);
        v = *owned;
    }
    return cJSON_IsArray(v) ? v : NULL;
}

/* Strips a leading ```lang line and a trailing ``` fence if present. */
static char *strip_fences(const char *s)
{
    const char *start = s, *end;
    size_t n;
    char *out;
    while (isspace((unsigned char)*start)) start++;
    if (strncmp(start, "```", 3) == 0) {
        const char *nl = strchr(start, '\n');
        start = nl ? nl + 1 : start + 3;
    }
    end = start + strlen(start);
    while (end > start && isspace((unsigned char)end[-1])) end--;
    if (end - start >= 3 && strncmp(end - 3, "```", 3) == 0) {
        end -= 3;
        while (end > start && isspace((unsigned char)end[-1])) end--;
    }
    n = (size_t)(end - start);
    out = (char *)malloc(n + 2);
    if (!out) return NULL;
    memcpy(out, start, n);
    out[n] = '\0';
    return out;
}

char *analysis_normalize_text(const char *s)
{
    size_t n = 0;
    const char *p;
    char *out, *w;
    for (p = s; *p; p++) n += (*p == '\t') ? 4 : 1;
    out = (char *)malloc(n + 1);
    if (!out) return NULL;
    for (p = s, w = out; *p; p++) {
        if (*p == '\r') continue;
        if (*p == '\t') {
            memcpy(w, "    ", 4);
            w += 4;
        } else
            *w++ = *p;
    }
    *w = '\0';
    return out;
}

/* ---- refactor ---------------------------------------------------------- */

int analysis_parse_refactor(const cJSON *args, RefactorResult *out, char *err, size_t errsz)
{
    const cJSON *code;
    cJSON *owned = NULL;
    const cJSON *renames;
    char *raw;
    memset(out, 0, sizeof *out);
    if (!cJSON_IsObject(args)) {
        set_err(err, errsz, "tool arguments are not an object");
        return -1;
    }
    code = cJSON_GetObjectItemCaseSensitive(args, "refactored_code");
    if (!cJSON_IsString(code) || !code->valuestring || !*code->valuestring) {
        set_err(err, errsz, "model returned no 'refactored_code'");
        return -1;
    }
    raw = strip_fences(code->valuestring);
    out->code = raw ? analysis_normalize_text(raw) : NULL;
    free(raw);
    out->summary = str_field(args, "summary");
    if (!out->code || !out->summary) {
        analysis_free_refactor(out);
        set_err(err, errsz, "out of memory");
        return -1;
    }
    renames = array_field(args, "renamed_symbols", &owned);
    if (renames) {
        int cnt = cJSON_GetArraySize(renames), i = 0;
        const cJSON *it;
        out->renames = (RenameEntry *)calloc((size_t)(cnt ? cnt : 1), sizeof(RenameEntry));
        if (out->renames) {
            cJSON_ArrayForEach(it, renames)
            {
                if (!cJSON_IsObject(it)) continue;
                out->renames[i].old_name = str_field(it, "old");
                out->renames[i].new_name = str_field(it, "new");
                out->renames[i].reason = str_field(it, "reason");
                if (!*out->renames[i].old_name || !*out->renames[i].new_name) {
                    free(out->renames[i].old_name);
                    free(out->renames[i].new_name);
                    free(out->renames[i].reason);
                    memset(&out->renames[i], 0, sizeof(RenameEntry));
                    continue;
                }
                i++;
            }
            out->n_renames = i;
        }
    }
    cJSON_Delete(owned);
    return 0;
}

void analysis_free_refactor(RefactorResult *r)
{
    int i;
    for (i = 0; i < r->n_renames; i++) {
        free(r->renames[i].old_name);
        free(r->renames[i].new_name);
        free(r->renames[i].reason);
    }
    free(r->renames);
    free(r->code);
    free(r->summary);
    memset(r, 0, sizeof *r);
}

/* ---- overflow findings ------------------------------------------------- */

const char *severity_name(Severity s)
{
    static const char *const names[] = {"LOW", "MEDIUM", "HIGH", "CRITICAL"};
    return (unsigned)s < 4 ? names[s] : "MEDIUM";
}

static Severity parse_severity(const cJSON *v)
{
    static const char *const names[] = {"low", "medium", "high", "critical"};
    int i;
    if (!cJSON_IsString(v) || !v->valuestring) return SEV_MEDIUM;
    for (i = 0; i < 4; i++) {
        const char *a = names[i], *b = v->valuestring;
        while (*a && tolower((unsigned char)*b) == *a) a++, b++;
        if (!*a && !*b) return (Severity)i;
    }
    return SEV_MEDIUM;
}

static int parse_line(const cJSON *v)
{
    if (cJSON_IsNumber(v)) return v->valueint;
    if (cJSON_IsString(v) && v->valuestring) return atoi(v->valuestring);
    return 0;
}

int analysis_parse_overflow(const cJSON *args, OverflowResult *out, char *err, size_t errsz)
{
    cJSON *owned = NULL;
    const cJSON *arr, *it;
    int cnt, i = 0;
    memset(out, 0, sizeof *out);
    if (!cJSON_IsObject(args)) {
        set_err(err, errsz, "tool arguments are not an object");
        return -1;
    }
    arr = array_field(args, "findings", &owned);
    if (!arr) {
        cJSON_Delete(owned);
        set_err(err, errsz, "model returned no 'findings' array");
        return -1;
    }
    cnt = cJSON_GetArraySize(arr);
    out->items = (Finding *)calloc((size_t)(cnt ? cnt : 1), sizeof(Finding));
    out->summary = str_field(args, "summary");
    if (!out->items || !out->summary) {
        cJSON_Delete(owned);
        analysis_free_overflow(out);
        set_err(err, errsz, "out of memory");
        return -1;
    }
    cJSON_ArrayForEach(it, arr)
    {
        Finding *f = &out->items[i];
        if (!cJSON_IsObject(it)) continue;
        f->line = parse_line(cJSON_GetObjectItemCaseSensitive(it, "line"));
        f->severity = parse_severity(cJSON_GetObjectItemCaseSensitive(it, "severity"));
        f->type = str_field(it, "type");
        f->description = str_field(it, "description");
        f->suggestion = str_field(it, "suggestion");
        if (f->line < 1 || !*f->description) { /* unusable without a location and a reason */
            free(f->type);
            free(f->description);
            free(f->suggestion);
            memset(f, 0, sizeof *f);
            continue;
        }
        i++;
    }
    out->n = i;
    cJSON_Delete(owned);
    return 0;
}

void analysis_free_overflow(OverflowResult *r)
{
    int i;
    for (i = 0; i < r->n; i++) {
        free(r->items[i].type);
        free(r->items[i].description);
        free(r->items[i].suggestion);
    }
    free(r->items);
    free(r->summary);
    memset(r, 0, sizeof *r);
}

/* ---- annotation -------------------------------------------------------- */

static int cmp_line(const void *a, const void *b)
{
    const Finding *x = *(const Finding *const *)a, *y = *(const Finding *const *)b;
    if (x->line != y->line) return x->line < y->line ? -1 : 1;
    return (x > y) - (x < y); /* stable for equal lines */
}

/* One-line, comment-safe rendering of a finding. */
static void format_comment(char *dst, size_t n, const Finding *f)
{
    size_t w = (size_t)snprintf(dst, n, "/* [%s] %s%s", severity_name(f->severity), f->type,
                                *f->type ? ": " : "");
    const char *p;
    for (p = f->description; *p && w + 8 < n; p++) {
        if (p[0] == '*' && p[1] == '/') {
            dst[w++] = '*';
            dst[w++] = ' ';
        } else if (*p == '\n' || *p == '\r')
            dst[w++] = ' ';
        else
            dst[w++] = *p;
    }
    if (w + 4 < n) {
        memcpy(dst + w, " */", 4);
    } else {
        memcpy(dst + n - 4, "*/", 3);
        dst[n - 1] = '\0';
    }
}

char *analysis_annotate_code(const char *code, const OverflowResult *r)
{
    enum { COMMENT_MAX = 600 };
    const Finding **order = NULL;
    size_t cap, len = 0;
    char *out, comment[COMMENT_MAX];
    const char *p = code;
    int line = 1, next = 0, i;

    if (r->n > 0) {
        order = (const Finding **)malloc((size_t)r->n * sizeof *order);
        if (!order) return NULL;
        for (i = 0; i < r->n; i++) order[i] = &r->items[i];
        qsort(order, (size_t)r->n, sizeof *order, cmp_line);
    }
    cap = strlen(code) + (size_t)r->n * (COMMENT_MAX + 128) + 2;
    out = (char *)malloc(cap);
    if (!out) {
        free(order);
        return NULL;
    }
    while (*p || next < r->n) {
        const char *nl = strchr(p, '\n');
        size_t n = nl ? (size_t)(nl - p) : strlen(p);
        size_t indent = 0;
        int last = (*p == '\0'); /* code exhausted: flush remaining findings at the end */
        while (indent < n && indent < 64 && p[indent] == ' ') indent++;
        while (next < r->n && (order[next]->line <= line || last)) {
            format_comment(comment, sizeof comment, order[next]);
            memset(out + len, ' ', indent);
            len += indent;
            len += (size_t)sprintf(out + len, "%s\n", comment);
            next++;
        }
        if (last) break;
        memcpy(out + len, p, n);
        len += n;
        if (nl) out[len++] = '\n';
        p = nl ? nl + 1 : p + n;
        line++;
    }
    out[len] = '\0';
    free(order);
    return out;
}
