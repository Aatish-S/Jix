#include "bookmarks.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"

static void copy(char *dst, size_t n, const char *src)
{
    snprintf(dst, n, "%s", src ? src : "");
}

void bm_init(BookmarkList *b)
{
    b->items = NULL;
    b->n = b->cap = 0;
}

void bm_free(BookmarkList *b)
{
    free(b->items);
    bm_init(b);
}

int bm_find(const BookmarkList *b, const char *addr)
{
    int i;
    for (i = 0; i < b->n; i++)
        if (!strcmp(b->items[i].addr, addr)) return i;
    return -1;
}

static int push(BookmarkList *b, const char *addr, const char *name, const char *note)
{
    Bookmark *m;
    if (b->n >= BM_MAX) return -1;
    if (b->n == b->cap) {
        int cap = b->cap ? b->cap * 2 : 16;
        Bookmark *p = (Bookmark *)realloc(b->items, (size_t)cap * sizeof *p);
        if (!p) return -1;
        b->items = p;
        b->cap = cap;
    }
    m = &b->items[b->n++];
    copy(m->addr, sizeof m->addr, addr);
    copy(m->name, sizeof m->name, name);
    copy(m->note, sizeof m->note, note);
    return 0;
}

int bm_toggle(BookmarkList *b, const char *addr, const char *name)
{
    int i = bm_find(b, addr);
    if (i >= 0) {
        bm_remove(b, i);
        return 0;
    }
    return push(b, addr, name, "") == 0 ? 1 : -1;
}

void bm_remove(BookmarkList *b, int i)
{
    if (i < 0 || i >= b->n) return;
    memmove(&b->items[i], &b->items[i + 1], (size_t)(b->n - i - 1) * sizeof *b->items);
    b->n--;
}

void bm_set_note(BookmarkList *b, int i, const char *note)
{
    if (i >= 0 && i < b->n) copy(b->items[i].note, sizeof b->items[i].note, note);
}

int bm_load(BookmarkList *b, const char *file)
{
    FILE *f = fopen(file, "rb");
    long len;
    char *buf;
    cJSON *root, *e;
    bm_free(b);
    if (!f) return 0;
    fseek(f, 0, SEEK_END);
    len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len < 0 || len > (4 << 20) || !(buf = (char *)malloc((size_t)len + 1))) {
        fclose(f);
        return -1;
    }
    len = (long)fread(buf, 1, (size_t)len, f);
    buf[len] = '\0';
    fclose(f);
    root = cJSON_Parse(buf);
    free(buf);
    if (!cJSON_IsArray(root)) {
        cJSON_Delete(root);
        return -1;
    }
    cJSON_ArrayForEach(e, root)
    {
        const cJSON *a = cJSON_GetObjectItemCaseSensitive(e, "address");
        const cJSON *nm = cJSON_GetObjectItemCaseSensitive(e, "name");
        const cJSON *nt = cJSON_GetObjectItemCaseSensitive(e, "note");
        if (!cJSON_IsString(a) || !a->valuestring[0] || bm_find(b, a->valuestring) >= 0) continue;
        if (push(b, a->valuestring, cJSON_IsString(nm) ? nm->valuestring : "", cJSON_IsString(nt) ? nt->valuestring : "") < 0) break;
    }
    cJSON_Delete(root);
    return 0;
}

int bm_save(const BookmarkList *b, const char *file)
{
    cJSON *root = cJSON_CreateArray();
    char *text;
    FILE *f;
    int i, ok;
    for (i = 0; i < b->n; i++) {
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "address", b->items[i].addr);
        cJSON_AddStringToObject(o, "name", b->items[i].name);
        cJSON_AddStringToObject(o, "note", b->items[i].note);
        cJSON_AddItemToArray(root, o);
    }
    text = cJSON_Print(root);
    cJSON_Delete(root);
    if (!text) return -1;
    f = fopen(file, "wb");
    if (!f) {
        free(text);
        return -1;
    }
    ok = fwrite(text, 1, strlen(text), f) == strlen(text);
    ok = (fclose(f) == 0) && ok;
    free(text);
    return ok ? 0 : -1;
}

void bm_file_name(const char *program, char *out, size_t n)
{
    char clean[120];
    size_t i, k = 0;
    for (i = 0; program && program[i] && k + 1 < sizeof clean; i++) {
        unsigned char c = (unsigned char)program[i];
        clean[k++] = (isalnum(c) || c == '.' || c == '-' || c == '_') ? (char)c : '_';
    }
    clean[k] = '\0';
    snprintf(out, n, "bookmarks-%s.json", k ? clean : "program");
}
