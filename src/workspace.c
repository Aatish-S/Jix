#include "workspace.h"

#include <stdio.h>
#include <string.h>

static size_t trimmed_len(const char *s)
{
    size_t n = strlen(s);
    while (n > 1 && (s[n - 1] == '\\' || s[n - 1] == '/') && !(n == 3 && s[1] == ':')) n--;
    return n;
}

static int same_path(const char *a, const char *b)
{
    size_t na = trimmed_len(a), nb = trimmed_len(b), i;
    if (na != nb) return 0;
    for (i = 0; i < na; i++) {
        char x = a[i], y = b[i];
        if (x == '/') x = '\\';
        if (y == '/') y = '\\';
        if ((x | 0x20) != (y | 0x20) && x != y) return 0;
    }
    return 1;
}

void recent_remove(RecentList *r, const char *path)
{
    int i;
    for (i = 0; i < r->n; i++) {
        if (same_path(r->paths[i], path)) {
            memmove(r->paths[i], r->paths[i + 1], (size_t)(r->n - i - 1) * sizeof r->paths[0]);
            r->n--;
            i--;
        }
    }
}

void recent_add(RecentList *r, const char *path)
{
    if (!path || !*path || strlen(path) >= WS_PATH_MAX) return;
    recent_remove(r, path);
    if (r->n == WS_RECENT_MAX) r->n--;
    memmove(r->paths[1], r->paths[0], (size_t)r->n * sizeof r->paths[0]);
    snprintf(r->paths[0], WS_PATH_MAX, "%s", path);
    r->n++;
}

int recent_load(RecentList *r, const char *file)
{
    FILE *f = fopen(file, "rb");
    char line[WS_PATH_MAX + 8];
    RecentList tmp;
    int i;
    memset(r, 0, sizeof *r);
    if (!f) return 0;
    memset(&tmp, 0, sizeof tmp);
    while (fgets(line, sizeof line, f)) {
        size_t n = strlen(line);
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
        if (n && n < WS_PATH_MAX && tmp.n < WS_RECENT_MAX) snprintf(tmp.paths[tmp.n++], WS_PATH_MAX, "%s", line);
    }
    fclose(f);
    /* file is most-recent-first; replay oldest-first so recent_add restores the order and dedupes */
    for (i = tmp.n - 1; i >= 0; i--) recent_add(r, tmp.paths[i]);
    return 0;
}

int recent_save(const RecentList *r, const char *file)
{
    FILE *f = fopen(file, "wb");
    int i, ok = 1;
    if (!f) return -1;
    for (i = 0; i < r->n; i++) ok &= fprintf(f, "%s\n", r->paths[i]) > 0;
    ok &= fclose(f) == 0;
    return ok ? 0 : -1;
}

const char *ws_basename(const char *path, char *buf, size_t n)
{
    size_t end = trimmed_len(path), start = end;
    while (start > 0 && path[start - 1] != '\\' && path[start - 1] != '/') start--;
    if (start == end || n == 0) {
        snprintf(buf, n, "%s", path);
        return buf;
    }
    snprintf(buf, n, "%.*s", (int)(end - start), path + start);
    return buf;
}

void ws_format_size(unsigned long long bytes, char *buf, size_t n)
{
    if (bytes < 1024) snprintf(buf, n, "%llu B", bytes);
    else if (bytes < 1024ull * 1024) snprintf(buf, n, "%.1f KB", (double)bytes / 1024.0);
    else if (bytes < 1024ull * 1024 * 1024) snprintf(buf, n, "%.1f MB", (double)bytes / (1024.0 * 1024.0));
    else snprintf(buf, n, "%.1f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
}
