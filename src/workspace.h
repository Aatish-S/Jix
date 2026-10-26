/* Portable helpers for workspace management: the recent-folders list (most
 * recent first, persisted one path per line) and path display. The Win32
 * dialogs and the bridge calls live in main.c. */
#ifndef WORKSPACE_H
#define WORKSPACE_H

#include <stddef.h>

#define WS_RECENT_MAX 8
#define WS_PATH_MAX 520 /* UTF-8 bytes */

typedef struct {
    char paths[WS_RECENT_MAX][WS_PATH_MAX];
    int n;
} RecentList;

/* Move/insert `path` at the front. Paths compare case-insensitively and ignore
 * a trailing slash; the list is capped at WS_RECENT_MAX. Empty paths are ignored. */
void recent_add(RecentList *r, const char *path);
void recent_remove(RecentList *r, const char *path);
/* Missing file is not an error (empty list, returns 0). Returns -1 on I/O failure when saving. */
int recent_load(RecentList *r, const char *file);
int recent_save(const RecentList *r, const char *file);

/* Last path component, ignoring trailing slashes ("C:\\a\\b\\" -> "b"). Returns `path` if none. */
const char *ws_basename(const char *path, char *buf, size_t n);
/* Human-readable size: "812 B", "4.2 KB", "1.5 MB". */
void ws_format_size(unsigned long long bytes, char *buf, size_t n);

#endif
