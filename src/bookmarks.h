/* Bookmarks: functions the user wants to come back to, kept per program in a small JSON file. Portable and unit-tested. */
#ifndef BOOKMARKS_H
#define BOOKMARKS_H

#include <stddef.h>

#define BM_MAX 500

typedef struct {
    char addr[24];
    char name[96];
    char note[120];
} Bookmark;

typedef struct {
    Bookmark *items;
    int n, cap;
} BookmarkList;

void bm_init(BookmarkList *b);
void bm_free(BookmarkList *b);
int bm_find(const BookmarkList *b, const char *addr);              /* index or -1 */
/* Adds the bookmark, or removes it when it exists. Returns 1 added, 0 removed, -1 when full or out of memory. */
int bm_toggle(BookmarkList *b, const char *addr, const char *name);
void bm_remove(BookmarkList *b, int index);
void bm_set_note(BookmarkList *b, int index, const char *note);
/* Missing file: empty list, returns 0. Corrupt file: empty list, returns -1. Entries without an address are dropped. */
int bm_load(BookmarkList *b, const char *file);
int bm_save(const BookmarkList *b, const char *file);              /* 0 ok, -1 on I/O failure */
/* A file name for a program ("a.dll" -> "bookmarks-a.dll.json"): only letters, digits, '.', '-', '_' survive. */
void bm_file_name(const char *program, char *out, size_t n);

#endif
