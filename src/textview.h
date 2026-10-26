/* Text buffer with a cached, word-wrapped line index, for virtualised
 * rendering in an immediate-mode list view (only visible rows are drawn). */
#ifndef TEXTVIEW_H
#define TEXTVIEW_H

#include <stddef.h>

typedef struct {
    char *text;
    size_t len, cap;
    unsigned version;        /* bumped on every mutation */
    size_t *start, *length;  /* per display line */
    unsigned char *cont;     /* 1 if the row continues a wrapped line */
    int nlines, lines_cap;
    int built_cols;
    unsigned built_version;
    int built;
} TextView;

void tv_free(TextView *t);
void tv_clear(TextView *t);
int tv_set(TextView *t, const char *s);
int tv_append(TextView *t, const char *s, size_t n);
int tv_appendf(TextView *t, const char *fmt, ...);
/* (Re)builds the line index for `cols` characters per row (<=0: no wrapping). */
void tv_layout(TextView *t, int cols);

#endif
