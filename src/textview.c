#include "textview.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void tv_free(TextView *t)
{
    free(t->text);
    free(t->start);
    free(t->length);
    free(t->cont);
    memset(t, 0, sizeof *t);
}

void tv_clear(TextView *t)
{
    t->len = 0;
    if (t->text) t->text[0] = '\0';
    t->version++;
}

int tv_append(TextView *t, const char *s, size_t n)
{
    if (t->len + n + 1 > t->cap) {
        size_t nc = t->cap ? t->cap : 1024;
        char *p;
        while (nc < t->len + n + 1) nc *= 2;
        p = (char *)realloc(t->text, nc);
        if (!p) return -1;
        t->text = p;
        t->cap = nc;
    }
    memcpy(t->text + t->len, s, n);
    t->len += n;
    t->text[t->len] = '\0';
    t->version++;
    return 0;
}

int tv_set(TextView *t, const char *s)
{
    tv_clear(t);
    return tv_append(t, s, strlen(s));
}

int tv_appendf(TextView *t, const char *fmt, ...)
{
    char stack[512], *heap = NULL, *buf = stack;
    va_list ap, ap2;
    int n, rc;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    n = vsnprintf(stack, sizeof stack, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return -1;
    }
    if ((size_t)n >= sizeof stack) {
        heap = (char *)malloc((size_t)n + 1);
        if (!heap) {
            va_end(ap2);
            return -1;
        }
        vsnprintf(heap, (size_t)n + 1, fmt, ap2);
        buf = heap;
    }
    va_end(ap2);
    rc = tv_append(t, buf, (size_t)n);
    free(heap);
    return rc;
}

static int push_line(TextView *t, size_t start, size_t len, int cont)
{
    if (t->nlines == t->lines_cap) {
        int nc = t->lines_cap ? t->lines_cap * 2 : 256;
        size_t *s = (size_t *)realloc(t->start, (size_t)nc * sizeof *s);
        size_t *l;
        if (!s) return -1;
        t->start = s;
        l = (size_t *)realloc(t->length, (size_t)nc * sizeof *l);
        if (!l) return -1;
        t->length = l;
        {
            unsigned char *k = (unsigned char *)realloc(t->cont, (size_t)nc);
            if (!k) return -1;
            t->cont = k;
        }
        t->lines_cap = nc;
    }
    t->start[t->nlines] = start;
    t->length[t->nlines] = len;
    t->cont[t->nlines] = (unsigned char)cont;
    t->nlines++;
    return 0;
}

void tv_layout(TextView *t, int cols)
{
    size_t p = 0;
    if (t->built && t->built_version == t->version && t->built_cols == cols) return;
    if (cols > 0 && cols < 8) cols = 8;
    t->nlines = 0;
    while (p < t->len) {
        const char *nl = (const char *)memchr(t->text + p, '\n', t->len - p);
        size_t e = nl ? (size_t)(nl - t->text) : t->len, q = p;
        if (cols > 0) {
            while (e - q > (size_t)cols) {
                size_t br = q + (size_t)cols, k = br;
                while (k > q + (size_t)cols / 2 && t->text[k] != ' ') k--;
                if (t->text[k] == ' ' && k > q + (size_t)cols / 2) {
                    if (push_line(t, q, k - q, q != p) < 0) return;
                    q = k + 1;
                } else {
                    while (br > q + 1 && ((unsigned char)t->text[br] & 0xC0) == 0x80) br--; /* UTF-8 safe */
                    if (push_line(t, q, br - q, q != p) < 0) return;
                    q = br;
                }
            }
        }
        if (push_line(t, q, e - q, q != p) < 0) return;
        p = e + 1;
    }
    t->built = 1;
    t->built_cols = cols;
    t->built_version = t->version;
}
