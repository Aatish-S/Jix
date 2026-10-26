#include "find.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

int find_in_row(const char *s, int n, const char *needle, int from)
{
    int m = (int)strlen(needle), i, j;
    if (m == 0) return -1;
    if (from < 0) from = 0;
    for (i = from; i + m <= n; i++) {
        for (j = 0; j < m && tolower((unsigned char)s[i + j]) == tolower((unsigned char)needle[j]); j++) {}
        if (j == m) return i;
    }
    return -1;
}

int find_count(const TextView *tv, const char *needle)
{
    int r, total = 0, m = (int)strlen(needle);
    if (m == 0 || !tv->built) return 0;
    for (r = 0; r < tv->nlines; r++) {
        int pos = 0, at;
        while ((at = find_in_row(tv->text + tv->start[r], (int)tv->length[r], needle, pos)) >= 0) {
            total++;
            pos = at + m;
        }
    }
    return total;
}

int find_next_row(const TextView *tv, const char *needle, int from_row, int forward)
{
    int step, k, r;
    if (!tv->built || tv->nlines == 0 || !needle[0]) return -1;
    step = forward ? 1 : -1;
    r = from_row < 0 ? (forward ? -1 : tv->nlines) : from_row;
    for (k = 0; k < tv->nlines; k++) {
        r = ((r + step) % tv->nlines + tv->nlines) % tv->nlines;
        if (find_in_row(tv->text + tv->start[r], (int)tv->length[r], needle, 0) >= 0) return r;
    }
    return -1;
}

int parse_hex(const char *s, unsigned long long *out)
{
    unsigned long long v = 0;
    int digits = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (; *s; s++) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
        else return 0;
        if (v >> 60) return 0; /* would overflow 64 bits */
        v = (v << 4) | (unsigned)d;
        digits++;
    }
    if (!digits) return 0;
    *out = v;
    return 1;
}

GotoKind parse_goto(const char *input, unsigned long long *value)
{
    char buf[64];
    size_t n;
    const char *p = input;
    int all_digits = 1;
    size_t i;
    while (*p == ' ' || *p == '\t') p++;
    n = strlen(p);
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
    if (n == 0 || n >= sizeof buf) return GOTO_NONE;
    memcpy(buf, p, n);
    buf[n] = '\0';
    if (buf[0] == '0' && (buf[1] == 'x' || buf[1] == 'X')) return parse_hex(buf, value) ? GOTO_ADDRESS : GOTO_NONE;
    for (i = 0; i < n; i++)
        if (!isdigit((unsigned char)buf[i])) all_digits = 0;
    if (all_digits && n < 10) {
        *value = (unsigned long long)strtoull(buf, NULL, 10);
        return GOTO_LINE;
    }
    return GOTO_NAME;
}
