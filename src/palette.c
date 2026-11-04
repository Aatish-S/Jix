#include "palette.h"

#include <ctype.h>
#include <string.h>

static int lower(int c) { return tolower((unsigned char)c); }

/* position of `word` in `text` (case-insensitive), or -1 */
static int find_sub(const char *text, const char *word, size_t wl)
{
    size_t i, tl = strlen(text), j;
    if (wl == 0) return 0;
    for (i = 0; i + wl <= tl; i++) {
        for (j = 0; j < wl; j++)
            if (lower(text[i + j]) != lower(word[j])) break;
        if (j == wl) return (int)i;
    }
    return -1;
}

/* letters of `word` in order somewhere in `text` */
static int is_subsequence(const char *text, const char *word, size_t wl)
{
    size_t i = 0, j = 0, tl = strlen(text);
    while (i < tl && j < wl) {
        if (lower(text[i]) == lower(word[j])) j++;
        i++;
    }
    return j == wl;
}

int pal_score(const char *query, const char *text)
{
    int score = 0, words = 0;
    const char *p = query ? query : "";
    if (!text) return 0;
    for (;;) {
        size_t wl;
        int pos;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        wl = strcspn(p, " \t");
        pos = find_sub(text, p, wl);
        if (pos >= 0) {
            score += 100 - (pos > 60 ? 60 : pos); /* earlier is better */
            if (pos == 0 || text[pos - 1] == ' ' || text[pos - 1] == '_') score += 20; /* at the start of a word */
        } else if (wl >= 2 && is_subsequence(text, p, wl)) {
            score += 10;
        } else {
            return 0;
        }
        words++;
        p += wl;
    }
    return words ? score : 1;
}

int pal_rank(const char *const *labels, int n, const char *query, int *out, int max)
{
    int scores[512], idx[512], i, k, m = 0;
    if (n > 512) n = 512;
    for (i = 0; i < n; i++) {
        int s = pal_score(query, labels[i]);
        if (s > 0) {
            scores[m] = s;
            idx[m++] = i;
        }
    }
    for (i = 1; i < m; i++) { /* insertion sort: stable, and n is small */
        int s = scores[i], x = idx[i];
        for (k = i - 1; k >= 0 && scores[k] < s; k--) {
            scores[k + 1] = scores[k];
            idx[k + 1] = idx[k];
        }
        scores[k + 1] = s;
        idx[k + 1] = x;
    }
    if (m > max) m = max;
    for (i = 0; i < m; i++) out[i] = idx[i];
    return m;
}
