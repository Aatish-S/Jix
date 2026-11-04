/* Fuzzy matching for the command palette (Ctrl+K): every word of the query must appear in the text, as a substring (best) or as
 * a run of letters in order (weaker). Portable and unit-tested. */
#ifndef PALETTE_H
#define PALETTE_H

/* 0 = no match; larger = better. An empty query matches everything with score 1. */
int pal_score(const char *query, const char *text);
/* Ranks `n` labels against `query`: writes the indexes of the matches, best first (ties keep their order), into `out` (at most
 * `max`) and returns how many. */
int pal_rank(const char *const *labels, int n, const char *query, int *out, int max);

#endif
