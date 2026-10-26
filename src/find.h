/* Text search and go-to parsing for the code view (no UI dependencies). */
#ifndef FIND_H
#define FIND_H

#include <stddef.h>

#include "textview.h"

/* Case-insensitive search of `needle` in s[0..n) starting at byte `from`; returns the match
 * offset or -1. An empty needle never matches. */
int find_in_row(const char *s, int n, const char *needle, int from);
/* Number of (non-overlapping) matches in the whole laid-out text. */
int find_count(const TextView *tv, const char *needle);
/* Row of the next/previous row containing a match, starting after/before `from_row` (-1: from
 * the top/bottom) and wrapping around. Returns -1 if there is no match anywhere. */
int find_next_row(const TextView *tv, const char *needle, int from_row, int forward);

typedef enum { GOTO_NONE = 0, GOTO_LINE, GOTO_ADDRESS, GOTO_NAME } GotoKind;

/* Classifies "123" (line), "0x1a2b" (address) or anything else (function name). For the first two,
 * the number is returned in *value. Surrounding blanks are ignored. */
GotoKind parse_goto(const char *input, unsigned long long *value);
/* Parses "0x1000" / "1000" (hex) into *out. Returns 1 on success. */
int parse_hex(const char *s, unsigned long long *out);

#endif
