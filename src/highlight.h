/* Syntax highlighting for decompiled C: a small tokenizer that splits one display row into
 * coloured spans. Block comments carry over between rows, so callers precompute each row's
 * starting state with hl_row_states(). */
#ifndef HIGHLIGHT_H
#define HIGHLIGHT_H

#include <stddef.h>

typedef enum { HL_TEXT = 0, HL_KEYWORD, HL_TYPE, HL_NUMBER, HL_STRING, HL_COMMENT, HL_PREPROC, HL_CALL } HlClass;

typedef struct {
    int start, len;
    HlClass cls;
} HlSpan;

/* Splits s[0..n) into contiguous spans that cover the whole row. *in_block is the "inside a
 * slash-star comment" state at the start of the row and is updated for the next row. Returns the
 * number of spans written (at most max; the last span is extended to cover any overflow). */
int hl_row(const char *s, int n, int *in_block, HlSpan *out, int max);

/* Starting block-comment state of each row of a laid-out text (rows given as start/length
 * arrays, like TextView). Also fills lineno[] with the 1-based logical line number of each row
 * when non-NULL (wrapped continuation rows keep the number of the row they continue). */
void hl_row_states(const char *text, const size_t *start, const size_t *length, const unsigned char *cont, int nrows,
                   unsigned char *block_out, int *lineno_out);

#endif
