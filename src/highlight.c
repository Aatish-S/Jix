#include "highlight.h"

#include <ctype.h>
#include <string.h>

static const char *const KEYWORDS[] = {"if", "else", "while", "for", "do", "switch", "case", "default", "break",
                                       "continue", "return", "goto", "sizeof", "typedef", "static", "extern",
                                       "const", "volatile", "inline", "struct", "union", "enum", NULL};
/* C types plus the names Ghidra's decompiler invents for untyped data. */
static const char *const TYPES[] = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned",
                                    "bool", "byte", "word", "dword", "qword", "uchar", "ushort", "uint", "ulong",
                                    "longlong", "ulonglong", "code", "undefined", "undefined1", "undefined2",
                                    "undefined3", "undefined4", "undefined5", "undefined6", "undefined7",
                                    "undefined8", "size_t", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t",
                                    "uint16_t", "uint32_t", "uint64_t", "BOOL", "BYTE", "WORD", "DWORD", "HANDLE",
                                    "LPVOID", "wchar_t", NULL};

static int in_list(const char *const *list, const char *s, int n)
{
    int i;
    for (i = 0; list[i]; i++)
        if ((int)strlen(list[i]) == n && memcmp(list[i], s, (size_t)n) == 0) return 1;
    return 0;
}

static int is_ident_start(int c) { return isalpha(c) || c == '_'; }
static int is_ident(int c) { return isalnum(c) || c == '_'; }

static int emit(HlSpan *out, int max, int *count, int start, int len, HlClass cls)
{
    if (len <= 0) return 0;
    if (*count > 0 && out[*count - 1].cls == cls && out[*count - 1].start + out[*count - 1].len == start) {
        out[*count - 1].len += len; /* merge neighbours of the same class */
        return 0;
    }
    if (*count >= max) { /* out of room: stretch the last span over the rest */
        out[max - 1].len = start + len - out[max - 1].start;
        return 0;
    }
    out[*count].start = start;
    out[*count].len = len;
    out[*count].cls = cls;
    (*count)++;
    return 0;
}

int hl_row(const char *s, int n, int *in_block, HlSpan *out, int max)
{
    int i = 0, count = 0;
    if (max < 1) return 0;
    while (i < n) {
        int start = i;
        if (*in_block) {
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) i++;
            if (i + 1 < n) {
                i += 2;
                *in_block = 0;
            } else {
                i = n;
            }
            emit(out, max, &count, start, i - start, HL_COMMENT);
        } else if (s[i] == '/' && i + 1 < n && s[i + 1] == '*') {
            *in_block = 1;
            i += 2;
            while (i + 1 < n && !(s[i] == '*' && s[i + 1] == '/')) i++;
            if (i + 1 < n) {
                i += 2;
                *in_block = 0;
            } else {
                i = n;
            }
            emit(out, max, &count, start, i - start, HL_COMMENT);
        } else if (s[i] == '/' && i + 1 < n && s[i + 1] == '/') {
            emit(out, max, &count, start, n - start, HL_COMMENT);
            i = n;
        } else if (s[i] == '#') {
            emit(out, max, &count, start, n - start, HL_PREPROC);
            i = n;
        } else if (s[i] == '"' || s[i] == '\'') {
            char q = s[i++];
            while (i < n && s[i] != q) i += (s[i] == '\\' && i + 1 < n) ? 2 : 1;
            if (i < n) i++;
            emit(out, max, &count, start, i - start, HL_STRING);
        } else if (isdigit((unsigned char)s[i])) {
            while (i < n && (isalnum((unsigned char)s[i]) || s[i] == '.')) i++;
            emit(out, max, &count, start, i - start, HL_NUMBER);
        } else if (is_ident_start((unsigned char)s[i])) {
            int len, j;
            while (i < n && is_ident((unsigned char)s[i])) i++;
            len = i - start;
            j = i;
            while (j < n && s[j] == ' ') j++;
            if (in_list(KEYWORDS, s + start, len)) emit(out, max, &count, start, len, HL_KEYWORD);
            else if (in_list(TYPES, s + start, len)) emit(out, max, &count, start, len, HL_TYPE);
            else if (j < n && s[j] == '(') emit(out, max, &count, start, len, HL_CALL);
            else emit(out, max, &count, start, len, HL_TEXT);
        } else {
            while (i < n && !is_ident_start((unsigned char)s[i]) && !isdigit((unsigned char)s[i]) && s[i] != '"' &&
                   s[i] != '\'' && s[i] != '#' && !(s[i] == '/' && i + 1 < n && (s[i + 1] == '*' || s[i + 1] == '/')))
                i++;
            if (i == start) i++; /* always advance */
            emit(out, max, &count, start, i - start, HL_TEXT);
        }
    }
    return count;
}

void hl_row_states(const char *text, const size_t *start, const size_t *length, const unsigned char *cont, int nrows,
                   unsigned char *block_out, int *lineno_out)
{
    int r, block = 0, line = 0;
    HlSpan spans[64];
    for (r = 0; r < nrows; r++) {
        if (!cont || !cont[r]) line++;
        if (block_out) block_out[r] = (unsigned char)block;
        if (lineno_out) lineno_out[r] = line;
        hl_row(text + start[r], (int)length[r], &block, spans, 64);
    }
}
