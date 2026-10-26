/* Validation of the structured results the LLM returns for each MCP tool.
 * Local models are sloppy: fields arrive as strings instead of numbers, arrays
 * as JSON text, code wrapped in markdown fences. Parsers coerce what is safe
 * and reject the rest with a message the UI can show. */
#ifndef ANALYSIS_H
#define ANALYSIS_H

#include <stddef.h>

#include "cJSON.h"

typedef struct {
    char *old_name, *new_name, *reason;
} RenameEntry;

typedef struct {
    char *code;
    char *summary;
    RenameEntry *renames;
    int n_renames;
} RefactorResult;

typedef enum { SEV_LOW = 0, SEV_MEDIUM, SEV_HIGH, SEV_CRITICAL } Severity;

typedef struct {
    int line;
    Severity severity;
    char *type, *description, *suggestion;
} Finding;

typedef struct {
    Finding *items;
    int n;
    char *summary;
} OverflowResult;

int analysis_parse_refactor(const cJSON *args, RefactorResult *out, char *err, size_t errsz);
void analysis_free_refactor(RefactorResult *r);

int analysis_parse_overflow(const cJSON *args, OverflowResult *out, char *err, size_t errsz);
void analysis_free_overflow(OverflowResult *r);

const char *severity_name(Severity s);

/* Returns a new string: `code` with a `[SEVERITY] type: description` C comment inserted
 * above each flagged line (1-based, as listed to the model). Caller frees. */
char *analysis_annotate_code(const char *code, const OverflowResult *r);

/* Replaces tabs with 4 spaces and drops '\r'. Returns a new string. */
char *analysis_normalize_text(const char *s);

#endif
